//! Pure-Rust LDAP / LDAPS (`RFC 4511` / `RFC 4514` / `RFC 4515`) directory authentication
//! provider supporting `LDAPS` (`636`), `StartTLS` (`389`), service-account search + user re-bind,
//! direct bind templates, group resolution, and strict filter/DN injection escaping.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use vaelx_auth_core::Id;
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;
use zeroize::Zeroizing;

use crate::claim_mapping::{AttributeMapping, resolve_from_attributes};
use crate::ext_store::{fetch_one, id_param};
use crate::http_util::{fail, parse_json_body, resolve_headers_auth};
use crate::org::decrypt_tenant_secret;
use crate::saml_x509::parse_x509_pem_bundle;
use crate::state::VaelspireState;

const LDAP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LDAP_FRAME_BYTES: usize = 1024 * 1024;
const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

const fn default_ldap_port() -> u16 {
    636
}

fn default_tls_mode() -> String {
    "ldaps".to_owned()
}

fn default_user_filter() -> String {
    "(|(mail={username})(uid={username})(userPrincipalName={username})(sAMAccountName={username}))"
        .to_owned()
}

fn default_group_filter() -> String {
    "(member={dn})".to_owned()
}

fn default_group_name_attr() -> String {
    "cn".to_owned()
}

/// Configuration persisted in `vs_idp_federation.protocol_config_json` for `protocol = "ldap"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapIdpConfig {
    /// Directory hostname or IP address.
    #[serde(default)]
    pub host: String,
    /// Directory TCP port (defaults to `636` for `ldaps`, `389` for `starttls` / `none`).
    #[serde(default = "default_ldap_port")]
    pub port: u16,
    /// Transport security mode (`"ldaps"`, `"starttls"`, or `"none"`).
    #[serde(default = "default_tls_mode")]
    pub tls_mode: String,
    /// Optional PEM-encoded CA certificate bundle for private directory CAs.
    #[serde(default)]
    pub ca_cert_pem: String,
    /// Base DN for user searches (e.g. `"dc=acme,dc=test"`).
    #[serde(default)]
    pub base_dn: String,
    /// Optional service account DN for search-before-bind (password stored encrypted as `client_secret`).
    #[serde(default)]
    pub bind_dn: String,
    /// RFC 4515 filter template containing `{username}` for user search.
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    /// Optional direct-bind DN template (e.g. `"uid={username},ou=users,dc=acme,dc=test"`).
    #[serde(default)]
    pub user_dn_template: String,
    /// Optional separate base DN for group searches.
    #[serde(default)]
    pub group_base_dn: String,
    /// RFC 4515 group search filter template (`{dn}` / `{username}`).
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    /// Attribute holding human-readable group names (defaults to `"cn"`).
    #[serde(default = "default_group_name_attr")]
    pub group_name_attr: String,
    /// Explicit opt-in required to allow plaintext `tls_mode = "none"` outside test mode.
    #[serde(default)]
    pub allow_insecure_plain: bool,
}

impl Default for LdapIdpConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: default_ldap_port(),
            tls_mode: default_tls_mode(),
            ca_cert_pem: String::new(),
            base_dn: String::new(),
            bind_dn: String::new(),
            user_filter: default_user_filter(),
            user_dn_template: String::new(),
            group_base_dn: String::new(),
            group_filter: default_group_filter(),
            group_name_attr: default_group_name_attr(),
            allow_insecure_plain: false,
        }
    }
}

/// Validates and normalizes [`LdapIdpConfig`].
///
/// # Errors
/// Returns an error string when required host/DN fields or TLS settings are invalid.
pub fn validate_ldap_config(
    raw: &LdapIdpConfig,
    allow_insecure_upstream: bool,
) -> Result<LdapIdpConfig, String> {
    let mut cfg = raw.clone();
    raw.host.trim().clone_into(&mut cfg.host);
    if cfg.host.is_empty()
        || cfg.host.len() > 255
        || cfg
            .host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("LDAP config requires a valid host".to_owned());
    }
    cfg.tls_mode = raw.tls_mode.trim().to_ascii_lowercase();
    if cfg.tls_mode.is_empty() {
        cfg.tls_mode = default_tls_mode();
    }
    if !matches!(cfg.tls_mode.as_str(), "ldaps" | "starttls" | "none") {
        return Err("LDAP tls_mode must be ldaps, starttls, or none".to_owned());
    }
    if cfg.tls_mode == "none" && !cfg.allow_insecure_plain && !allow_insecure_upstream {
        return Err(
            "plaintext LDAP (tls_mode=none) requires explicit allow_insecure_plain or LDAPS/StartTLS"
                .to_owned(),
        );
    }
    if cfg.port == 0 {
        cfg.port = if cfg.tls_mode == "ldaps" { 636 } else { 389 };
    }
    raw.ca_cert_pem.trim().clone_into(&mut cfg.ca_cert_pem);
    if !cfg.ca_cert_pem.is_empty() {
        parse_x509_pem_bundle(&cfg.ca_cert_pem)?;
    }
    raw.base_dn.trim().clone_into(&mut cfg.base_dn);
    raw.bind_dn.trim().clone_into(&mut cfg.bind_dn);
    raw.user_dn_template
        .trim()
        .clone_into(&mut cfg.user_dn_template);
    if cfg.base_dn.is_empty() && cfg.user_dn_template.is_empty() {
        return Err("LDAP config requires base_dn or user_dn_template".to_owned());
    }
    if cfg.bind_dn.chars().any(char::is_control)
        || cfg.base_dn.chars().any(char::is_control)
        || cfg.user_dn_template.chars().any(char::is_control)
    {
        return Err("LDAP DN contains invalid control characters".to_owned());
    }
    raw.user_filter.trim().clone_into(&mut cfg.user_filter);
    if cfg.user_filter.is_empty() {
        cfg.user_filter = default_user_filter();
    }
    raw.group_base_dn.trim().clone_into(&mut cfg.group_base_dn);
    raw.group_filter.trim().clone_into(&mut cfg.group_filter);
    if cfg.group_filter.is_empty() {
        cfg.group_filter = default_group_filter();
    }
    raw.group_name_attr
        .trim()
        .clone_into(&mut cfg.group_name_attr);
    if cfg.group_name_attr.is_empty() {
        cfg.group_name_attr = default_group_name_attr();
    }
    Ok(cfg)
}

/// Escapes user input per RFC 4515 section 3 before interpolating into an LDAP search filter.
#[must_use]
pub fn escape_ldap_filter_value(input: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(input.len());
    for byte in input.as_bytes() {
        match *byte {
            b'\\' => out.push_str("\\5c"),
            b'*' => out.push_str("\\2a"),
            b'(' => out.push_str("\\28"),
            b')' => out.push_str("\\29"),
            0x00 => out.push_str("\\00"),
            b if b < 0x20 || b == 0x7f => {
                let _ = write!(out, "\\{b:02x}");
            }
            b => out.push(char::from(b)),
        }
    }
    out
}

/// Escapes user input per RFC 4514 section 2.4 before interpolating into an LDAP DN template.
#[must_use]
pub fn escape_ldap_dn_value(input: &str) -> String {
    use std::fmt::Write as _;

    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    for (idx, &ch) in chars.iter().enumerate() {
        let is_edge_space = ch == ' ' && (idx == 0 || idx + 1 == chars.len());
        let is_leading_hash = idx == 0 && ch == '#';
        if ch.is_control() {
            let mut buf = [0_u8; 4];
            for &b in ch.encode_utf8(&mut buf).as_bytes() {
                let _ = write!(out, "\\{b:02x}");
            }
        } else if is_edge_space
            || is_leading_hash
            || matches!(ch, '"' | '+' | ',' | ';' | '<' | '=' | '>' | '\\')
        {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Errors returned during LDAP directory connection, bind, or search.
#[derive(Debug, Clone)]
pub enum LdapError {
    /// Missing credentials or malformed input.
    InvalidCredentials(&'static str),
    /// Network, TLS, or BER framing failure.
    Transport(String),
    /// Invalid directory configuration or search filter syntax.
    Config(String),
}

impl fmt::Display for LdapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials(msg) => f.write_str(msg),
            Self::Transport(msg) | Self::Config(msg) => f.write_str(msg),
        }
    }
}

// --- Minimal Pure-Rust ASN.1 BER Codec for RFC 4511 ---

fn ber_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(tag);
    let len = payload.len();
    if len < 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_nz = bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nz..];
        #[allow(clippy::cast_possible_truncation)]
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(payload);
    out
}

fn ber_int(val: i64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start + 1 < bytes.len() {
        let cur = bytes[start];
        let next = bytes[start + 1];
        if (cur == 0 && (next & 0x80) == 0) || (cur == 0xff && (next & 0x80) != 0) {
            start += 1;
        } else {
            break;
        }
    }
    ber_tlv(0x02, &bytes[start..])
}

fn ber_enum(val: u8) -> Vec<u8> {
    ber_tlv(0x0a, &[val])
}

fn ber_bool(val: bool) -> Vec<u8> {
    ber_tlv(0x01, &[if val { 0xff } else { 0x00 }])
}

fn ber_octet_str(s: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, s)
}

fn ber_seq(inner: &[u8]) -> Vec<u8> {
    ber_tlv(0x30, inner)
}

fn encode_ldap_envelope(msg_id: i64, protocol_op: &[u8]) -> Vec<u8> {
    let mut body = ber_int(msg_id);
    body.extend_from_slice(protocol_op);
    ber_seq(&body)
}

fn encode_bind_request(msg_id: i64, dn: &str, password: &str) -> Vec<u8> {
    let mut inner = ber_int(3);
    inner.extend_from_slice(&ber_octet_str(dn.as_bytes()));
    inner.extend_from_slice(&ber_tlv(0x80, password.as_bytes()));
    encode_ldap_envelope(msg_id, &ber_tlv(0x60, &inner))
}

fn encode_starttls_request(msg_id: i64) -> Vec<u8> {
    let inner = ber_tlv(0x80, STARTTLS_OID.as_bytes());
    encode_ldap_envelope(msg_id, &ber_tlv(0x77, &inner))
}

fn encode_unbind_request(msg_id: i64) -> Vec<u8> {
    encode_ldap_envelope(msg_id, &[0x42, 0x00])
}

fn unescape_ldap_filter_str(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 >= bytes.len() {
                return Err("incomplete escape sequence in LDAP filter".to_owned());
            }
            let hex_slice = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| "invalid UTF-8 in LDAP filter escape".to_owned())?;
            let b = u8::from_str_radix(hex_slice, 16)
                .map_err(|_| "invalid hex escape in LDAP filter".to_owned())?;
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn find_matching_paren(s: &str) -> Result<usize, String> {
    let mut depth = 0_usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Ok(idx);
                }
            }
            _ => {}
        }
    }
    Err("unbalanced parentheses in LDAP filter".to_owned())
}

fn encode_filter_ber(raw: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('(') || !trimmed.ends_with(')') {
        return Err("LDAP filter must be enclosed in parentheses".to_owned());
    }
    let end = find_matching_paren(trimmed)?;
    if end + 1 != trimmed.len() {
        return Err("trailing characters after LDAP filter".to_owned());
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Err("empty LDAP filter expression".to_owned());
    }
    if let Some(rest) = inner.strip_prefix('&') {
        return encode_composite_filter(0xa0, rest);
    }
    if let Some(rest) = inner.strip_prefix('|') {
        return encode_composite_filter(0xa1, rest);
    }
    if let Some(rest) = inner.strip_prefix('!') {
        let sub = encode_filter_ber(rest.trim())?;
        return Ok(ber_tlv(0xa2, &sub));
    }

    if let Some((attr, val)) = inner.split_once(">=") {
        let mut p = ber_octet_str(attr.trim().as_bytes());
        p.extend_from_slice(&ber_octet_str(&unescape_ldap_filter_str(val.trim())?));
        return Ok(ber_tlv(0xa5, &p));
    }
    if let Some((attr, val)) = inner.split_once("<=") {
        let mut p = ber_octet_str(attr.trim().as_bytes());
        p.extend_from_slice(&ber_octet_str(&unescape_ldap_filter_str(val.trim())?));
        return Ok(ber_tlv(0xa6, &p));
    }
    if let Some((attr, val)) = inner.split_once("~=") {
        let mut p = ber_octet_str(attr.trim().as_bytes());
        p.extend_from_slice(&ber_octet_str(&unescape_ldap_filter_str(val.trim())?));
        return Ok(ber_tlv(0xa8, &p));
    }
    let Some((attr, val)) = inner.split_once('=') else {
        return Err(format!("invalid LDAP filter clause: {trimmed}"));
    };
    let attr_bytes = attr.trim().as_bytes();
    let val_trimmed = val.trim();
    if val_trimmed == "*" {
        return Ok(ber_tlv(0x87, attr_bytes));
    }
    if val_trimmed.contains('*') {
        let parts: Vec<&str> = val_trimmed.split('*').collect();
        let mut subs = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            if part.is_empty() {
                continue;
            }
            let decoded = unescape_ldap_filter_str(part)?;
            let tag = if i == 0 {
                0x80
            } else if i + 1 == parts.len() {
                0x82
            } else {
                0x81
            };
            subs.extend_from_slice(&ber_tlv(tag, &decoded));
        }
        let mut p = ber_octet_str(attr_bytes);
        p.extend_from_slice(&ber_seq(&subs));
        return Ok(ber_tlv(0xa4, &p));
    }
    let mut p = ber_octet_str(attr_bytes);
    p.extend_from_slice(&ber_octet_str(&unescape_ldap_filter_str(val_trimmed)?));
    Ok(ber_tlv(0xa3, &p))
}

fn encode_composite_filter(tag: u8, mut rest: &str) -> Result<Vec<u8>, String> {
    let mut inner = Vec::new();
    let mut count = 0_usize;
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if !rest.starts_with('(') {
            return Err("unexpected token inside composite LDAP filter".to_owned());
        }
        let end = find_matching_paren(rest)?;
        let child = encode_filter_ber(&rest[..=end])?;
        inner.extend_from_slice(&child);
        rest = &rest[end + 1..];
        count += 1;
    }
    if count == 0 {
        return Err("empty composite LDAP filter".to_owned());
    }
    Ok(ber_tlv(tag, &inner))
}

fn encode_search_request(
    msg_id: i64,
    base_dn: &str,
    filter_str: &str,
    size_limit: i64,
    attrs: &[&str],
) -> Result<Vec<u8>, String> {
    let filter_ber = encode_filter_ber(filter_str)?;
    let mut attr_list = Vec::new();
    for a in attrs {
        attr_list.extend_from_slice(&ber_octet_str(a.as_bytes()));
    }
    let mut inner = Vec::new();
    inner.extend_from_slice(&ber_octet_str(base_dn.as_bytes()));
    inner.extend_from_slice(&ber_enum(2)); // wholeSubtree
    inner.extend_from_slice(&ber_enum(0)); // neverDerefAliases
    inner.extend_from_slice(&ber_int(size_limit));
    inner.extend_from_slice(&ber_int(10)); // timeLimit = 10s
    inner.extend_from_slice(&ber_bool(false)); // typesOnly = false
    inner.extend_from_slice(&filter_ber);
    inner.extend_from_slice(&ber_seq(&attr_list));
    Ok(encode_ldap_envelope(msg_id, &ber_tlv(0x63, &inner)))
}

struct BerElement<'a> {
    tag: u8,
    content: &'a [u8],
}

fn parse_ber_tlv(input: &[u8]) -> Result<(BerElement<'_>, &[u8]), String> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| "unexpected end of BER stream".to_owned())?;
    let (&len_byte, after_len_hdr) = rest
        .split_first()
        .ok_or_else(|| "truncated BER length".to_owned())?;
    let (len, body_start) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), after_len_hdr)
    } else {
        let num_octets = usize::from(len_byte & 0x7f);
        if num_octets == 0 || num_octets > 4 || after_len_hdr.len() < num_octets {
            return Err("invalid BER length octets".to_owned());
        }
        let mut len_val = 0_usize;
        for &b in &after_len_hdr[..num_octets] {
            len_val = (len_val << 8) | usize::from(b);
        }
        (len_val, &after_len_hdr[num_octets..])
    };
    if len > MAX_LDAP_FRAME_BYTES || body_start.len() < len {
        return Err("BER payload length out of bounds".to_owned());
    }
    let (content, rem) = body_start.split_at(len);
    Ok((BerElement { tag, content }, rem))
}

fn decode_ber_int(bytes: &[u8]) -> Result<i64, String> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err("invalid BER integer width".to_owned());
    }
    let sign_byte = if bytes[0] & 0x80 != 0 { 0xff } else { 0x00 };
    let mut buf = [sign_byte; 8];
    buf[8 - bytes.len()..].copy_from_slice(bytes);
    Ok(i64::from_be_bytes(buf))
}

#[derive(Debug)]
enum LdapResponseOp {
    BindResult(i64, String),
    ExtendedResult(i64, String),
    SearchEntry {
        dn: String,
        attrs: BTreeMap<String, Vec<String>>,
    },
    SearchDone(i64, String),
}

fn parse_ldap_result(content: &[u8]) -> Result<(i64, String), String> {
    let (code_el, rem) = parse_ber_tlv(content)?;
    let code = decode_ber_int(code_el.content)?;
    let (_matched_dn, rem) = parse_ber_tlv(rem)?;
    let (diag_el, _) = parse_ber_tlv(rem)?;
    let diag = String::from_utf8_lossy(diag_el.content).into_owned();
    Ok((code, diag))
}

fn parse_search_entry(content: &[u8]) -> Result<LdapResponseOp, String> {
    let (dn_el, rem) = parse_ber_tlv(content)?;
    let dn = String::from_utf8_lossy(dn_el.content).into_owned();
    let (attrs_seq, _) = parse_ber_tlv(rem)?;
    let mut attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut cursor = attrs_seq.content;
    while !cursor.is_empty() {
        let (pa_el, next_attr) = parse_ber_tlv(cursor)?;
        cursor = next_attr;
        let (type_el, pa_rem) = parse_ber_tlv(pa_el.content)?;
        let attr_name = String::from_utf8_lossy(type_el.content).into_owned();
        let (vals_set, _) = parse_ber_tlv(pa_rem)?;
        let mut vals = Vec::new();
        let mut vcursor = vals_set.content;
        while !vcursor.is_empty() {
            let (val_el, next_val) = parse_ber_tlv(vcursor)?;
            vcursor = next_val;
            vals.push(String::from_utf8_lossy(val_el.content).into_owned());
        }
        attrs.entry(attr_name).or_default().extend(vals);
    }
    Ok(LdapResponseOp::SearchEntry { dn, attrs })
}

async fn read_ldap_packet<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<LdapResponseOp, LdapError> {
    let mut hdr = [0_u8; 2];
    timeout(LDAP_IO_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| LdapError::Transport("LDAP read timed out".to_owned()))?
        .map_err(|e| LdapError::Transport(format!("LDAP read error: {e}")))?;
    if hdr[0] != 0x30 {
        return Err(LdapError::Transport(
            "unexpected non-SEQUENCE LDAP frame".to_owned(),
        ));
    }
    let payload_len = if hdr[1] & 0x80 == 0 {
        usize::from(hdr[1])
    } else {
        let num_oct = usize::from(hdr[1] & 0x7f);
        if num_oct == 0 || num_oct > 4 {
            return Err(LdapError::Transport(
                "invalid BER frame length header".to_owned(),
            ));
        }
        let mut lbuf = [0_u8; 4];
        timeout(LDAP_IO_TIMEOUT, stream.read_exact(&mut lbuf[..num_oct]))
            .await
            .map_err(|_| LdapError::Transport("LDAP read timed out".to_owned()))?
            .map_err(|e| LdapError::Transport(format!("LDAP length read error: {e}")))?;
        let mut v = 0_usize;
        for &b in &lbuf[..num_oct] {
            v = (v << 8) | usize::from(b);
        }
        v
    };
    if payload_len > MAX_LDAP_FRAME_BYTES {
        return Err(LdapError::Transport(
            "LDAP response exceeded 1 MiB limit".to_owned(),
        ));
    }
    let mut body = vec![0_u8; payload_len];
    timeout(LDAP_IO_TIMEOUT, stream.read_exact(&mut body))
        .await
        .map_err(|_| LdapError::Transport("LDAP read timed out".to_owned()))?
        .map_err(|e| LdapError::Transport(format!("LDAP payload read error: {e}")))?;

    let (_msg_id_el, op_slice) = parse_ber_tlv(&body).map_err(LdapError::Transport)?;
    let (op_el, _) = parse_ber_tlv(op_slice).map_err(LdapError::Transport)?;
    match op_el.tag {
        0x61 => {
            let (code, diag) = parse_ldap_result(op_el.content).map_err(LdapError::Transport)?;
            Ok(LdapResponseOp::BindResult(code, diag))
        }
        0x64 => parse_search_entry(op_el.content).map_err(LdapError::Transport),
        0x65 => {
            let (code, diag) = parse_ldap_result(op_el.content).map_err(LdapError::Transport)?;
            Ok(LdapResponseOp::SearchDone(code, diag))
        }
        0x78 => {
            let (code, diag) = parse_ldap_result(op_el.content).map_err(LdapError::Transport)?;
            Ok(LdapResponseOp::ExtendedResult(code, diag))
        }
        other => Err(LdapError::Transport(format!(
            "unsupported LDAP response tag 0x{other:02x}"
        ))),
    }
}

async fn write_all_timed<S: AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
) -> Result<(), LdapError> {
    timeout(LDAP_IO_TIMEOUT, stream.write_all(data))
        .await
        .map_err(|_| LdapError::Transport("LDAP write timed out".to_owned()))?
        .map_err(|e| LdapError::Transport(format!("LDAP write error: {e}")))
}

fn build_tls_connector(ca_cert_pem: &str) -> Result<TlsConnector, LdapError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !ca_cert_pem.trim().is_empty() {
        let parsed = parse_x509_pem_bundle(ca_cert_pem).map_err(LdapError::Config)?;
        for cert in parsed {
            roots
                .add(CertificateDer::from(cert.der))
                .map_err(|e| LdapError::Config(format!("invalid LDAP CA certificate: {e}")))?;
        }
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| LdapError::Config(format!("failed to configure TLS versions: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

async fn ldap_bind<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    msg_id: &mut i64,
    dn: &str,
    password: &str,
) -> Result<(), LdapError> {
    *msg_id += 1;
    let pkt = encode_bind_request(*msg_id, dn, password);
    write_all_timed(stream, &pkt).await?;
    match read_ldap_packet(stream).await? {
        LdapResponseOp::BindResult(0, _) => Ok(()),
        LdapResponseOp::BindResult(49, _) => {
            Err(LdapError::InvalidCredentials("invalid LDAP credentials"))
        }
        LdapResponseOp::BindResult(code, diag) => {
            Err(LdapError::InvalidCredentials(if code == 48 {
                "LDAP authentication rejected"
            } else {
                let _ = diag;
                "LDAP bind failed"
            }))
        }
        _ => Err(LdapError::Transport(
            "unexpected response to LDAP BindRequest".to_owned(),
        )),
    }
}

async fn ldap_search<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    msg_id: &mut i64,
    base_dn: &str,
    filter: &str,
    max_entries: usize,
    attrs: &[&str],
) -> Result<Vec<(String, BTreeMap<String, Vec<String>>)>, LdapError> {
    *msg_id += 1;
    let limit = i64::try_from(max_entries).unwrap_or(10);
    let pkt =
        encode_search_request(*msg_id, base_dn, filter, limit, attrs).map_err(LdapError::Config)?;
    write_all_timed(stream, &pkt).await?;

    let mut entries = Vec::new();
    loop {
        match read_ldap_packet(stream).await? {
            LdapResponseOp::SearchEntry { dn, attrs } => {
                if entries.len() < max_entries {
                    entries.push((dn, attrs));
                }
            }
            LdapResponseOp::SearchDone(0 | 4, _) => break,
            LdapResponseOp::SearchDone(code, diag) => {
                return Err(LdapError::Transport(format!(
                    "LDAP search failed (code {code}): {diag}"
                )));
            }
            _ => {
                return Err(LdapError::Transport(
                    "unexpected packet during LDAP search".to_owned(),
                ));
            }
        }
    }
    Ok(entries)
}

async fn connect_ldap_stream(cfg: &LdapIdpConfig) -> Result<Box<dyn AsyncLdapStream>, LdapError> {
    let tcp = timeout(
        LDAP_IO_TIMEOUT,
        TcpStream::connect((cfg.host.as_str(), cfg.port)),
    )
    .await
    .map_err(|_| LdapError::Transport("LDAP TCP connect timed out".to_owned()))?
    .map_err(|e| LdapError::Transport(format!("LDAP connect failed: {e}")))?;

    match cfg.tls_mode.as_str() {
        "ldaps" => {
            let connector = build_tls_connector(&cfg.ca_cert_pem)?;
            let server_name = ServerName::try_from(cfg.host.clone()).map_err(|_| {
                LdapError::Config("invalid TLS server hostname for LDAPS".to_owned())
            })?;
            let tls = timeout(LDAP_IO_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| LdapError::Transport("LDAPS handshake timed out".to_owned()))?
                .map_err(|e| LdapError::Transport(format!("LDAPS TLS handshake failed: {e}")))?;
            Ok(Box::new(tls))
        }
        "starttls" => {
            let mut tcp = tcp;
            let req = encode_starttls_request(1);
            write_all_timed(&mut tcp, &req).await?;
            match read_ldap_packet(&mut tcp).await? {
                LdapResponseOp::ExtendedResult(0, _) => {}
                LdapResponseOp::ExtendedResult(code, diag) => {
                    return Err(LdapError::Transport(format!(
                        "LDAP StartTLS rejected (code {code}): {diag}"
                    )));
                }
                _ => {
                    return Err(LdapError::Transport(
                        "unexpected response to LDAP StartTLS".to_owned(),
                    ));
                }
            }
            let connector = build_tls_connector(&cfg.ca_cert_pem)?;
            let server_name = ServerName::try_from(cfg.host.clone()).map_err(|_| {
                LdapError::Config("invalid TLS server hostname for StartTLS".to_owned())
            })?;
            let tls = timeout(LDAP_IO_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| LdapError::Transport("LDAP StartTLS handshake timed out".to_owned()))?
                .map_err(|e| LdapError::Transport(format!("LDAP StartTLS failed: {e}")))?;
            Ok(Box::new(tls))
        }
        _ => Ok(Box::new(tcp)),
    }
}

trait AsyncLdapStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncLdapStream for T {}

/// Authenticates a user against a configured LDAP / LDAPS directory, returning `(user_dn, attributes)`.
///
/// # Errors
/// Returns [`LdapError`] when credentials are empty/invalid, user cannot be found uniquely, or TLS/TCP fails.
#[allow(clippy::too_many_lines)]
pub async fn authenticate_ldap_user(
    cfg: &LdapIdpConfig,
    bind_password: &str,
    username: &str,
    password: &str,
) -> Result<(String, BTreeMap<String, Vec<String>>), LdapError> {
    let clean_user = username.trim();
    if clean_user.is_empty() || clean_user.len() > 255 || clean_user.chars().any(char::is_control) {
        return Err(LdapError::InvalidCredentials("invalid LDAP username"));
    }
    // RFC 4511 treats empty Simple Bind passwords as unauthenticated/anonymous binds; always reject.
    if password.is_empty() {
        return Err(LdapError::InvalidCredentials("password cannot be empty"));
    }

    let mut stream = connect_ldap_stream(cfg).await?;
    let mut msg_id = 1_i64;
    let escaped_filter_user = escape_ldap_filter_value(clean_user);
    let escaped_dn_user = escape_ldap_dn_value(clean_user);

    let (user_dn, mut attrs) = if !cfg.bind_dn.trim().is_empty() {
        ldap_bind(&mut stream, &mut msg_id, cfg.bind_dn.trim(), bind_password).await?;
        let filter = cfg.user_filter.replace("{username}", &escaped_filter_user);
        let found = ldap_search(&mut stream, &mut msg_id, &cfg.base_dn, &filter, 2, &[]).await?;
        if found.len() != 1 {
            return Err(LdapError::InvalidCredentials("invalid LDAP credentials"));
        }
        let (dn, entry_attrs) = found
            .into_iter()
            .next()
            .ok_or(LdapError::InvalidCredentials("invalid LDAP credentials"))?;
        ldap_bind(&mut stream, &mut msg_id, &dn, password).await?;
        (dn, entry_attrs)
    } else if !cfg.user_dn_template.trim().is_empty() {
        let candidate_dn = cfg.user_dn_template.replace("{username}", &escaped_dn_user);
        ldap_bind(&mut stream, &mut msg_id, &candidate_dn, password).await?;
        let searched = if cfg.base_dn.is_empty() {
            Vec::new()
        } else {
            let filter = cfg.user_filter.replace("{username}", &escaped_filter_user);
            ldap_search(&mut stream, &mut msg_id, &cfg.base_dn, &filter, 2, &[])
                .await
                .unwrap_or_default()
        };
        let entry_attrs = searched.into_iter().next().map_or_default(|(_, a)| a);
        (candidate_dn, entry_attrs)
    } else {
        return Err(LdapError::Config(
            "LDAP config requires either bind_dn + base_dn or user_dn_template".to_owned(),
        ));
    };

    attrs
        .entry("dn".to_owned())
        .or_insert_with(|| vec![user_dn.clone()]);

    if !cfg.group_base_dn.trim().is_empty() {
        let gfilter = cfg
            .group_filter
            .replace("{dn}", &escape_ldap_filter_value(&user_dn))
            .replace("{username}", &escaped_filter_user);
        if let Ok(group_entries) = ldap_search(
            &mut stream,
            &mut msg_id,
            &cfg.group_base_dn,
            &gfilter,
            50,
            &[cfg.group_name_attr.as_str()],
        )
        .await
        {
            let mut names = Vec::new();
            for (g_dn, g_attrs) in group_entries {
                if let Some(vals) = g_attrs
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(&cfg.group_name_attr))
                    .map(|(_, v)| v)
                {
                    names.extend(vals.iter().cloned());
                } else {
                    names.push(g_dn);
                }
            }
            if !names.is_empty() {
                attrs
                    .entry("memberOf".to_owned())
                    .or_default()
                    .extend(names);
            }
        }
    }

    msg_id += 1;
    let _ = write_all_timed(&mut stream, &encode_unbind_request(msg_id)).await;
    Ok((user_dn, attrs))
}

/// Probes TCP/TLS connectivity and optional service-account bind for `/org/portal/idps/{id}/test`.
///
/// # Errors
/// Returns a diagnostic message when connection or bind fails.
pub(crate) async fn probe_ldap_connection(
    cfg: &LdapIdpConfig,
    bind_password: &str,
) -> Result<String, String> {
    let mut stream = connect_ldap_stream(cfg).await.map_err(|e| e.to_string())?;
    let mut msg_id = 1_i64;
    if !cfg.bind_dn.trim().is_empty() {
        ldap_bind(&mut stream, &mut msg_id, cfg.bind_dn.trim(), bind_password)
            .await
            .map_err(|e| e.to_string())?;
    }
    msg_id += 1;
    let _ = write_all_timed(&mut stream, &encode_unbind_request(msg_id)).await;
    Ok(format!(
        "connected to {}:{} ({})",
        cfg.host, cfg.port, cfg.tls_mode
    ))
}

#[derive(Deserialize)]
struct LdapLoginBody {
    username: String,
    password: String,
}

/// `POST /auth/sso/{idp_id}/ldap/login`: Authenticates directory credentials via LDAP/LDAPS,
/// provisions or locates the tenant user, applies attribute/role mappings, and issues a session.
#[allow(clippy::too_many_lines)]
pub async fn ldap_login(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    if !state.config.enable_org_portal {
        return fail(StatusCode::NOT_FOUND, "organization SSO is disabled");
    }
    let resolved_auth = match resolve_headers_auth(&auth, request.headers()).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(idp_id) = request.route("idp_id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "missing or invalid idp_id");
    };
    let body: LdapLoginBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (Ok(tid), Ok(ip)) = (id_param(resolved_auth.tenant_id()), id_param(idp_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(row) = fetch_one(
        &*pool,
        "SELECT i.protocol, i.client_secret, i.jit_provisioning, i.default_role, i.enabled, \
                COALESCE(f.attribute_mapping_json, '') AS attribute_mapping_json, \
                COALESCE(f.protocol_config_json, '') AS protocol_config_json \
         FROM vs_org_idp i \
         LEFT JOIN vs_idp_federation f ON f.idp_id = i.id AND f.tenant_id = i.tenant_id \
         WHERE i.tenant_id = ? AND i.id = ? LIMIT 1",
        &[tid, ip],
    )
    .await
    else {
        return fail(StatusCode::NOT_FOUND, "IdP not found");
    };

    if row.read::<String>("protocol").unwrap_or_default() != "ldap" {
        return fail(
            StatusCode::BAD_REQUEST,
            "requested IdP is not configured for LDAP",
        );
    }
    if row.read::<i64>("enabled").unwrap_or(0) == 0 {
        return fail(StatusCode::FORBIDDEN, "upstream LDAP IdP is disabled");
    }

    let raw_cfg: LdapIdpConfig = row
        .read::<String>("protocol_config_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let cfg = match validate_ldap_config(&raw_cfg, state.config.allow_insecure_upstream) {
        Ok(c) => c,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    let enc_bind = row.read::<String>("client_secret").unwrap_or_default();
    let bind_password = Zeroizing::new(
        decrypt_tenant_secret(&state.config.digest_key, &enc_bind).unwrap_or_default(),
    );
    let user_password = Zeroizing::new(body.password);

    let (user_dn, attrs) =
        match authenticate_ldap_user(&cfg, &bind_password, &body.username, &user_password).await {
            Ok(v) => v,
            Err(LdapError::InvalidCredentials(msg)) => return fail(StatusCode::UNAUTHORIZED, msg),
            Err(LdapError::Transport(msg)) => return fail(StatusCode::BAD_GATEWAY, &msg),
            Err(LdapError::Config(msg)) => return fail(StatusCode::BAD_REQUEST, &msg),
        };

    let mapping = row
        .read::<String>("attribute_mapping_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str::<AttributeMapping>(&s).ok())
        .unwrap_or_else(|| AttributeMapping::for_protocol("ldap"))
        .fill_empty_with_protocol("ldap");

    let mut identity = resolve_from_attributes(&mapping, &attrs, Some(&user_dn));
    if identity.email.is_none() && body.username.trim().contains('@') {
        identity.email = Some(body.username.trim().to_ascii_lowercase());
    }
    if identity.external_id.is_none() {
        identity.external_id = Some(user_dn);
    }

    let jit_enabled = row.read::<i64>("jit_provisioning").unwrap_or(1) != 0;
    let default_role = row
        .read::<String>("default_role")
        .unwrap_or_else(|_| "member".into());

    crate::org::complete_sso_login(
        &state,
        &resolved_auth,
        &*pool,
        idp_id,
        jit_enabled,
        &default_role,
        &mapping,
        &identity,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4515_and_rfc4514_escaping_neutralizes_injection() {
        let evil = "alice)(|(uid=*\\admin\0";
        let escaped_f = escape_ldap_filter_value(evil);
        assert_eq!(escaped_f, "alice\\29\\28|\\28uid=\\2a\\5cadmin\\00");
        assert!(encode_filter_ber(&format!("(uid={escaped_f})")).is_ok());

        let evil_dn = " alice,+=\"test\"\\#";
        let escaped_dn = escape_ldap_dn_value(evil_dn);
        assert_eq!(escaped_dn, "\\ alice\\,\\+\\=\\\"test\\\"\\\\#");
    }

    #[test]
    fn filter_parser_decodes_escaped_wildcards_into_literal_equality() {
        let ber = encode_filter_ber("(uid=alice\\2a)").expect("parse filter");
        let (outer, _) = parse_ber_tlv(&ber).unwrap();
        assert_eq!(outer.tag, 0xa3); // equalityMatch, NOT substrings!
        let (attr, rem) = parse_ber_tlv(outer.content).unwrap();
        let (val, _) = parse_ber_tlv(rem).unwrap();
        assert_eq!(attr.content, b"uid");
        assert_eq!(val.content, b"alice*");
    }
}
