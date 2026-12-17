//! Inbound SAML 2.0 / SAMLP Service Provider (`SP`) federation: SP metadata,
//! `HTTP-Redirect` / `HTTP-POST` `<samlp:AuthnRequest>`, strict XSW-hardened XML-DSig
//! verification, and Assertion Consumer Service (`ACS`) login completion.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use laravel::axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use miniz_oxide::deflate::compress_to_vec;
use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

use crate::claim_mapping::{AttributeMapping, resolve_from_attributes};
use crate::config::join_route_path;
use crate::ext_store::{fetch_one, id_param};
use crate::http_util::{fail, ok_json, read_body_bytes, resolve_headers_auth};
use crate::proxy::validate_outbound_url;
use crate::saml::{extract_saml_attributes_from_xml, xml_escape};
use crate::saml_x509::{
    ParsedX509Cert, exc_c14n_element, parse_saml_idp_metadata, parse_x509_pem_bundle,
    verify_signature_with_cert,
};
use crate::state::{PendingSamlSpState, VaelspireState};

const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_SAML_PROTO: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_SHA384: &str = "http://www.w3.org/2001/04/xmlenc#sha384";
const ALG_SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";
const SAML_SP_CLOCK_SKEW_SECS: i64 = 120;
const MAX_SAML_RESPONSE_BYTES: usize = 512 * 1024;

fn default_saml_binding() -> String {
    "redirect".to_owned()
}

fn default_name_id_format() -> String {
    "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".to_owned()
}

const fn default_true() -> bool {
    true
}

/// Protocol settings persisted in `vs_idp_federation.protocol_config_json` for `protocol = "saml"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlIdpConfig {
    /// Upstream `IdP` `entityID`.
    #[serde(default)]
    pub entity_id: String,
    /// Upstream `IdP` `SingleSignOnService` URL.
    #[serde(default)]
    pub sso_url: String,
    /// Optional upstream `SingleLogoutService` URL.
    #[serde(default)]
    pub slo_url: String,
    /// Outbound `AuthnRequest` binding (`"redirect"` or `"post"`).
    #[serde(default = "default_saml_binding")]
    pub binding: String,
    /// Optional Vaelspire SP `entityID` override.
    #[serde(default)]
    pub sp_entity_id: String,
    /// Requested `NameIDPolicy` format URI.
    #[serde(default = "default_name_id_format")]
    pub name_id_format: String,
    /// Require a valid XML-DSig signature on the response or assertion.
    #[serde(default = "default_true")]
    pub want_assertions_signed: bool,
    /// Allow unsolicited IdP-initiated responses without an `InResponseTo` request binding.
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// Set `ForceAuthn="true"` on outbound `<samlp:AuthnRequest>`.
    #[serde(default)]
    pub force_authn: bool,
}

impl Default for SamlIdpConfig {
    fn default() -> Self {
        Self {
            entity_id: String::new(),
            sso_url: String::new(),
            slo_url: String::new(),
            binding: default_saml_binding(),
            sp_entity_id: String::new(),
            name_id_format: default_name_id_format(),
            want_assertions_signed: true,
            allow_idp_initiated: false,
            force_authn: false,
        }
    }
}

/// Computes the SP `entityID` exposed for `idp_id`.
#[must_use]
pub fn saml_sp_entity_id(state: &VaelspireState, idp_id: Id, cfg: &SamlIdpConfig) -> String {
    let custom = cfg.sp_entity_id.trim();
    if !custom.is_empty() {
        return custom.to_owned();
    }
    let rel = join_route_path(
        &state.config.routes.api_prefix,
        &format!("/auth/sso/saml/{idp_id}/metadata"),
    );
    format!("{}{rel}", state.config.issuer_url.trim_end_matches('/'))
}

/// Computes the Assertion Consumer Service (`ACS`) URL for `idp_id`.
#[must_use]
pub fn saml_sp_acs_url(state: &VaelspireState, idp_id: Id) -> String {
    let rel = join_route_path(
        &state.config.routes.api_prefix,
        &format!("/auth/sso/{idp_id}/callback"),
    );
    format!("{}{rel}", state.config.issuer_url.trim_end_matches('/'))
}

struct LoadedSamlIdp {
    issuer_url: String,
    metadata_xml: String,
    idp_cert_pem: String,
    jit_enabled: bool,
    default_role: String,
    enabled: bool,
    cfg: SamlIdpConfig,
    mapping: AttributeMapping,
}

async fn load_saml_idp(
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
) -> Result<LoadedSamlIdp, Response> {
    let (Ok(tid), Ok(ip)) = (id_param(tenant_id), id_param(idp_id)) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT i.protocol, i.issuer_url, i.metadata_xml, i.jit_provisioning, i.default_role, i.enabled, \
                COALESCE(f.attribute_mapping_json, '') AS attribute_mapping_json, \
                COALESCE(f.protocol_config_json, '') AS protocol_config_json, \
                COALESCE(f.idp_cert_pem, '') AS idp_cert_pem \
         FROM vs_org_idp i \
         LEFT JOIN vs_idp_federation f ON f.idp_id = i.id AND f.tenant_id = i.tenant_id \
         WHERE i.tenant_id = ? AND i.id = ? LIMIT 1",
        &[tid, ip],
    )
    .await
    else {
        return Err(fail(StatusCode::NOT_FOUND, "IdP not found"));
    };
    if row.read::<String>("protocol").unwrap_or_default() != "saml" {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "requested IdP is not configured for SAML 2.0",
        ));
    }

    let issuer_url = row.read::<String>("issuer_url").unwrap_or_default();
    let metadata_xml = row.read::<String>("metadata_xml").unwrap_or_default();
    let mut idp_cert_pem = row.read::<String>("idp_cert_pem").unwrap_or_default();
    let mut cfg: SamlIdpConfig = row
        .read::<String>("protocol_config_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    if cfg.entity_id.trim().is_empty() && !issuer_url.trim().is_empty() {
        issuer_url.trim().clone_into(&mut cfg.entity_id);
    }
    if !metadata_xml.trim().is_empty()
        && let Ok(parsed_meta) = parse_saml_idp_metadata(&metadata_xml)
    {
        if cfg.entity_id.trim().is_empty() {
            cfg.entity_id = parsed_meta.entity_id;
        }
        if cfg.sso_url.trim().is_empty() {
            cfg.sso_url = if cfg.binding == "post" {
                parsed_meta
                    .sso_post_url
                    .or(parsed_meta.sso_redirect_url)
                    .unwrap_or_default()
            } else {
                parsed_meta
                    .sso_redirect_url
                    .or(parsed_meta.sso_post_url)
                    .unwrap_or_default()
            };
        }
        if idp_cert_pem.trim().is_empty() && !parsed_meta.signing_certs_pem.is_empty() {
            idp_cert_pem = parsed_meta.signing_certs_pem.join("\n");
        }
    }

    let mapping = row
        .read::<String>("attribute_mapping_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str::<AttributeMapping>(&s).ok())
        .unwrap_or_else(|| AttributeMapping::for_protocol("saml"))
        .fill_empty_with_protocol("saml");

    Ok(LoadedSamlIdp {
        issuer_url,
        metadata_xml,
        idp_cert_pem,
        jit_enabled: row.read::<i64>("jit_provisioning").unwrap_or(1) != 0,
        default_role: row
            .read::<String>("default_role")
            .unwrap_or_else(|_| "member".into()),
        enabled: row.read::<i64>("enabled").unwrap_or(0) != 0,
        cfg,
        mapping,
    })
}

/// `GET /auth/sso/saml/{idp_id}/metadata`: Publishes SAML 2.0 `SPSSODescriptor` XML metadata.
pub async fn saml_sp_metadata(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    if !state.config.enable_org_portal {
        return fail(StatusCode::NOT_FOUND, "organization SSO is disabled");
    }
    let resolved = match resolve_headers_auth(&auth, request.headers()).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(idp_id) = request.route("idp_id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "missing or invalid idp_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let loaded = match load_saml_idp(&*pool, resolved.tenant_id(), idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let entity_id = saml_sp_entity_id(&state, idp_id, &loaded.cfg);
    let acs_url = saml_sp_acs_url(&state, idp_id);
    let fmt = if loaded.cfg.name_id_format.trim().is_empty() {
        default_name_id_format()
    } else {
        loaded.cfg.name_id_format.trim().to_owned()
    };
    let want_signed = loaded.cfg.want_assertions_signed;
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="{want_signed}" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:NameIDFormat>{}</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>"#,
        xml_escape(&entity_id),
        xml_escape(&fmt),
        xml_escape(&acs_url),
    );
    Response::from_http(
        (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
            )],
            xml,
        )
            .into_response(),
    )
}

fn generate_relay_state() -> Result<String, Response> {
    let mut buf = [0_u8; 24];
    if getrandom::fill(&mut buf).is_err() {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure"));
    }
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf))
}

/// Initiates SP-initiated SAML 2.0 authentication (`HTTP-Redirect` or `HTTP-POST` `AuthnRequest`).
#[allow(clippy::too_many_lines)]
pub(crate) async fn start_saml_sso(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
    req_headers: &HeaderMap,
) -> Response {
    let loaded = match load_saml_idp(pool, tenant_id, idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(StatusCode::FORBIDDEN, "upstream SAML IdP is disabled");
    }
    let sso_url = loaded.cfg.sso_url.trim().to_owned();
    if sso_url.is_empty() {
        return fail(StatusCode::BAD_REQUEST, "upstream SAML sso_url is missing");
    }
    if !state.config.allow_insecure_upstream && !sso_url.starts_with("https://") {
        return fail(
            StatusCode::BAD_GATEWAY,
            "upstream SAML sso_url must use https://",
        );
    }
    if let Err(msg) = validate_outbound_url(
        &sso_url,
        &state.config,
        state.config.allow_insecure_upstream,
    )
    .await
    {
        return fail(StatusCode::BAD_GATEWAY, msg);
    }

    let relay_state = match generate_relay_state() {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let request_id = format!("_req_{}", Id::now_v7());
    let sp_entity_id = saml_sp_entity_id(state, idp_id, &loaded.cfg);
    let acs_url = saml_sp_acs_url(state, idp_id);
    let expected_entity_id = if loaded.cfg.entity_id.trim().is_empty() {
        loaded.issuer_url.clone()
    } else {
        loaded.cfg.entity_id.clone()
    };

    let now = Timestamp::now_utc();
    let issue_instant = now
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let fmt = if loaded.cfg.name_id_format.trim().is_empty() {
        default_name_id_format()
    } else {
        loaded.cfg.name_id_format.trim().to_owned()
    };
    let force_attr = if loaded.cfg.force_authn {
        " ForceAuthn=\"true\""
    } else {
        ""
    };
    let authn_xml = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="{NS_SAML_PROTO}" xmlns:saml="{NS_SAML}" ID="{request_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="{}"{force_attr}><saml:Issuer>{}</saml:Issuer><samlp:NameIDPolicy Format="{}" AllowCreate="true"/></samlp:AuthnRequest>"#,
        xml_escape(&sso_url),
        xml_escape(&acs_url),
        xml_escape(&sp_entity_id),
        xml_escape(&fmt),
    );

    let now_inst = Instant::now();
    state.insert_saml_sp_pending(
        request_id.clone(),
        PendingSamlSpState {
            tenant_id,
            idp_id,
            relay_state: relay_state.clone(),
            entity_id: expected_entity_id,
            acs_url: acs_url.clone(),
            created_at: now_inst,
            expires_at: now_inst + Duration::from_secs(600),
        },
    );

    let wants_json = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));
    let binding = loaded.cfg.binding.trim().to_ascii_lowercase();

    if binding == "post" {
        let saml_request_b64 = B64.encode(authn_xml.as_bytes());
        if wants_json {
            return ok_json(json!({
                "protocol": "saml",
                "binding": "post",
                "request_id": request_id,
                "action_url": sso_url,
                "saml_request": saml_request_b64,
                "relay_state": relay_state,
                "acs_url": acs_url,
                "sp_entity_id": sp_entity_id,
            }));
        }
        let html = format!(
            r#"<!doctype html>
<html><body onload="document.forms[0].submit()">
<form method="post" action="{}">
<input type="hidden" name="SAMLRequest" value="{saml_request_b64}"/>
<input type="hidden" name="RelayState" value="{}"/>
<noscript><button type="submit">Continue to Identity Provider</button></noscript>
</form>
</body></html>"#,
            xml_escape(&sso_url),
            xml_escape(&relay_state),
        );
        return Response::from_http(
            (
                StatusCode::OK,
                [
                    (
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/html; charset=utf-8"),
                    ),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
                    (
                        header::X_CONTENT_TYPE_OPTIONS,
                        HeaderValue::from_static("nosniff"),
                    ),
                ],
                html,
            )
                .into_response(),
        );
    }

    let deflated = compress_to_vec(authn_xml.as_bytes(), 6);
    let saml_request_b64 = B64.encode(deflated);
    let Ok(mut auth_url) = url::Url::parse(&sso_url) else {
        return fail(StatusCode::BAD_GATEWAY, "invalid upstream SAML sso_url");
    };
    auth_url
        .query_pairs_mut()
        .append_pair("SAMLRequest", &saml_request_b64)
        .append_pair("RelayState", &relay_state);

    if wants_json {
        return ok_json(json!({
            "protocol": "saml",
            "binding": "redirect",
            "request_id": request_id,
            "authorization_url": auth_url.as_str(),
            "saml_request": saml_request_b64,
            "relay_state": relay_state,
            "acs_url": acs_url,
            "sp_entity_id": sp_entity_id,
        }));
    }
    match HeaderValue::from_str(auth_url.as_str()) {
        Ok(loc) => {
            Response::from_http((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response())
        }
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect URL"),
    }
}

pub(crate) fn direct_child_ns<'a>(
    parent: roxmltree::Node<'a, 'a>,
    ns: &str,
    name: &str,
) -> Option<roxmltree::Node<'a, 'a>> {
    let mut found = None;
    for ch in parent.children() {
        if ch.is_element() && ch.tag_name().name() == name && ch.tag_name().namespace() == Some(ns)
        {
            if found.is_some() {
                return None;
            }
            found = Some(ch);
        }
    }
    found
}

fn extract_inclusive_prefixes<'a>(node: roxmltree::Node<'a, 'a>) -> Vec<&'a str> {
    node.descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "InclusiveNamespaces")
        .and_then(|n| n.attribute("PrefixList"))
        .map_or_default(|s| s.split_whitespace().collect())
}

pub(crate) fn verify_xml_dsig_against_certs(
    xml: &str,
    sig_node: roxmltree::Node<'_, '_>,
    signed_target: roxmltree::Node<'_, '_>,
    target_id: &str,
    certs: &[ParsedX509Cert],
) -> Result<(), &'static str> {
    let signed_info = direct_child_ns(sig_node, NS_DS, "SignedInfo").ok_or("missing SignedInfo")?;
    let sig_val_node =
        direct_child_ns(sig_node, NS_DS, "SignatureValue").ok_or("missing SignatureValue")?;
    let c14n_alg = direct_child_ns(signed_info, NS_DS, "CanonicalizationMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    if c14n_alg != NS_EXC_C14N {
        return Err("unsupported SignedInfo CanonicalizationMethod");
    }
    let sig_alg = direct_child_ns(signed_info, NS_DS, "SignatureMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    let reference = direct_child_ns(signed_info, NS_DS, "Reference").ok_or("missing Reference")?;
    if reference.attribute("URI").and_then(|u| u.strip_prefix('#')) != Some(target_id) {
        return Err("Signature Reference URI does not match signed target ID");
    }

    let mut ref_prefixes: Vec<&str> = Vec::new();
    if let Some(transforms) = direct_child_ns(reference, NS_DS, "Transforms") {
        for tr in transforms.children().filter(roxmltree::Node::is_element) {
            if tr.tag_name().name() != "Transform" || tr.tag_name().namespace() != Some(NS_DS) {
                return Err("invalid element in Reference Transforms");
            }
            let alg = tr.attribute("Algorithm").unwrap_or("");
            if alg != ALG_ENVELOPED && alg != NS_EXC_C14N {
                return Err("unsupported Reference Transform algorithm");
            }
            if alg == NS_EXC_C14N {
                ref_prefixes.extend(extract_inclusive_prefixes(tr));
            }
        }
    }

    let digest_alg = direct_child_ns(reference, NS_DS, "DigestMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .unwrap_or("");
    let digest_b64: String = direct_child_ns(reference, NS_DS, "DigestValue")
        .and_then(|n| n.text())
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let claimed_digest = B64
        .decode(digest_b64.as_bytes())
        .map_err(|_| "invalid Reference DigestValue Base64")?;

    let canon_target = exc_c14n_element(xml, signed_target, true, &ref_prefixes);
    let computed_digest: Vec<u8> = match digest_alg {
        ALG_SHA256 => Sha256::digest(canon_target.as_bytes()).to_vec(),
        ALG_SHA384 => Sha384::digest(canon_target.as_bytes()).to_vec(),
        ALG_SHA512 => Sha512::digest(canon_target.as_bytes()).to_vec(),
        _ => return Err("unsupported or deprecated DigestMethod"),
    };
    if computed_digest.len() != claimed_digest.len()
        || !bool::from(computed_digest.as_slice().ct_eq(&claimed_digest))
    {
        return Err("SAML Reference digest mismatch");
    }

    let sig_b64: String = sig_val_node
        .text()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let sig_bytes = B64
        .decode(sig_b64.as_bytes())
        .map_err(|_| "invalid SignatureValue Base64")?;
    let c14n_node = direct_child_ns(signed_info, NS_DS, "CanonicalizationMethod");
    let si_prefixes = c14n_node.map_or_default(extract_inclusive_prefixes);
    let canon_signed_info = exc_c14n_element(xml, signed_info, false, &si_prefixes);

    let sig_ok = certs.iter().any(|cert| {
        verify_signature_with_cert(cert, sig_alg, canon_signed_info.as_bytes(), &sig_bytes)
    });
    if !sig_ok {
        return Err("SAML XML signature verification failed against pinned IdP certificate");
    }
    Ok(())
}

/// Verified SAML 2.0 assertion claims & raw attributes extracted from `<samlp:Response>`.
#[derive(Debug, Clone)]
pub struct VerifiedInboundSaml {
    /// Unique `<saml:Assertion/@ID>`.
    pub assertion_id: String,
    /// Optional `<saml:NameID>` text.
    pub name_id: Option<String>,
    /// Extracted `<saml:Attribute>` name-to-values map.
    pub attributes: BTreeMap<String, Vec<String>>,
}

/// Strictly verifies an inbound SAML 2.0 `<samlp:Response>` against pinned certificates,
/// XSW defenses, conditions, audience, recipient, `InResponseTo`, and assertion replay state.
///
/// # Errors
/// Returns a static security/validation message explaining why verification failed.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn verify_and_extract_inbound_saml(
    state: &VaelspireState,
    tenant_id: Id,
    idp_id: Id,
    cfg: &SamlIdpConfig,
    idp_cert_pem: &str,
    acs_url: &str,
    sp_entity_id: &str,
    xml: &str,
    relay_state: Option<&str>,
) -> Result<VerifiedInboundSaml, &'static str> {
    if xml.len() > MAX_SAML_RESPONSE_BYTES {
        return Err("SAMLResponse XML exceeds 512 KiB limit");
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| "malformed SAMLResponse XML")?;
    let root = doc.root_element();
    if root.tag_name().name() != "Response" || root.tag_name().namespace() != Some(NS_SAML_PROTO) {
        return Err("SAMLResponse root element must be samlp:Response");
    }
    if let Some(dest) = root
        .attribute("Destination")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && dest != acs_url
    {
        return Err("SAMLResponse Destination does not match ACS URL");
    }

    // XSW defense: forbid duplicate ID attributes anywhere in the document.
    let mut seen_ids = HashSet::new();
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        if let Some(id) = node
            .attribute("ID")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !seen_ids.insert(id.to_owned())
        {
            return Err("duplicate XML ID attribute detected (potential XSW attack)");
        }
    }

    let st_el = direct_child_ns(root, NS_SAML_PROTO, "Status").ok_or("missing samlp:Status")?;
    let status_code = direct_child_ns(st_el, NS_SAML_PROTO, "StatusCode")
        .and_then(|n| n.attribute("Value"))
        .unwrap_or("");
    if status_code != "urn:oasis:names:tc:SAML:2.0:status:Success" {
        return Err("upstream SAML IdP did not return Status Success");
    }

    // Require exactly one <saml:Assertion> in the whole document, directly under <samlp:Response>.
    let total_assertions = doc
        .descendants()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "Assertion"
                && n.tag_name().namespace() == Some(NS_SAML)
        })
        .count();
    if total_assertions != 1 {
        return Err("SAMLResponse must contain exactly one saml:Assertion");
    }
    let assertion = direct_child_ns(root, NS_SAML, "Assertion")
        .ok_or("saml:Assertion must be direct child of samlp:Response")?;
    let assertion_id = assertion
        .attribute("ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("saml:Assertion missing ID attribute")?
        .to_owned();

    // Parse pinned IdP X.509 certificates and require at least one currently valid cert.
    let parsed_certs = parse_x509_pem_bundle(idp_cert_pem)
        .map_err(|_| "missing or invalid pinned IdP X.509 cert")?;
    let now = OffsetDateTime::now_utc();
    let valid_certs: Vec<ParsedX509Cert> = parsed_certs
        .into_iter()
        .filter(|c| c.is_currently_valid(now))
        .collect();
    if valid_certs.is_empty() {
        return Err("all pinned IdP X.509 certificates are expired or not yet valid");
    }

    // Require exactly one <ds:Signature> element in the document (direct child of Assertion or Response).
    let sig_nodes: Vec<roxmltree::Node<'_, '_>> = doc
        .descendants()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "Signature"
                && n.tag_name().namespace() == Some(NS_DS)
        })
        .collect();
    if sig_nodes.len() != 1 {
        return Err("SAMLResponse must contain exactly one XML-DSig Signature");
    }
    let sig_node = sig_nodes[0];
    if let Some(sig_asrt) = direct_child_ns(assertion, NS_DS, "Signature")
        && sig_asrt.id() == sig_node.id()
    {
        verify_xml_dsig_against_certs(xml, sig_node, assertion, &assertion_id, &valid_certs)?;
    } else if let Some(sig_resp) = direct_child_ns(root, NS_DS, "Signature")
        && sig_resp.id() == sig_node.id()
    {
        let signed_info =
            direct_child_ns(sig_node, NS_DS, "SignedInfo").ok_or("missing SignedInfo")?;
        let ref_uri = direct_child_ns(signed_info, NS_DS, "Reference")
            .and_then(|r| r.attribute("URI"))
            .and_then(|u| u.strip_prefix('#'))
            .unwrap_or("");
        if ref_uri == assertion_id {
            verify_xml_dsig_against_certs(xml, sig_node, assertion, &assertion_id, &valid_certs)?;
        } else {
            let resp_id = root
                .attribute("ID")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("signed samlp:Response missing ID attribute")?;
            verify_xml_dsig_against_certs(xml, sig_node, root, resp_id, &valid_certs)?;
        }
    } else {
        return Err("XML-DSig Signature must be direct child of Assertion or Response");
    }

    // Verify Issuer matches configured IdP entityID when configured.
    if !cfg.entity_id.trim().is_empty() {
        let issuer = direct_child_ns(assertion, NS_SAML, "Issuer")
            .or_else(|| direct_child_ns(root, NS_SAML, "Issuer"))
            .and_then(|n| n.text())
            .map_or("", str::trim);
        if issuer != cfg.entity_id.trim() {
            return Err("SAML Issuer mismatch");
        }
    }

    // Enforce SubjectConfirmationData Recipient / lifetime.
    let mut subj_conf_irt = None;
    if let Some(subject) = direct_child_ns(assertion, NS_SAML, "Subject")
        && let Some(sc) = direct_child_ns(subject, NS_SAML, "SubjectConfirmation")
        && let Some(scd) = direct_child_ns(sc, NS_SAML, "SubjectConfirmationData")
    {
        if let Some(rec) = scd
            .attribute("Recipient")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && rec != acs_url
        {
            return Err("SubjectConfirmationData Recipient does not match ACS URL");
        }
        if let Some(noa_raw) = scd.attribute("NotOnOrAfter") {
            let noa = OffsetDateTime::parse(noa_raw.trim(), &Rfc3339)
                .map_err(|_| "invalid SubjectConfirmationData NotOnOrAfter")?;
            if now - time::Duration::seconds(SAML_SP_CLOCK_SKEW_SECS) >= noa {
                return Err("SubjectConfirmationData expired");
            }
        }
        subj_conf_irt = scd
            .attribute("InResponseTo")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
    }

    // Enforce Conditions time bounds & AudienceRestriction.
    let cond = direct_child_ns(assertion, NS_SAML, "Conditions")
        .ok_or("saml:Assertion missing Conditions")?;
    if let Some(nb_raw) = cond.attribute("NotBefore") {
        let nb = OffsetDateTime::parse(nb_raw.trim(), &Rfc3339)
            .map_err(|_| "invalid Conditions NotBefore")?;
        if now + time::Duration::seconds(SAML_SP_CLOCK_SKEW_SECS) < nb {
            return Err("SAML Assertion not yet valid");
        }
    }
    if let Some(noa_raw) = cond.attribute("NotOnOrAfter") {
        let noa = OffsetDateTime::parse(noa_raw.trim(), &Rfc3339)
            .map_err(|_| "invalid Conditions NotOnOrAfter")?;
        if now - time::Duration::seconds(SAML_SP_CLOCK_SKEW_SECS) >= noa {
            return Err("SAML Assertion expired");
        }
    }
    let ar = direct_child_ns(cond, NS_SAML, "AudienceRestriction")
        .ok_or("SAML Conditions missing AudienceRestriction")?;
    let aud_ok = ar
        .children()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "Audience"
                && n.tag_name().namespace() == Some(NS_SAML)
        })
        .filter_map(|n| n.text())
        .any(|t| t.trim() == sp_entity_id);
    if !aud_ok {
        return Err("SAML Audience mismatch");
    }

    // Validate InResponseTo (SP-initiated) or require allow_idp_initiated.
    let irt = root
        .attribute("InResponseTo")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or(subj_conf_irt);
    if let Some(req_id) = irt {
        let pending = state
            .take_saml_sp_pending(&req_id, tenant_id, idp_id)
            .ok_or("invalid or expired SAML InResponseTo request binding")?;
        if let Some(rs) = relay_state.map(str::trim).filter(|s| !s.is_empty())
            && !bool::from(rs.as_bytes().ct_eq(pending.relay_state.as_bytes()))
        {
            return Err("SAML RelayState mismatch");
        }
    } else if !cfg.allow_idp_initiated {
        return Err("unsolicited IdP-initiated SAML assertions are disabled");
    }

    // Assertion replay protection.
    if !state.record_saml_assertion_id(&assertion_id, Duration::from_secs(600)) {
        return Err("replayed SAML Assertion ID rejected");
    }

    let (name_id, attributes) = extract_saml_attributes_from_xml(xml);
    Ok(VerifiedInboundSaml {
        assertion_id,
        name_id,
        attributes,
    })
}

/// `POST /auth/sso/saml/{idp_id}/acs` (and delegated from `POST /auth/sso/{idp_id}/callback`):
/// Verifies an incoming HTTP-POST `SAMLResponse`, maps claims/roles, provisions JIT user, and
/// issues a Vaelspire session.
pub async fn handle_saml_acs_request(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    if !state.config.enable_org_portal {
        return fail(StatusCode::NOT_FOUND, "organization SSO is disabled");
    }
    let req_headers = request.headers().clone();
    let resolved_auth = match resolve_headers_auth(&auth, &req_headers).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let Some(idp_id) = request.route("idp_id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "missing or invalid idp_id");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let body = match read_body_bytes(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let params: BTreeMap<String, String> =
        url::form_urlencoded::parse(&body).into_owned().collect();
    handle_saml_acs(
        &state,
        &resolved_auth,
        &*pool,
        idp_id,
        &req_headers,
        &params,
    )
    .await
}

pub(crate) async fn handle_saml_acs(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: &dyn Pool,
    idp_id: Id,
    req_headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Response {
    let loaded = match load_saml_idp(pool, auth.tenant_id(), idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(StatusCode::FORBIDDEN, "upstream SAML IdP is disabled");
    }
    let Some(saml_b64) = params.get("SAMLResponse") else {
        return fail(StatusCode::BAD_REQUEST, "missing SAMLResponse parameter");
    };
    let cleaned: String = saml_b64.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() > 768 * 1024 {
        return fail(
            StatusCode::BAD_REQUEST,
            "SAMLResponse payload out of bounds",
        );
    }
    let Ok(xml_bytes) = B64.decode(cleaned.as_bytes()) else {
        return fail(StatusCode::BAD_REQUEST, "invalid Base64 SAMLResponse");
    };
    let Ok(xml) = String::from_utf8(xml_bytes) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "SAMLResponse XML is not valid UTF-8",
        );
    };

    let acs_url = saml_sp_acs_url(state, idp_id);
    let sp_entity_id = saml_sp_entity_id(state, idp_id, &loaded.cfg);
    let relay_state = params.get("RelayState").map(String::as_str);

    let verified = match verify_and_extract_inbound_saml(
        state,
        auth.tenant_id(),
        idp_id,
        &loaded.cfg,
        &loaded.idp_cert_pem,
        &acs_url,
        &sp_entity_id,
        &xml,
        relay_state,
    ) {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::UNAUTHORIZED, msg),
    };

    let identity = resolve_from_attributes(
        &loaded.mapping,
        &verified.attributes,
        verified.name_id.as_deref(),
    );
    if identity.email.is_none() || identity.external_id.is_none() {
        return fail(
            StatusCode::BAD_GATEWAY,
            "SAML assertion missing required email or external_id mapping",
        );
    }

    let wants_json = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));

    let resp = crate::org::complete_sso_login(
        state,
        auth,
        pool,
        idp_id,
        loaded.jit_enabled,
        &loaded.default_role,
        &loaded.mapping,
        &identity,
    )
    .await;

    if !wants_json && resp.status().is_success() {
        let mut redirect_resp = Response::from_http(
            (
                StatusCode::FOUND,
                [(header::LOCATION, HeaderValue::from_static("/ui/apps"))],
            )
                .into_response(),
        );
        for val in resp.headers().get_all(header::SET_COOKIE) {
            redirect_resp
                .headers_mut()
                .append(header::SET_COOKIE, val.clone());
        }
        return redirect_resp;
    }
    let _ = loaded.metadata_xml;
    resp
}
