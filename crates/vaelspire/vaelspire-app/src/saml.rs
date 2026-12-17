//! SAML 2.0 Identity Provider metadata, SP allowlist (`vs_saml_sp`), and signed
//! `<samlp:Response>` builder/verifier (`Ed25519` + `roxmltree` DOM + replay guard).

use std::fmt::Write as _;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, SigningKey, Verifier as _, VerifyingKey};
use laravel::axum::Json;
use laravel::axum::http::{HeaderValue, Method, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use miniz_oxide::inflate::decompress_to_vec_with_limit;
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256, Sha384};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;
use zeroize::Zeroizing;

use crate::claim_mapping::AttributeMapping;
use crate::ext_store::{
    decode_id_cell, exec, exec_upsert, fetch_all, fetch_one, i64_param, id_param, text_param,
};
use crate::http_util::{
    authenticate_request, created_json, fail, no_content, ok_json, parse_json_body, query_params,
    read_body_bytes, require_admin, resolve_user_email,
};
use crate::org::{decrypt_tenant_secret, encrypt_tenant_secret};
use crate::rbac::resolve_effective_access;
use crate::saml_x509::{
    SamlCertAlg, TenantSamlSigner, exc_c14n_element, generate_self_signed_saml_cert,
    parse_authn_request_xml,
};
use crate::state::VaelspireState;

const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const ALG_EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ALG_ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const ALG_ED25519: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";
const ALG_ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ALG_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const ALG_SHA384: &str = "http://www.w3.org/2001/04/xmlenc#sha384";
const DEFAULT_NAME_ID_FORMAT: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const SAML_CLOCK_SKEW_SECS: i64 = 60;

/// Signing algorithm for SAML 2.0 assertions and metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SamlSigningAlg {
    /// ECDSA over NIST P-384 with SHA-384 (`ecdsa-sha384`, default).
    #[default]
    EcdsaP384,
    /// `Ed25519` (`eddsa-ed25519`).
    Ed25519,
}

impl SamlSigningAlg {
    /// Short identifier for configuration diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ecdsa-p384",
            Self::Ed25519 => "ed25519",
        }
    }
}

/// Active SAML 2.0 signing key (`ECDSA P-384` or `Ed25519`).
#[derive(Clone)]
pub enum SamlSigningKey {
    /// ECDSA P-384 signing key.
    EcdsaP384(P384SigningKey),
    /// `Ed25519` signing key.
    Ed25519(SigningKey),
}

impl std::fmt::Debug for SamlSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EcdsaP384(_) => f.write_str("SamlSigningKey::EcdsaP384([REDACTED])"),
            Self::Ed25519(_) => f.write_str("SamlSigningKey::Ed25519([REDACTED])"),
        }
    }
}

/// Public verifying key matching [`SamlSigningKey`].
#[derive(Debug, Clone)]
pub enum SamlVerifyingKey {
    /// ECDSA P-384 public key.
    EcdsaP384(P384VerifyingKey),
    /// `Ed25519` public key.
    Ed25519(VerifyingKey),
}

impl SamlSigningKey {
    /// Extracts the matching public [`SamlVerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> SamlVerifyingKey {
        match self {
            Self::EcdsaP384(sk) => SamlVerifyingKey::EcdsaP384(*sk.verifying_key()),
            Self::Ed25519(sk) => SamlVerifyingKey::Ed25519(sk.verifying_key()),
        }
    }

    /// Returns Base64-encoded public key bytes (`97`-byte SEC1 uncompressed P-384 or `32`-byte Ed25519).
    #[must_use]
    pub fn public_key_b64(&self) -> String {
        match self {
            Self::EcdsaP384(sk) => B64.encode(sk.verifying_key().to_sec1_point(false).as_bytes()),
            Self::Ed25519(sk) => B64.encode(sk.verifying_key().to_bytes()),
        }
    }

    /// Returns the prefixed `<ds:KeyName>` value advertised in SAML metadata.
    #[must_use]
    pub fn metadata_key_name(&self) -> String {
        match self {
            Self::EcdsaP384(_) => format!("vaelspire-ecdsa-p384:{}", self.public_key_b64()),
            Self::Ed25519(_) => format!("vaelspire-ed25519:{}", self.public_key_b64()),
        }
    }
}

fn default_name_id_format() -> String {
    DEFAULT_NAME_ID_FORMAT.to_owned()
}

/// Registered SAML 2.0 Service Provider entry allowed for `/saml/sso`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlServiceProvider {
    /// `UUIDv7` identifier.
    pub id: String,
    /// Expected `<saml:Audience>` entity ID.
    pub audience: String,
    /// Pinned Assertion Consumer Service URL (`https://...`).
    pub acs_url: String,
    /// Human-readable SP name.
    pub name: String,
    /// SAML `NameID` format URI advertised in issued assertions.
    #[serde(default = "default_name_id_format")]
    pub name_id_format: String,
    /// Optional outbound attribute naming overrides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attribute_mapping: Option<AttributeMapping>,
}

/// Public SAML 2.0 X.509 signing certificate summary returned by `/admin/saml/certs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SamlCertView {
    /// `UUIDv7` identifier (or `"platform-default"` for built-in fallback summary).
    pub id: String,
    /// Human-readable certificate label.
    pub name: String,
    /// Key algorithm (`ecdsa-p384`, `ecdsa-p256`, `ed25519`, `rsa-sha256`).
    pub algorithm: String,
    /// X.500 Subject DN.
    pub subject: String,
    /// SHA-256 hex fingerprint over certificate DER bytes.
    pub fingerprint_sha256: String,
    /// Validity start timestamp (RFC 3339).
    pub not_before: String,
    /// Validity expiration timestamp (RFC 3339).
    pub not_after: String,
    /// Whether this certificate currently signs outbound `/saml/sso` assertions in the tenant.
    pub is_active: bool,
    /// PEM-encoded public X.509 certificate block.
    pub cert_pem: String,
    /// Creation timestamp (RFC 3339).
    pub created_at: String,
}

/// Signed SAML 2.0 assertion envelope returned by [`build_signed_saml_response_with_signer`].
#[derive(Debug, Clone)]
pub struct SignedSamlResponse {
    /// Generated `Response` XML identifier.
    pub response_id: String,
    /// Generated `Assertion` XML identifier.
    pub assertion_id: String,
    /// Full XML `<samlp:Response>` document.
    pub xml: String,
    /// Standard Base64-encoded `SAMLResponse` HTTP-POST form payload.
    pub saml_response_b64: String,
    /// Base64-encoded `Ed25519` signature over `<ds:SignedInfo>`.
    pub signature_b64: String,
    /// Base64-encoded 32-byte `Ed25519` verifying public key.
    pub public_key_b64: String,
}

/// Derives the server's `Ed25519` SAML signing key deterministically from `digest_key`.
#[must_use]
pub fn derive_saml_signing_key(digest_key: &[u8; 32]) -> SigningKey {
    let mut hasher = Sha256::new();
    hasher.update(b"vaelspire-saml-ed25519-v1:");
    hasher.update(digest_key);
    let seed: [u8; 32] = hasher.finalize().into();
    SigningKey::from_bytes(&seed)
}

/// Derives the server's `ECDSA P-384` SAML signing key deterministically from `digest_key`.
///
/// # Panics
/// Never panics in practice: fallback scalar `0x01..01` is non-zero and below the NIST P-384 curve order.
#[must_use]
pub fn derive_saml_p384_signing_key(digest_key: &[u8; 32]) -> P384SigningKey {
    for ctr in 0_u32..1024 {
        let mut hasher = Sha384::new();
        hasher.update(b"vaelspire-saml-p384-v1:");
        hasher.update(digest_key);
        hasher.update(ctr.to_be_bytes());
        let candidate = hasher.finalize();
        if let Ok(sk) = P384SigningKey::from_slice(&candidate) {
            return sk;
        }
    }
    P384SigningKey::from_slice(&[1_u8; 48]).expect("non-zero 48-byte scalar is valid P-384 key")
}

/// Derives a [`SamlSigningKey`] for the requested [`SamlSigningAlg`].
#[must_use]
pub fn derive_saml_key_for_alg(digest_key: &[u8; 32], alg: SamlSigningAlg) -> SamlSigningKey {
    match alg {
        SamlSigningAlg::EcdsaP384 => {
            SamlSigningKey::EcdsaP384(derive_saml_p384_signing_key(digest_key))
        }
        SamlSigningAlg::Ed25519 => SamlSigningKey::Ed25519(derive_saml_signing_key(digest_key)),
    }
}

/// Escapes special XML characters safely.
#[must_use]
pub fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Renders SAML 2.0 `IDPSSODescriptor` XML metadata advertising one or more signing keys +
/// `<ds:X509Certificate>` elements alongside both `HTTP-POST` and `HTTP-Redirect` bindings.
#[must_use]
pub fn render_saml_metadata_with_certs(
    issuer: &str,
    sso_url: &str,
    keys: &[(String, String)],
) -> String {
    let issuer_esc = xml_escape(issuer);
    let sso_esc = xml_escape(sso_url);
    let mut key_descriptors = String::new();
    for (key_name, cert_b64) in keys {
        let key_esc = xml_escape(key_name);
        let x509_block = if cert_b64.trim().is_empty() {
            String::new()
        } else {
            format!(
                "\n        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>",
                xml_escape(cert_b64.trim())
            )
        };
        let _ = write!(
            key_descriptors,
            r#"
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="{NS_DS}">
        <ds:KeyName>{key_esc}</ds:KeyName>{x509_block}
      </ds:KeyInfo>
    </md:KeyDescriptor>"#
        );
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{issuer_esc}">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">{key_descriptors}
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{sso_esc}"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="{sso_esc}"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    )
}

/// Loads all non-expired tenant SAML signing certificates (falling back to platform default) and
/// renders `/saml/metadata` XML.
pub(crate) async fn render_tenant_saml_metadata(
    state: &VaelspireState,
    pool: Option<&dyn neotales_dbapi::Pool>,
    tenant_id: Id,
) -> String {
    let sso_url = format!(
        "{}{}",
        state.config.issuer_url.trim_end_matches('/'),
        crate::config::join_route_path(&state.config.routes.api_prefix, "/saml/sso")
    );
    let keys = load_tenant_metadata_keys(pool, tenant_id, state).await;
    render_saml_metadata_with_certs(&state.config.issuer_url, &sso_url, &keys)
}

fn single_elem_ns<'a>(
    nodes: impl Iterator<Item = roxmltree::Node<'a, 'a>>,
    ns: &str,
    name: &str,
) -> Option<roxmltree::Node<'a, 'a>> {
    let mut found: Option<roxmltree::Node<'a, 'a>> = None;
    for node in nodes {
        if node.is_element()
            && node.tag_name().name() == name
            && node.tag_name().namespace() == Some(ns)
        {
            if found.is_some() {
                return None;
            }
            found = Some(node);
        }
    }
    found
}

/// Strictly verifies an `Ed25519` signed SAML 2.0 XML response against `verifying_key` using `roxmltree`
/// DOM traversal (DTD/XXE-free), XML signature-wrapping defenses, algorithm/URI checks,
/// constant-time digest verification, and `Conditions` lifetime bounds.
#[must_use]
pub fn verify_signed_saml_response(xml: &str, verifying_key: &VerifyingKey) -> bool {
    verify_signed_saml_response_with_key(xml, &SamlVerifyingKey::Ed25519(*verifying_key))
}

/// Strictly verifies a signed SAML 2.0 XML response against a [`SamlVerifyingKey`]
/// (`ECDSA P-384` or `Ed25519`).
#[must_use]
pub fn verify_signed_saml_response_with_key(xml: &str, verifying_key: &SamlVerifyingKey) -> bool {
    verify_signed_saml_assertion(xml, verifying_key, None).is_some()
}

/// Verifies an `Ed25519` signed SAML 2.0 XML response with optional expected `Audience` and replay tracking.
#[must_use]
pub fn verify_signed_saml_response_with_replay(
    xml: &str,
    verifying_key: &VerifyingKey,
    expected_audience: Option<&str>,
    state: &VaelspireState,
) -> bool {
    verify_signed_saml_response_with_key_and_replay(
        xml,
        &SamlVerifyingKey::Ed25519(*verifying_key),
        expected_audience,
        state,
    )
}

/// Verifies a signed SAML 2.0 XML response (`ECDSA P-384` or `Ed25519`) with optional expected
/// `Audience` and replay tracking.
#[must_use]
pub fn verify_signed_saml_response_with_key_and_replay(
    xml: &str,
    verifying_key: &SamlVerifyingKey,
    expected_audience: Option<&str>,
    state: &VaelspireState,
) -> bool {
    let Some(assertion_id) = verify_signed_saml_assertion(xml, verifying_key, expected_audience)
    else {
        return false;
    };
    state.record_saml_assertion_id(&assertion_id, Duration::from_secs(300))
}

fn verify_signed_saml_assertion(
    xml: &str,
    verifying_key: &SamlVerifyingKey,
    expected_audience: Option<&str>,
) -> Option<String> {
    let doc = roxmltree::Document::parse(xml).ok()?;

    let sig_node = single_elem_ns(doc.descendants(), NS_DS, "Signature")?;
    let assertion_node = single_elem_ns(doc.descendants(), NS_SAML, "Assertion")?;
    let assertion_id = assertion_node.attribute("ID")?.trim();
    if assertion_id.is_empty() {
        return None;
    }

    let signed_info = single_elem_ns(sig_node.children(), NS_DS, "SignedInfo")?;
    let sig_val_node = single_elem_ns(sig_node.children(), NS_DS, "SignatureValue")?;
    let sig_b64 = sig_val_node.text()?.trim();

    let c14n_alg = single_elem_ns(signed_info.children(), NS_DS, "CanonicalizationMethod")?
        .attribute("Algorithm")?;
    let sig_alg =
        single_elem_ns(signed_info.children(), NS_DS, "SignatureMethod")?.attribute("Algorithm")?;
    let reference = single_elem_ns(signed_info.children(), NS_DS, "Reference")?;
    let ref_uri = reference.attribute("URI")?;
    if ref_uri.strip_prefix('#') != Some(assertion_id) {
        return None;
    }
    let digest_alg =
        single_elem_ns(reference.children(), NS_DS, "DigestMethod")?.attribute("Algorithm")?;
    if c14n_alg != ALG_EXC_C14N {
        return None;
    }
    let digest_b64 = single_elem_ns(reference.children(), NS_DS, "DigestValue")?
        .text()?
        .trim();

    let sig_bytes = B64.decode(sig_b64).ok()?;
    let signed_info_slice = xml.get(signed_info.range())?;
    let assertion_slice = xml.get(assertion_node.range())?;
    let claimed_digest = B64.decode(digest_b64).ok()?;

    match verifying_key {
        SamlVerifyingKey::EcdsaP384(vk) => {
            if sig_alg != ALG_ECDSA_SHA384 || digest_alg != ALG_SHA384 || sig_bytes.len() != 96 {
                return None;
            }
            let sig = P384Signature::from_slice(&sig_bytes).ok()?;
            p384::ecdsa::signature::Verifier::verify(vk, signed_info_slice.as_bytes(), &sig)
                .ok()?;
            let computed_digest = Sha384::digest(assertion_slice.as_bytes());
            if computed_digest.len() != claimed_digest.len()
                || !bool::from(computed_digest.as_slice().ct_eq(&claimed_digest))
            {
                return None;
            }
        }
        SamlVerifyingKey::Ed25519(vk) => {
            if sig_alg != ALG_ED25519 || digest_alg != ALG_SHA256 {
                return None;
            }
            let sig = Signature::from_slice(&sig_bytes).ok()?;
            vk.verify(signed_info_slice.as_bytes(), &sig).ok()?;
            let computed_digest = Sha256::digest(assertion_slice.as_bytes());
            if computed_digest.len() != claimed_digest.len()
                || !bool::from(computed_digest.as_slice().ct_eq(&claimed_digest))
            {
                return None;
            }
        }
    }

    if let Some(cond) = single_elem_ns(assertion_node.children(), NS_SAML, "Conditions") {
        let now = OffsetDateTime::now_utc();
        if let Some(nb_raw) = cond.attribute("NotBefore") {
            let nb = OffsetDateTime::parse(nb_raw, &Rfc3339).ok()?;
            if now + time::Duration::seconds(SAML_CLOCK_SKEW_SECS) < nb {
                return None;
            }
        }
        if let Some(noa_raw) = cond.attribute("NotOnOrAfter") {
            let noa = OffsetDateTime::parse(noa_raw, &Rfc3339).ok()?;
            if now - time::Duration::seconds(SAML_CLOCK_SKEW_SECS) >= noa {
                return None;
            }
        }
        if let Some(exp_aud) = expected_audience {
            let ar = single_elem_ns(cond.children(), NS_SAML, "AudienceRestriction")?;
            let aud = single_elem_ns(ar.children(), NS_SAML, "Audience")?
                .text()?
                .trim();
            if aud != exp_aud {
                return None;
            }
        }
    }

    Some(assertion_id.to_owned())
}

fn valid_saml_acs_url(raw: &str, allow_insecure_loopback: bool) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if parsed.scheme() == "https" {
        return true;
    }
    allow_insecure_loopback
        && parsed.scheme() == "http"
        && (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]")
}

/// Builds a signed SAML 2.0 `<samlp:Response>` using [`TenantSamlSigner`] (`X.509` cert,
/// Exclusive C14N digests/signatures, optional `InResponseTo`, custom `NameIDFormat`, and custom
/// outbound attribute names).
///
/// # Errors
/// Returns an error if XML canonicalization or cryptographic signing fails.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_saml_response_with_signer(
    signer: &TenantSamlSigner,
    issuer: &str,
    acs_url: &str,
    audience: &str,
    user_id: Id,
    email: &str,
    roles: &[String],
    groups: &[String],
    now: Timestamp,
    in_response_to: Option<&str>,
    name_id_format: &str,
    attr_map: Option<&AttributeMapping>,
) -> Result<SignedSamlResponse, String> {
    let response_id = format!("_resp_{}", Id::now_v7());
    let assertion_id = format!("_asrt_{}", Id::now_v7());
    let issue_instant = now
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let not_on_or_after = (now + time::Duration::minutes(5))
        .format(&Rfc3339)
        .unwrap_or_else(|_| issue_instant.clone());

    let email_attr = attr_map
        .and_then(|m| m.email.first())
        .map_or("email", String::as_str);
    let uid_attr = attr_map
        .and_then(|m| m.external_id.first())
        .map_or("user_id", String::as_str);
    let roles_attr = attr_map
        .and_then(|m| m.roles.first())
        .map_or("roles", String::as_str);
    let groups_attr = attr_map
        .and_then(|m| m.groups.first())
        .map_or("groups", String::as_str);

    let mut attrs = String::new();
    attrs.push_str(&saml_attr(email_attr, &[email.to_owned()]));
    attrs.push_str(&saml_attr(uid_attr, &[user_id.to_string()]));
    if !roles.is_empty() {
        attrs.push_str(&saml_attr(roles_attr, roles));
    }
    if !groups.is_empty() {
        attrs.push_str(&saml_attr(groups_attr, groups));
    }

    let issuer_esc = xml_escape(issuer);
    let acs_esc = xml_escape(acs_url);
    let aud_esc = xml_escape(audience);
    let email_esc = xml_escape(email);
    let fmt_esc = xml_escape(if name_id_format.trim().is_empty() {
        DEFAULT_NAME_ID_FORMAT
    } else {
        name_id_format.trim()
    });
    let irt_attr = in_response_to
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(String::new, |id| {
            format!(r#" InResponseTo="{}""#, xml_escape(id))
        });

    let raw_assertion = format!(
        r#"<saml:Assertion xmlns:saml="{NS_SAML}" ID="{assertion_id}" IssueInstant="{issue_instant}" Version="2.0"><saml:Issuer>{issuer_esc}</saml:Issuer><saml:Subject><saml:NameID Format="{fmt_esc}">{email_esc}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{irt_attr} NotOnOrAfter="{not_on_or_after}" Recipient="{acs_esc}"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{issue_instant}" NotOnOrAfter="{not_on_or_after}"><saml:AudienceRestriction><saml:Audience>{aud_esc}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{issue_instant}"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>{attrs}</saml:AttributeStatement></saml:Assertion>"#
    );
    let assertion_doc = roxmltree::Document::parse(&raw_assertion)
        .map_err(|e| format!("failed to parse constructed SAML assertion: {e}"))?;
    let canon_assertion =
        exc_c14n_element(&raw_assertion, assertion_doc.root_element(), false, &[]);

    let digest_method_uri = signer.xml_digest_method_uri();
    let assertion_digest = if digest_method_uri == ALG_SHA384 {
        B64.encode(Sha384::digest(canon_assertion.as_bytes()))
    } else {
        B64.encode(Sha256::digest(canon_assertion.as_bytes()))
    };
    let sig_method_uri = signer.xml_sig_method_uri();

    let raw_signed_info = format!(
        r##"<ds:SignedInfo xmlns:ds="{NS_DS}"><ds:CanonicalizationMethod Algorithm="{ALG_EXC_C14N}"></ds:CanonicalizationMethod><ds:SignatureMethod Algorithm="{sig_method_uri}"></ds:SignatureMethod><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="{ALG_ENVELOPED}"></ds:Transform><ds:Transform Algorithm="{ALG_EXC_C14N}"></ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="{digest_method_uri}"></ds:DigestMethod><ds:DigestValue>{assertion_digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
    );
    let si_doc = roxmltree::Document::parse(&raw_signed_info)
        .map_err(|e| format!("failed to parse constructed SignedInfo: {e}"))?;
    let canon_signed_info = exc_c14n_element(&raw_signed_info, si_doc.root_element(), false, &[]);

    let sig_raw = signer.sign_xml_bytes(canon_signed_info.as_bytes())?;
    let signature_b64 = B64.encode(sig_raw);
    let key_name_esc = xml_escape(&signer.key_name);
    let cert_b64_esc = xml_escape(&signer.cert_b64);

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" Destination="{acs_esc}" ID="{response_id}"{irt_attr} IssueInstant="{issue_instant}" Version="2.0">
  <saml:Issuer xmlns:saml="{NS_SAML}">{issuer_esc}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <ds:Signature xmlns:ds="{NS_DS}">
    {canon_signed_info}
    <ds:SignatureValue>{signature_b64}</ds:SignatureValue>
    <ds:KeyInfo><ds:KeyName>{key_name_esc}</ds:KeyName><ds:X509Data><ds:X509Certificate>{cert_b64_esc}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
  </ds:Signature>
  {canon_assertion}
</samlp:Response>"#
    );

    let saml_response_b64 = B64.encode(xml.as_bytes());
    Ok(SignedSamlResponse {
        response_id,
        assertion_id,
        xml,
        saml_response_b64,
        signature_b64,
        public_key_b64: signer.cert_b64.clone(),
    })
}

/// Extracts `<saml:Attribute>` values and `<saml:NameID>` from a verified SAML XML response.
#[must_use]
pub fn extract_saml_attributes_from_xml(
    xml: &str,
) -> (
    Option<String>,
    std::collections::BTreeMap<String, Vec<String>>,
) {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return (None, std::collections::BTreeMap::new());
    };
    let name_id = doc
        .descendants()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == "NameID"
                && n.tag_name().namespace() == Some(NS_SAML)
        })
        .and_then(|n| n.text())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut attrs: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for attr_node in doc.descendants().filter(|n| {
        n.is_element()
            && n.tag_name().name() == "Attribute"
            && n.tag_name().namespace() == Some(NS_SAML)
    }) {
        let Some(name) = attr_node
            .attribute("Name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let entry = attrs.entry(name.to_owned()).or_default();
        for val_node in attr_node.children().filter(|c| {
            c.is_element()
                && c.tag_name().name() == "AttributeValue"
                && c.tag_name().namespace() == Some(NS_SAML)
        }) {
            if let Some(val) = val_node.text().map(str::trim).filter(|s| !s.is_empty()) {
                entry.push(val.to_owned());
            }
        }
    }
    (name_id, attrs)
}

#[derive(Deserialize)]
struct CreateSamlSpBody {
    audience: String,
    acs_url: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    name_id_format: Option<String>,
    #[serde(default)]
    attribute_mapping: Option<AttributeMapping>,
}

pub(crate) async fn admin_list_saml_sps(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Ok(tid) = id_param(auth.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(def_fmt) = text_param(DEFAULT_NAME_ID_FORMAT) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT sp.id, sp.audience, sp.acs_url, sp.name, \
                COALESCE(p.name_id_format, ?) AS name_id_format, \
                COALESCE(p.attribute_mapping_json, '') AS attribute_mapping_json \
         FROM vs_saml_sp sp \
         LEFT JOIN vs_saml_sp_profile p ON p.sp_id = sp.id AND p.tenant_id = sp.tenant_id \
         WHERE sp.tenant_id = ? ORDER BY sp.audience ASC",
        &[def_fmt, tid],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let sps: Vec<SamlServiceProvider> = rows
        .iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            let fmt = r
                .read::<String>("name_id_format")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_NAME_ID_FORMAT.to_owned());
            let attribute_mapping = r
                .read::<String>("attribute_mapping_json")
                .ok()
                .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
                .and_then(|s| serde_json::from_str::<AttributeMapping>(&s).ok());
            Some(SamlServiceProvider {
                id,
                audience: r.read("audience").unwrap_or_default(),
                acs_url: r.read("acs_url").unwrap_or_default(),
                name: r.read("name").unwrap_or_default(),
                name_id_format: fmt,
                attribute_mapping,
            })
        })
        .collect();
    ok_json(json!({ "service_providers": sps }))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn admin_create_saml_sp(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let body: CreateSamlSpBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let audience = body.audience.trim();
    let acs_url = body.acs_url.trim();
    let name = body.name.trim();
    if audience.is_empty()
        || audience.len() > 255
        || acs_url.len() > 512
        || !valid_saml_acs_url(acs_url, state.config.allow_insecure_upstream)
    {
        return fail(StatusCode::BAD_REQUEST, "invalid SAML audience or acs_url");
    }
    let name_id_format = body
        .name_id_format
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_NAME_ID_FORMAT)
        .to_owned();
    if name_id_format.len() > 255 || name_id_format.chars().any(char::is_control) {
        return fail(StatusCode::BAD_REQUEST, "invalid name_id_format");
    }
    let validated_mapping = match body.attribute_mapping {
        Some(ref m) => match m.validate() {
            Ok(v) => Some(v),
            Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
        },
        None => None,
    };
    let mapping_json = validated_mapping
        .as_ref()
        .and_then(|m| serde_json::to_string(m).ok())
        .unwrap_or_else(|| "{}".to_owned());

    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(audience)?,
            text_param(acs_url)?,
            text_param(name)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_saml_sp (id, tenant_id, audience, acs_url, name, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "SAML SP already registered");
    }
    if let Ok(prof_params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(&name_id_format)?,
            text_param(&mapping_json)?,
            text_param("")?,
            text_param(&now)?,
        ])
    })() {
        let _ = exec_upsert(
            &*pool,
            "vs_saml_sp_profile",
            &[
                "sp_id",
                "tenant_id",
                "name_id_format",
                "attribute_mapping_json",
                "cert_pem",
                "updated_at",
            ],
            &["sp_id"],
            &[
                "name_id_format",
                "attribute_mapping_json",
                "cert_pem",
                "updated_at",
            ],
            &prof_params,
        )
        .await;
    }
    created_json(json!(SamlServiceProvider {
        id: id.to_string(),
        audience: audience.to_owned(),
        acs_url: acs_url.to_owned(),
        name: name.to_owned(),
        name_id_format,
        attribute_mapping: validated_mapping,
    }))
}

pub(crate) async fn admin_delete_saml_sp(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (auth, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("id") else {
        return fail(StatusCode::BAD_REQUEST, "missing sp id");
    };
    let Ok(sp_id) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid sp id");
    };
    let (Ok(tid), Ok(sid)) = (id_param(auth.tenant_id()), id_param(sp_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_saml_sp_profile WHERE tenant_id = ? AND sp_id = ?",
        &[tid.clone(), sid.clone()],
    )
    .await;
    match exec(
        &*pool,
        "DELETE FROM vs_saml_sp WHERE tenant_id = ? AND id = ?",
        &[tid, sid],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "SAML SP not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

async fn load_tenant_metadata_keys(
    pool: Option<&dyn neotales_dbapi::Pool>,
    tenant_id: Id,
    state: &VaelspireState,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let now_iso = Timestamp::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    if let Some(p) = pool
        && let Ok(tid) = id_param(tenant_id)
        && let Ok(rows) = fetch_all(
            p,
            "SELECT fingerprint_sha256, cert_pem, not_after, is_active FROM vs_saml_cert \
             WHERE tenant_id = ? ORDER BY is_active DESC, created_at DESC",
            &[tid],
        )
        .await
    {
        for row in rows {
            let not_after = row.read::<String>("not_after").unwrap_or_default();
            if !not_after.is_empty() && not_after < now_iso {
                continue;
            }
            let cert_pem = row.read::<String>("cert_pem").unwrap_or_default();
            if let Ok(parsed) = crate::saml_x509::parse_x509_pem_bundle(&cert_pem)
                && let Some(first) = parsed.into_iter().next()
            {
                out.push((
                    format!("vaelspire-x509:{}", first.fingerprint_sha256),
                    first.cert_b64,
                ));
            }
        }
    }
    if out.is_empty() {
        out.push((
            state.saml_signing_key.metadata_key_name(),
            state.saml_default_cert.cert_b64.clone(),
        ));
    }
    out
}

async fn load_active_tenant_signer(
    pool: Option<&dyn neotales_dbapi::Pool>,
    tenant_id: Id,
    digest_key: &[u8; 32],
) -> Result<Option<TenantSamlSigner>, String> {
    let Some(p) = pool else {
        return Ok(None);
    };
    let Ok(tid) = id_param(tenant_id) else {
        return Ok(None);
    };
    let Ok(row) = fetch_one(
        p,
        "SELECT cert_pem, private_key_enc FROM vs_saml_cert \
         WHERE tenant_id = ? AND is_active = 1 ORDER BY created_at DESC LIMIT 1",
        &[tid],
    )
    .await
    else {
        return Ok(None);
    };
    let cert_pem = row.read::<String>("cert_pem").unwrap_or_default();
    let enc_priv = row.read::<String>("private_key_enc").unwrap_or_default();
    let priv_pem = Zeroizing::new(
        decrypt_tenant_secret(digest_key, &enc_priv)
            .map_err(|()| "failed to decrypt SAML private key".to_owned())?,
    );
    let (signer, _) = TenantSamlSigner::from_pem(&cert_pem, &priv_pem)?;
    Ok(Some(signer))
}

#[derive(Deserialize)]
struct GenerateSamlCertBody {
    name: String,
    #[serde(default)]
    algorithm: SamlCertAlg,
    #[serde(default = "default_cert_days")]
    validity_days: u32,
    #[serde(default)]
    common_name: String,
    #[serde(default = "default_true_bool")]
    activate: bool,
}

#[derive(Deserialize)]
struct ImportSamlCertBody {
    name: String,
    cert_pem: String,
    private_key_pem: String,
    #[serde(default = "default_true_bool")]
    activate: bool,
}

const fn default_cert_days() -> u32 {
    365
}

const fn default_true_bool() -> bool {
    true
}

/// `GET /admin/saml/certs`: Lists tenant SAML X.509 signing certificates and platform fallback cert.
pub async fn admin_list_saml_certs(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mut certs = Vec::new();
    if let Some(p) = pool.as_deref()
        && let Ok(tid) = id_param(scoped.tenant_id())
        && let Ok(rows) = fetch_all(
            p,
            "SELECT id, name, algorithm, subject, fingerprint_sha256, not_before, not_after, is_active, cert_pem, created_at \
             FROM vs_saml_cert WHERE tenant_id = ? ORDER BY is_active DESC, created_at DESC",
            &[tid],
        )
        .await
    {
        for r in rows {
            let Ok(id) = decode_id_cell(&r, "id") else {
                continue;
            };
            certs.push(SamlCertView {
                id: id.to_string(),
                name: r.read("name").unwrap_or_default(),
                algorithm: r.read("algorithm").unwrap_or_default(),
                subject: r.read("subject").unwrap_or_default(),
                fingerprint_sha256: r.read("fingerprint_sha256").unwrap_or_default(),
                not_before: r.read("not_before").unwrap_or_default(),
                not_after: r.read("not_after").unwrap_or_default(),
                is_active: r.read::<i64>("is_active").unwrap_or(0) != 0,
                cert_pem: r.read("cert_pem").unwrap_or_default(),
                created_at: r.read("created_at").unwrap_or_default(),
            });
        }
    }
    let default_cert = SamlCertView {
        id: "platform-default".to_owned(),
        name: "Platform Derived SAML Signing Certificate".to_owned(),
        algorithm: state.saml_default_cert.algorithm.as_str().to_owned(),
        subject: state.saml_default_cert.subject.clone(),
        fingerprint_sha256: state.saml_default_cert.fingerprint_sha256.clone(),
        not_before: state
            .saml_default_cert
            .not_before
            .format(&Rfc3339)
            .unwrap_or_default(),
        not_after: state
            .saml_default_cert
            .not_after
            .format(&Rfc3339)
            .unwrap_or_default(),
        is_active: !certs.iter().any(|c| c.is_active),
        cert_pem: state.saml_default_cert.pem.clone(),
        created_at: String::new(),
    };
    ok_json(json!({ "certificates": certs, "default_certificate": default_cert }))
}

/// `POST /admin/saml/certs/generate`: Generates a new self-signed SAML X.509 signing certificate.
pub async fn admin_generate_saml_cert(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let body: GenerateSamlCertBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return fail(
            StatusCode::BAD_REQUEST,
            "certificate name must be 1..=128 characters",
        );
    }
    let cn = if body.common_name.trim().is_empty() {
        url::Url::parse(&state.config.issuer_url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "vaelspire-saml".to_owned())
    } else {
        body.common_name.trim().to_owned()
    };
    let (cert_pem, key_pem, parsed) =
        match generate_self_signed_saml_cert(&cn, body.algorithm, body.validity_days) {
            Ok(v) => v,
            Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
        };
    store_saml_cert(
        p,
        scoped.tenant_id(),
        &state.config.digest_key,
        name,
        &cert_pem,
        &key_pem,
        &parsed,
        body.activate,
    )
    .await
}

/// `POST /admin/saml/certs/import`: Imports and validates a matching X.509 cert + PKCS#8 private key PEM.
pub async fn admin_import_saml_cert(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let body: ImportSamlCertBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return fail(
            StatusCode::BAD_REQUEST,
            "certificate name must be 1..=128 characters",
        );
    }
    let key_pem = Zeroizing::new(body.private_key_pem);
    let (_signer, parsed) = match TenantSamlSigner::from_pem(&body.cert_pem, &key_pem) {
        Ok(v) => v,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };
    store_saml_cert(
        p,
        scoped.tenant_id(),
        &state.config.digest_key,
        name,
        &parsed.pem,
        &key_pem,
        &parsed,
        body.activate,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn store_saml_cert(
    pool: &dyn neotales_dbapi::Pool,
    tenant_id: Id,
    digest_key: &[u8; 32],
    name: &str,
    cert_pem: &str,
    priv_pem: &str,
    parsed: &crate::saml_x509::ParsedX509Cert,
    activate: bool,
) -> Response {
    let Ok(enc_key) = encrypt_tenant_secret(digest_key, priv_pem) else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encrypt SAML private key",
        );
    };
    if activate && let Ok(tid) = id_param(tenant_id) {
        let _ = exec(
            pool,
            "UPDATE vs_saml_cert SET is_active = 0 WHERE tenant_id = ?",
            &[tid],
        )
        .await;
    }
    let id = Id::now_v7();
    let not_before = parsed.not_before.format(&Rfc3339).unwrap_or_default();
    let not_after = parsed.not_after.format(&Rfc3339).unwrap_or_default();
    let created_at = Timestamp::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(tenant_id)?,
            text_param(name)?,
            text_param(parsed.algorithm.as_str())?,
            text_param(cert_pem)?,
            text_param(&enc_key)?,
            text_param(&parsed.fingerprint_sha256)?,
            text_param(&parsed.subject)?,
            text_param(&not_before)?,
            text_param(&not_after)?,
            i64_param(i64::from(activate))?,
            text_param(&created_at)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        pool,
        "INSERT INTO vs_saml_cert \
         (id, tenant_id, name, algorithm, cert_pem, private_key_enc, fingerprint_sha256, \
          subject, not_before, not_after, is_active, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to store SAML certificate",
        );
    }
    created_json(json!(SamlCertView {
        id: id.to_string(),
        name: name.to_owned(),
        algorithm: parsed.algorithm.as_str().to_owned(),
        subject: parsed.subject.clone(),
        fingerprint_sha256: parsed.fingerprint_sha256.clone(),
        not_before,
        not_after,
        is_active: activate,
        cert_pem: cert_pem.to_owned(),
        created_at,
    }))
}

/// `POST /admin/saml/certs/{id}/activate`: Sets the specified tenant SAML certificate as active.
pub async fn admin_activate_saml_cert(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Some(cert_id) = request.route("id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "invalid cert id");
    };
    let (Ok(tid), Ok(cid)) = (id_param(scoped.tenant_id()), id_param(cert_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(existing) = fetch_all(
        p,
        "SELECT id FROM vs_saml_cert WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[tid.clone(), cid.clone()],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    if existing.is_empty() {
        return fail(StatusCode::NOT_FOUND, "SAML certificate not found");
    }
    let _ = exec(
        p,
        "UPDATE vs_saml_cert SET is_active = 0 WHERE tenant_id = ?",
        std::slice::from_ref(&tid),
    )
    .await;
    if exec(
        p,
        "UPDATE vs_saml_cert SET is_active = 1 WHERE tenant_id = ? AND id = ?",
        &[tid, cid],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to activate SAML certificate",
        );
    }
    ok_json(json!({ "activated": true, "id": cert_id.to_string() }))
}

/// `DELETE /admin/saml/certs/{id}`: Deletes a tenant SAML signing certificate.
pub async fn admin_delete_saml_cert(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (scoped, _) = match require_admin(&auth, pool.as_deref(), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(p) = pool.as_deref() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Some(cert_id) = request.route("id").and_then(|s| Id::parse_str(s).ok()) else {
        return fail(StatusCode::BAD_REQUEST, "invalid cert id");
    };
    let (Ok(tid), Ok(cid)) = (id_param(scoped.tenant_id()), id_param(cert_id)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    match exec(
        p,
        "DELETE FROM vs_saml_cert WHERE tenant_id = ? AND id = ?",
        &[tid, cid],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "SAML certificate not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

async fn resolve_sp_registration(
    pool: &dyn neotales_dbapi::Pool,
    tenant_id: Id,
    audience: &str,
    requested_acs: Option<&str>,
) -> Result<(Id, String, String, Option<AttributeMapping>), Response> {
    let Ok(tid) = id_param(tenant_id) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(aud_p) = text_param(audience) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(def_fmt) = text_param(DEFAULT_NAME_ID_FORMAT) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let rows = if let Some(acs) = requested_acs.map(str::trim).filter(|s| !s.is_empty()) {
        let Ok(acs_p) = text_param(acs) else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
        };
        fetch_all(
            pool,
            "SELECT sp.id, sp.acs_url, \
                    COALESCE(p.name_id_format, ?) AS name_id_format, \
                    COALESCE(p.attribute_mapping_json, '') AS attribute_mapping_json \
             FROM vs_saml_sp sp \
             LEFT JOIN vs_saml_sp_profile p ON p.sp_id = sp.id AND p.tenant_id = sp.tenant_id \
             WHERE sp.tenant_id = ? AND sp.audience = ? AND sp.acs_url = ? LIMIT 1",
            &[def_fmt, tid, aud_p, acs_p],
        )
        .await
    } else {
        fetch_all(
            pool,
            "SELECT sp.id, sp.acs_url, \
                    COALESCE(p.name_id_format, ?) AS name_id_format, \
                    COALESCE(p.attribute_mapping_json, '') AS attribute_mapping_json \
             FROM vs_saml_sp sp \
             LEFT JOIN vs_saml_sp_profile p ON p.sp_id = sp.id AND p.tenant_id = sp.tenant_id \
             WHERE sp.tenant_id = ? AND sp.audience = ? LIMIT 1",
            &[def_fmt, tid, aud_p],
        )
        .await
    }
    .map_err(|_| {
        fail(
            StatusCode::SERVICE_UNAVAILABLE,
            "SAML SP registry lookup failed",
        )
    })?;

    let Some(row) = rows.into_iter().next() else {
        return Err(fail(
            StatusCode::FORBIDDEN,
            "SAML Service Provider (audience, acs_url) is not registered for this tenant",
        ));
    };
    let Ok(sp_id) = decode_id_cell(&row, "id") else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid sp id"));
    };
    let acs_url = row.read::<String>("acs_url").unwrap_or_default();
    let fmt = row
        .read::<String>("name_id_format")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_NAME_ID_FORMAT.to_owned());
    let mapping = row
        .read::<String>("attribute_mapping_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str::<AttributeMapping>(&s).ok());
    Ok((sp_id, acs_url, fmt, mapping))
}

fn decode_saml_request(
    raw_b64: &str,
    compressed: bool,
) -> Result<(String, String, Option<String>), String> {
    let cleaned: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() || cleaned.len() > 384 * 1024 {
        return Err("SAMLRequest size out of bounds".to_owned());
    }
    let decoded = B64
        .decode(cleaned.as_bytes())
        .map_err(|_| "invalid Base64 SAMLRequest".to_owned())?;
    let xml_bytes = if compressed {
        decompress_to_vec_with_limit(&decoded, 256 * 1024)
            .map_err(|_| "failed to inflate HTTP-Redirect SAMLRequest".to_owned())?
    } else {
        decoded
    };
    let xml = String::from_utf8(xml_bytes)
        .map_err(|_| "SAMLRequest XML is not valid UTF-8".to_owned())?;
    parse_authn_request_xml(&xml)
}

/// `GET` or `POST /saml/sso` — issues a signed SAML 2.0 `Response` (supporting SP-initiated
/// `SAMLRequest` via `HTTP-Redirect`/`HTTP-POST` as well as IdP-initiated query links) against
/// registered `(audience, acs_url)` service providers in the tenant.
#[allow(clippy::too_many_lines)]
pub async fn saml_sso(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Some((user, _)) = authenticate_request(&auth, &request).await else {
        return fail(StatusCode::UNAUTHORIZED, "unauthorized");
    };
    let is_post = *request.method() == Method::POST;
    let accept_header = request.header(header::ACCEPT).map(ToOwned::to_owned);
    let params = if is_post {
        let qp = query_params(&request);
        let body = match read_body_bytes(request).await {
            Ok(b) => b,
            Err(resp) => return resp,
        };
        let mut merged = qp;
        for (k, v) in url::form_urlencoded::parse(&body).into_owned() {
            merged.insert(k, v);
        }
        merged
    } else {
        query_params(&request)
    };

    let relay_state = params
        .get("RelayState")
        .or_else(|| params.get("relay_state"))
        .cloned();
    let app_id = params.get("app_id").cloned();

    let (in_response_to, audience, req_acs_opt) = if let Some(saml_req) = params.get("SAMLRequest")
    {
        let compressed = !is_post;
        match decode_saml_request(saml_req, compressed) {
            Ok((id, iss, acs)) => (Some(id), iss, acs),
            Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
        }
    } else {
        let acs = params
            .get("acs_url")
            .map_or("", String::as_str)
            .trim()
            .to_owned();
        let aud = params
            .get("audience")
            .map_or("", String::as_str)
            .trim()
            .to_owned();
        if aud.is_empty() {
            return fail(
                StatusCode::BAD_REQUEST,
                "acs_url/audience or SAMLRequest is required",
            );
        }
        (None, aud, (!acs.is_empty()).then_some(acs))
    };

    if let Some(ref acs) = req_acs_opt
        && !valid_saml_acs_url(acs, state.config.allow_insecure_upstream)
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "acs_url must be https:// (or localhost in testing)",
        );
    }

    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "database unavailable");
    };
    let (_sp_id, resolved_acs, name_id_format, sp_mapping) =
        match resolve_sp_registration(&*pool, user.tenant_id, &audience, req_acs_opt.as_deref())
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if !valid_saml_acs_url(&resolved_acs, state.config.allow_insecure_upstream) {
        return fail(StatusCode::BAD_REQUEST, "registered acs_url is not valid");
    }

    let email = resolve_user_email(&dbapi, user.id)
        .await
        .unwrap_or_else(|| format!("{}@vaelspire.local", user.id));
    let Ok(access) =
        resolve_effective_access(&*pool, user.tenant_id, user.id, app_id.as_deref()).await
    else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "RBAC lookup failed");
    };

    let signer =
        match load_active_tenant_signer(Some(&*pool), user.tenant_id, &state.config.digest_key)
            .await
        {
            Ok(Some(s)) => s,
            Ok(None) => match TenantSamlSigner::from_platform_key(
                &state.saml_signing_key,
                &state.saml_default_cert,
            ) {
                Ok(s) => s,
                Err(msg) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
            },
            Err(msg) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
        };

    let Ok(signed_resp) = build_signed_saml_response_with_signer(
        &signer,
        &state.config.issuer_url,
        &resolved_acs,
        &audience,
        user.id,
        &email,
        &access.roles,
        &access.groups,
        Timestamp::now_utc(),
        in_response_to.as_deref(),
        &name_id_format,
        sp_mapping.as_ref(),
    ) else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to sign SAML response",
        );
    };

    render_saml_sso_response_inner(
        accept_header.as_deref(),
        &resolved_acs,
        relay_state.as_deref(),
        &signed_resp,
    )
}

fn render_saml_sso_response_inner(
    accept: Option<&str>,
    acs_url: &str,
    relay_state: Option<&str>,
    signed: &SignedSamlResponse,
) -> Response {
    if accept.is_some_and(|v| v.contains("application/json")) {
        return Response::from_http(
            (
                StatusCode::OK,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(json!({
                    "response_id": signed.response_id,
                    "assertion_id": signed.assertion_id,
                    "acs_url": acs_url,
                    "relay_state": relay_state,
                    "saml_response": signed.saml_response_b64,
                    "signature": signed.signature_b64,
                    "public_key": signed.public_key_b64,
                    "xml": signed.xml,
                })),
            )
                .into_response(),
        );
    }

    let acs_esc = xml_escape(acs_url);
    let relay_input = relay_state.map_or_else(String::new, |rs| {
        format!(
            r#"<input type="hidden" name="RelayState" value="{}"/>"#,
            xml_escape(rs)
        )
    });
    let html = format!(
        r#"<!doctype html>
<html><body onload="document.forms[0].submit()">
<form method="post" action="{acs_esc}">
<input type="hidden" name="SAMLResponse" value="{}"/>
{relay_input}
<noscript><button type="submit">Continue to Service Provider</button></noscript>
</form>
</body></html>"#,
        signed.saml_response_b64
    );
    Response::from_http(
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
                (
                    header::REFERRER_POLICY,
                    HeaderValue::from_static("no-referrer"),
                ),
            ],
            html,
        )
            .into_response(),
    )
}

fn saml_attr(name: &str, values: &[String]) -> String {
    let mut out = format!(r#"<saml:Attribute Name="{}">"#, xml_escape(name));
    for val in values {
        let _ = write!(
            out,
            "<saml:AttributeValue>{}</saml:AttributeValue>",
            xml_escape(val)
        );
    }
    out.push_str("</saml:Attribute>");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml_x509::derive_default_x509_cert_for_key;

    #[test]
    fn signed_saml_response_verifies_and_rejects_tampering_and_xsw() {
        let sk = derive_saml_signing_key(&[0x42_u8; 32]);
        let key = SamlSigningKey::Ed25519(sk.clone());
        let cert = derive_default_x509_cert_for_key("https://auth.acme.test", &key)
            .expect("derive ed25519 cert");
        let saml_signer = TenantSamlSigner::from_platform_key(&key, &cert).expect("build signer");
        let signed = build_signed_saml_response_with_signer(
            &saml_signer,
            "https://auth.acme.test",
            "https://sp.acme.test/saml/acs",
            "https://sp.acme.test",
            Id::now_v7(),
            "alice@acme.test",
            &["admin".to_owned()],
            &["engineering".to_owned()],
            Timestamp::now_utc(),
            None,
            DEFAULT_NAME_ID_FORMAT,
            None,
        )
        .expect("sign SAML response");
        assert!(verify_signed_saml_response(
            &signed.xml,
            &sk.verifying_key()
        ));

        let tampered = signed.xml.replace("alice@acme.test", "mallory@acme.test");
        assert!(!verify_signed_saml_response(&tampered, &sk.verifying_key()));

        // XSW check: injected decoy <saml:Assertion> or <ds:DigestValue> earlier in XML must fail.
        let forged_body = format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"_evil\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"/>"
        );
        let xsw = signed.xml.replacen(
            "<samlp:Status>",
            &format!("<ds:DigestValue xmlns:ds=\"{NS_DS}\">fake</ds:DigestValue>{forged_body}<samlp:Status>"),
            1,
        );
        assert!(!verify_signed_saml_response(&xsw, &sk.verifying_key()));
    }

    #[test]
    fn p384_saml_response_verifies_and_rejects_tamper_xsw_and_wrong_key() {
        let sk_p384 = derive_saml_key_for_alg(&[0x42_u8; 32], SamlSigningAlg::EcdsaP384);
        let sk_ed = derive_saml_key_for_alg(&[0x42_u8; 32], SamlSigningAlg::Ed25519);
        let cert = derive_default_x509_cert_for_key("https://auth.acme.test", &sk_p384)
            .expect("derive p384 cert");
        let saml_signer =
            TenantSamlSigner::from_platform_key(&sk_p384, &cert).expect("build signer");
        let signed = build_signed_saml_response_with_signer(
            &saml_signer,
            "https://auth.acme.test",
            "https://sp.acme.test/saml/acs",
            "https://sp.acme.test",
            Id::now_v7(),
            "alice@acme.test",
            &["admin".to_owned()],
            &["engineering".to_owned()],
            Timestamp::now_utc(),
            None,
            DEFAULT_NAME_ID_FORMAT,
            None,
        )
        .expect("sign P-384 SAML response");
        assert!(signed.xml.contains(ALG_ECDSA_SHA384));
        assert!(signed.xml.contains(ALG_SHA384));
        assert!(verify_signed_saml_response_with_key(
            &signed.xml,
            &sk_p384.verifying_key()
        ));
        assert!(!verify_signed_saml_response_with_key(
            &signed.xml,
            &sk_ed.verifying_key()
        ));

        let tampered = signed.xml.replace("alice@acme.test", "mallory@acme.test");
        assert!(!verify_signed_saml_response_with_key(
            &tampered,
            &sk_p384.verifying_key()
        ));

        let forged_body = format!(
            "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"_evil\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"/>"
        );
        let xsw = signed.xml.replacen(
            "<samlp:Status>",
            &format!("<ds:DigestValue xmlns:ds=\"{NS_DS}\">fake</ds:DigestValue>{forged_body}<samlp:Status>"),
            1,
        );
        assert!(!verify_signed_saml_response_with_key(
            &xsw,
            &sk_p384.verifying_key()
        ));
    }
}
