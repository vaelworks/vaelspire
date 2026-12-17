//! WS-Federation Passive Requestor (`wa=wsignin1.0`) federation provider supporting
//! `FederationMetadata.xml` parsing, AD FS / Entra SAML 1.1 & SAML 2.0 `wresult` tokens,
//! pinned X.509 XML-DSig verification, XSW guards, and claim mapping.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::http::Response;
use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vaelx_auth_core::Id;
use vaelx_laravel_auth::VaelAuth;

use crate::claim_mapping::{AttributeMapping, resolve_from_attributes};
use crate::config::join_route_path;
use crate::ext_store::{fetch_one, id_param};
use crate::http_util::{fail, ok_json};
use crate::proxy::validate_outbound_url;
use crate::saml::extract_saml_attributes_from_xml;
use crate::saml_sp::{direct_child_ns, verify_xml_dsig_against_certs};
use crate::saml_x509::{ParsedX509Cert, parse_x509_der, parse_x509_pem_bundle};
use crate::state::{PendingSamlSpState, VaelspireState};

const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_SAML2: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_SAML1: &str = "urn:oasis:names:tc:SAML:1.0:assertion";
const WSFED_CLOCK_SKEW_SECS: i64 = 120;
const MAX_WSFED_XML_BYTES: usize = 512 * 1024;

/// Configuration persisted in `vs_idp_federation.protocol_config_json` for `protocol = "wsfed"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsFedIdpConfig {
    /// Expected `Issuer` URI in incoming WS-Federation assertions.
    #[serde(default)]
    pub issuer_uri: String,
    /// Upstream Passive Requestor sign-in URL (e.g. `https://adfs.acme.test/adfs/ls/`).
    #[serde(default)]
    pub signin_url: String,
    /// Configured Relying Party realm (`wtrealm`; defaults to Vaelspire callback URL).
    #[serde(default)]
    pub realm: String,
    /// Allow IdP-initiated WS-Federation POST without a `wctx` round-trip binding.
    #[serde(default)]
    pub allow_unsolicited: bool,
}

/// Extracted endpoints & signing certificates from WS-Federation `FederationMetadata.xml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedWsFedMetadata {
    /// `EntityDescriptor/@entityID`.
    pub entity_id: String,
    /// First `PassiveRequestorEndpoint` address URI, if present.
    pub passive_signin_url: Option<String>,
    /// Extracted PEM-encoded X.509 token-signing certificates.
    pub signing_certs_pem: Vec<String>,
}

/// Parses WS-Federation `FederationMetadata.xml` safely via `roxmltree`.
///
/// # Errors
/// Returns an error if XML is malformed, oversized, or missing `EntityDescriptor/@entityID`.
pub fn parse_wsfed_metadata_xml(xml: &str) -> Result<ParsedWsFedMetadata, String> {
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return Err("WS-Federation metadata XML cannot be empty".to_owned());
    }
    if trimmed.len() > MAX_WSFED_XML_BYTES {
        return Err("WS-Federation metadata XML exceeds 512 KiB limit".to_owned());
    }
    let doc = roxmltree::Document::parse(trimmed)
        .map_err(|e| format!("invalid WS-Federation metadata XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "EntityDescriptor" {
        return Err("WS-Federation metadata root element must be EntityDescriptor".to_owned());
    }
    let entity_id = root
        .attribute("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WS-Federation metadata missing entityID".to_owned())?
        .to_owned();

    let mut passive_signin_url = None;
    let mut signing_certs_pem = Vec::new();
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        let name = node.tag_name().name();
        if name == "PassiveRequestorEndpoint" && passive_signin_url.is_none() {
            if let Some(addr) = node
                .descendants()
                .find(|c| c.is_element() && c.tag_name().name() == "Address")
                .and_then(|c| c.text())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                passive_signin_url = Some(addr.to_owned());
            }
        } else if name == "X509Certificate"
            && let Some(raw_b64) = node.text()
        {
            let cleaned: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(cleaned.as_bytes())
                && let Ok(parsed) = parse_x509_der(&der)
                && !signing_certs_pem.contains(&parsed.pem)
            {
                signing_certs_pem.push(parsed.pem);
            }
        }
    }

    Ok(ParsedWsFedMetadata {
        entity_id,
        passive_signin_url,
        signing_certs_pem,
    })
}

fn wsfed_callback_url(state: &VaelspireState, idp_id: Id) -> String {
    let rel = join_route_path(
        &state.config.routes.api_prefix,
        &format!("/auth/sso/{idp_id}/callback"),
    );
    format!("{}{rel}", state.config.issuer_url.trim_end_matches('/'))
}

struct LoadedWsFedIdp {
    issuer_url: String,
    idp_cert_pem: String,
    jit_enabled: bool,
    default_role: String,
    enabled: bool,
    cfg: WsFedIdpConfig,
    mapping: AttributeMapping,
}

async fn load_wsfed_idp(
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
) -> Result<LoadedWsFedIdp, Response> {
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
    if row.read::<String>("protocol").unwrap_or_default() != "wsfed" {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "requested IdP is not configured for WS-Federation",
        ));
    }

    let issuer_url = row.read::<String>("issuer_url").unwrap_or_default();
    let metadata_xml = row.read::<String>("metadata_xml").unwrap_or_default();
    let mut idp_cert_pem = row.read::<String>("idp_cert_pem").unwrap_or_default();
    let mut cfg: WsFedIdpConfig = row
        .read::<String>("protocol_config_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    if cfg.issuer_uri.trim().is_empty() && !issuer_url.trim().is_empty() {
        issuer_url.trim().clone_into(&mut cfg.issuer_uri);
    }
    if !metadata_xml.trim().is_empty()
        && let Ok(parsed) = parse_wsfed_metadata_xml(&metadata_xml)
    {
        if cfg.issuer_uri.trim().is_empty() {
            cfg.issuer_uri = parsed.entity_id;
        }
        if cfg.signin_url.trim().is_empty()
            && let Some(u) = parsed.passive_signin_url
        {
            cfg.signin_url = u;
        }
        if idp_cert_pem.trim().is_empty() && !parsed.signing_certs_pem.is_empty() {
            idp_cert_pem = parsed.signing_certs_pem.join("\n");
        }
    }

    let mapping = row
        .read::<String>("attribute_mapping_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str::<AttributeMapping>(&s).ok())
        .unwrap_or_else(|| AttributeMapping::for_protocol("wsfed"))
        .fill_empty_with_protocol("wsfed");

    Ok(LoadedWsFedIdp {
        issuer_url,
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

/// Initiates WS-Federation Passive Requestor sign-in (`wa=wsignin1.0`).
pub(crate) async fn start_wsfed_sso(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
    req_headers: &HeaderMap,
) -> Response {
    let loaded = match load_wsfed_idp(pool, tenant_id, idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(
            StatusCode::FORBIDDEN,
            "upstream WS-Federation IdP is disabled",
        );
    }
    let signin_url = loaded.cfg.signin_url.trim().to_owned();
    if signin_url.is_empty() {
        return fail(
            StatusCode::BAD_REQUEST,
            "upstream WS-Federation signin_url is missing",
        );
    }
    if !state.config.allow_insecure_upstream && !signin_url.starts_with("https://") {
        return fail(
            StatusCode::BAD_GATEWAY,
            "upstream WS-Federation signin_url must use https://",
        );
    }
    if let Err(msg) = validate_outbound_url(
        &signin_url,
        &state.config,
        state.config.allow_insecure_upstream,
    )
    .await
    {
        return fail(StatusCode::BAD_GATEWAY, msg);
    }

    let mut wctx_raw = [0_u8; 24];
    if getrandom::fill(&mut wctx_raw).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let wctx = URL_SAFE_NO_PAD.encode(wctx_raw);
    let wreply = wsfed_callback_url(state, idp_id);
    let realm = if loaded.cfg.realm.trim().is_empty() {
        wreply.clone()
    } else {
        loaded.cfg.realm.trim().to_owned()
    };
    let expected_issuer = if loaded.cfg.issuer_uri.trim().is_empty() {
        loaded.issuer_url.clone()
    } else {
        loaded.cfg.issuer_uri.clone()
    };

    let now_inst = Instant::now();
    state.insert_saml_sp_pending(
        wctx.clone(),
        PendingSamlSpState {
            tenant_id,
            idp_id,
            relay_state: wctx.clone(),
            entity_id: expected_issuer,
            acs_url: wreply.clone(),
            created_at: now_inst,
            expires_at: now_inst + Duration::from_secs(600),
        },
    );

    let Ok(mut url) = url::Url::parse(&signin_url) else {
        return fail(StatusCode::BAD_GATEWAY, "invalid WS-Federation signin_url");
    };
    url.query_pairs_mut()
        .append_pair("wa", "wsignin1.0")
        .append_pair("wtrealm", &realm)
        .append_pair("wreply", &wreply)
        .append_pair("wctx", &wctx);

    let wants_json = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));
    if wants_json {
        return ok_json(json!({
            "protocol": "wsfed",
            "authorization_url": url.as_str(),
            "wctx": wctx,
            "realm": realm,
            "wreply": wreply,
        }));
    }
    match HeaderValue::from_str(url.as_str()) {
        Ok(loc) => {
            Response::from_http((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response())
        }
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect URL"),
    }
}

fn extract_saml1_attributes(
    assertion: roxmltree::Node<'_, '_>,
) -> (Option<String>, BTreeMap<String, Vec<String>>) {
    let name_id = assertion
        .descendants()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == "NameIdentifier"
                && n.tag_name().namespace() == Some(NS_SAML1)
        })
        .and_then(|n| n.text())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let mut attrs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for attr_node in assertion.descendants().filter(|n| {
        n.is_element()
            && n.tag_name().name() == "Attribute"
            && n.tag_name().namespace() == Some(NS_SAML1)
    }) {
        let Some(short_name) = attr_node
            .attribute("AttributeName")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let ns = attr_node
            .attribute("AttributeNamespace")
            .map_or("", str::trim)
            .trim_end_matches('/');
        let full_uri = if ns.is_empty() {
            None
        } else {
            Some(format!("{ns}/{short_name}"))
        };
        let vals: Vec<String> = attr_node
            .children()
            .filter(|c| {
                c.is_element()
                    && c.tag_name().name() == "AttributeValue"
                    && c.tag_name().namespace() == Some(NS_SAML1)
            })
            .filter_map(|c| c.text())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        if vals.is_empty() {
            continue;
        }
        attrs
            .entry(short_name.to_owned())
            .or_default()
            .extend(vals.iter().cloned());
        if let Some(uri) = full_uri {
            attrs.entry(uri).or_default().extend(vals);
        }
    }
    (name_id, attrs)
}

/// Verified WS-Federation assertion claims extracted from `wresult`.
#[derive(Debug, Clone)]
pub struct VerifiedWsFedToken {
    /// Assertion identifier (`ID` or `AssertionID`).
    pub assertion_id: String,
    /// Optional subject `NameID` / `NameIdentifier`.
    pub name_id: Option<String>,
    /// Extracted attribute values keyed by both claim URI and short attribute name.
    pub attributes: BTreeMap<String, Vec<String>>,
}

/// Strictly verifies a WS-Federation `wresult` XML response (`SAML 1.1` or `SAML 2.0` assertion
/// inside `<RequestSecurityTokenResponse>`), enforcing XSW defenses, pinned X.509 XML-DSig,
/// issuer, validity bounds, realm audience, `wctx` correlation, and replay protection.
///
/// # Errors
/// Returns a static security failure reason if verification fails.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub fn verify_and_extract_wsfed_token(
    state: &VaelspireState,
    tenant_id: Id,
    idp_id: Id,
    cfg: &WsFedIdpConfig,
    idp_cert_pem: &str,
    expected_realm: &str,
    xml: &str,
    wctx: Option<&str>,
) -> Result<VerifiedWsFedToken, &'static str> {
    if xml.len() > MAX_WSFED_XML_BYTES {
        return Err("WS-Federation wresult XML exceeds 512 KiB limit");
    }
    let doc = roxmltree::Document::parse(xml).map_err(|_| "malformed WS-Federation wresult XML")?;

    // XSW defense: reject duplicate ID / AssertionID attributes anywhere in the document.
    let mut seen_ids = HashSet::new();
    for node in doc.descendants().filter(roxmltree::Node::is_element) {
        for attr_name in ["ID", "AssertionID"] {
            if let Some(val) = node
                .attribute(attr_name)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && !seen_ids.insert(val.to_owned())
            {
                return Err("duplicate XML assertion ID detected (potential XSW attack)");
            }
        }
    }

    // Validate wctx state token unless unsolicited assertions are explicitly enabled.
    let clean_wctx = wctx.map(str::trim).filter(|s| !s.is_empty());
    if let Some(tok) = clean_wctx {
        let pending = state
            .take_saml_sp_pending(tok, tenant_id, idp_id)
            .ok_or("invalid or expired WS-Federation wctx state")?;
        if !bool::from(tok.as_bytes().ct_eq(pending.relay_state.as_bytes())) {
            return Err("WS-Federation wctx mismatch");
        }
    } else if !cfg.allow_unsolicited {
        return Err("WS-Federation response missing required wctx state");
    }

    // Require exactly one <Assertion> element (either SAML 2.0 or SAML 1.1) inside <RequestedSecurityToken>.
    let all_assertions: Vec<roxmltree::Node<'_, '_>> = doc
        .descendants()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "Assertion"
                && matches!(n.tag_name().namespace(), Some(NS_SAML2 | NS_SAML1))
        })
        .collect();
    if all_assertions.len() != 1 {
        return Err("WS-Federation wresult must contain exactly one SAML Assertion");
    }
    let assertion = all_assertions[0];
    let has_rst_parent = assertion
        .parent()
        .is_some_and(|p| p.tag_name().name() == "RequestedSecurityToken");
    if !has_rst_parent {
        return Err("SAML Assertion must be direct child of RequestedSecurityToken");
    }

    let is_saml1 = assertion.tag_name().namespace() == Some(NS_SAML1);
    let assertion_ns = if is_saml1 { NS_SAML1 } else { NS_SAML2 };
    let assertion_id = if is_saml1 {
        assertion.attribute("AssertionID")
    } else {
        assertion.attribute("ID")
    }
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or("WS-Federation SAML Assertion missing ID")?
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
        return Err("all pinned WS-Federation X.509 certificates are expired");
    }

    // Require exactly one <ds:Signature> directly on <Assertion>.
    let sig_nodes: Vec<roxmltree::Node<'_, '_>> = doc
        .descendants()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "Signature"
                && n.tag_name().namespace() == Some(NS_DS)
        })
        .collect();
    if sig_nodes.len() != 1 {
        return Err("WS-Federation token must contain exactly one XML-DSig Signature");
    }
    let sig_node = direct_child_ns(assertion, NS_DS, "Signature")
        .ok_or("XML-DSig Signature must be direct child of SAML Assertion")?;
    verify_xml_dsig_against_certs(xml, sig_node, assertion, &assertion_id, &valid_certs)?;

    // Check Issuer.
    if !cfg.issuer_uri.trim().is_empty() {
        let issuer = if is_saml1 {
            assertion.attribute("Issuer").unwrap_or("").trim()
        } else {
            direct_child_ns(assertion, NS_SAML2, "Issuer")
                .and_then(|n| n.text())
                .map_or("", str::trim)
        };
        if issuer != cfg.issuer_uri.trim() {
            return Err("WS-Federation Issuer mismatch");
        }
    }

    // Check Conditions + Audience.
    let cond = direct_child_ns(assertion, assertion_ns, "Conditions")
        .ok_or("WS-Federation Assertion missing Conditions")?;
    if let Some(nb_raw) = cond.attribute("NotBefore") {
        let nb = OffsetDateTime::parse(nb_raw.trim(), &Rfc3339)
            .map_err(|_| "invalid Conditions NotBefore")?;
        if now + time::Duration::seconds(WSFED_CLOCK_SKEW_SECS) < nb {
            return Err("WS-Federation Assertion not yet valid");
        }
    }
    if let Some(noa_raw) = cond.attribute("NotOnOrAfter") {
        let noa = OffsetDateTime::parse(noa_raw.trim(), &Rfc3339)
            .map_err(|_| "invalid Conditions NotOnOrAfter")?;
        if now - time::Duration::seconds(WSFED_CLOCK_SKEW_SECS) >= noa {
            return Err("WS-Federation Assertion expired");
        }
    }
    let restriction_tag = if is_saml1 {
        "AudienceRestrictionCondition"
    } else {
        "AudienceRestriction"
    };
    let ar = direct_child_ns(cond, assertion_ns, restriction_tag)
        .ok_or("WS-Federation Conditions missing AudienceRestriction")?;
    let aud_ok = ar
        .children()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "Audience"
                && n.tag_name().namespace() == Some(assertion_ns)
        })
        .filter_map(|n| n.text())
        .any(|t| t.trim() == expected_realm);
    if !aud_ok {
        return Err("WS-Federation Audience / realm mismatch");
    }

    if !state.record_saml_assertion_id(&format!("wsfed:{assertion_id}"), Duration::from_secs(600)) {
        return Err("replayed WS-Federation Assertion rejected");
    }

    let (name_id, attributes) = if is_saml1 {
        extract_saml1_attributes(assertion)
    } else {
        extract_saml_attributes_from_xml(xml)
    };
    Ok(VerifiedWsFedToken {
        assertion_id,
        name_id,
        attributes,
    })
}

/// Processes a WS-Federation `POST /auth/sso/{idp_id}/callback` (`wa=wsignin1.0`, `wresult`, `wctx`).
pub(crate) async fn handle_wsfed_callback(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: &dyn Pool,
    idp_id: Id,
    req_headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Response {
    let loaded = match load_wsfed_idp(pool, auth.tenant_id(), idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(
            StatusCode::FORBIDDEN,
            "upstream WS-Federation IdP is disabled",
        );
    }
    if let Some(wa) = params.get("wa").map(|s| s.trim())
        && !wa.is_empty()
        && wa != "wsignin1.0"
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "unsupported WS-Federation wa action",
        );
    }
    let Some(wresult) = params.get("wresult").filter(|s| !s.trim().is_empty()) else {
        return fail(StatusCode::BAD_REQUEST, "missing wresult parameter");
    };
    let wreply = wsfed_callback_url(state, idp_id);
    let expected_realm = if loaded.cfg.realm.trim().is_empty() {
        wreply
    } else {
        loaded.cfg.realm.trim().to_owned()
    };
    let wctx = params.get("wctx").map(String::as_str);

    let verified = match verify_and_extract_wsfed_token(
        state,
        auth.tenant_id(),
        idp_id,
        &loaded.cfg,
        &loaded.idp_cert_pem,
        &expected_realm,
        wresult,
        wctx,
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
            "WS-Federation assertion missing required email or external_id mapping",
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
    resp
}
