//! Federated JWT Identity Provider (`protocol = "jwt"`) supporting asymmetric
//! (`RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`) via pinned X.509 certificates or
//! SSRF-guarded remote `jwks_uri`, and opt-in `HS256/384/512` via encrypted shared secret, with
//! strict algorithm-confusion and `jti` replay defenses.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use ring::hmac;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, UnparsedPublicKey, VerificationAlgorithm,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use subtle::ConstantTimeEq as _;
use time::OffsetDateTime;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;
use zeroize::Zeroizing;

use crate::claim_mapping::{AttributeMapping, resolve_from_json_claims};
use crate::config::join_route_path;
use crate::ext_store::{fetch_one, id_param};
use crate::http_util::{extract_cookie, fail, ok_json, parse_json_body, resolve_headers_auth};
use crate::org::{decrypt_tenant_secret, format_sso_state_cookie, read_limited_json};
use crate::proxy::validate_outbound_url;
use crate::saml_x509::{ParsedX509Cert, X509PublicKey, parse_x509_pem_bundle};
use crate::state::{PendingSamlSpState, VaelspireState};

const DEFAULT_JWT_ALGS: &[&str] = &[
    "RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA",
];

fn default_token_param() -> String {
    "token".to_owned()
}

fn default_allowed_algs() -> Vec<String> {
    DEFAULT_JWT_ALGS.iter().map(|s| (*s).to_owned()).collect()
}

/// Configuration persisted in `vs_idp_federation.protocol_config_json` for `protocol = "jwt"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtIdpConfig {
    /// Optional external login page URL for browser redirects.
    #[serde(default)]
    pub login_url: String,
    /// Optional remote JWKS URL for dynamic asymmetric verification.
    #[serde(default)]
    pub jwks_uri: String,
    /// Expected `aud` claim value (defaults to `client_id` or Vaelspire `issuer_url`).
    #[serde(default)]
    pub audience: String,
    /// Form/query parameter carrying the JWT during browser callback (defaults to `"token"`).
    #[serde(default = "default_token_param")]
    pub token_param: String,
    /// Explicitly allowlisted JWT `alg` values (`"none"` is always rejected).
    #[serde(default = "default_allowed_algs")]
    pub allowed_algs: Vec<String>,
    /// Require every inbound token to carry a unique `jti` for replay prevention.
    #[serde(default)]
    pub require_jti: bool,
}

impl Default for JwtIdpConfig {
    fn default() -> Self {
        Self {
            login_url: String::new(),
            jwks_uri: String::new(),
            audience: String::new(),
            token_param: default_token_param(),
            allowed_algs: default_allowed_algs(),
            require_jti: false,
        }
    }
}

/// Validates and normalizes [`JwtIdpConfig`].
///
/// # Errors
/// Returns an error string if `allowed_algs` contains `"none"` or unsupported algorithms, or if URLs are invalid.
pub async fn validate_jwt_idp_config(
    raw: &JwtIdpConfig,
    state_cfg: &crate::config::VaelspireBootstrapConfig,
    idp_cert_pem: &str,
) -> Result<JwtIdpConfig, String> {
    let mut cfg = raw.clone();
    cfg.login_url = raw.login_url.trim().to_owned();
    cfg.jwks_uri = raw.jwks_uri.trim().to_owned();
    cfg.audience = raw.audience.trim().to_owned();
    cfg.token_param = raw.token_param.trim().to_owned();
    if cfg.token_param.is_empty() {
        cfg.token_param = default_token_param();
    }
    if cfg.allowed_algs.is_empty() {
        cfg.allowed_algs = default_allowed_algs();
    }
    for alg in &cfg.allowed_algs {
        if alg.eq_ignore_ascii_case("none") {
            return Err("JWT alg 'none' cannot be allowlisted".to_owned());
        }
        if !matches!(
            alg.as_str(),
            "RS256"
                | "RS384"
                | "RS512"
                | "PS256"
                | "PS384"
                | "PS512"
                | "ES256"
                | "ES384"
                | "EdDSA"
                | "HS256"
                | "HS384"
                | "HS512"
        ) {
            return Err(format!("unsupported JWT algorithm in allowed_algs: {alg}"));
        }
    }
    for (label, url) in [("login_url", &cfg.login_url), ("jwks_uri", &cfg.jwks_uri)] {
        if !url.is_empty() {
            if !state_cfg.allow_insecure_upstream && !url.starts_with("https://") {
                return Err(format!("JWT {label} must use https://"));
            }
            validate_outbound_url(url, state_cfg, state_cfg.allow_insecure_upstream)
                .await
                .map_err(|e| format!("invalid JWT {label}: {e}"))?;
        }
    }
    if !idp_cert_pem.trim().is_empty() {
        parse_x509_pem_bundle(idp_cert_pem)?;
    }
    Ok(cfg)
}

struct LoadedJwtIdp {
    issuer_url: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    idp_cert_pem: String,
    jit_enabled: bool,
    default_role: String,
    enabled: bool,
    cfg: JwtIdpConfig,
    mapping: AttributeMapping,
}

async fn load_jwt_idp(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
) -> Result<LoadedJwtIdp, Response> {
    let (Ok(tid), Ok(ip)) = (id_param(tenant_id), id_param(idp_id)) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT i.protocol, i.issuer_url, i.client_id, i.client_secret, i.jit_provisioning, i.default_role, i.enabled, \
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
    if row.read::<String>("protocol").unwrap_or_default() != "jwt" {
        return Err(fail(
            StatusCode::BAD_REQUEST,
            "requested IdP is not configured for Federated JWT",
        ));
    }
    let enc_secret = row.read::<String>("client_secret").unwrap_or_default();
    let client_secret = Zeroizing::new(
        decrypt_tenant_secret(&state.config.digest_key, &enc_secret).unwrap_or_default(),
    );
    let cfg: JwtIdpConfig = row
        .read::<String>("protocol_config_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mapping = row
        .read::<String>("attribute_mapping_json")
        .ok()
        .filter(|s| !s.trim().is_empty() && s.trim() != "{}")
        .and_then(|s| serde_json::from_str::<AttributeMapping>(&s).ok())
        .unwrap_or_else(|| AttributeMapping::for_protocol("jwt"))
        .fill_empty_with_protocol("jwt");

    Ok(LoadedJwtIdp {
        issuer_url: row.read::<String>("issuer_url").unwrap_or_default(),
        client_id: row.read::<String>("client_id").unwrap_or_default(),
        client_secret,
        idp_cert_pem: row.read::<String>("idp_cert_pem").unwrap_or_default(),
        jit_enabled: row.read::<i64>("jit_provisioning").unwrap_or(1) != 0,
        default_role: row
            .read::<String>("default_role")
            .unwrap_or_else(|_| "member".into()),
        enabled: row.read::<i64>("enabled").unwrap_or(0) != 0,
        cfg,
        mapping,
    })
}

fn verify_x509_jws_sig(alg: &str, cert: &ParsedX509Cert, signing_input: &[u8], sig: &[u8]) -> bool {
    let pair: Option<(&'static dyn VerificationAlgorithm, &[u8])> = match (alg, &cert.public_key) {
        ("RS256", X509PublicKey::RsaPkcs1(pk)) => {
            Some((&RSA_PKCS1_2048_8192_SHA256, pk.as_slice()))
        }
        ("RS384", X509PublicKey::RsaPkcs1(pk)) => {
            Some((&RSA_PKCS1_2048_8192_SHA384, pk.as_slice()))
        }
        ("RS512", X509PublicKey::RsaPkcs1(pk)) => {
            Some((&RSA_PKCS1_2048_8192_SHA512, pk.as_slice()))
        }
        ("PS256", X509PublicKey::RsaPkcs1(pk)) => Some((&RSA_PSS_2048_8192_SHA256, pk.as_slice())),
        ("PS384", X509PublicKey::RsaPkcs1(pk)) => Some((&RSA_PSS_2048_8192_SHA384, pk.as_slice())),
        ("PS512", X509PublicKey::RsaPkcs1(pk)) => Some((&RSA_PSS_2048_8192_SHA512, pk.as_slice())),
        ("ES256", X509PublicKey::EcdsaP256(pk)) => Some((&ECDSA_P256_SHA256_FIXED, pk.as_slice())),
        ("ES384", X509PublicKey::EcdsaP384(pk)) => Some((&ECDSA_P384_SHA384_FIXED, pk.as_slice())),
        ("EdDSA", X509PublicKey::Ed25519(pk)) => Some((&ED25519, pk.as_slice())),
        _ => None,
    };
    pair.is_some_and(|(va, pk)| {
        UnparsedPublicKey::new(va, pk)
            .verify(signing_input, sig)
            .is_ok()
    })
}

fn verify_hmac_jws_sig(alg: &str, secret: &[u8], signing_input: &[u8], sig: &[u8]) -> bool {
    if secret.is_empty() {
        return false;
    }
    let algo = match alg {
        "HS256" => hmac::HMAC_SHA256,
        "HS384" => hmac::HMAC_SHA384,
        "HS512" => hmac::HMAC_SHA512,
        _ => return false,
    };
    let key = hmac::Key::new(algo, secret);
    hmac::verify(&key, signing_input, sig).is_ok()
}

#[allow(clippy::too_many_lines)]
async fn verify_federated_jwt(
    state: &VaelspireState,
    idp_id: Id,
    loaded: &LoadedJwtIdp,
    raw_jwt: &str,
) -> Result<Value, Response> {
    let mut parts = raw_jwt.trim().split('.');
    let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(fail(StatusCode::UNAUTHORIZED, "malformed JWT token"));
    };
    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(h_b64.as_bytes())
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid JWT header encoding"))?;
    let pay_bytes = URL_SAFE_NO_PAD
        .decode(p_b64.as_bytes())
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid JWT payload encoding"))?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64.as_bytes())
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid JWT signature encoding"))?;

    let hdr: Value = serde_json::from_slice(&hdr_bytes)
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid JWT header JSON"))?;
    let payload: Value = serde_json::from_slice(&pay_bytes)
        .map_err(|_| fail(StatusCode::UNAUTHORIZED, "invalid JWT payload JSON"))?;

    let alg = hdr["alg"].as_str().unwrap_or("");
    let kid = hdr["kid"].as_str();
    if alg.is_empty()
        || alg.eq_ignore_ascii_case("none")
        || !loaded.cfg.allowed_algs.iter().any(|a| a == alg)
    {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "JWT signing algorithm rejected or not allowlisted",
        ));
    }

    let signing_input = format!("{h_b64}.{p_b64}");

    // Strict algorithm isolation: HMAC secrets NEVER verify asymmetric algs, and X.509/JWKS NEVER verify HMAC!
    let sig_valid = if matches!(alg, "HS256" | "HS384" | "HS512") {
        verify_hmac_jws_sig(
            alg,
            loaded.client_secret.as_bytes(),
            signing_input.as_bytes(),
            &sig_bytes,
        )
    } else {
        let mut ok = false;
        if !loaded.idp_cert_pem.trim().is_empty()
            && let Ok(certs) = parse_x509_pem_bundle(&loaded.idp_cert_pem)
        {
            let now = OffsetDateTime::now_utc();
            ok = certs
                .iter()
                .filter(|c| c.is_currently_valid(now))
                .any(|c| verify_x509_jws_sig(alg, c, signing_input.as_bytes(), &sig_bytes));
        }
        if !ok && !loaded.cfg.jwks_uri.trim().is_empty() {
            let jwks_uri = loaded.cfg.jwks_uri.trim();
            if validate_outbound_url(
                jwks_uri,
                &state.config,
                state.config.allow_insecure_upstream,
            )
            .await
            .is_err()
            {
                return Err(fail(StatusCode::BAD_GATEWAY, "unsafe JWT jwks_uri"));
            }
            let req = state
                .http_client
                .inner()
                .get(jwks_uri)
                .build()
                .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid jwks_uri"))?;
            let resp = state
                .http_client
                .send(req)
                .await
                .map_err(|_| fail(StatusCode::BAD_GATEWAY, "failed to fetch JWT JWKS"))?;
            if !resp.status().is_success() {
                return Err(fail(StatusCode::BAD_GATEWAY, "JWT JWKS endpoint error"));
            }
            let jwks = read_limited_json(resp)
                .await
                .map_err(|_| fail(StatusCode::BAD_GATEWAY, "invalid JWT JWKS JSON"))?;
            let keys = jwks["keys"]
                .as_array()
                .ok_or_else(|| fail(StatusCode::BAD_GATEWAY, "JWT JWKS missing keys"))?;
            ok = keys.iter().any(|jwk| {
                kid.is_none_or(|rk| jwk["kid"].as_str() == Some(rk))
                    && jwk["use"].as_str().is_none_or(|u| u == "sig")
                    && crate::agent_oauth::verify_jwk_raw_signature(
                        alg,
                        jwk,
                        signing_input.as_bytes(),
                        &sig_bytes,
                    )
                    .is_ok()
            });
        }
        ok
    };

    if !sig_valid {
        return Err(fail(
            StatusCode::UNAUTHORIZED,
            "JWT signature verification failed",
        ));
    }

    if !loaded.issuer_url.trim().is_empty() {
        let iss = payload["iss"]
            .as_str()
            .map_or("", |s| s.trim().trim_end_matches('/'));
        if iss != loaded.issuer_url.trim().trim_end_matches('/') {
            return Err(fail(StatusCode::UNAUTHORIZED, "JWT issuer mismatch"));
        }
    }

    let expected_aud = if !loaded.cfg.audience.trim().is_empty() {
        loaded.cfg.audience.trim()
    } else if !loaded.client_id.trim().is_empty() {
        loaded.client_id.trim()
    } else {
        state.config.issuer_url.trim()
    };
    let aud_ok = match &payload["aud"] {
        Value::String(s) => s == expected_aud,
        Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(expected_aud)),
        _ => false,
    };
    if !aud_ok {
        return Err(fail(StatusCode::UNAUTHORIZED, "JWT audience mismatch"));
    }

    let now_unix = Timestamp::now_utc().unix_timestamp();
    let Some(exp) = payload["exp"].as_i64() else {
        return Err(fail(StatusCode::UNAUTHORIZED, "JWT missing exp claim"));
    };
    if exp.saturating_add(30) <= now_unix {
        return Err(fail(StatusCode::UNAUTHORIZED, "JWT expired"));
    }
    if let Some(nbf) = payload["nbf"].as_i64()
        && nbf.saturating_sub(60) > now_unix
    {
        return Err(fail(StatusCode::UNAUTHORIZED, "JWT not yet valid"));
    }

    let jti_opt = payload["jti"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if loaded.cfg.require_jti && jti_opt.is_none() {
        return Err(fail(StatusCode::UNAUTHORIZED, "JWT missing required jti"));
    }
    if let Some(jti) = jti_opt
        && !state.record_saml_assertion_id(&format!("jwt:{idp_id}:{jti}"), Duration::from_secs(600))
    {
        return Err(fail(StatusCode::UNAUTHORIZED, "replayed JWT jti rejected"));
    }

    Ok(payload)
}

fn jwt_callback_url(state: &VaelspireState, idp_id: Id) -> String {
    let rel = join_route_path(
        &state.config.routes.api_prefix,
        &format!("/auth/sso/{idp_id}/callback"),
    );
    format!("{}{rel}", state.config.issuer_url.trim_end_matches('/'))
}

/// Initiates browser redirect to a configured Federated JWT `IdP` login page.
pub(crate) async fn start_jwt_sso(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
    req_headers: &HeaderMap,
) -> Response {
    let loaded = match load_jwt_idp(state, pool, tenant_id, idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(StatusCode::FORBIDDEN, "upstream JWT IdP is disabled");
    }
    let login_url = loaded.cfg.login_url.trim().to_owned();
    if login_url.is_empty() {
        return fail(
            StatusCode::BAD_REQUEST,
            "JWT IdP has no login_url; POST token directly to /auth/sso/{id}/jwt",
        );
    }
    if !state.config.allow_insecure_upstream && !login_url.starts_with("https://") {
        return fail(StatusCode::BAD_GATEWAY, "JWT login_url must use https://");
    }
    if let Err(msg) = validate_outbound_url(
        &login_url,
        &state.config,
        state.config.allow_insecure_upstream,
    )
    .await
    {
        return fail(StatusCode::BAD_GATEWAY, msg);
    }

    let mut state_raw = [0_u8; 24];
    if getrandom::fill(&mut state_raw).is_err() {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    }
    let sso_state = URL_SAFE_NO_PAD.encode(state_raw);
    let callback_url = jwt_callback_url(state, idp_id);

    let now_inst = Instant::now();
    state.insert_saml_sp_pending(
        sso_state.clone(),
        PendingSamlSpState {
            tenant_id,
            idp_id,
            relay_state: sso_state.clone(),
            entity_id: loaded.issuer_url,
            acs_url: callback_url.clone(),
            created_at: now_inst,
            expires_at: now_inst + Duration::from_secs(600),
        },
    );

    let Ok(mut url) = url::Url::parse(&login_url) else {
        return fail(StatusCode::BAD_GATEWAY, "invalid JWT login_url");
    };
    url.query_pairs_mut()
        .append_pair("redirect_uri", &callback_url)
        .append_pair("state", &sso_state);

    let cookie = format_sso_state_cookie(&sso_state, state.config.cookie_secure, 600);
    let wants_json = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));
    let mut resp = if wants_json {
        ok_json(json!({
            "protocol": "jwt",
            "authorization_url": url.as_str(),
            "state": sso_state,
            "redirect_uri": callback_url,
        }))
    } else {
        match HeaderValue::from_str(url.as_str()) {
            Ok(loc) => {
                Response::from_http((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response())
            }
            Err(_) => return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect URL"),
        }
    };
    if let Ok(hv) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

/// Processes a Federated JWT callback at `/auth/sso/{idp_id}/callback` (`GET` or `POST`).
pub(crate) async fn handle_jwt_callback(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: &dyn Pool,
    idp_id: Id,
    req_headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Response {
    let loaded = match load_jwt_idp(state, pool, auth.tenant_id(), idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(StatusCode::FORBIDDEN, "upstream JWT IdP is disabled");
    }
    let Some(state_val) = params
        .get("state")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return fail(StatusCode::BAD_REQUEST, "missing state parameter");
    };
    let Some(cookie_state) = extract_cookie(req_headers, "vs_sso_state") else {
        return fail(StatusCode::UNAUTHORIZED, "missing SSO state cookie");
    };
    if !bool::from(cookie_state.as_bytes().ct_eq(state_val.as_bytes())) {
        return fail(StatusCode::UNAUTHORIZED, "SSO state cookie mismatch");
    }
    if state
        .take_saml_sp_pending(state_val, auth.tenant_id(), idp_id)
        .is_none()
    {
        return fail(StatusCode::BAD_REQUEST, "invalid or expired JWT SSO state");
    }

    let token_key = if loaded.cfg.token_param.trim().is_empty() {
        "token"
    } else {
        loaded.cfg.token_param.trim()
    };
    let Some(raw_jwt) = params
        .get(token_key)
        .or_else(|| params.get("id_token"))
        .or_else(|| params.get("jwt"))
        .filter(|s| !s.trim().is_empty())
    else {
        return fail(StatusCode::BAD_REQUEST, "missing JWT token in callback");
    };

    let payload = match verify_federated_jwt(state, idp_id, &loaded, raw_jwt).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let identity = resolve_from_json_claims(&loaded.mapping, &payload, None);
    if !identity.email_verified {
        return fail(
            StatusCode::FORBIDDEN,
            "upstream identity email is not verified",
        );
    }
    if identity.email.is_none() || identity.external_id.is_none() {
        return fail(
            StatusCode::BAD_GATEWAY,
            "JWT payload missing required email or subject claim",
        );
    }

    crate::org::complete_sso_login(
        state,
        auth,
        pool,
        idp_id,
        loaded.jit_enabled,
        &loaded.default_role,
        &loaded.mapping,
        &identity,
    )
    .await
}

#[derive(Deserialize)]
struct JwtDirectLoginBody {
    token: String,
}

/// `POST /auth/sso/{idp_id}/jwt`: Verifies a signed external JWT token directly and issues a Vaelspire session.
pub async fn jwt_direct_login(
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
    let body: JwtDirectLoginBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let loaded = match load_jwt_idp(&state, &*pool, resolved_auth.tenant_id(), idp_id).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if !loaded.enabled {
        return fail(StatusCode::FORBIDDEN, "upstream JWT IdP is disabled");
    }

    let payload = match verify_federated_jwt(&state, idp_id, &loaded, &body.token).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let identity = resolve_from_json_claims(&loaded.mapping, &payload, None);
    if !identity.email_verified {
        return fail(
            StatusCode::FORBIDDEN,
            "upstream identity email is not verified",
        );
    }
    if identity.email.is_none() || identity.external_id.is_none() {
        return fail(
            StatusCode::BAD_GATEWAY,
            "JWT payload missing required email or subject claim",
        );
    }

    crate::org::complete_sso_login(
        &state,
        &resolved_auth,
        &*pool,
        idp_id,
        loaded.jit_enabled,
        &loaded.default_role,
        &loaded.mapping,
        &identity,
    )
    .await
}
