//! Pure OAuth 2.0 upstream identity providers (`oauth2`, `github`, `x`) with SSRF protection,
//! PKCE (`S256`), dual JSON / form-urlencoded token parsing, optional verified-email endpoint lookup
//! (such as GitHub `GET /user/emails`), and unified attribute/role mapping.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use futures_util::StreamExt as _;
use laravel::axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use laravel::axum::response::IntoResponse as _;
use laravel::http::Response;
use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use vaelx_auth_core::Id;
use vaelx_laravel_auth::VaelAuth;

use crate::claim_mapping::resolve_from_json_claims;
use crate::config::VaelspireBootstrapConfig;
use crate::ext_store::{fetch_one, id_param};
use crate::http_util::{fail, ok_json};
use crate::org::{
    complete_sso_login, format_sso_state_cookie, generate_sso_pkce, load_org_idp_credentials,
    read_limited_json, sso_callback_url, verify_sso_callback_params,
};
use crate::proxy::validate_outbound_url;
use crate::state::{PendingSsoState, VaelspireState};

const MAX_OAUTH2_TOKEN_BYTES: usize = 256 * 1024;
const OAUTH2_USER_AGENT: &str = "Vaelspire-OAuth2-Client/1.0";

/// Configuration for a pure OAuth 2.0 upstream provider (`oauth2`, `github`, `x`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuth2IdpConfig {
    /// Upstream OAuth 2.0 authorization URL.
    #[serde(default)]
    pub authorization_endpoint: String,
    /// Upstream OAuth 2.0 token exchange URL.
    #[serde(default)]
    pub token_endpoint: String,
    /// Upstream JSON profile / userinfo URL.
    #[serde(default)]
    pub userinfo_endpoint: String,
    /// Optional secondary verified-emails JSON array URL (e.g. GitHub `/user/emails`).
    #[serde(default)]
    pub emails_endpoint: Option<String>,
    /// Requested OAuth 2.0 scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Whether to attach PKCE (`S256`) parameters on authorization and token requests.
    #[serde(default = "default_true")]
    pub use_pkce: bool,
    /// Token client authentication method (`"client_secret_post"` or `"client_secret_basic"`).
    #[serde(default = "default_token_auth_method")]
    pub token_auth_method: String,
}

const fn default_true() -> bool {
    true
}

fn default_token_auth_method() -> String {
    "client_secret_post".to_owned()
}

impl Default for OAuth2IdpConfig {
    fn default() -> Self {
        Self::preset("oauth2")
    }
}

impl OAuth2IdpConfig {
    /// Returns protocol defaults for `"github"`, `"x"`, or generic `"oauth2"`.
    #[must_use]
    pub fn preset(protocol: &str) -> Self {
        match protocol.trim().to_ascii_lowercase().as_str() {
            "github" => Self {
                authorization_endpoint: "https://github.com/login/oauth/authorize".to_owned(),
                token_endpoint: "https://github.com/login/oauth/access_token".to_owned(),
                userinfo_endpoint: "https://api.github.com/user".to_owned(),
                emails_endpoint: Some("https://api.github.com/user/emails".to_owned()),
                scopes: vec!["read:user".to_owned(), "user:email".to_owned()],
                use_pkce: true,
                token_auth_method: "client_secret_post".to_owned(),
            },
            "x" => Self {
                authorization_endpoint: "https://x.com/i/oauth2/authorize".to_owned(),
                token_endpoint: "https://api.x.com/2/oauth2/token".to_owned(),
                userinfo_endpoint:
                    "https://api.x.com/2/users/me?user.fields=id,name,username,confirmed_email"
                        .to_owned(),
                emails_endpoint: None,
                scopes: vec!["users.read".to_owned(), "tweet.read".to_owned()],
                use_pkce: true,
                token_auth_method: "client_secret_basic".to_owned(),
            },
            _ => Self {
                authorization_endpoint: String::new(),
                token_endpoint: String::new(),
                userinfo_endpoint: String::new(),
                emails_endpoint: None,
                scopes: vec!["profile".to_owned(), "email".to_owned()],
                use_pkce: true,
                token_auth_method: "client_secret_post".to_owned(),
            },
        }
    }

    /// Merges explicit `raw` fields on top of protocol defaults without overwriting explicit settings.
    #[must_use]
    pub fn merged_with_preset(protocol: &str, raw: &Value) -> Self {
        let defaults = Self::preset(protocol);
        let obj = raw.as_object();
        let str_field = |key: &str, fallback: String| -> String {
            obj.and_then(|m| m.get(key))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or(fallback, ToOwned::to_owned)
        };
        let emails_endpoint = match obj.and_then(|m| m.get("emails_endpoint")) {
            Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let t = s.trim();
                (!t.is_empty()).then(|| t.to_owned())
            }
            _ => defaults.emails_endpoint,
        };
        let scopes = obj
            .and_then(|m| m.get("scopes"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .map(ToOwned::to_owned)
                    .collect::<Vec<_>>()
            })
            .filter(|v| !v.is_empty())
            .unwrap_or(defaults.scopes);
        let use_pkce = obj
            .and_then(|m| m.get("use_pkce"))
            .and_then(Value::as_bool)
            .unwrap_or(defaults.use_pkce);
        let token_auth_method =
            str_field("token_auth_method", defaults.token_auth_method).to_ascii_lowercase();

        Self {
            authorization_endpoint: str_field(
                "authorization_endpoint",
                defaults.authorization_endpoint,
            ),
            token_endpoint: str_field("token_endpoint", defaults.token_endpoint),
            userinfo_endpoint: str_field("userinfo_endpoint", defaults.userinfo_endpoint),
            emails_endpoint,
            scopes,
            use_pkce,
            token_auth_method,
        }
    }
}

/// Validates merged OAuth 2.0 endpoint URLs, SSRF boundaries, and token authentication mode.
///
/// # Errors
/// Returns a descriptive error message when required endpoints are missing, non-HTTPS, or disallowed.
pub(crate) async fn validate_oauth2_idp_config(
    protocol: &str,
    raw: &Value,
    state_cfg: &VaelspireBootstrapConfig,
) -> Result<OAuth2IdpConfig, String> {
    let mut cfg = OAuth2IdpConfig::merged_with_preset(protocol, raw);
    for (label, val) in [
        ("authorization_endpoint", &cfg.authorization_endpoint),
        ("token_endpoint", &cfg.token_endpoint),
        ("userinfo_endpoint", &cfg.userinfo_endpoint),
    ] {
        if val.trim().is_empty() {
            return Err(format!("OAuth 2.0 {label} cannot be empty"));
        }
        if !state_cfg.allow_insecure_upstream && !val.starts_with("https://") {
            return Err(format!("OAuth 2.0 {label} must use https://"));
        }
        validate_outbound_url(val, state_cfg, state_cfg.allow_insecure_upstream)
            .await
            .map_err(|e| format!("invalid OAuth 2.0 {label}: {e}"))?;
    }
    if let Some(ref em) = cfg.emails_endpoint {
        if !state_cfg.allow_insecure_upstream && !em.starts_with("https://") {
            return Err("OAuth 2.0 emails_endpoint must use https://".to_owned());
        }
        validate_outbound_url(em, state_cfg, state_cfg.allow_insecure_upstream)
            .await
            .map_err(|e| format!("invalid OAuth 2.0 emails_endpoint: {e}"))?;
    }
    if cfg.token_auth_method.trim().is_empty() {
        cfg.token_auth_method = default_token_auth_method();
    }
    if !matches!(
        cfg.token_auth_method.as_str(),
        "client_secret_post" | "client_secret_basic"
    ) {
        return Err(
            "token_auth_method must be 'client_secret_post' or 'client_secret_basic'".to_owned(),
        );
    }
    Ok(cfg)
}

async fn load_oauth2_idp_runtime(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
) -> Result<(String, String, String, OAuth2IdpConfig, bool), Response> {
    let (Ok(tid), Ok(ip)) = (id_param(tenant_id), id_param(idp_id)) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT i.protocol, i.client_id, i.enabled, \
                COALESCE(f.protocol_config_json, '') AS protocol_config_json \
         FROM vs_org_idp i \
         LEFT JOIN vs_idp_federation f ON f.idp_id = i.id AND f.tenant_id = i.tenant_id \
         WHERE i.tenant_id = ? AND i.id = ? LIMIT 1",
        &[tid, ip],
    )
    .await
    else {
        return Err(fail(StatusCode::NOT_FOUND, "IdP not found"));
    };
    let enabled = row.read::<i64>("enabled").unwrap_or(0) != 0;
    let protocol = row.read::<String>("protocol").unwrap_or_default();
    let client_id = row.read::<String>("client_id").unwrap_or_default();
    let raw_cfg: Value = row
        .read::<String>("protocol_config_json")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| json!({}));
    let cfg = validate_oauth2_idp_config(&protocol, &raw_cfg, &state.config)
        .await
        .map_err(|e| fail(StatusCode::BAD_GATEWAY, &e))?;
    Ok((protocol, client_id, raw_cfg.to_string(), cfg, enabled))
}

/// Starts an upstream pure OAuth 2.0 (`oauth2`, `github`, `x`) login redirect or JSON payload.
pub(crate) async fn start_oauth2_sso(
    state: &VaelspireState,
    pool: &dyn Pool,
    tenant_id: Id,
    idp_id: Id,
    req_headers: &HeaderMap,
) -> Response {
    let (protocol, client_id, _, cfg, enabled) =
        match load_oauth2_idp_runtime(state, pool, tenant_id, idp_id).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if !enabled {
        return fail(StatusCode::FORBIDDEN, "upstream IdP is disabled");
    }
    let Ok((sso_state, nonce, code_verifier, code_challenge)) = generate_sso_pkce() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "rng failure");
    };
    let redirect_uri = sso_callback_url(state, idp_id);
    let scope_str = cfg.scopes.join(" ");

    let Ok(mut auth_url) = url::Url::parse(&cfg.authorization_endpoint) else {
        return fail(
            StatusCode::BAD_GATEWAY,
            "invalid upstream OAuth 2.0 authorization_endpoint",
        );
    };
    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", &client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("state", &sso_state);
        if !scope_str.is_empty() {
            qp.append_pair("scope", &scope_str);
        }
        if cfg.use_pkce {
            qp.append_pair("code_challenge", &code_challenge)
                .append_pair("code_challenge_method", "S256");
        }
    }

    let now = Instant::now();
    state.insert_sso_pending(
        sso_state.clone(),
        PendingSsoState {
            tenant_id,
            idp_id,
            nonce,
            code_verifier: if cfg.use_pkce {
                code_verifier
            } else {
                String::new()
            },
            issuer_url: String::new(),
            token_endpoint: cfg.token_endpoint,
            userinfo_endpoint: cfg.userinfo_endpoint,
            jwks_uri: cfg.emails_endpoint,
            protocol: protocol.clone(),
            allowed_tenant_ids: Vec::new(),
            created_at: now,
            expires_at: now + Duration::from_secs(600),
        },
    );

    let sso_cookie = format_sso_state_cookie(&sso_state, state.config.cookie_secure, 600);
    let wants_json = req_headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("application/json"));

    let mut resp = if wants_json {
        ok_json(json!({
            "protocol": protocol,
            "authorization_url": auth_url.as_str(),
            "state": sso_state,
            "redirect_uri": redirect_uri,
        }))
    } else {
        let Ok(loc) = HeaderValue::from_str(auth_url.as_str()) else {
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid redirect URL");
        };
        Response::from_http((StatusCode::FOUND, [(header::LOCATION, loc)]).into_response())
    };
    if let Ok(hv) = HeaderValue::from_str(&sso_cookie) {
        resp.headers_mut().append(header::SET_COOKIE, hv);
    }
    resp
}

async fn read_bounded_bytes(resp: reqwest::Response) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length()
        && u64::try_from(MAX_OAUTH2_TOKEN_BYTES).is_ok_and(|max| len > max)
    {
        return Err("upstream response exceeded 256 KiB limit".to_owned());
    }
    let mut stream = resp.bytes_stream();
    let mut buf = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| "upstream stream read failed".to_owned())?;
        if buf.len().saturating_add(chunk.len()) > MAX_OAUTH2_TOKEN_BYTES {
            return Err("upstream response exceeded 256 KiB limit".to_owned());
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn extract_access_token(body: &[u8]) -> Option<String> {
    if let Ok(val) = serde_json::from_slice::<Value>(body)
        && let Some(tok) = val.get("access_token").and_then(Value::as_str)
        && !tok.trim().is_empty()
    {
        return Some(tok.trim().to_owned());
    }
    for (k, v) in url::form_urlencoded::parse(body) {
        if k == "access_token" && !v.trim().is_empty() {
            return Some(v.trim().to_owned());
        }
    }
    None
}

async fn fetch_verified_github_style_email(
    state: &VaelspireState,
    emails_url: &str,
    access_token: &str,
) -> Option<String> {
    validate_outbound_url(
        emails_url,
        &state.config,
        state.config.allow_insecure_upstream,
    )
    .await
    .ok()?;
    let req = state
        .http_client
        .inner()
        .get(emails_url)
        .bearer_auth(access_token)
        .header(header::ACCEPT, "application/json")
        .header(header::USER_AGENT, OAUTH2_USER_AGENT)
        .build()
        .ok()?;
    let resp = state.http_client.send(req).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val = read_limited_json(resp).await.ok()?;
    let arr = val.as_array()?;
    let primary_verified = arr.iter().find_map(|item| {
        let verified = item.get("verified").and_then(Value::as_bool) == Some(true);
        let primary = item.get("primary").and_then(Value::as_bool) == Some(true);
        let email = item
            .get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        (verified && primary).then(|| email.to_ascii_lowercase())
    });
    if primary_verified.is_some() {
        return primary_verified;
    }
    arr.iter().find_map(|item| {
        let verified = item.get("verified").and_then(Value::as_bool) == Some(true);
        let email = item
            .get("email")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        verified.then(|| email.to_ascii_lowercase())
    })
}

async fn exchange_oauth2_code(
    state: &VaelspireState,
    pending: &PendingSsoState,
    cfg: &OAuth2IdpConfig,
    idp_id: Id,
    code: String,
    client_id: &str,
    client_secret: &str,
) -> Result<String, Response> {
    if let Err(msg) = validate_outbound_url(
        &pending.token_endpoint,
        &state.config,
        state.config.allow_insecure_upstream,
    )
    .await
    {
        return Err(fail(StatusCode::BAD_GATEWAY, msg));
    }

    let redirect_uri = sso_callback_url(state, idp_id);
    let mut form_params = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("code", code),
        ("redirect_uri", redirect_uri),
    ];
    if !pending.code_verifier.is_empty() {
        form_params.push(("code_verifier", pending.code_verifier.clone()));
    }
    let use_basic = cfg.token_auth_method == "client_secret_basic";
    if !use_basic {
        form_params.push(("client_id", client_id.to_owned()));
        if !client_secret.is_empty() {
            form_params.push(("client_secret", client_secret.to_owned()));
        }
    }

    let mut token_builder = state
        .http_client
        .inner()
        .post(&pending.token_endpoint)
        .header(header::ACCEPT, "application/json")
        .header(header::USER_AGENT, OAUTH2_USER_AGENT);
    if use_basic {
        token_builder = token_builder.basic_auth(client_id, Some(client_secret));
    }
    let Ok(token_req) = token_builder.form(&form_params).build() else {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "invalid OAuth 2.0 token request",
        ));
    };
    let Ok(token_resp) = state.http_client.send(token_req).await else {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "OAuth 2.0 token exchange failed",
        ));
    };
    if !token_resp.status().is_success() {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "upstream token endpoint returned error",
        ));
    }
    let Ok(token_bytes) = read_bounded_bytes(token_resp).await else {
        return Err(fail(
            StatusCode::BAD_GATEWAY,
            "failed reading OAuth 2.0 token response",
        ));
    };
    extract_access_token(&token_bytes).ok_or_else(|| {
        fail(
            StatusCode::BAD_GATEWAY,
            "upstream token response missing access_token",
        )
    })
}

/// Handles upstream pure OAuth 2.0 callbacks (`oauth2`, `github`, `x`) at `/auth/sso/{idp_id}/callback`.
pub(crate) async fn handle_oauth2_callback(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: &dyn Pool,
    idp_id: Id,
    req_headers: &HeaderMap,
    params: &BTreeMap<String, String>,
) -> Response {
    let (code, pending) =
        match verify_sso_callback_params(state, auth.tenant_id(), idp_id, req_headers, params) {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let (_, _, _, cfg, enabled) =
        match load_oauth2_idp_runtime(state, pool, auth.tenant_id(), idp_id).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if !enabled {
        return fail(StatusCode::FORBIDDEN, "upstream IdP is disabled");
    }
    let (client_id, client_secret, jit_enabled, default_role, mapping) =
        match load_org_idp_credentials(pool, auth.tenant_id(), idp_id, &state.config.digest_key)
            .await
        {
            Ok(v) => v,
            Err(resp) => return resp,
        };

    let access_token = match exchange_oauth2_code(
        state,
        &pending,
        &cfg,
        idp_id,
        code,
        &client_id,
        &client_secret,
    )
    .await
    {
        Ok(tok) => tok,
        Err(resp) => return resp,
    };

    if let Err(msg) = validate_outbound_url(
        &pending.userinfo_endpoint,
        &state.config,
        state.config.allow_insecure_upstream,
    )
    .await
    {
        return fail(StatusCode::BAD_GATEWAY, msg);
    }
    let Ok(ui_req) = state
        .http_client
        .inner()
        .get(&pending.userinfo_endpoint)
        .bearer_auth(&access_token)
        .header(header::ACCEPT, "application/json")
        .header(header::USER_AGENT, OAUTH2_USER_AGENT)
        .build()
    else {
        return fail(
            StatusCode::BAD_GATEWAY,
            "invalid OAuth 2.0 userinfo request",
        );
    };
    let Ok(ui_resp) = state.http_client.send(ui_req).await else {
        return fail(StatusCode::BAD_GATEWAY, "upstream userinfo request failed");
    };
    if !ui_resp.status().is_success() {
        return fail(
            StatusCode::BAD_GATEWAY,
            "upstream userinfo endpoint returned error",
        );
    }
    let Ok(mut claims) = read_limited_json(ui_resp).await else {
        return fail(StatusCode::BAD_GATEWAY, "invalid upstream userinfo JSON");
    };

    let mut identity = resolve_from_json_claims(&mapping, &claims, None);
    if (identity.email.is_none() || !identity.email_verified)
        && let Some(emails_url) = pending.jwks_uri.as_deref()
        && let Some(verified_email) =
            fetch_verified_github_style_email(state, emails_url, &access_token).await
    {
        if let Some(obj) = claims.as_object_mut() {
            obj.insert("email".to_owned(), json!(verified_email));
            obj.insert("email_verified".to_owned(), json!(true));
        }
        identity = resolve_from_json_claims(&mapping, &claims, None);
    }

    if !identity.email_verified {
        return fail(
            StatusCode::FORBIDDEN,
            "upstream identity email is not verified",
        );
    }

    complete_sso_login(
        state,
        auth,
        pool,
        idp_id,
        jit_enabled,
        &default_role,
        &mapping,
        &identity,
    )
    .await
}
