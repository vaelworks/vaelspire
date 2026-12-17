//! Per-tenant Universal Login branding & sign-in method customization.

use std::collections::{BTreeMap, HashMap};

use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::Pool;
use serde::{Deserialize, Serialize};
use serde_json::json;
use time::format_description::well_known::Rfc3339;
use url::Url;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_laravel_auth::VaelAuth;
use vaelx_laravel_dbapi::DbapiManager;

use crate::config::join_route_path;
use crate::ext_store::{
    decode_id_cell, exec, exec_upsert, fetch_all, fetch_one, id_param, text_param,
};
use crate::http_util::{
    fail, no_content, ok_json, parse_json_body, query_params, require_admin, resolve_headers_auth,
};
use crate::state::VaelspireState;

const fn default_true() -> bool {
    true
}

/// Toggle & ordering settings for login page authentication methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginMethodsConfig {
    /// Show the email + password sign-in form.
    #[serde(default = "default_true")]
    pub show_password: bool,
    /// Show the Passkey (WebAuthn) button when server passkeys are enabled.
    #[serde(default = "default_true")]
    pub show_passkey: bool,
    /// Show the account creation link on the Universal Login page.
    #[serde(default = "default_true")]
    pub show_register: bool,
    /// Preferred ordering of upstream SSO provider IDs.
    #[serde(default)]
    pub provider_order: Vec<String>,
}

impl Default for LoginMethodsConfig {
    fn default() -> Self {
        Self {
            show_password: true,
            show_passkey: true,
            show_register: true,
            provider_order: Vec::new(),
        }
    }
}

/// Sanitized per-tenant Universal Login visual & UX customization record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgBranding {
    /// Custom brand display name (empty falls back to `"Vaelspire"`).
    pub brand_name: String,
    /// Short subtitle shown under the sign-in heading.
    pub tagline: String,
    /// Safe HTTPS or root-relative image URL for custom logo.
    pub logo_url: String,
    /// Safe HTTPS or root-relative image URL for custom favicon.
    pub favicon_url: String,
    /// Page canvas hex color override (`#rrggbb` or empty).
    pub background_color: String,
    /// Login card surface hex color override (`#rrggbb` or empty).
    pub surface_color: String,
    /// Accent / focus hex color override (`#rrggbb` or empty).
    pub accent_color: String,
    /// Primary submit button hex color override (`#rrggbb` or empty).
    pub button_color: String,
    /// Primary submit button label hex color override (`#rrggbb` or empty).
    pub button_text_color: String,
    /// Primary body text hex color override (`#rrggbb` or empty).
    pub text_color: String,
    /// Card presentation style (`"centered"`, `"split"`, or `"minimal"`).
    pub layout: String,
    /// Optional informational banner shown above the login form.
    pub welcome_banner: String,
    /// Optional custom footer note.
    pub footer_text: String,
    /// Optional privacy policy link URL.
    pub privacy_url: String,
    /// Optional terms of service link URL.
    pub terms_url: String,
    /// Optional help / support link URL.
    pub support_url: String,
    /// Sanitized CSS custom properties (`--vs-*` keys only).
    pub custom_css_vars: BTreeMap<String, String>,
    /// Sign-in method visibility & SSO button ordering toggles.
    pub login_methods: LoginMethodsConfig,
    /// Whether this tenant has saved a customized branding record.
    pub customized: bool,
    /// RFC 3339 timestamp of the last save, if customized.
    pub updated_at: Option<String>,
}

impl Default for OrgBranding {
    fn default() -> Self {
        Self {
            brand_name: String::new(),
            tagline: String::new(),
            logo_url: String::new(),
            favicon_url: String::new(),
            background_color: String::new(),
            surface_color: String::new(),
            accent_color: String::new(),
            button_color: String::new(),
            button_text_color: String::new(),
            text_color: String::new(),
            layout: "centered".to_owned(),
            welcome_banner: String::new(),
            footer_text: String::new(),
            privacy_url: String::new(),
            terms_url: String::new(),
            support_url: String::new(),
            custom_css_vars: BTreeMap::new(),
            login_methods: LoginMethodsConfig::default(),
            customized: false,
            updated_at: None,
        }
    }
}

/// Public summary of an enabled SSO provider shown on the Universal Login page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicLoginProvider {
    /// Identity provider `UUIDv7` identifier.
    pub id: String,
    /// Display label.
    pub name: String,
    /// Protocol identifier (e.g. `"oidc"`, `"saml"`).
    pub protocol: String,
    /// Server-relative start URL (`/auth/sso/{id}/start`).
    pub start_url: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UpdateBrandingRequest {
    brand_name: String,
    tagline: String,
    logo_url: String,
    favicon_url: String,
    background_color: String,
    surface_color: String,
    accent_color: String,
    button_color: String,
    button_text_color: String,
    text_color: String,
    layout: String,
    welcome_banner: String,
    footer_text: String,
    privacy_url: String,
    terms_url: String,
    support_url: String,
    custom_css_vars: BTreeMap<String, String>,
    login_methods: LoginMethodsConfig,
}

fn validate_clean_text(field: &str, raw: &str, max_len: usize) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.len() > max_len {
        return Err(format!("{field} must be at most {max_len} bytes"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{field} contains disallowed control characters"));
    }
    Ok(trimmed.to_owned())
}

fn validate_safe_url(field: &str, raw: &str) -> Result<String, String> {
    let trimmed = validate_clean_text(field, raw, 512)?;
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
    {
        return Err(format!("{field} uses a forbidden URL scheme"));
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") {
            return Err(format!("{field} must not use protocol-relative URLs"));
        }
        return Ok(trimmed);
    }
    let parsed = Url::parse(&trimmed).map_err(|_| format!("{field} must be a valid URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{field} must not embed URL credentials"));
    }
    match parsed.scheme() {
        "https" => Ok(trimmed),
        "http" => {
            let is_local = matches!(
                parsed.host_str(),
                Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
            );
            if is_local {
                Ok(trimmed)
            } else {
                Err(format!(
                    "{field} must use https:// (http:// is allowed only for localhost)"
                ))
            }
        }
        _ => Err(format!(
            "{field} must be an https:// URL or root-relative path"
        )),
    }
}

fn validate_hex_color(field: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let valid = trimmed.len() == 7
        && trimmed.starts_with('#')
        && trimmed[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if !valid {
        return Err(format!("{field} must be a #RRGGBB hex color"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_layout(raw: &str) -> Result<String, String> {
    let normalized = if raw.trim().is_empty() {
        "centered".to_owned()
    } else {
        raw.trim().to_ascii_lowercase()
    };
    match normalized.as_str() {
        "centered" | "split" | "minimal" => Ok(normalized),
        _ => Err("layout must be centered, split, or minimal".to_owned()),
    }
}

fn validate_css_vars(vars: &BTreeMap<String, String>) -> Result<BTreeMap<String, String>, String> {
    if vars.len() > 32 {
        return Err("custom_css_vars may define at most 32 entries".to_owned());
    }
    let mut clean = BTreeMap::new();
    for (raw_k, raw_v) in vars {
        let key = raw_k.trim();
        let Some(suffix) = key.strip_prefix("--vs-") else {
            return Err(format!("CSS variable '{key}' must start with --vs-"));
        };
        if suffix.is_empty()
            || suffix.len() > 48
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(format!(
                "CSS variable name '{key}' must match ^--vs-[a-z0-9-]{{1,48}}$"
            ));
        }
        let val = raw_v.trim();
        if val.is_empty() {
            continue;
        }
        if val.len() > 128 {
            return Err(format!("CSS variable '{key}' value exceeds 128 characters"));
        }
        if !val.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b' ' | b'#' | b'.' | b',' | b'(' | b')' | b'%' | b'/' | b'_' | b'+' | b'-'
                )
        }) {
            return Err(format!(
                "CSS variable '{key}' contains disallowed characters"
            ));
        }
        let lower = val.to_ascii_lowercase();
        if lower.contains("url(") || lower.contains("expression(") || lower.contains("@import") {
            return Err(format!(
                "CSS variable '{key}' contains forbidden CSS directives"
            ));
        }
        clean.insert(key.to_owned(), val.to_owned());
    }
    Ok(clean)
}

fn validate_and_build_branding(
    req: UpdateBrandingRequest,
    now_iso: String,
) -> Result<OrgBranding, String> {
    let provider_order = req
        .login_methods
        .provider_order
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
        .take(32)
        .collect();

    Ok(OrgBranding {
        brand_name: validate_clean_text("brand_name", &req.brand_name, 128)?,
        tagline: validate_clean_text("tagline", &req.tagline, 256)?,
        logo_url: validate_safe_url("logo_url", &req.logo_url)?,
        favicon_url: validate_safe_url("favicon_url", &req.favicon_url)?,
        background_color: validate_hex_color("background_color", &req.background_color)?,
        surface_color: validate_hex_color("surface_color", &req.surface_color)?,
        accent_color: validate_hex_color("accent_color", &req.accent_color)?,
        button_color: validate_hex_color("button_color", &req.button_color)?,
        button_text_color: validate_hex_color("button_text_color", &req.button_text_color)?,
        text_color: validate_hex_color("text_color", &req.text_color)?,
        layout: validate_layout(&req.layout)?,
        welcome_banner: validate_clean_text("welcome_banner", &req.welcome_banner, 512)?,
        footer_text: validate_clean_text("footer_text", &req.footer_text, 256)?,
        privacy_url: validate_safe_url("privacy_url", &req.privacy_url)?,
        terms_url: validate_safe_url("terms_url", &req.terms_url)?,
        support_url: validate_safe_url("support_url", &req.support_url)?,
        custom_css_vars: validate_css_vars(&req.custom_css_vars)?,
        login_methods: LoginMethodsConfig {
            show_password: req.login_methods.show_password,
            show_passkey: req.login_methods.show_passkey,
            show_register: req.login_methods.show_register,
            provider_order,
        },
        customized: true,
        updated_at: Some(now_iso),
    })
}

/// Loads [`OrgBranding`] for `tenant_id` (returning Obsidian Forge defaults when absent).
pub async fn load_org_branding(pool: &dyn Pool, tenant_id: Id) -> OrgBranding {
    let Ok(tid) = id_param(tenant_id) else {
        return OrgBranding::default();
    };
    let Ok(row) = fetch_one(
        pool,
        "SELECT brand_name, tagline, logo_url, favicon_url, background_color, surface_color, \
                accent_color, button_color, button_text_color, text_color, layout, \
                welcome_banner, footer_text, privacy_url, terms_url, support_url, \
                custom_css_vars_json, login_methods_json, updated_at \
         FROM vs_org_branding WHERE tenant_id = ? LIMIT 1",
        &[tid],
    )
    .await
    else {
        return OrgBranding::default();
    };

    let custom_css_vars = row
        .read::<String>("custom_css_vars_json")
        .ok()
        .and_then(|s| serde_json::from_str::<BTreeMap<String, String>>(&s).ok())
        .unwrap_or_default();
    let login_methods = row
        .read::<String>("login_methods_json")
        .ok()
        .and_then(|s| serde_json::from_str::<LoginMethodsConfig>(&s).ok())
        .unwrap_or_default();

    OrgBranding {
        brand_name: row.read("brand_name").unwrap_or_default(),
        tagline: row.read("tagline").unwrap_or_default(),
        logo_url: row.read("logo_url").unwrap_or_default(),
        favicon_url: row.read("favicon_url").unwrap_or_default(),
        background_color: row.read("background_color").unwrap_or_default(),
        surface_color: row.read("surface_color").unwrap_or_default(),
        accent_color: row.read("accent_color").unwrap_or_default(),
        button_color: row.read("button_color").unwrap_or_default(),
        button_text_color: row.read("button_text_color").unwrap_or_default(),
        text_color: row.read("text_color").unwrap_or_default(),
        layout: row
            .read::<String>("layout")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "centered".to_owned()),
        welcome_banner: row.read("welcome_banner").unwrap_or_default(),
        footer_text: row.read("footer_text").unwrap_or_default(),
        privacy_url: row.read("privacy_url").unwrap_or_default(),
        terms_url: row.read("terms_url").unwrap_or_default(),
        support_url: row.read("support_url").unwrap_or_default(),
        custom_css_vars,
        login_methods,
        customized: true,
        updated_at: row
            .read::<String>("updated_at")
            .ok()
            .filter(|s| !s.is_empty()),
    }
}

async fn resolve_public_tenant(
    pool: &dyn Pool,
    auth: &VaelAuth,
    state: &VaelspireState,
    request: &Request,
) -> Result<(Id, String), Response> {
    let qp = query_params(request);
    if let Some(raw) = qp.get("tenant").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if let Ok(parsed_id) = Id::parse_str(raw)
            && let Ok(idp) = id_param(parsed_id)
        {
            let rows = fetch_all(
                pool,
                "SELECT id, name FROM auth_tenant WHERE id = ? LIMIT 1",
                &[idp],
            )
            .await
            .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant lookup failed"))?;
            if let Some(row) = rows.into_iter().next() {
                let slug = row
                    .read::<String>("name")
                    .unwrap_or_else(|_| raw.to_owned());
                return Ok((parsed_id, slug));
            }
            return Err(fail(StatusCode::NOT_FOUND, "tenant not found"));
        }
        let normalized = raw.to_ascii_lowercase();
        let name_p = text_param(&normalized)
            .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid tenant selector"))?;
        let rows = fetch_all(
            pool,
            "SELECT id, name FROM auth_tenant WHERE name = ? LIMIT 1",
            &[name_p],
        )
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "tenant lookup failed"))?;
        if let Some(row) = rows.into_iter().next() {
            let tid = decode_id_cell(&row, "id")
                .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid tenant id"))?;
            let slug = row.read::<String>("name").unwrap_or(normalized);
            return Ok((tid, slug));
        }
        return Err(fail(StatusCode::NOT_FOUND, "tenant not found"));
    }

    let scoped = resolve_headers_auth(auth, request.headers()).await?;
    let tid = scoped.tenant_id();
    let slug = if let Ok(idp) = id_param(tid)
        && let Ok(row) = fetch_one(
            pool,
            "SELECT name FROM auth_tenant WHERE id = ? LIMIT 1",
            &[idp],
        )
        .await
    {
        row.read::<String>("name")
            .unwrap_or_else(|_| state.config.tenant_slug.clone())
    } else {
        state.config.tenant_slug.clone()
    };
    Ok((tid, slug))
}

async fn load_enabled_providers(
    pool: &dyn Pool,
    tenant_id: Id,
    api_prefix: &str,
    preferred_order: &[String],
) -> Vec<PublicLoginProvider> {
    let Ok(tid) = id_param(tenant_id) else {
        return Vec::new();
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT id, name, protocol FROM vs_org_idp \
         WHERE tenant_id = ? AND enabled = 1 ORDER BY created_at ASC, name ASC",
        &[tid],
    )
    .await
    else {
        return Vec::new();
    };

    let order_map: HashMap<&str, usize> = preferred_order
        .iter()
        .enumerate()
        .map(|(idx, id)| (id.as_str(), idx))
        .collect();

    let mut providers: Vec<(usize, usize, PublicLoginProvider)> = rows
        .into_iter()
        .enumerate()
        .filter_map(|(seq, row)| {
            let id = decode_id_cell(&row, "id").ok()?.to_string();
            let name = row.read::<String>("name").ok()?;
            let protocol = row.read::<String>("protocol").ok()?;
            let start_url = join_route_path(api_prefix, &format!("/auth/sso/{id}/start"));
            let rank = order_map.get(id.as_str()).copied().unwrap_or(usize::MAX);
            Some((
                rank,
                seq,
                PublicLoginProvider {
                    id,
                    name,
                    protocol,
                    start_url,
                },
            ))
        })
        .collect();

    providers.sort_by_key(|(rank, seq, _)| (*rank, *seq));
    providers.into_iter().map(|(_, _, p)| p).collect()
}

/// `GET /auth/branding`: Publicly returns resolved tenant branding + enabled SSO providers.
pub async fn get_public_branding(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (tenant_id, tenant_slug) =
        match resolve_public_tenant(&*pool, &auth, &state, &request).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let branding = load_org_branding(&*pool, tenant_id).await;
    let providers = if state.config.enable_org_portal {
        load_enabled_providers(
            &*pool,
            tenant_id,
            &state.config.routes.api_prefix,
            &branding.login_methods.provider_order,
        )
        .await
    } else {
        Vec::new()
    };

    ok_json(json!({
        "tenant_slug": tenant_slug,
        "branding": branding,
        "providers": providers,
    }))
}

/// `GET /admin/branding`: Returns the active tenant's Universal Login branding configuration.
pub async fn admin_get_branding(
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
        return ok_json(json!(OrgBranding::default()));
    };
    let branding = load_org_branding(p, scoped.tenant_id()).await;
    ok_json(json!(branding))
}

/// `PUT /admin/branding`: Validates and saves the active tenant's Universal Login branding.
pub async fn admin_update_branding(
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

    let req: UpdateBrandingRequest = match parse_json_body(request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let now_iso = Timestamp::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned());
    let branding = match validate_and_build_branding(req, now_iso.clone()) {
        Ok(b) => b,
        Err(msg) => return fail(StatusCode::BAD_REQUEST, &msg),
    };

    let css_vars_json =
        serde_json::to_string(&branding.custom_css_vars).unwrap_or_else(|_| "{}".to_owned());
    let login_methods_json =
        serde_json::to_string(&branding.login_methods).unwrap_or_else(|_| "{}".to_owned());

    let Ok(tid_p) = id_param(scoped.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid tenant id");
    };
    let Ok(params) = [
        Ok(tid_p),
        text_param(&branding.brand_name),
        text_param(&branding.tagline),
        text_param(&branding.logo_url),
        text_param(&branding.favicon_url),
        text_param(&branding.background_color),
        text_param(&branding.surface_color),
        text_param(&branding.accent_color),
        text_param(&branding.button_color),
        text_param(&branding.button_text_color),
        text_param(&branding.text_color),
        text_param(&branding.layout),
        text_param(&branding.welcome_banner),
        text_param(&branding.footer_text),
        text_param(&branding.privacy_url),
        text_param(&branding.terms_url),
        text_param(&branding.support_url),
        text_param(&css_vars_json),
        text_param(&login_methods_json),
        text_param(&now_iso),
    ]
    .into_iter()
    .collect::<Result<Vec<_>, _>>() else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to encode branding parameters",
        );
    };

    let cols = [
        "tenant_id",
        "brand_name",
        "tagline",
        "logo_url",
        "favicon_url",
        "background_color",
        "surface_color",
        "accent_color",
        "button_color",
        "button_text_color",
        "text_color",
        "layout",
        "welcome_banner",
        "footer_text",
        "privacy_url",
        "terms_url",
        "support_url",
        "custom_css_vars_json",
        "login_methods_json",
        "updated_at",
    ];
    let update_cols = &cols[1..];
    if exec_upsert(
        p,
        "vs_org_branding",
        &cols,
        &["tenant_id"],
        update_cols,
        &params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to persist branding",
        );
    }

    ok_json(json!(branding))
}

/// `DELETE /admin/branding`: Resets the active tenant's branding back to Obsidian Forge defaults.
pub async fn admin_reset_branding(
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
    let Ok(tid_p) = id_param(scoped.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "invalid tenant id");
    };
    if exec(
        p,
        "DELETE FROM vs_org_branding WHERE tenant_id = ?",
        &[tid_p],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to reset branding",
        );
    }
    no_content()
}
