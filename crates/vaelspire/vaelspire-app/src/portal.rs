//! User app portal, lightweight admin dashboard, paginated user directory,
//! and super-admin platform tenant management handlers.

use std::collections::{BTreeMap, BTreeSet};

use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::{DbError, Dialect, Parameter, Pool, Row};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;
use vaelx_auth_core::{Id, Timestamp};
use vaelx_auth_oidc::GrantType;
use vaelx_laravel_auth::{VaelAuth, VaelTenantModel, VaelUser, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::bots::{load_client_meta_for_tenant, load_user_account_meta};
use crate::config::join_route_path;
use crate::ext_store::{decode_id_cell, exec, fetch_all, i64_param, id_param, text_param};
use crate::http_util::{
    created_json, fail, ok_json, parse_json_body, query_params, require_admin, require_super_admin,
    require_user, resolve_target_tenant_id, resolve_user_email, user_is_admin, user_is_super_admin,
};
use crate::proxy::list_proxy_apps_for_tenant;
use crate::rbac::{
    AppRegistryEntry, apply_paging_clause, list_app_registry_for_tenant, resolve_effective_access,
};
use crate::state::VaelspireState;

/// Normalized limit/offset + search + sort parameters for capped directory/list endpoints.
#[derive(Debug, Clone)]
pub(crate) struct ListQuery {
    pub search: String,
    pub sort: String,
    pub order_desc: bool,
    pub limit: u64,
    pub offset: u64,
}

impl ListQuery {
    pub(crate) fn from_params(qp: &BTreeMap<String, String>, default_sort: &str) -> Self {
        let search = qp
            .get("q")
            .map_or_default(|s| s.trim().to_ascii_lowercase());
        let sort = qp
            .get("sort")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| default_sort.to_owned());
        let order_desc = qp
            .get("order")
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("desc"));
        let limit = qp
            .get("limit")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(25)
            .clamp(1, 100);
        let offset = qp
            .get("offset")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
            .min(100_000);
        Self {
            search,
            sort,
            order_desc,
            limit,
            offset,
        }
    }

    pub(crate) const fn order_sql(&self) -> &'static str {
        if self.order_desc { "DESC" } else { "ASC" }
    }
}

/// Escapes `%`, `_`, and `!` for portable `LIKE ? ESCAPE '!'` queries across all SQL dialects.
pub(crate) fn like_pattern(term: &str) -> String {
    let mut escaped = String::with_capacity(term.len() + 4);
    escaped.push('%');
    for ch in term.chars() {
        match ch {
            '!' | '%' | '_' => {
                escaped.push('!');
                escaped.push(ch);
            }
            other => escaped.push(other),
        }
    }
    escaped.push('%');
    escaped
}

pub(crate) fn dialect_time_param(pool: &dyn Pool, value: Timestamp) -> Result<Parameter, DbError> {
    match pool.dialect() {
        Some(Dialect::Sqlite | Dialect::LibSql) | None => {
            let fmt = time::macros::format_description!(
                "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:9]Z"
            );
            let formatted = value
                .to_offset(time::UtcOffset::UTC)
                .format(&fmt)
                .map_err(|_| DbError::new(neotales_dbapi::ErrorKind::Decode))?;
            text_param(&formatted)
        }
        _ => {
            let micros = (value - Timestamp::UNIX_EPOCH).whole_microseconds();
            let val = i64::try_from(micros)
                .map_err(|_| DbError::new(neotales_dbapi::ErrorKind::Decode))?;
            i64_param(val)
        }
    }
}

async fn tenant_slug_for_id(pool: Option<&dyn Pool>, id: Id) -> String {
    if let Some(p) = pool
        && let Ok(Some(t)) = VaelTenantModel::find_by_id(p, id).await
    {
        return t.name;
    }
    id.to_string()
}

async fn resolve_portal_scope(
    auth: &VaelAuth,
    pool: Option<&dyn Pool>,
    request: &Request,
) -> Result<(VaelAuth, VaelUser, VaelAuth, bool, bool), Response> {
    let (home_auth, user) = require_user(auth, request).await?;
    let is_super_admin = user_is_super_admin(&home_auth, pool, &user).await;
    let is_admin = is_super_admin || user_is_admin(&home_auth, pool, &user).await;
    let override_header = request
        .header("x-vael-admin-tenant")
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let active_auth = if let Some(target_raw) = override_header {
        let target_tid = resolve_target_tenant_id(pool, target_raw).await?;
        if target_tid != home_auth.tenant_id() && !is_super_admin {
            return Err(fail(
                StatusCode::FORBIDDEN,
                "forbidden: super_admin required for cross-tenant management",
            ));
        }
        home_auth.for_tenant(target_tid)
    } else {
        home_auth.clone()
    };

    Ok((home_auth, user, active_auth, is_super_admin, is_admin))
}

async fn count_query(pool: &dyn Pool, sqlite_sql: &str, params: &[Parameter]) -> i64 {
    let Ok(rows) = fetch_all(pool, sqlite_sql, params).await else {
        return 0;
    };
    rows.first()
        .and_then(|r| r.read::<i64>("cnt").ok())
        .unwrap_or(0)
}

/// Application card shown to signed-in users in the Portal launcher.
#[derive(Debug, Clone, Serialize)]
pub struct PortalAppEntry {
    /// Application identifier (`app_id` or proxy app `slug`).
    pub id: String,
    /// Human-readable application name.
    pub name: String,
    /// Source type (`"proxy"`, `"oidc"`, or `"hybrid"`).
    pub kind: &'static str,
    /// Optional clickable launch URL.
    pub launch_url: Option<String>,
    /// Linked OIDC `client_id` if applicable.
    pub app_id: Option<String>,
    /// Optional proxy app slug.
    pub slug: Option<String>,
    /// Whether RBAC permissions or roles are managed declaratively by the app.
    pub managed_rbac: bool,
    /// Optional uploaded `256×256` PNG icon URL.
    pub icon_url: Option<String>,
}

fn format_proxy_launch_url(
    state: &VaelspireState,
    external_host: &str,
    path_prefix: &str,
    slug: &str,
) -> String {
    let trimmed_host = external_host.trim();
    let suffix = if path_prefix.trim().is_empty() || path_prefix.trim() == "/" {
        String::new()
    } else if path_prefix.trim().starts_with('/') {
        path_prefix.trim().to_owned()
    } else {
        format!("/{}", path_prefix.trim())
    };
    if !trimmed_host.is_empty() {
        if trimmed_host.starts_with("http://") || trimmed_host.starts_with("https://") {
            return format!("{}{suffix}", trimmed_host.trim_end_matches('/'));
        }
        return format!("https://{}{suffix}", trimmed_host.trim_end_matches('/'));
    }
    join_route_path(
        &state.config.routes.api_prefix,
        &format!("/outpost/{slug}/"),
    )
}

fn origin_from_redirect_uri(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    Some(match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    })
}

fn proxy_app_allowed(
    required_roles: &[String],
    required_groups: &[String],
    user_roles: &[String],
    user_groups: &[String],
    is_super_admin: bool,
) -> bool {
    if is_super_admin {
        return true;
    }
    let role_ok = required_roles.is_empty()
        || required_roles
            .iter()
            .any(|req| user_roles.iter().any(|u| u.eq_ignore_ascii_case(req)));
    let group_ok = required_groups.is_empty()
        || required_groups
            .iter()
            .any(|req| user_groups.iter().any(|u| u.eq_ignore_ascii_case(req)));
    role_ok && group_ok
}

pub(crate) async fn portal_me(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let pool = dbapi.default_pool().ok();
    let (home_auth, user, active_auth, is_super_admin, is_admin) =
        match resolve_portal_scope(&auth, pool.as_deref(), &request).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let home_slug = tenant_slug_for_id(pool.as_deref(), home_auth.tenant_id()).await;
    let active_slug = if active_auth.tenant_id() == home_auth.tenant_id() {
        home_slug.clone()
    } else {
        tenant_slug_for_id(pool.as_deref(), active_auth.tenant_id()).await
    };

    let access = if let Some(p) = pool.as_deref() {
        resolve_effective_access(p, home_auth.tenant_id(), user.id, None)
            .await
            .unwrap_or_default()
    } else {
        crate::rbac::EffectiveAccess::default()
    };
    let tier = if is_super_admin {
        "super_admin"
    } else if is_admin {
        "tenant_admin"
    } else {
        "user"
    };

    let email = if let Some(existing) = user.email.as_deref().filter(|s| !s.trim().is_empty()) {
        existing.to_owned()
    } else {
        resolve_user_email(&dbapi, user.id)
            .await
            .unwrap_or_default()
    };

    let (pseudonym, first_name, last_name, avatar_url) = if let Some(p) = pool.as_deref() {
        crate::profiles::touch_user_activity(
            p,
            home_auth.tenant_id(),
            user.id,
            Timestamp::now_utc(),
        )
        .await;
        let policy = crate::profiles::load_profile_policy(p, home_auth.tenant_id()).await;
        let prof = crate::profiles::load_user_profile_row(p, user.id)
            .await
            .unwrap_or_default();
        let url = crate::profiles::compute_avatar_url(
            &state.config.routes.api_prefix,
            user.id,
            &email,
            prof.avatar_mode,
            prof.avatar_sha256.as_deref(),
            policy.allow_gravatar,
        );
        (prof.pseudonym, prof.first_name, prof.last_name, url)
    } else {
        (None, String::new(), String::new(), None)
    };

    ok_json(json!({
        "user": {
            "id": user.id.to_string(),
            "email": email,
            "pseudonym": pseudonym,
            "first_name": first_name,
            "last_name": last_name,
            "avatar_url": avatar_url,
        },
        "tier": tier,
        "is_super_admin": is_super_admin,
        "is_admin": is_admin,
        "home_tenant": {
            "id": home_auth.tenant_id().to_string(),
            "slug": home_slug,
        },
        "active_tenant": {
            "id": active_auth.tenant_id().to_string(),
            "slug": active_slug,
        },
        "roles": access.roles,
        "permissions": access.permissions,
        "groups": access.groups,
    }))
}

async fn collect_portal_proxy_apps(
    state: &VaelspireState,
    pool: &dyn Pool,
    active_tid: Id,
    access: &crate::rbac::EffectiveAccess,
    is_super_admin: bool,
    registries: &BTreeMap<String, AppRegistryEntry>,
    icon_hashes: &BTreeMap<String, String>,
) -> (
    Vec<PortalAppEntry>,
    BTreeMap<String, String>,
    BTreeSet<String>,
) {
    let mut entries = Vec::new();
    let mut linked_allowed = BTreeMap::new();
    let mut linked_denied = BTreeSet::new();
    if !state.config.enable_proxy_apps {
        return (entries, linked_allowed, linked_denied);
    }
    let proxies = list_proxy_apps_for_tenant(pool, active_tid)
        .await
        .unwrap_or_default();
    for p in proxies {
        if !p.enabled {
            continue;
        }
        let allowed = proxy_app_allowed(
            &p.required_roles,
            &p.required_groups,
            &access.roles,
            &access.groups,
            is_super_admin,
        );
        let launch_url = format_proxy_launch_url(state, &p.external_host, &p.path_prefix, &p.slug);
        if !allowed {
            if let Some(ref cid) = p.app_id {
                linked_denied.insert(cid.clone());
            }
            continue;
        }
        if let Some(ref cid) = p.app_id {
            linked_allowed.insert(cid.clone(), launch_url.clone());
        }
        let managed_rbac = p.app_id.as_ref().is_some_and(|cid| {
            registries
                .get(cid)
                .is_some_and(|reg| reg.permissions_managed_by_app || reg.roles_managed_by_app)
        });
        let entry_id = p.app_id.clone().unwrap_or_else(|| p.slug.clone());
        let icon_url = icon_hashes
            .get(&entry_id)
            .or_else(|| icon_hashes.get(&p.slug))
            .map(|sha| {
                crate::profiles::build_app_icon_url(&state.config.routes.api_prefix, &entry_id, sha)
            });
        entries.push(PortalAppEntry {
            id: entry_id,
            name: p.name,
            kind: if p.app_id.is_some() {
                "hybrid"
            } else {
                "proxy"
            },
            launch_url: Some(launch_url),
            app_id: p.app_id,
            slug: Some(p.slug),
            managed_rbac,
            icon_url,
        });
    }
    (entries, linked_allowed, linked_denied)
}

#[allow(clippy::too_many_arguments)]
async fn append_portal_oidc_apps(
    state: &VaelspireState,
    pool: &dyn Pool,
    active_tid: Id,
    registries: &BTreeMap<String, AppRegistryEntry>,
    icon_hashes: &BTreeMap<String, String>,
    linked_allowed: &BTreeMap<String, String>,
    linked_denied: &BTreeSet<String>,
    entries: &mut Vec<PortalAppEntry>,
) {
    if !state.config.enable_oidc {
        return;
    }
    let Ok(clients) = state.oidc.list_clients() else {
        return;
    };
    let mut seen_app_ids: BTreeSet<String> =
        entries.iter().filter_map(|e| e.app_id.clone()).collect();
    let client_metas = if state.config.enable_bots {
        load_client_meta_for_tenant(pool, active_tid).await
    } else {
        BTreeMap::new()
    };
    for c in clients {
        if c.tenant_id != active_tid
            || seen_app_ids.contains(&c.client_id)
            || linked_denied.contains(&c.client_id)
            || client_metas.get(&c.client_id).is_some_and(|m| m.suspended)
        {
            continue;
        }
        let reg = registries.get(&c.client_id);
        let has_user_flow = c
            .grant_types
            .iter()
            .any(|g| matches!(g, GrantType::AuthorizationCode));
        let reg_launch = reg
            .and_then(|r| r.launch_url.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let proxy_launch = linked_allowed.get(&c.client_id).cloned();
        let uri_launch = c
            .redirect_uris
            .iter()
            .find_map(|u| origin_from_redirect_uri(u));
        let launch_url = reg_launch.or(proxy_launch).or(uri_launch);
        if !has_user_flow && launch_url.is_none() {
            continue;
        }
        let display_name = reg
            .map(|r| r.display_name.trim())
            .filter(|s| !s.is_empty())
            .map_or(c.name, ToOwned::to_owned);
        let managed_rbac =
            reg.is_some_and(|r| r.permissions_managed_by_app || r.roles_managed_by_app);
        let icon_url = icon_hashes.get(&c.client_id).map(|sha| {
            crate::profiles::build_app_icon_url(&state.config.routes.api_prefix, &c.client_id, sha)
        });
        seen_app_ids.insert(c.client_id.clone());
        entries.push(PortalAppEntry {
            id: c.client_id.clone(),
            name: display_name,
            kind: "oidc",
            launch_url,
            app_id: Some(c.client_id),
            slug: None,
            managed_rbac,
            icon_url,
        });
    }
}

pub(crate) async fn portal_apps(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (_home_auth, user, active_auth, is_super_admin, _) =
        match resolve_portal_scope(&auth, Some(&*pool), &request).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "name");
    let active_tid = active_auth.tenant_id();

    let access = resolve_effective_access(&*pool, active_tid, user.id, None)
        .await
        .unwrap_or_default();

    let registries: BTreeMap<String, AppRegistryEntry> =
        list_app_registry_for_tenant(&*pool, active_tid)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|r| (r.app_id.clone(), r))
            .collect();
    let icon_hashes = crate::profiles::list_app_icon_hashes(&*pool, active_tid).await;

    let (mut entries, linked_allowed, linked_denied) = collect_portal_proxy_apps(
        &state,
        &*pool,
        active_tid,
        &access,
        is_super_admin,
        &registries,
        &icon_hashes,
    )
    .await;
    append_portal_oidc_apps(
        &state,
        &*pool,
        active_tid,
        &registries,
        &icon_hashes,
        &linked_allowed,
        &linked_denied,
        &mut entries,
    )
    .await;

    entries.retain(|entry| {
        if query.search.is_empty() {
            return true;
        }
        entry.name.to_ascii_lowercase().contains(&query.search)
            || entry.id.to_ascii_lowercase().contains(&query.search)
            || entry
                .launch_url
                .as_deref()
                .is_some_and(|u| u.to_ascii_lowercase().contains(&query.search))
    });
    entries.sort_by_key(|a| a.name.to_ascii_lowercase());

    let total = entries.len() as u64;
    let start = usize::try_from(query.offset).unwrap_or(usize::MAX);
    let len = usize::try_from(query.limit).unwrap_or(25);
    let page: Vec<PortalAppEntry> = if start >= entries.len() {
        Vec::new()
    } else {
        entries.into_iter().skip(start).take(len).collect()
    };

    ok_json(json!({
        "apps": page,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn admin_dashboard(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (home_auth, user) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let is_super = user_is_super_admin(&home_auth, Some(&*pool), &user).await;
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let tid = scoped.tenant_id();
    let Ok(tid_p) = id_param(tid) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };

    let user_count = count_query(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM auth_user WHERE tenant_id = ? AND deleted_at IS NULL",
        std::slice::from_ref(&tid_p),
    )
    .await;
    let active_user_count = count_query(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM auth_user WHERE tenant_id = ? AND deleted_at IS NULL AND status = 'active'",
        std::slice::from_ref(&tid_p),
    )
    .await;
    let (bot_count, service_account_count) = if state.config.enable_bots {
        (
            count_query(
                &*pool,
                "SELECT COUNT(*) AS cnt FROM vs_user_account_meta WHERE tenant_id = ? AND account_kind = 'bot'",
                std::slice::from_ref(&tid_p),
            )
            .await,
            count_query(
                &*pool,
                "SELECT COUNT(*) AS cnt FROM vs_user_account_meta WHERE tenant_id = ? AND account_kind = 'service_account'",
                std::slice::from_ref(&tid_p),
            )
            .await,
        )
    } else {
        (0, 0)
    };
    let group_count = count_query(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM vs_group WHERE tenant_id = ?",
        std::slice::from_ref(&tid_p),
    )
    .await;
    let role_count = count_query(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM vs_app_role WHERE tenant_id = ?",
        std::slice::from_ref(&tid_p),
    )
    .await;
    let permission_count = count_query(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM vs_app_permission WHERE tenant_id = ?",
        std::slice::from_ref(&tid_p),
    )
    .await;
    let proxy_app_count = if state.config.enable_proxy_apps {
        count_query(
            &*pool,
            "SELECT COUNT(*) AS cnt FROM vs_proxy_app WHERE tenant_id = ?",
            std::slice::from_ref(&tid_p),
        )
        .await
    } else {
        0
    };
    let app_managed_count = count_query(
        &*pool,
        "SELECT COUNT(*) AS cnt FROM vs_app_registry WHERE tenant_id = ? AND (permissions_managed_by_app = 1 OR roles_managed_by_app = 1)",
        std::slice::from_ref(&tid_p),
    )
    .await;
    let oidc_client_count = if state.config.enable_oidc {
        state.oidc.list_clients().map_or(0, |list| {
            i64::try_from(list.into_iter().filter(|c| c.tenant_id == tid).count()).unwrap_or(0)
        })
    } else {
        0
    };
    let tenant_count = if is_super {
        Some(count_query(&*pool, "SELECT COUNT(*) AS cnt FROM auth_tenant", &[]).await)
    } else {
        None
    };
    let tenant_slug = tenant_slug_for_id(Some(&*pool), tid).await;

    ok_json(json!({
        "tenant_id": tid.to_string(),
        "tenant_slug": tenant_slug,
        "user_count": user_count,
        "active_user_count": active_user_count,
        "bot_count": bot_count,
        "service_account_count": service_account_count,
        "group_count": group_count,
        "role_count": role_count,
        "permission_count": permission_count,
        "oidc_client_count": oidc_client_count,
        "proxy_app_count": proxy_app_count,
        "app_managed_count": app_managed_count,
        "tenant_count": tenant_count,
    }))
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn admin_list_users(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "email");
    let status_filter = qp
        .get("status")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let kind_filter = qp
        .get("kind")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    if !state.config.enable_bots
        && let Some(ref k) = kind_filter
        && k != "human"
    {
        return ok_json(json!({
            "users": [],
            "total": 0,
            "limit": query.limit,
            "offset": query.offset,
        }));
    }

    let Ok(tid_p) = id_param(scoped.tenant_id()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let from_clause = if state.config.enable_bots {
        "FROM auth_user u \
         LEFT JOIN vs_user_account_meta m ON m.user_id = u.id AND m.tenant_id = u.tenant_id \
         LEFT JOIN vs_user_profile p ON p.user_id = u.id AND p.tenant_id = u.tenant_id"
    } else {
        "FROM auth_user u LEFT JOIN vs_user_profile p ON p.user_id = u.id AND p.tenant_id = u.tenant_id"
    };

    let mut predicates = vec!["u.tenant_id = ?".to_owned()];
    if status_filter.as_deref() != Some("forgotten") {
        predicates.push("u.deleted_at IS NULL".to_owned());
    }
    let mut params = vec![tid_p];

    if let Some(ref st) = status_filter {
        let Ok(p) = text_param(st) else {
            return fail(StatusCode::BAD_REQUEST, "invalid status filter");
        };
        if st == "forgotten" {
            predicates.push(
                "(u.deleted_at IS NOT NULL OR LOWER(COALESCE(p.lifecycle_status, '')) = ?)"
                    .to_owned(),
            );
        } else {
            predicates
                .push("LOWER(COALESCE(NULLIF(p.lifecycle_status, ''), u.status)) = ?".to_owned());
        }
        params.push(p);
    }

    if state.config.enable_bots
        && let Some(ref k) = kind_filter
    {
        let Ok(p) = text_param(k) else {
            return fail(StatusCode::BAD_REQUEST, "invalid kind filter");
        };
        if k == "human" {
            predicates.push("COALESCE(m.account_kind, 'human') = ?".to_owned());
        } else {
            predicates.push("m.account_kind = ?".to_owned());
        }
        params.push(p);
    }

    if !query.search.is_empty() {
        let pat = like_pattern(&query.search);
        let (Ok(p1), Ok(p2), Ok(p3), Ok(p4), Ok(p5)) = (
            text_param(&pat),
            text_param(&pat),
            text_param(&pat),
            text_param(&pat),
            text_param(&pat),
        ) else {
            return fail(StatusCode::BAD_REQUEST, "invalid search term");
        };
        predicates.push(
            "(LOWER(u.email) LIKE ? ESCAPE '!' \
              OR LOWER(COALESCE(u.display_name, '')) LIKE ? ESCAPE '!' \
              OR LOWER(COALESCE(p.pseudonym, '')) LIKE ? ESCAPE '!' \
              OR LOWER(COALESCE(p.first_name, '')) LIKE ? ESCAPE '!' \
              OR LOWER(COALESCE(p.last_name, '')) LIKE ? ESCAPE '!')"
                .to_owned(),
        );
        params.push(p1);
        params.push(p2);
        params.push(p3);
        params.push(p4);
        params.push(p5);
    }

    let where_sql = predicates.join(" AND ");
    let count_sql = format!("SELECT COUNT(*) AS cnt {from_clause} WHERE {where_sql}");
    let total = count_query(&*pool, &count_sql, &params).await;

    let sort_col = match query.sort.as_str() {
        "created_at" => "u.created_at",
        "status" => "COALESCE(NULLIF(p.lifecycle_status, ''), u.status)",
        "display_name" => "u.display_name",
        _ => "u.email",
    };
    let kind_select = if state.config.enable_bots {
        "COALESCE(m.account_kind, 'human') AS account_kind"
    } else {
        "'human' AS account_kind"
    };
    let base_sql = format!(
        "SELECT u.id, u.tenant_id, u.email, u.username, u.display_name, u.status, \
         u.email_verified_at, u.last_login_at, u.created_at, u.updated_at, u.deleted_at, \
         COALESCE(p.lifecycle_status, '') AS lifecycle_status, \
         COALESCE(p.status_reason, '') AS status_reason, \
         p.locked_until AS locked_until, \
         p.deleted_at AS profile_deleted_at, \
         p.deletion_mode AS deletion_mode, \
         p.last_activity_at AS last_activity_at, \
         p.pseudonym AS pseudonym, \
         COALESCE(p.first_name, '') AS first_name, \
         COALESCE(p.last_name, '') AS last_name, \
         COALESCE(p.avatar_mode, 'none') AS avatar_mode, \
         p.avatar_sha256 AS avatar_sha256, \
         {kind_select} {from_clause} WHERE {where_sql} ORDER BY {sort_col} {}",
        query.order_sql()
    );
    let paged_sql = apply_paging_clause(pool.dialect(), &base_sql, query.limit, query.offset);

    let Ok(rows) = fetch_all(&*pool, &paged_sql, &params).await else {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "user directory query failed",
        );
    };

    let profile_policy = crate::profiles::load_profile_policy(&*pool, scoped.tenant_id()).await;
    let mut users = Vec::with_capacity(rows.len());
    for row in &rows {
        let Ok(model) = <VaelUserModel as neotales_dbapi::FromRow>::from_row(row) else {
            continue;
        };
        let account_kind = row
            .read::<String>("account_kind")
            .unwrap_or_else(|_| "human".to_owned());
        let raw_lifecycle = row.read::<String>("lifecycle_status").unwrap_or_default();
        let lifecycle_status = crate::profiles::effective_lifecycle_status(
            &model.status,
            &raw_lifecycle,
            model.deleted_at.as_deref(),
        );
        let status_reason = row.read::<String>("status_reason").unwrap_or_default();
        let locked_until = row.read::<Option<String>>("locked_until").ok().flatten();
        let profile_deleted_at = row
            .read::<Option<String>>("profile_deleted_at")
            .ok()
            .flatten()
            .or_else(|| model.deleted_at.clone());
        let deletion_mode = row.read::<Option<String>>("deletion_mode").ok().flatten();
        let last_activity_at = row
            .read::<Option<String>>("last_activity_at")
            .ok()
            .flatten()
            .or_else(|| model.last_login_at.clone());
        let pseudonym = row.read::<Option<String>>("pseudonym").ok().flatten();
        let first_name = row.read::<String>("first_name").unwrap_or_default();
        let last_name = row.read::<String>("last_name").unwrap_or_default();
        let avatar_mode = crate::profiles::AvatarMode::parse(
            &row.read::<String>("avatar_mode").unwrap_or_default(),
        )
        .unwrap_or(crate::profiles::AvatarMode::None);
        let avatar_sha256 = row.read::<Option<String>>("avatar_sha256").ok().flatten();
        let avatar_url = crate::profiles::compute_avatar_url(
            &state.config.routes.api_prefix,
            model.id,
            &model.email,
            avatar_mode,
            avatar_sha256.as_deref(),
            profile_policy.allow_gravatar,
        );
        users.push(json!({
            "id": model.id.to_string(),
            "email": model.email,
            "username": model.username,
            "display_name": model.display_name,
            "status": model.status,
            "lifecycle_status": lifecycle_status,
            "status_reason": status_reason,
            "locked_until": locked_until,
            "deleted_at": profile_deleted_at,
            "deletion_mode": deletion_mode,
            "last_activity_at": last_activity_at,
            "pseudonym": pseudonym,
            "first_name": first_name,
            "last_name": last_name,
            "avatar_url": avatar_url,
            "account_kind": account_kind,
            "email_verified_at": model.email_verified_at,
            "last_login_at": model.last_login_at,
            "created_at": model.created_at,
        }));
    }

    ok_json(json!({
        "users": users,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

pub(crate) async fn admin_get_user(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    let Ok(Some(model)) = VaelUserModel::find_by_id(&*pool, uid).await else {
        return fail(StatusCode::NOT_FOUND, "user not found");
    };
    if model.tenant_id != scoped.tenant_id() {
        return fail(StatusCode::NOT_FOUND, "user not found in tenant");
    }

    let account_kind = if state.config.enable_bots {
        load_user_account_meta(&*pool, uid).await.map_or_else(
            || "human".to_owned(),
            |m| m.account_kind.as_str().to_owned(),
        )
    } else {
        "human".to_owned()
    };

    let access = resolve_effective_access(&*pool, scoped.tenant_id(), model.id, None)
        .await
        .unwrap_or_default();
    let policy = crate::profiles::load_profile_policy(&*pool, scoped.tenant_id()).await;
    let profile = crate::profiles::load_user_profile_row(&*pool, model.id)
        .await
        .unwrap_or_default();
    let emails = crate::profiles::load_user_emails(&*pool, scoped.tenant_id(), model.id).await;
    let phones = crate::profiles::load_user_phones(&*pool, scoped.tenant_id(), model.id).await;
    let addresses =
        crate::profiles::load_user_addresses(&*pool, scoped.tenant_id(), model.id).await;
    let lifecycle_status = crate::profiles::effective_lifecycle_status(
        &model.status,
        &profile.lifecycle_status,
        model.deleted_at.as_deref(),
    );
    let avatar_url = crate::profiles::compute_avatar_url(
        &state.config.routes.api_prefix,
        model.id,
        &model.email,
        profile.avatar_mode,
        profile.avatar_sha256.as_deref(),
        policy.allow_gravatar,
    );

    ok_json(json!({
        "user": {
            "id": model.id.to_string(),
            "email": model.email,
            "username": model.username,
            "display_name": model.display_name,
            "status": model.status,
            "lifecycle_status": lifecycle_status,
            "status_reason": profile.status_reason,
            "locked_until": profile.locked_until,
            "deleted_at": profile.deleted_at.or_else(|| model.deleted_at.clone()),
            "deletion_mode": profile.deletion_mode,
            "last_activity_at": profile.last_activity_at.or_else(|| model.last_login_at.clone()),
            "pseudonym": profile.pseudonym,
            "first_name": profile.first_name,
            "middle_name": profile.middle_name,
            "last_name": profile.last_name,
            "date_of_birth": profile.date_of_birth,
            "country": profile.country,
            "social_links": profile.social_links,
            "avatar_url": avatar_url,
            "account_kind": account_kind,
            "email_verified_at": model.email_verified_at,
            "last_login_at": model.last_login_at,
            "created_at": model.created_at,
            "emails": emails,
            "phones": phones,
            "addresses": addresses,
            "roles": access.roles,
            "permissions": access.permissions,
            "groups": access.groups,
        }
    }))
}

#[derive(Deserialize)]
pub(crate) struct UpdateUserStatusBody {
    status: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    locked_until: Option<String>,
    #[serde(default)]
    lock_minutes: Option<u64>,
}

pub(crate) async fn admin_update_user(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user_id");
    };
    let body: UpdateUserStatusBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let Some(parsed_status) = crate::profiles::AccountLifecycleStatus::parse(&body.status) else {
        return fail(
            StatusCode::BAD_REQUEST,
            "status must be active, locked, banned, or disabled",
        );
    };
    if matches!(
        parsed_status,
        crate::profiles::AccountLifecycleStatus::SoftDeleted
            | crate::profiles::AccountLifecycleStatus::Forgotten
    ) {
        return fail(
            StatusCode::BAD_REQUEST,
            "use DELETE /admin/users/{user_id} for soft or hard deletion",
        );
    }

    let now = Timestamp::now_utc();
    let computed_locked_until = if parsed_status == crate::profiles::AccountLifecycleStatus::Locked
    {
        body.locked_until.clone().or_else(|| {
            body.lock_minutes.map(|mins| {
                let clamped = i64::try_from(mins).unwrap_or(60).clamp(1, 525_600);
                let target = now + time::Duration::minutes(clamped);
                target
                    .format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default()
            })
        })
    } else {
        None
    };

    match crate::profiles::set_account_lifecycle(
        &*pool,
        Some(&scoped),
        scoped.tenant_id(),
        uid,
        parsed_status,
        &body.reason,
        computed_locked_until.as_deref(),
        now,
    )
    .await
    {
        Ok(false) => fail(StatusCode::NOT_FOUND, "user not found"),
        Ok(true) => ok_json(json!({
            "id": uid.to_string(),
            "status": parsed_status.as_str(),
            "lifecycle_status": parsed_status.as_str(),
            "locked_until": computed_locked_until,
        })),
        Err(msg) => fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
    }
}

fn tenant_summary_value(row: &Row, counts: &BTreeMap<Id, i64>) -> Option<Value> {
    let model = <VaelTenantModel as neotales_dbapi::FromRow>::from_row(row).ok()?;
    let user_count = counts.get(&model.id).copied().unwrap_or(0);
    Some(json!({
        "id": model.id.to_string(),
        "slug": model.name,
        "status": model.status,
        "user_count": user_count,
        "created_at": model.created_at,
        "updated_at": model.updated_at,
    }))
}

pub(crate) async fn super_list_tenants(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    if let Err(resp) = require_super_admin(&auth, Some(&*pool), &request).await {
        return resp;
    }

    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "name");
    let status_filter = qp
        .get("status")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");

    let mut predicates = Vec::new();
    let mut params = Vec::new();
    if let Some(ref st) = status_filter {
        let Ok(p) = text_param(st) else {
            return fail(StatusCode::BAD_REQUEST, "invalid status filter");
        };
        predicates.push("LOWER(status) = ?".to_owned());
        params.push(p);
    }
    if !query.search.is_empty() {
        let pat = like_pattern(&query.search);
        let Ok(p) = text_param(&pat) else {
            return fail(StatusCode::BAD_REQUEST, "invalid search term");
        };
        predicates.push("LOWER(name) LIKE ? ESCAPE '!'".to_owned());
        params.push(p);
    }

    let where_clause = if predicates.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", predicates.join(" AND "))
    };
    let count_sql = format!("SELECT COUNT(*) AS cnt FROM auth_tenant{where_clause}");
    let total = count_query(&*pool, &count_sql, &params).await;

    let sort_col = match query.sort.as_str() {
        "status" => "status",
        "created_at" => "created_at",
        _ => "name",
    };
    let base_sql = format!(
        "SELECT id, name, status, created_at, updated_at FROM auth_tenant{where_clause} ORDER BY {sort_col} {}",
        query.order_sql()
    );
    let paged_sql = apply_paging_clause(pool.dialect(), &base_sql, query.limit, query.offset);
    let Ok(rows) = fetch_all(&*pool, &paged_sql, &params).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to list tenants");
    };

    let mut counts = BTreeMap::new();
    if let Ok(count_rows) = fetch_all(
        &*pool,
        "SELECT tenant_id, COUNT(*) AS cnt FROM auth_user WHERE deleted_at IS NULL GROUP BY tenant_id",
        &[],
    )
    .await
    {
        for r in &count_rows {
            if let (Ok(tid), Ok(cnt)) = (decode_id_cell(r, "tenant_id"), r.read::<i64>("cnt")) {
                counts.insert(tid, cnt);
            }
        }
    }

    let tenants: Vec<Value> = rows
        .iter()
        .filter_map(|r| tenant_summary_value(r, &counts))
        .collect();

    ok_json(json!({
        "tenants": tenants,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

#[derive(Deserialize)]
pub(crate) struct CreateTenantBody {
    #[serde(alias = "name")]
    slug: String,
}

pub(crate) async fn super_create_tenant(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    if let Err(resp) = require_super_admin(&auth, Some(&*pool), &request).await {
        return resp;
    }
    let body: CreateTenantBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let slug = body.slug.trim().to_ascii_lowercase();
    if slug.is_empty()
        || slug.len() > 64
        || !slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "tenant slug must be 1-64 lowercase ASCII letters, digits, '-' or '_'",
        );
    }

    if let Ok(Some(_)) = VaelTenantModel::find_by_name(&*pool, &slug).await {
        return fail(StatusCode::CONFLICT, "tenant slug already exists");
    }

    let created_tid = match auth.ensure_tenant(&slug).await {
        Ok(tid) => tid,
        Err(err) => {
            return fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("failed to create tenant: {err:?}"),
            );
        }
    };
    let model = VaelTenantModel::find_by_id(&*pool, created_tid)
        .await
        .ok()
        .flatten();
    created_json(json!({
        "tenant": {
            "id": created_tid.to_string(),
            "slug": model.as_ref().map_or_else(|| slug.clone(), |m| m.name.clone()),
            "status": model.as_ref().map_or_else(|| "active".to_owned(), |m| m.status.clone()),
            "user_count": 0,
            "created_at": model.as_ref().map(|m| m.created_at.clone()),
        }
    }))
}

#[derive(Deserialize)]
pub(crate) struct UpdateTenantBody {
    status: String,
}

pub(crate) async fn super_update_tenant(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let (scoped, _) = match require_super_admin(&auth, Some(&*pool), &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_id) = request.route("tenant_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing tenant_id");
    };
    let Ok(tid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid tenant_id");
    };
    let body: UpdateTenantBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    let status = body.status.trim().to_ascii_lowercase();
    if status != "active" && status != "suspended" {
        return fail(
            StatusCode::BAD_REQUEST,
            "status must be 'active' or 'suspended'",
        );
    }
    if tid == scoped.tenant_id() && status == "suspended" {
        return fail(
            StatusCode::BAD_REQUEST,
            "cannot suspend the active platform home tenant",
        );
    }
    let Ok(Some(existing)) = VaelTenantModel::find_by_id(&*pool, tid).await else {
        return fail(StatusCode::NOT_FOUND, "tenant not found");
    };

    let Ok(status_p) = text_param(&status) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(now_p) = dialect_time_param(&*pool, Timestamp::now_utc()) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "timestamp error");
    };
    let Ok(tid_p) = id_param(tid) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "UPDATE auth_tenant SET status = ?, updated_at = ?, row_version = row_version + 1 WHERE id = ?",
        &[status_p, now_p, tid_p],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to update tenant");
    }

    ok_json(json!({
        "tenant": {
            "id": existing.id.to_string(),
            "slug": existing.name,
            "status": status,
        }
    }))
}
