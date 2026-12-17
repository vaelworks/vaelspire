//! Org-wide and per-application RBAC: roles, permissions, groups, permission-to-role
//! grants, group-to-role grants, and effective access resolution over `neotales-dbapi`.

use std::collections::{BTreeMap, BTreeSet};

use laravel::axum::http::StatusCode;
use laravel::container::Inject;
use laravel::http::{Request, Response};
use neotales_dbapi::{Dialect, Pool};
use serde::{Deserialize, Serialize};
use serde_json::json;
use vaelx_auth_core::{AuthStore as _, Id, MembershipStatus, Timestamp};
use vaelx_laravel_auth::{VaelAuth, VaelUserModel};
use vaelx_laravel_dbapi::DbapiManager;

use crate::agent_oauth::verify_agent_jwt_active;
use crate::ext_store::{
    bytes_param, decode_id_cell, exec, exec_insert_ignore, exec_upsert, fetch_all, i64_param,
    id_param, opt_text_param, text_param,
};
use crate::http_util::{
    created_json, extract_bearer_token, fail, no_content, ok_json, parse_json_body, query_params,
    require_admin, require_user, resolve_request_auth, user_is_admin,
};
use crate::portal::{ListQuery, like_pattern};
use crate::state::VaelspireState;

/// Role record (org-wide when `app_id` is `None`, per-app when `Some`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRole {
    /// `UUIDv7` role identifier.
    pub id: String,
    /// Optional OIDC `client_id` scoping this role to one application (`None` = org-wide).
    pub app_id: Option<String>,
    /// Role name (e.g. `"admin"`, `"vault-editor"`).
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// True when defined and locked by declarative application RBAC sync.
    #[serde(default)]
    pub managed_by_app: bool,
}

/// Permission record (org-wide when `app_id` is `None`, per-app when `Some`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPermission {
    /// `UUIDv7` permission identifier.
    pub id: String,
    /// Optional OIDC `client_id` scoping this permission to one application.
    pub app_id: Option<String>,
    /// Permission name (e.g. `"secrets:read"`).
    pub name: String,
    /// Human-readable description.
    pub description: String,
    /// True when defined and locked by declarative application RBAC sync.
    #[serde(default)]
    pub managed_by_app: bool,
}

/// Registry metadata for an application participating in declarative RBAC sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRegistryEntry {
    /// OIDC `client_id` or application identifier.
    pub app_id: String,
    /// Display name shown in the UI.
    pub display_name: String,
    /// Application description.
    pub description: String,
    /// Optional launch URL shown in the User App Portal.
    pub launch_url: Option<String>,
    /// When `true`, permissions for `app_id` are read-only for tenant admins and synced by the app.
    pub permissions_managed_by_app: bool,
    /// When `true`, roles for `app_id` are read-only for tenant admins and synced by the app.
    pub roles_managed_by_app: bool,
    /// RFC3339 timestamp of the last sync call, if any.
    pub last_synced_at: Option<String>,
    /// RFC3339 timestamp of the last registry update.
    pub updated_at: String,
}

/// Group record in a tenant (shared with SCIM 2.0 `/scim/v2/Groups`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RbacGroup {
    /// `UUIDv7` group identifier.
    pub id: String,
    /// Group name.
    pub name: String,
    /// Optional external directory ID.
    pub external_id: Option<String>,
}

/// Effective resolved RBAC projection for one user (optionally scoped to one `app_id`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectiveAccess {
    /// Active group names the user belongs to.
    pub groups: Vec<String>,
    /// Union of direct user roles and group-inherited roles (`app:role` when app-scoped).
    pub roles: Vec<String>,
    /// Union of permissions granted to all effective roles.
    pub permissions: Vec<String>,
}

/// Resolves effective groups, direct + group-inherited roles, and permissions for `user_id`.
///
/// When `app_id` is `Some(id)`, includes org-wide (`app_id IS NULL`) plus roles matching `id`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on query failure.
pub async fn resolve_effective_access(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    app_id: Option<&str>,
) -> Result<EffectiveAccess, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let uid = id_param(user_id)?;

    let group_rows = fetch_all(
        pool,
        "SELECT g.name FROM vs_group g \
         INNER JOIN vs_group_member gm ON gm.group_id = g.id \
         WHERE g.tenant_id = ? AND gm.user_id = ? ORDER BY g.name ASC",
        &[tid.clone(), uid.clone()],
    )
    .await?;

    let mut groups = BTreeSet::new();
    for row in group_rows {
        if let Ok(name) = row.read::<String>("name") {
            groups.insert(name);
        }
    }

    let role_rows = if let Some(app) = app_id {
        let app_p = text_param(app)?;
        fetch_all(
            pool,
            "SELECT DISTINCT r.id, r.app_id, r.name FROM vs_app_role r \
             WHERE r.tenant_id = ? AND (r.app_id IS NULL OR r.app_id = ?) AND ( \
               EXISTS (SELECT 1 FROM vs_user_role ur WHERE ur.tenant_id = r.tenant_id AND ur.user_id = ? AND ur.role_id = r.id) \
               OR EXISTS (SELECT 1 FROM vs_group_role gr INNER JOIN vs_group_member gm ON gm.group_id = gr.group_id INNER JOIN vs_group g ON g.id = gr.group_id WHERE g.tenant_id = r.tenant_id AND gr.role_id = r.id AND gm.user_id = ?) \
             )",
            &[tid.clone(), app_p, uid.clone(), uid],
        )
        .await?
    } else {
        fetch_all(
            pool,
            "SELECT DISTINCT r.id, r.app_id, r.name FROM vs_app_role r \
             WHERE r.tenant_id = ? AND ( \
               EXISTS (SELECT 1 FROM vs_user_role ur WHERE ur.tenant_id = r.tenant_id AND ur.user_id = ? AND ur.role_id = r.id) \
               OR EXISTS (SELECT 1 FROM vs_group_role gr INNER JOIN vs_group_member gm ON gm.group_id = gr.group_id INNER JOIN vs_group g ON g.id = gr.group_id WHERE g.tenant_id = r.tenant_id AND gr.role_id = r.id AND gm.user_id = ?) \
             )",
            &[tid.clone(), uid.clone(), uid],
        )
        .await?
    };

    let mut roles = BTreeSet::new();
    let mut role_ids = Vec::with_capacity(role_rows.len());
    for row in role_rows {
        let rid = decode_id_cell(&row, "id")?;
        let name: String = row.read("name")?;
        let scoped_app: Option<String> = row.read("app_id").ok();
        let label = match scoped_app {
            Some(ref app) if !app.is_empty() => format!("{app}:{name}"),
            _ => name,
        };
        roles.insert(label);
        role_ids.push(rid);
    }

    let mut permissions = BTreeSet::new();
    for chunk in role_ids.chunks(256) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let sql = format!(
            "SELECT p.app_id, p.name FROM vs_app_permission p \
             INNER JOIN vs_app_role_permission rp ON rp.permission_id = p.id \
             WHERE p.tenant_id = ? AND rp.role_id IN ({placeholders})"
        );
        let mut params = Vec::with_capacity(1 + chunk.len());
        params.push(tid.clone());
        for rid in chunk {
            params.push(bytes_param(rid.as_bytes())?);
        }
        let perm_rows = fetch_all(pool, &sql, &params).await?;
        for prow in perm_rows {
            let pname: String = prow.read("name")?;
            let scoped_app: Option<String> = prow.read("app_id").ok();
            let label = match scoped_app {
                Some(ref app) if !app.is_empty() => format!("{app}:{pname}"),
                _ => pname,
            };
            permissions.insert(label);
        }
    }

    Ok(EffectiveAccess {
        groups: groups.into_iter().collect(),
        roles: roles.into_iter().collect(),
        permissions: permissions.into_iter().collect(),
    })
}

/// Checks quickly whether `user_id` holds org-wide `role_name` directly or via a tenant group.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on query failure.
pub async fn has_effective_role(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
    role_name: &str,
) -> Result<bool, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let uid = id_param(user_id)?;
    let rname = text_param(role_name)?;
    let rows = fetch_all(
        pool,
        "SELECT r.id FROM vs_app_role r \
         WHERE r.tenant_id = ? AND r.app_id IS NULL AND r.name = ? AND ( \
           EXISTS (SELECT 1 FROM vs_user_role ur WHERE ur.tenant_id = r.tenant_id AND ur.user_id = ? AND ur.role_id = r.id) \
           OR EXISTS (SELECT 1 FROM vs_group_role gr INNER JOIN vs_group_member gm ON gm.group_id = gr.group_id INNER JOIN vs_group g ON g.id = gr.group_id WHERE g.tenant_id = r.tenant_id AND gr.role_id = r.id AND gm.user_id = ?) \
         ) LIMIT 1",
        &[tid, rname, uid.clone(), uid],
    )
    .await?;
    Ok(!rows.is_empty())
}

async fn entity_in_tenant(
    pool: &dyn Pool,
    table: &str,
    tenant_id: Id,
    id: Id,
) -> Result<bool, neotales_dbapi::DbError> {
    let sql = format!("SELECT id FROM {table} WHERE tenant_id = ? AND id = ? LIMIT 1");
    let rows = fetch_all(pool, &sql, &[id_param(tenant_id)?, id_param(id)?]).await?;
    Ok(!rows.is_empty())
}

async fn user_in_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
    user_id: Id,
) -> Result<bool, neotales_dbapi::DbError> {
    Ok(VaelUserModel::find_by_id(pool, user_id)
        .await?
        .is_some_and(|u| u.tenant_id == tenant_id))
}

pub(crate) fn apply_paging_clause(
    dialect: Option<Dialect>,
    base_sql: &str,
    limit: u64,
    offset: u64,
) -> String {
    match dialect {
        Some(Dialect::Mssql) => {
            format!("{base_sql} OFFSET {offset} ROWS FETCH NEXT {limit} ROWS ONLY")
        }
        _ => format!("{base_sql} LIMIT {limit} OFFSET {offset}"),
    }
}

async fn count_matching(
    pool: &dyn Pool,
    sql: &str,
    params: &[neotales_dbapi::Parameter],
) -> Result<i64, neotales_dbapi::DbError> {
    let rows = fetch_all(pool, sql, params).await?;
    Ok(rows
        .first()
        .and_then(|r| r.read::<i64>("cnt").ok())
        .unwrap_or(0))
}

fn push_scoped_list_filters(
    qp: &BTreeMap<String, String>,
    query: &ListQuery,
    predicates: &mut Vec<String>,
    params: &mut Vec<neotales_dbapi::Parameter>,
) -> Result<(), Response> {
    if let Some(raw_app) = qp.get("app_id").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        if raw_app == "__org__" {
            predicates.push("(app_id IS NULL OR app_id = '')".to_owned());
        } else {
            let p = text_param(raw_app)
                .map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid app_id filter"))?;
            predicates.push("app_id = ?".to_owned());
            params.push(p);
        }
    }
    if let Some(managed) = qp
        .get("managed_by")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all")
    {
        match managed.as_str() {
            "app" => predicates.push("managed_by_app = 1".to_owned()),
            "admin" => predicates.push("managed_by_app = 0".to_owned()),
            _ => {}
        }
    }
    if !query.search.is_empty() {
        let pat = like_pattern(&query.search);
        let p1 =
            text_param(&pat).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid search term"))?;
        let p2 =
            text_param(&pat).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid search term"))?;
        let p3 =
            text_param(&pat).map_err(|_| fail(StatusCode::BAD_REQUEST, "invalid search term"))?;
        predicates.push(
            "(LOWER(name) LIKE ? ESCAPE '!' OR LOWER(description) LIKE ? ESCAPE '!' OR LOWER(COALESCE(app_id, '')) LIKE ? ESCAPE '!')"
                .to_owned(),
        );
        params.push(p1);
        params.push(p2);
        params.push(p3);
    }
    Ok(())
}

async fn app_registry_flags(
    pool: &dyn Pool,
    tenant_id: Id,
    app_id: &str,
) -> Result<(bool, bool), neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let aid = text_param(app_id)?;
    let rows = fetch_all(
        pool,
        "SELECT permissions_managed_by_app, roles_managed_by_app \
         FROM vs_app_registry WHERE tenant_id = ? AND app_id = ? LIMIT 1",
        &[tid, aid],
    )
    .await?;
    let Some(row) = rows.first() else {
        return Ok((false, false));
    };
    Ok((
        row.read::<i64>("permissions_managed_by_app").unwrap_or(0) != 0,
        row.read::<i64>("roles_managed_by_app").unwrap_or(0) != 0,
    ))
}

async fn load_role_in_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
    role_id: Id,
) -> Result<Option<AppRole>, neotales_dbapi::DbError> {
    let rows = fetch_all(
        pool,
        "SELECT id, app_id, name, description, managed_by_app \
         FROM vs_app_role WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[id_param(tenant_id)?, id_param(role_id)?],
    )
    .await?;
    Ok(rows_to_roles(&rows).into_iter().next())
}

async fn load_permission_in_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
    perm_id: Id,
) -> Result<Option<AppPermission>, neotales_dbapi::DbError> {
    let rows = fetch_all(
        pool,
        "SELECT id, app_id, name, description, managed_by_app \
         FROM vs_app_permission WHERE tenant_id = ? AND id = ? LIMIT 1",
        &[id_param(tenant_id)?, id_param(perm_id)?],
    )
    .await?;
    Ok(rows_to_permissions(&rows).into_iter().next())
}

/// Lists all registered declarative-RBAC apps for `tenant_id`.
///
/// # Errors
/// Returns [`neotales_dbapi::DbError`] on query failure.
pub async fn list_app_registry_for_tenant(
    pool: &dyn Pool,
    tenant_id: Id,
) -> Result<Vec<AppRegistryEntry>, neotales_dbapi::DbError> {
    let tid = id_param(tenant_id)?;
    let rows = fetch_all(
        pool,
        "SELECT app_id, display_name, description, launch_url, \
         permissions_managed_by_app, roles_managed_by_app, last_synced_at, updated_at \
         FROM vs_app_registry WHERE tenant_id = ? ORDER BY app_id ASC",
        &[tid],
    )
    .await?;
    Ok(rows
        .iter()
        .filter_map(|r| {
            let app_id: String = r.read("app_id").ok()?;
            Some(AppRegistryEntry {
                app_id,
                display_name: r.read("display_name").unwrap_or_default(),
                description: r.read("description").unwrap_or_default(),
                launch_url: r
                    .read::<String>("launch_url")
                    .ok()
                    .filter(|s| !s.is_empty()),
                permissions_managed_by_app: r
                    .read::<i64>("permissions_managed_by_app")
                    .unwrap_or(0)
                    != 0,
                roles_managed_by_app: r.read::<i64>("roles_managed_by_app").unwrap_or(0) != 0,
                last_synced_at: r
                    .read::<String>("last_synced_at")
                    .ok()
                    .filter(|s| !s.is_empty()),
                updated_at: r.read("updated_at").unwrap_or_default(),
            })
        })
        .collect())
}

/// Idempotently creates `role_name` in `auth`'s tenant if absent and assigns it to `email`.
///
/// # Errors
/// Returns an error string if the user, membership, or role store operations fail.
pub async fn grant_named_role_by_email(
    auth: &VaelAuth,
    email: &str,
    role_name: &str,
) -> Result<Id, String> {
    let now = Timestamp::now_utc();
    let user = auth
        .store()
        .find_user(auth.tenant_id(), email)
        .await
        .map_err(|e| format!("failed to look up user {email}: {e:?}"))?;
    let role_id = match auth.store().list_roles(auth.tenant_id()).await {
        Ok(roles) => {
            if let Some(existing) = roles.iter().find(|r| r.name == role_name) {
                existing.id
            } else {
                auth.engine()
                    .create_role(auth.tenant_id(), role_name)
                    .await
                    .map_err(|e| format!("failed to create {role_name} role: {e:?}"))?
            }
        }
        Err(e) => return Err(format!("failed to list roles: {e:?}")),
    };
    let membership = match auth
        .store()
        .find_membership(auth.tenant_id(), user.id)
        .await
    {
        Ok(m) => m,
        Err(_) => auth
            .engine()
            .call()
            .create_membership(auth.tenant_id(), user.id, MembershipStatus::Active, now)
            .await
            .map_err(|e| format!("failed to create {role_name} membership: {e:?}"))?,
    };
    auth.engine()
        .assign_role(membership.id, role_id, now)
        .await
        .map_err(|e| format!("failed to assign {role_name} role: {e:?}"))?;
    Ok(user.id)
}

/// Idempotently creates the `admin` role in `auth`'s tenant if absent and assigns it to `email`.
///
/// # Errors
/// Returns an error string if the user, membership, or role store operations fail.
pub async fn grant_admin_role_by_email(auth: &VaelAuth, email: &str) -> Result<Id, String> {
    grant_named_role_by_email(auth, email, "admin").await
}

/// Idempotently creates the `super_admin` and `admin` roles in `auth`'s tenant if absent and
/// assigns both to `email`.
///
/// # Errors
/// Returns an error string if the user, membership, or role store operations fail.
pub async fn grant_super_admin_role_by_email(auth: &VaelAuth, email: &str) -> Result<Id, String> {
    let uid = grant_named_role_by_email(auth, email, "admin").await?;
    grant_named_role_by_email(auth, email, "super_admin").await?;
    Ok(uid)
}

#[derive(Deserialize)]
struct CreateNamedScopeBody {
    #[serde(default)]
    app_id: Option<String>,
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct CreateGroupBody {
    name: String,
    #[serde(default)]
    external_id: Option<String>,
}

pub(crate) async fn list_roles(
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
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "name");
    let mut predicates = vec!["tenant_id = ?".to_owned()];
    let mut params = vec![tid];
    if let Err(resp) = push_scoped_list_filters(&qp, &query, &mut predicates, &mut params) {
        return resp;
    }
    let where_sql = predicates.join(" AND ");
    let total = count_matching(
        &*pool,
        &format!("SELECT COUNT(*) AS cnt FROM vs_app_role WHERE {where_sql}"),
        &params,
    )
    .await
    .unwrap_or(0);
    let sort_col = match query.sort.as_str() {
        "app_id" => "COALESCE(app_id, '')",
        "created_at" => "created_at",
        "managed_by_app" => "managed_by_app",
        _ => "name",
    };
    let base_sql = format!(
        "SELECT id, app_id, name, description, managed_by_app \
         FROM vs_app_role WHERE {where_sql} ORDER BY {sort_col} {}",
        query.order_sql()
    );
    let sql = apply_paging_clause(pool.dialect(), &base_sql, query.limit, query.offset);
    let Ok(rows) = fetch_all(&*pool, &sql, &params).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let roles = rows_to_roles(&rows);
    ok_json(json!({
        "roles": roles,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

pub(crate) async fn create_role(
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
    let body: CreateNamedScopeBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid role name");
    }
    let app_id = body
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(ref aid) = app_id
        && let Ok((_, true)) = app_registry_flags(&*pool, auth.tenant_id(), aid).await
    {
        return fail(
            StatusCode::FORBIDDEN,
            "roles for this application are managed via declarative app sync",
        );
    }
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            opt_text_param(app_id.as_deref())?,
            text_param(name)?,
            text_param(body.description.trim())?,
            i64_param(0)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_app_role \
         (id, tenant_id, app_id, name, description, managed_by_app, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "role already exists");
    }
    created_json(json!(AppRole {
        id: id.to_string(),
        app_id,
        name: name.to_owned(),
        description: body.description.trim().to_owned(),
        managed_by_app: false,
    }))
}

pub(crate) async fn delete_role(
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
    let Some(raw_id) = request.route("role_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing role_id");
    };
    let Ok(rid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid role_id");
    };
    let Ok(Some(role)) = load_role_in_tenant(&*pool, auth.tenant_id(), rid).await else {
        return fail(StatusCode::NOT_FOUND, "role not found");
    };
    let app_locked = if let Some(ref aid) = role.app_id {
        app_registry_flags(&*pool, auth.tenant_id(), aid)
            .await
            .is_ok_and(|(_, roles_locked)| roles_locked)
    } else {
        false
    };
    if role.managed_by_app || app_locked {
        return fail(
            StatusCode::FORBIDDEN,
            "app-managed roles cannot be deleted manually",
        );
    }
    let (Ok(rp), Ok(tid)) = (id_param(rid), id_param(auth.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_app_role_permission WHERE role_id = ?",
        std::slice::from_ref(&rp),
    )
    .await;
    let _ = exec(
        &*pool,
        "DELETE FROM vs_user_role WHERE tenant_id = ? AND role_id = ?",
        &[tid.clone(), rp.clone()],
    )
    .await;
    let _ = exec(
        &*pool,
        "DELETE FROM vs_group_role WHERE role_id = ?",
        std::slice::from_ref(&rp),
    )
    .await;
    match exec(
        &*pool,
        "DELETE FROM vs_app_role WHERE tenant_id = ? AND id = ?",
        &[tid, rp],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "role not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

pub(crate) async fn list_permissions(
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
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "name");
    let mut predicates = vec!["tenant_id = ?".to_owned()];
    let mut params = vec![tid];
    if let Err(resp) = push_scoped_list_filters(&qp, &query, &mut predicates, &mut params) {
        return resp;
    }
    let where_sql = predicates.join(" AND ");
    let total = count_matching(
        &*pool,
        &format!("SELECT COUNT(*) AS cnt FROM vs_app_permission WHERE {where_sql}"),
        &params,
    )
    .await
    .unwrap_or(0);
    let sort_col = match query.sort.as_str() {
        "app_id" => "COALESCE(app_id, '')",
        "created_at" => "created_at",
        "managed_by_app" => "managed_by_app",
        _ => "name",
    };
    let base_sql = format!(
        "SELECT id, app_id, name, description, managed_by_app \
         FROM vs_app_permission WHERE {where_sql} ORDER BY {sort_col} {}",
        query.order_sql()
    );
    let sql = apply_paging_clause(pool.dialect(), &base_sql, query.limit, query.offset);
    let Ok(rows) = fetch_all(&*pool, &sql, &params).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let permissions = rows_to_permissions(&rows);
    ok_json(json!({
        "permissions": permissions,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

pub(crate) async fn create_permission(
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
    let body: CreateNamedScopeBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid permission name");
    }
    let app_id = body
        .app_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(ref aid) = app_id
        && let Ok((true, _)) = app_registry_flags(&*pool, auth.tenant_id(), aid).await
    {
        return fail(
            StatusCode::FORBIDDEN,
            "permissions for this application are managed via declarative app sync",
        );
    }
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            opt_text_param(app_id.as_deref())?,
            text_param(name)?,
            text_param(body.description.trim())?,
            i64_param(0)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_app_permission \
         (id, tenant_id, app_id, name, description, managed_by_app, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "permission already exists");
    }
    created_json(json!(AppPermission {
        id: id.to_string(),
        app_id,
        name: name.to_owned(),
        description: body.description.trim().to_owned(),
        managed_by_app: false,
    }))
}

pub(crate) async fn delete_permission(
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
    let Some(raw_id) = request.route("perm_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing perm_id");
    };
    let Ok(pid) = Id::parse_str(raw_id) else {
        return fail(StatusCode::BAD_REQUEST, "invalid perm_id");
    };
    let Ok(Some(perm)) = load_permission_in_tenant(&*pool, auth.tenant_id(), pid).await else {
        return fail(StatusCode::NOT_FOUND, "permission not found");
    };
    let app_locked = if let Some(ref aid) = perm.app_id {
        app_registry_flags(&*pool, auth.tenant_id(), aid)
            .await
            .is_ok_and(|(perms_locked, _)| perms_locked)
    } else {
        false
    };
    if perm.managed_by_app || app_locked {
        return fail(
            StatusCode::FORBIDDEN,
            "app-managed permissions cannot be deleted manually",
        );
    }
    let (Ok(pp), Ok(tid)) = (id_param(pid), id_param(auth.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_app_role_permission WHERE permission_id = ?",
        std::slice::from_ref(&pp),
    )
    .await;
    match exec(
        &*pool,
        "DELETE FROM vs_app_permission WHERE tenant_id = ? AND id = ?",
        &[tid, pp],
    )
    .await
    {
        Ok(0) => fail(StatusCode::NOT_FOUND, "permission not found"),
        Ok(_) => no_content(),
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "delete failed"),
    }
}

pub(crate) async fn grant_permission_to_role(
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
    let (Some(raw_role), Some(raw_perm)) = (request.route("role_id"), request.route("perm_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(rid), Ok(pid)) = (Id::parse_str(raw_role), Id::parse_str(raw_perm)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let Ok(Some(role)) = load_role_in_tenant(&*pool, auth.tenant_id(), rid).await else {
        return fail(StatusCode::NOT_FOUND, "role or permission not found");
    };
    if !entity_in_tenant(&*pool, "vs_app_permission", auth.tenant_id(), pid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "role or permission not found");
    }
    let roles_locked = if let Some(ref aid) = role.app_id {
        app_registry_flags(&*pool, auth.tenant_id(), aid)
            .await
            .is_ok_and(|(_, locked)| locked)
    } else {
        false
    };
    if role.managed_by_app || roles_locked {
        return fail(
            StatusCode::FORBIDDEN,
            "permissions on an app-managed role cannot be changed manually",
        );
    }
    let (Ok(rp), Ok(pp)) = (id_param(rid), id_param(pid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_app_role_permission",
        &["role_id", "permission_id"],
        &["role_id", "permission_id"],
        &[rp, pp],
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::BAD_REQUEST,
            "failed to link role and permission",
        );
    }
    no_content()
}

pub(crate) async fn revoke_permission_from_role(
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
    let (Some(raw_role), Some(raw_perm)) = (request.route("role_id"), request.route("perm_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(rid), Ok(pid)) = (Id::parse_str(raw_role), Id::parse_str(raw_perm)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    let Ok(Some(role)) = load_role_in_tenant(&*pool, auth.tenant_id(), rid).await else {
        return fail(StatusCode::NOT_FOUND, "role or permission not found");
    };
    if !entity_in_tenant(&*pool, "vs_app_permission", auth.tenant_id(), pid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "role or permission not found");
    }
    let roles_locked = if let Some(ref aid) = role.app_id {
        app_registry_flags(&*pool, auth.tenant_id(), aid)
            .await
            .is_ok_and(|(_, locked)| locked)
    } else {
        false
    };
    if role.managed_by_app || roles_locked {
        return fail(
            StatusCode::FORBIDDEN,
            "permissions on an app-managed role cannot be changed manually",
        );
    }
    let (Ok(rp), Ok(pp)) = (id_param(rid), id_param(pid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_app_role_permission WHERE role_id = ? AND permission_id = ?",
        &[rp, pp],
    )
    .await;
    no_content()
}

pub(crate) async fn list_role_permissions(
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
    let Some(raw_role) = request.route("role_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing role_id");
    };
    let Ok(rid) = Id::parse_str(raw_role) else {
        return fail(StatusCode::BAD_REQUEST, "invalid role_id");
    };
    if !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "role not found");
    }
    let (Ok(rp), Ok(tid)) = (id_param(rid), id_param(auth.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT p.id, p.app_id, p.name, p.description, p.managed_by_app \
         FROM vs_app_permission p \
         INNER JOIN vs_app_role_permission rp ON rp.permission_id = p.id \
         WHERE p.tenant_id = ? AND rp.role_id = ? ORDER BY p.name ASC",
        &[tid, rp],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    ok_json(json!({ "permissions": rows_to_permissions(&rows) }))
}

pub(crate) async fn list_groups(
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
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "name");
    let mut predicates = vec!["tenant_id = ?".to_owned()];
    let mut params = vec![tid];
    if !query.search.is_empty() {
        let pat = like_pattern(&query.search);
        let (Ok(p1), Ok(p2)) = (text_param(&pat), text_param(&pat)) else {
            return fail(StatusCode::BAD_REQUEST, "invalid search term");
        };
        predicates.push(
            "(LOWER(name) LIKE ? ESCAPE '!' OR LOWER(COALESCE(external_id, '')) LIKE ? ESCAPE '!')"
                .to_owned(),
        );
        params.push(p1);
        params.push(p2);
    }
    let where_sql = predicates.join(" AND ");
    let total = count_matching(
        &*pool,
        &format!("SELECT COUNT(*) AS cnt FROM vs_group WHERE {where_sql}"),
        &params,
    )
    .await
    .unwrap_or(0);
    let sort_col = match query.sort.as_str() {
        "created_at" => "created_at",
        _ => "name",
    };
    let base_sql = format!(
        "SELECT id, name, external_id FROM vs_group WHERE {where_sql} ORDER BY {sort_col} {}",
        query.order_sql()
    );
    let sql = apply_paging_clause(pool.dialect(), &base_sql, query.limit, query.offset);
    let Ok(rows) = fetch_all(&*pool, &sql, &params).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let groups: Vec<RbacGroup> = rows
        .iter()
        .filter_map(|r| {
            let gid = decode_id_cell(r, "id").ok()?;
            Some(RbacGroup {
                id: gid.to_string(),
                name: r.read("name").unwrap_or_default(),
                external_id: r
                    .read::<String>("external_id")
                    .ok()
                    .filter(|s| !s.is_empty()),
            })
        })
        .collect();
    ok_json(json!({
        "groups": groups,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

pub(crate) async fn list_group_members(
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
    let Some(raw_group) = request.route("group_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing group_id");
    };
    let Ok(gid) = Id::parse_str(raw_group) else {
        return fail(StatusCode::BAD_REQUEST, "invalid group_id");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group not found");
    }
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "email");
    let (Ok(gp), Ok(tid)) = (id_param(gid), id_param(auth.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let mut predicates = vec![
        "gm.group_id = ?".to_owned(),
        "u.tenant_id = ?".to_owned(),
        "u.deleted_at IS NULL".to_owned(),
    ];
    let mut params = vec![gp, tid];
    if !query.search.is_empty() {
        let pat = like_pattern(&query.search);
        let Ok(p) = text_param(&pat) else {
            return fail(StatusCode::BAD_REQUEST, "invalid search term");
        };
        predicates.push("LOWER(u.email) LIKE ? ESCAPE '!'".to_owned());
        params.push(p);
    }
    let where_sql = predicates.join(" AND ");
    let from_sql = "FROM vs_group_member gm INNER JOIN auth_user u ON u.id = gm.user_id";
    let total = count_matching(
        &*pool,
        &format!("SELECT COUNT(*) AS cnt {from_sql} WHERE {where_sql}"),
        &params,
    )
    .await
    .unwrap_or(0);
    let base_sql = format!(
        "SELECT u.id, u.email, u.display_name, u.status {from_sql} WHERE {where_sql} ORDER BY u.email {}",
        query.order_sql()
    );
    let sql = apply_paging_clause(pool.dialect(), &base_sql, query.limit, query.offset);
    let Ok(rows) = fetch_all(&*pool, &sql, &params).await else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    let members: Vec<serde_json::Value> = rows
        .iter()
        .filter_map(|r| {
            let uid = decode_id_cell(r, "id").ok()?;
            Some(json!({
                "user_id": uid.to_string(),
                "email": r.read::<String>("email").unwrap_or_default(),
                "display_name": r.read::<Option<String>>("display_name").ok().flatten(),
                "status": r.read::<String>("status").unwrap_or_default(),
            }))
        })
        .collect();
    ok_json(json!({
        "members": members,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

pub(crate) async fn list_group_roles(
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
    let Some(raw_group) = request.route("group_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing group_id");
    };
    let Ok(gid) = Id::parse_str(raw_group) else {
        return fail(StatusCode::BAD_REQUEST, "invalid group_id");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group not found");
    }
    let (Ok(gp), Ok(tid)) = (id_param(gid), id_param(auth.tenant_id())) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let Ok(rows) = fetch_all(
        &*pool,
        "SELECT r.id, r.app_id, r.name, r.description, r.managed_by_app \
         FROM vs_app_role r \
         INNER JOIN vs_group_role gr ON gr.role_id = r.id \
         WHERE r.tenant_id = ? AND gr.group_id = ? ORDER BY r.name ASC",
        &[tid, gp],
    )
    .await
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "query failed");
    };
    ok_json(json!({ "roles": rows_to_roles(&rows) }))
}

pub(crate) async fn list_app_registry(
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
    let qp = query_params(&request);
    let query = ListQuery::from_params(&qp, "app_id");
    let managed_only = qp
        .get("managed")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("managed"));
    let mut entries = list_app_registry_for_tenant(&*pool, auth.tenant_id())
        .await
        .unwrap_or_default();
    if managed_only {
        entries.retain(|e| e.permissions_managed_by_app || e.roles_managed_by_app);
    }
    if !query.search.is_empty() {
        entries.retain(|e| {
            e.app_id.to_ascii_lowercase().contains(&query.search)
                || e.display_name.to_ascii_lowercase().contains(&query.search)
        });
    }
    let total = entries.len() as u64;
    let start = usize::try_from(query.offset).unwrap_or(usize::MAX);
    let len = usize::try_from(query.limit).unwrap_or(25);
    let apps: Vec<AppRegistryEntry> = if start >= entries.len() {
        Vec::new()
    } else {
        entries.into_iter().skip(start).take(len).collect()
    };
    ok_json(json!({
        "apps": apps,
        "total": total,
        "limit": query.limit,
        "offset": query.offset,
    }))
}

const fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct SyncPermissionSpec {
    name: String,
    #[serde(default)]
    description: String,
}

#[derive(Deserialize)]
struct SyncRoleSpec {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    permissions: Vec<String>,
}

#[derive(Deserialize)]
struct SyncAppRbacBody {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    launch_url: Option<String>,
    #[serde(default = "default_true")]
    manage_permissions: bool,
    #[serde(default)]
    manage_roles: bool,
    #[serde(default)]
    permissions: Vec<SyncPermissionSpec>,
    #[serde(default)]
    roles: Vec<SyncRoleSpec>,
}

async fn authorize_app_sync(
    state: &VaelspireState,
    auth: &VaelAuth,
    pool: &dyn Pool,
    request: &Request,
    app_id: &str,
) -> Result<Id, Response> {
    if let Some(bearer) = extract_bearer_token(request.headers()) {
        if let Ok(claims) = verify_agent_jwt_active(state, Some(pool), bearer).await
            && claims.client_id.as_deref() == Some(app_id)
        {
            if let Some(raw_tid) = claims.tenant_id.as_deref()
                && let Ok(parsed) = Id::parse_str(raw_tid)
            {
                return Ok(parsed);
            }
            return resolve_request_auth(auth, request)
                .await
                .map(|a| a.tenant_id());
        }
        if state.config.enable_oidc
            && let Ok(info) = state.oidc.introspect(bearer, Timestamp::now_utc())
            && info.active
            && info.client_id.as_deref() == Some(app_id)
        {
            if let Some(raw_tid) = info.tenant_id.as_deref()
                && let Ok(parsed) = Id::parse_str(raw_tid)
            {
                return Ok(parsed);
            }
            return resolve_request_auth(auth, request)
                .await
                .map(|a| a.tenant_id());
        }
    }
    require_admin(auth, Some(pool), request)
        .await
        .map(|(scoped, _)| scoped.tenant_id())
}

async fn upsert_managed_permission(
    pool: &dyn Pool,
    tenant_id: Id,
    app_id: &str,
    name: &str,
    description: &str,
    now: &str,
) -> Result<Id, Response> {
    let (Ok(tid), Ok(aid), Ok(name_p), Ok(desc_p)) = (
        id_param(tenant_id),
        text_param(app_id),
        text_param(name),
        text_param(description),
    ) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let existing = fetch_all(
        pool,
        "SELECT id FROM vs_app_permission WHERE tenant_id = ? AND app_id = ? AND name = ? LIMIT 1",
        &[tid.clone(), aid.clone(), name_p.clone()],
    )
    .await
    .map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "permission lookup failed",
        )
    })?;
    if let Some(row) = existing.first()
        && let Ok(pid) = decode_id_cell(row, "id")
    {
        let Ok(pid_p) = id_param(pid) else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
        };
        let _ = exec(
            pool,
            "UPDATE vs_app_permission SET description = ?, managed_by_app = 1 WHERE id = ?",
            &[desc_p, pid_p],
        )
        .await;
        return Ok(pid);
    }
    let id = Id::now_v7();
    let (Ok(id_p), Ok(managed_p), Ok(now_p)) = (id_param(id), i64_param(1), text_param(now)) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    exec(
        pool,
        "INSERT INTO vs_app_permission \
         (id, tenant_id, app_id, name, description, managed_by_app, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
        &[id_p, tid, aid, name_p, desc_p, managed_p, now_p],
    )
    .await
    .map_err(|_| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to write permission",
        )
    })?;
    Ok(id)
}

async fn prune_stale_app_permissions(
    pool: &dyn Pool,
    tenant_id: Id,
    app_id: &str,
    keep_names: &BTreeSet<String>,
) -> usize {
    let (Ok(tid), Ok(aid)) = (id_param(tenant_id), text_param(app_id)) else {
        return 0;
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT id, name FROM vs_app_permission WHERE tenant_id = ? AND app_id = ? AND managed_by_app = 1",
        &[tid.clone(), aid],
    )
    .await
    else {
        return 0;
    };
    let mut removed = 0usize;
    for row in &rows {
        let Ok(name) = row.read::<String>("name") else {
            continue;
        };
        if keep_names.contains(&name) {
            continue;
        }
        let Ok(pid) = decode_id_cell(row, "id") else {
            continue;
        };
        let Ok(pp) = id_param(pid) else {
            continue;
        };
        let _ = exec(
            pool,
            "DELETE FROM vs_app_role_permission WHERE permission_id = ?",
            std::slice::from_ref(&pp),
        )
        .await;
        if exec(
            pool,
            "DELETE FROM vs_app_permission WHERE tenant_id = ? AND id = ?",
            &[tid.clone(), pp],
        )
        .await
        .is_ok_and(|n| n > 0)
        {
            removed += 1;
        }
    }
    removed
}

async fn upsert_managed_role_and_grants(
    pool: &dyn Pool,
    tenant_id: Id,
    app_id: &str,
    spec: &SyncRoleSpec,
    perm_ids_by_name: &BTreeMap<String, Id>,
    now: &str,
) -> Result<Id, Response> {
    let name = spec.name.trim();
    let desc = spec.description.trim();
    let (Ok(tid), Ok(aid), Ok(name_p), Ok(desc_p)) = (
        id_param(tenant_id),
        text_param(app_id),
        text_param(name),
        text_param(desc),
    ) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let existing = fetch_all(
        pool,
        "SELECT id FROM vs_app_role WHERE tenant_id = ? AND app_id = ? AND name = ? LIMIT 1",
        &[tid.clone(), aid.clone(), name_p.clone()],
    )
    .await
    .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "role lookup failed"))?;
    let role_id = if let Some(row) = existing.first()
        && let Ok(rid) = decode_id_cell(row, "id")
    {
        let Ok(rp) = id_param(rid) else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
        };
        let _ = exec(
            pool,
            "UPDATE vs_app_role SET description = ?, managed_by_app = 1 WHERE id = ?",
            &[desc_p, rp],
        )
        .await;
        rid
    } else {
        let rid = Id::now_v7();
        let (Ok(rp), Ok(managed_p), Ok(now_p)) = (id_param(rid), i64_param(1), text_param(now))
        else {
            return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
        };
        exec(
            pool,
            "INSERT INTO vs_app_role \
             (id, tenant_id, app_id, name, description, managed_by_app, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            &[rp, tid, aid, name_p, desc_p, managed_p, now_p],
        )
        .await
        .map_err(|_| fail(StatusCode::INTERNAL_SERVER_ERROR, "failed to write role"))?;
        rid
    };
    let Ok(rp) = id_param(role_id) else {
        return Err(fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error"));
    };
    let _ = exec(
        pool,
        "DELETE FROM vs_app_role_permission WHERE role_id = ?",
        std::slice::from_ref(&rp),
    )
    .await;
    for perm_name in &spec.permissions {
        if let Some(&pid) = perm_ids_by_name.get(perm_name.trim())
            && let Ok(pp) = id_param(pid)
        {
            let _ = exec_insert_ignore(
                pool,
                "vs_app_role_permission",
                &["role_id", "permission_id"],
                &["role_id", "permission_id"],
                &[rp.clone(), pp],
            )
            .await;
        }
    }
    Ok(role_id)
}

async fn prune_stale_app_roles(
    pool: &dyn Pool,
    tenant_id: Id,
    app_id: &str,
    keep_names: &BTreeSet<String>,
) -> usize {
    let (Ok(tid), Ok(aid)) = (id_param(tenant_id), text_param(app_id)) else {
        return 0;
    };
    let Ok(rows) = fetch_all(
        pool,
        "SELECT id, name FROM vs_app_role WHERE tenant_id = ? AND app_id = ? AND managed_by_app = 1",
        &[tid.clone(), aid],
    )
    .await
    else {
        return 0;
    };
    let mut removed = 0usize;
    for row in &rows {
        let Ok(name) = row.read::<String>("name") else {
            continue;
        };
        if keep_names.contains(&name) {
            continue;
        }
        let Ok(rid) = decode_id_cell(row, "id") else {
            continue;
        };
        let Ok(rp) = id_param(rid) else {
            continue;
        };
        let _ = exec(
            pool,
            "DELETE FROM vs_app_role_permission WHERE role_id = ?",
            std::slice::from_ref(&rp),
        )
        .await;
        let _ = exec(
            pool,
            "DELETE FROM vs_user_role WHERE tenant_id = ? AND role_id = ?",
            &[tid.clone(), rp.clone()],
        )
        .await;
        let _ = exec(
            pool,
            "DELETE FROM vs_group_role WHERE role_id = ?",
            std::slice::from_ref(&rp),
        )
        .await;
        if exec(
            pool,
            "DELETE FROM vs_app_role WHERE tenant_id = ? AND id = ?",
            &[tid.clone(), rp],
        )
        .await
        .is_ok_and(|n| n > 0)
        {
            removed += 1;
        }
    }
    removed
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn sync_app_rbac(
    state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    let Some(raw_app) = request.route("app_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing app_id");
    };
    let app_id = raw_app.trim().to_owned();
    if app_id.is_empty() || app_id.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid app_id");
    }
    let tenant_id = match authorize_app_sync(&state, &auth, &*pool, &request, &app_id).await {
        Ok(tid) => tid,
        Err(resp) => return resp,
    };
    let body: SyncAppRbacBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(resp) => return resp,
    };
    if let Some(ref url_raw) = body.launch_url {
        let trimmed = url_raw.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with("https://")
            && !trimmed.starts_with("http://")
            && !trimmed.starts_with('/')
        {
            return fail(
                StatusCode::BAD_REQUEST,
                "launch_url must start with https://, http://, or /",
            );
        }
    }
    for p in &body.permissions {
        let n = p.name.trim();
        if n.is_empty() || n.len() > 128 {
            return fail(StatusCode::BAD_REQUEST, "invalid permission name in sync");
        }
    }
    for r in &body.roles {
        let n = r.name.trim();
        if n.is_empty() || n.len() > 128 {
            return fail(StatusCode::BAD_REQUEST, "invalid role name in sync");
        }
    }

    let now = Timestamp::now_utc().to_string();
    let existing_reg = list_app_registry_for_tenant(&*pool, tenant_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|e| e.app_id == app_id);
    let display_name = body.display_name.as_deref().map(str::trim).map_or_else(
        || {
            existing_reg
                .as_ref()
                .map_or_else(|| app_id.clone(), |e| e.display_name.clone())
        },
        ToOwned::to_owned,
    );
    let description = body.description.as_deref().map(str::trim).map_or_else(
        || {
            existing_reg
                .as_ref()
                .map_or_default(|e| e.description.clone())
        },
        ToOwned::to_owned,
    );
    let launch_url = body.launch_url.as_deref().map(str::trim).map_or_else(
        || {
            existing_reg
                .as_ref()
                .and_then(|e| e.launch_url.clone())
                .unwrap_or_default()
        },
        ToOwned::to_owned,
    );

    let Ok(reg_params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(tenant_id)?,
            text_param(&app_id)?,
            text_param(&display_name)?,
            text_param(&description)?,
            text_param(&launch_url)?,
            i64_param(i64::from(body.manage_permissions))?,
            i64_param(i64::from(body.manage_roles))?,
            text_param(&now)?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_upsert(
        &*pool,
        "vs_app_registry",
        &[
            "tenant_id",
            "app_id",
            "display_name",
            "description",
            "launch_url",
            "permissions_managed_by_app",
            "roles_managed_by_app",
            "last_synced_at",
            "updated_at",
        ],
        &["tenant_id", "app_id"],
        &[
            "display_name",
            "description",
            "launch_url",
            "permissions_managed_by_app",
            "roles_managed_by_app",
            "last_synced_at",
            "updated_at",
        ],
        &reg_params,
    )
    .await
    .is_err()
    {
        return fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update app registry",
        );
    }

    let mut perm_ids_by_name = BTreeMap::new();
    let mut synced_permissions = 0usize;
    let mut removed_permissions = 0usize;
    if body.manage_permissions || !body.permissions.is_empty() {
        let mut keep_perms = BTreeSet::new();
        for p in &body.permissions {
            let name = p.name.trim().to_owned();
            let pid = match upsert_managed_permission(
                &*pool,
                tenant_id,
                &app_id,
                &name,
                p.description.trim(),
                &now,
            )
            .await
            {
                Ok(id) => id,
                Err(resp) => return resp,
            };
            perm_ids_by_name.insert(name.clone(), pid);
            keep_perms.insert(name);
            synced_permissions += 1;
        }
        if body.manage_permissions {
            removed_permissions =
                prune_stale_app_permissions(&*pool, tenant_id, &app_id, &keep_perms).await;
        }
    }

    let mut synced_roles = 0usize;
    let mut removed_roles = 0usize;
    if body.manage_roles {
        let mut keep_roles = BTreeSet::new();
        for r in &body.roles {
            let name = r.name.trim().to_owned();
            if let Err(resp) = upsert_managed_role_and_grants(
                &*pool,
                tenant_id,
                &app_id,
                r,
                &perm_ids_by_name,
                &now,
            )
            .await
            {
                return resp;
            }
            keep_roles.insert(name);
            synced_roles += 1;
        }
        removed_roles = prune_stale_app_roles(&*pool, tenant_id, &app_id, &keep_roles).await;
    }

    let registry = list_app_registry_for_tenant(&*pool, tenant_id)
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|e| e.app_id == app_id);

    ok_json(json!({
        "synced_permissions": synced_permissions,
        "removed_permissions": removed_permissions,
        "synced_roles": synced_roles,
        "removed_roles": removed_roles,
        "registry": registry,
    }))
}

pub(crate) async fn create_group(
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
    let body: CreateGroupBody = match parse_json_body(request).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let name = body.name.trim();
    if name.is_empty() || name.len() > 128 {
        return fail(StatusCode::BAD_REQUEST, "invalid group name");
    }
    let id = Id::now_v7();
    let now = Timestamp::now_utc().to_string();
    let ext = body
        .external_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let Ok(params) = (|| -> Result<_, neotales_dbapi::DbError> {
        Ok([
            id_param(id)?,
            id_param(auth.tenant_id())?,
            text_param(name)?,
            opt_text_param(ext.as_deref())?,
            text_param(&now)?,
        ])
    })() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec(
        &*pool,
        "INSERT INTO vs_group (id, tenant_id, name, external_id, created_at) VALUES (?, ?, ?, ?, ?)",
        &params,
    )
    .await
    .is_err()
    {
        return fail(StatusCode::CONFLICT, "group already exists");
    }
    created_json(json!(RbacGroup {
        id: id.to_string(),
        name: name.to_owned(),
        external_id: ext,
    }))
}

pub(crate) async fn add_group_member(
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
    let (Some(raw_group), Some(raw_user)) = (request.route("group_id"), request.route("user_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(gid), Ok(uid)) = (Id::parse_str(raw_group), Id::parse_str(raw_user)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
        || !user_in_tenant(&*pool, auth.tenant_id(), uid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group or user not found");
    }
    let (Ok(gp), Ok(up)) = (id_param(gid), id_param(uid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_group_member",
        &["group_id", "user_id"],
        &["group_id", "user_id"],
        &[gp, up],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "failed to add user to group");
    }
    no_content()
}

pub(crate) async fn remove_group_member(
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
    let (Some(raw_group), Some(raw_user)) = (request.route("group_id"), request.route("user_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(gid), Ok(uid)) = (Id::parse_str(raw_group), Id::parse_str(raw_user)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group not found");
    }
    let (Ok(gp), Ok(up)) = (id_param(gid), id_param(uid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    let _ = exec(
        &*pool,
        "DELETE FROM vs_group_member WHERE group_id = ? AND user_id = ?",
        &[gp, up],
    )
    .await;
    no_content()
}

pub(crate) async fn assign_role_to_group(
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
    let (Some(raw_group), Some(raw_role)) = (request.route("group_id"), request.route("role_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(gid), Ok(rid)) = (Id::parse_str(raw_group), Id::parse_str(raw_role)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !entity_in_tenant(&*pool, "vs_group", auth.tenant_id(), gid)
        .await
        .unwrap_or(false)
        || !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "group or role not found");
    }
    let (Ok(gp), Ok(rp)) = (id_param(gid), id_param(rid)) else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_group_role",
        &["group_id", "role_id"],
        &["group_id", "role_id"],
        &[gp, rp],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "failed to assign role to group");
    }
    no_content()
}

pub(crate) async fn assign_role_to_user(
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
    let (Some(raw_user), Some(raw_role)) = (request.route("user_id"), request.route("role_id"))
    else {
        return fail(StatusCode::BAD_REQUEST, "missing route params");
    };
    let (Ok(uid), Ok(rid)) = (Id::parse_str(raw_user), Id::parse_str(raw_role)) else {
        return fail(StatusCode::BAD_REQUEST, "invalid identifier");
    };
    if !user_in_tenant(&*pool, auth.tenant_id(), uid)
        .await
        .unwrap_or(false)
        || !entity_in_tenant(&*pool, "vs_app_role", auth.tenant_id(), rid)
            .await
            .unwrap_or(false)
    {
        return fail(StatusCode::NOT_FOUND, "user or role not found");
    }
    let (Ok(tid), Ok(up), Ok(rp)) = (id_param(auth.tenant_id()), id_param(uid), id_param(rid))
    else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "parameter error");
    };
    if exec_insert_ignore(
        &*pool,
        "vs_user_role",
        &["tenant_id", "user_id", "role_id"],
        &["tenant_id", "user_id", "role_id"],
        &[tid, up, rp],
    )
    .await
    .is_err()
    {
        return fail(StatusCode::BAD_REQUEST, "failed to assign role to user");
    }
    no_content()
}

pub(crate) async fn get_effective_access(
    _state: Inject<VaelspireState>,
    auth: Inject<VaelAuth>,
    dbapi: Inject<DbapiManager>,
    request: Request,
) -> Response {
    let (auth, caller) = match require_user(&auth, &request).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let Some(raw_user) = request.route("user_id") else {
        return fail(StatusCode::BAD_REQUEST, "missing user_id");
    };
    let Ok(uid) = Id::parse_str(raw_user) else {
        return fail(StatusCode::BAD_REQUEST, "invalid user identifier");
    };
    let Ok(pool) = dbapi.default_pool() else {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "database unavailable");
    };
    if caller.id != uid {
        if !user_is_admin(&auth, Some(&*pool), &caller).await {
            return fail(
                StatusCode::FORBIDDEN,
                "forbidden: admin role required to inspect another user",
            );
        }
        if !user_in_tenant(&*pool, auth.tenant_id(), uid)
            .await
            .unwrap_or(false)
        {
            return fail(StatusCode::NOT_FOUND, "user not found");
        }
    }
    let app_id = query_params(&request)
        .get("app_id")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    match resolve_effective_access(&*pool, auth.tenant_id(), uid, app_id.as_deref()).await {
        Ok(access) => ok_json(json!(access)),
        Err(_) => fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to resolve access",
        ),
    }
}

fn rows_to_roles(rows: &[neotales_dbapi::Row]) -> Vec<AppRole> {
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(AppRole {
                id,
                app_id: r.read::<String>("app_id").ok().filter(|s| !s.is_empty()),
                name: r.read("name").unwrap_or_default(),
                description: r.read("description").unwrap_or_default(),
                managed_by_app: r.read::<i64>("managed_by_app").unwrap_or(0) != 0,
            })
        })
        .collect()
}

fn rows_to_permissions(rows: &[neotales_dbapi::Row]) -> Vec<AppPermission> {
    rows.iter()
        .filter_map(|r| {
            let id = decode_id_cell(r, "id").ok()?.to_string();
            Some(AppPermission {
                id,
                app_id: r.read::<String>("app_id").ok().filter(|s| !s.is_empty()),
                name: r.read("name").unwrap_or_default(),
                description: r.read("description").unwrap_or_default(),
                managed_by_app: r.read::<i64>("managed_by_app").unwrap_or(0) != 0,
            })
        })
        .collect()
}
