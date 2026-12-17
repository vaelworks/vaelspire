//! Integration tests for passkey discovery/registration, Super Admin / Tenant Admin / User
//! tiers, user app portal, lightweight admin dashboard, paginated directory & tenant management,
//! and declarative application RBAC sync locks.

use laravel::testing::prelude::*;
use serde_json::json;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-portal-rbac-sync";

async fn sign_up_and_in(
    app: &laravel::Application,
    email: &str,
    password: &str,
) -> laravel::testing::TestResponse {
    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": email, "password": password }))
        .await;
    signin.assert_status(200);
    signin
}

#[cfg(feature = "passkey")]
#[tokio::test]
async fn passkey_feature_enabled_mounts_routes_and_advertises_discovery() {
    let app = build_application(VaelspireBootstrapConfig::for_testing()).expect("app");
    let disc = app.get("/.well-known/vaelspire").await;
    disc.assert_status(200);
    assert_eq!(disc.json()["passkey"]["enabled"], json!(true));

    let signin = sign_up_and_in(&app, "passkey-user@acme.test", "StrongPasskeyPass123!").await;
    let begin = app
        .post("/passkey/register/begin")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({}))
        .await;
    begin.assert_status(200);
    assert!(begin.json().get("publicKey").is_some());
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn portal_tiers_dashboard_paginated_users_and_super_admin_tenants_work() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_oidc = true;
    cfg.enable_proxy_apps = true;
    cfg.enable_bots = true;
    let app = build_application(cfg).expect("app");

    let super_in = sign_up_and_in(&app, "root-super@acme.test", "SuperAdminPass123!").await;
    let tenant_in = sign_up_and_in(&app, "org-admin@acme.test", "TenantAdminPass123!").await;
    let user_in = sign_up_and_in(&app, "alice-member@acme.test", "RegularUserPass123!").await;

    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_super_admin_role_by_email(&auth, "root-super@acme.test")
        .await
        .expect("grant super_admin");
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "org-admin@acme.test")
        .await
        .expect("grant admin");

    // 1. /portal/me exposes exact tier
    let super_me = app.get("/portal/me").with_cookies_from(&super_in).await;
    super_me.assert_status(200);
    assert_eq!(super_me.json()["tier"], json!("super_admin"));
    assert_eq!(super_me.json()["is_super_admin"], json!(true));

    let admin_me = app.get("/portal/me").with_cookies_from(&tenant_in).await;
    admin_me.assert_status(200);
    assert_eq!(admin_me.json()["tier"], json!("tenant_admin"));
    assert_eq!(admin_me.json()["is_super_admin"], json!(false));

    let user_me = app.get("/portal/me").with_cookies_from(&user_in).await;
    user_me.assert_status(200);
    assert_eq!(user_me.json()["tier"], json!("user"));
    assert_eq!(user_me.json()["is_admin"], json!(false));
    let alice_id = user_me.json()["user"]["id"].as_str().unwrap().to_owned();

    // 2. Register an OIDC app and a role-gated proxy app.
    app.post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({
            "client_id": "portal-app",
            "name": "Portal App",
            "confidential": true,
            "redirect_uris": ["https://portal.acme.test/cb"],
            "allowed_scopes": ["openid", "profile"]
        }))
        .await
        .assert_status(201);

    app.post("/admin/proxy/apps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({
            "slug": "finance-ledgers",
            "name": "Finance Ledgers",
            "external_host": "finance.acme.test",
            "path_prefix": "/",
            "required_roles": ["finance"],
            "enabled": true
        }))
        .await
        .assert_status(201);

    let apps_before = app.get("/portal/apps").with_cookies_from(&user_in).await;
    apps_before.assert_status(200);
    let before_names: Vec<String> = apps_before.json()["apps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["name"].as_str().map(ToOwned::to_owned))
        .collect();
    assert!(before_names.contains(&"Portal App".to_owned()));
    assert!(!before_names.contains(&"Finance Ledgers".to_owned()));

    let finance_role_id = app
        .post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({ "name": "finance", "description": "Finance team" }))
        .await
        .json()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    app.post(format!(
        "/admin/rbac/users/{alice_id}/roles/{finance_role_id}"
    ))
    .cookie("neotales.csrf", CSRF)
    .header("x-csrf-token", CSRF)
    .with_cookies_from(&super_in)
    .await
    .assert_status(204);

    let apps_after = app.get("/portal/apps").with_cookies_from(&user_in).await;
    apps_after.assert_status(200);
    let after_names: Vec<String> = apps_after.json()["apps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["name"].as_str().map(ToOwned::to_owned))
        .collect();
    assert!(after_names.contains(&"Finance Ledgers".to_owned()));

    // 3. Dashboard counts differ cleanly by super_admin vs tenant_admin
    let dash_super = app
        .get("/admin/dashboard")
        .with_cookies_from(&super_in)
        .await;
    dash_super.assert_status(200);
    assert_eq!(dash_super.json()["user_count"], json!(3));
    assert!(dash_super.json()["tenant_count"].as_i64().unwrap() >= 1);

    let dash_tenant = app
        .get("/admin/dashboard")
        .with_cookies_from(&tenant_in)
        .await;
    dash_tenant.assert_status(200);
    assert!(dash_tenant.json()["tenant_count"].is_null());

    // 4. Capped / paginated / filtered /admin/users
    let users_page = app
        .get("/admin/users?limit=2&offset=0&sort=email&order=asc")
        .with_cookies_from(&tenant_in)
        .await;
    users_page.assert_status(200);
    assert_eq!(users_page.json()["total"], json!(3));
    assert_eq!(users_page.json()["limit"], json!(2));
    assert_eq!(users_page.json()["users"].as_array().unwrap().len(), 2);

    let capped = app
        .get("/admin/users?limit=500")
        .with_cookies_from(&tenant_in)
        .await;
    capped.assert_status(200);
    assert_eq!(capped.json()["limit"], json!(100));

    // 5. Super Admin tenants + x-vael-admin-tenant switching + non-super 403 isolation
    app.get("/super/tenants")
        .with_cookies_from(&tenant_in)
        .await
        .assert_status(403);

    let created_tenant = app
        .post("/super/tenants")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({ "slug": "acme-sub" }))
        .await;
    created_tenant.assert_status(201);
    let acme_id = created_tenant.json()["tenant"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let tenants_list = app.get("/super/tenants").with_cookies_from(&super_in).await;
    tenants_list.assert_status(200);
    assert!(
        tenants_list.json()["tenants"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["slug"] == "acme-sub")
    );

    // Super admin switches into acme-sub and creates a role isolated to acme-sub
    app.post("/admin/rbac/roles")
        .header("x-vael-admin-tenant", "acme-sub")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({ "name": "acme-only-role" }))
        .await
        .assert_status(201);

    let acme_roles = app
        .get("/admin/rbac/roles?q=acme-only")
        .header("x-vael-admin-tenant", "acme-sub")
        .with_cookies_from(&super_in)
        .await;
    acme_roles.assert_status(200);
    assert_eq!(acme_roles.json()["total"], json!(1));

    // Non-super tenant admin cannot target acme-sub
    app.get("/admin/rbac/roles")
        .header("x-vael-admin-tenant", "acme-sub")
        .with_cookies_from(&tenant_in)
        .await
        .assert_status(403);

    // Suspend & reactivate acme-sub
    app.patch(format!("/super/tenants/{acme_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({ "status": "suspended" }))
        .await
        .assert_status(200);
    app.patch(format!("/super/tenants/{acme_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&super_in)
        .json(json!({ "status": "active" }))
        .await
        .assert_status(200);
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn declarative_app_rbac_sync_locks_mutations_while_preserving_assignment_and_pruning() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_oidc = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "sync-admin@acme.test", "SyncAdminPass123!").await;
    let member_in = sign_up_and_in(&app, "sync-member@acme.test", "SyncMemberPass123!").await;

    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "sync-admin@acme.test")
        .await
        .expect("grant admin");
    let target_uid = app
        .get("/portal/me")
        .with_cookies_from(&member_in)
        .await
        .json()["user"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Register OIDC client crm-app so it can authenticate via client_credentials Bearer token
    let client_res = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "client_id": "crm-app",
            "name": "CRM App",
            "confidential": true,
            "redirect_uris": ["https://crm.acme.test/cb"],
            "allowed_scopes": ["openid", "profile", "rbac:sync"]
        }))
        .await;
    client_res.assert_status(201);
    let client_secret = client_res.json()["client_secret"]
        .as_str()
        .unwrap()
        .to_owned();

    let token_res = app
        .post("/oauth2/token")
        .form(vec![
            ("grant_type", "client_credentials"),
            ("client_id", "crm-app"),
            ("client_secret", client_secret.as_str()),
            ("scope", "rbac:sync"),
        ])
        .await;
    token_res.assert_status(200);
    let access_token = token_res.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // App pushes its own permissions & roles using its OAuth client Bearer token
    let sync1 = app
        .post("/apps/crm-app/rbac/sync")
        .header("authorization", format!("Bearer {access_token}"))
        .json(json!({
            "display_name": "CRM Enterprise",
            "launch_url": "https://crm.acme.test",
            "manage_permissions": true,
            "manage_roles": true,
            "permissions": [
                { "name": "deals:read", "description": "Read CRM deals" },
                { "name": "deals:write", "description": "Edit CRM deals" }
            ],
            "roles": [
                {
                    "name": "crm-viewer",
                    "description": "Read-only CRM user",
                    "permissions": ["deals:read"]
                }
            ]
        }))
        .await;
    sync1.assert_status(200);
    assert_eq!(sync1.json()["synced_permissions"], json!(2));
    assert_eq!(sync1.json()["synced_roles"], json!(1));

    let roles_res = app
        .get("/admin/rbac/roles?app_id=crm-app&managed_by=app")
        .with_cookies_from(&admin_in)
        .await;
    roles_res.assert_status(200);
    assert_eq!(roles_res.json()["total"], json!(1));
    assert_eq!(roles_res.json()["roles"][0]["managed_by_app"], json!(true));
    let crm_role_id = roles_res.json()["roles"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let perms_res = app
        .get("/admin/rbac/permissions?app_id=crm-app")
        .with_cookies_from(&admin_in)
        .await;
    perms_res.assert_status(200);
    let deal_write_id = perms_res.json()["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "deals:write")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Admin CANNOT manually create or delete permissions/roles for crm-app or modify role grants
    app.post("/admin/rbac/permissions")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({ "app_id": "crm-app", "name": "rogue:perm" }))
        .await
        .assert_status(403);
    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({ "app_id": "crm-app", "name": "rogue-role" }))
        .await
        .assert_status(403);
    app.delete(format!("/admin/rbac/permissions/{deal_write_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await
        .assert_status(403);
    app.delete(format!("/admin/rbac/roles/{crm_role_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await
        .assert_status(403);
    app.post(format!(
        "/admin/rbac/roles/{crm_role_id}/permissions/{deal_write_id}"
    ))
    .cookie("neotales.csrf", CSRF)
    .header("x-csrf-token", CSRF)
    .with_cookies_from(&admin_in)
    .await
    .assert_status(403);

    // Admin CAN still assign the app-managed role to users & groups!
    app.post(format!(
        "/admin/rbac/users/{target_uid}/roles/{crm_role_id}"
    ))
    .cookie("neotales.csrf", CSRF)
    .header("x-csrf-token", CSRF)
    .with_cookies_from(&admin_in)
    .await
    .assert_status(204);

    let eff = app
        .get(format!(
            "/admin/rbac/users/{target_uid}/effective?app_id=crm-app"
        ))
        .with_cookies_from(&admin_in)
        .await;
    eff.assert_status(200);
    assert!(
        eff.json()["roles"]
            .as_array()
            .unwrap()
            .contains(&json!("crm-app:crm-viewer"))
    );
    assert!(
        eff.json()["permissions"]
            .as_array()
            .unwrap()
            .contains(&json!("crm-app:deals:read"))
    );

    // Re-sync dropping deals:write -> prunes stale permission cleanly
    let sync2 = app
        .post("/apps/crm-app/rbac/sync")
        .header("authorization", format!("Bearer {access_token}"))
        .json(json!({
            "manage_permissions": true,
            "manage_roles": true,
            "permissions": [
                { "name": "deals:read", "description": "Read CRM deals" }
            ],
            "roles": [
                {
                    "name": "crm-viewer",
                    "description": "Read-only CRM user",
                    "permissions": ["deals:read"]
                }
            ]
        }))
        .await;
    sync2.assert_status(200);
    assert_eq!(sync2.json()["removed_permissions"], json!(1));
}
