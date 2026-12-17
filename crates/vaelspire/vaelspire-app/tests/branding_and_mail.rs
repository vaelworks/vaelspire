//! Integration tests for customizable Universal Login branding and per-tenant mail providers.

use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};
use vaelx_laravel_dbapi::DbapiManager;

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-branding-mail";

#[derive(Debug, Clone)]
struct CapturedMailReq {
    path: String,
    auth: String,
    postmark_token: String,
    body: String,
}

async fn spawn_mock_mail_server() -> (String, Arc<Mutex<Vec<CapturedMailReq>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock mail server");
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = Arc::clone(&captured);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0_u8; 4096];
                while let Ok(n) = stream.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers_str = String::from_utf8_lossy(&buf[..pos]).into_owned();
                        let cl = headers_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + cl {
                            let mut lines = headers_str.lines();
                            let req_line = lines.next().unwrap_or("");
                            let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
                            let mut auth = String::new();
                            let mut postmark_token = String::new();
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.eq_ignore_ascii_case("authorization") {
                                        v.trim().clone_into(&mut auth);
                                    } else if k.eq_ignore_ascii_case("x-postmark-server-token") {
                                        v.trim().clone_into(&mut postmark_token);
                                    }
                                }
                            }
                            let body =
                                String::from_utf8_lossy(&buf[pos + 4..pos + 4 + cl]).into_owned();
                            cap.lock().unwrap().push(CapturedMailReq {
                                path,
                                auth,
                                postmark_token,
                                body,
                            });
                            break;
                        }
                    }
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                    )
                    .await;
            });
        }
    });

    (format!("http://{addr}"), captured)
}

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

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn universal_login_branding_crud_validation_and_provider_ordering() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_org_portal = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "branding-admin@acme.test", "BrandingAdmin123!").await;
    let user_in = sign_up_and_in(&app, "branding-user@acme.test", "BrandingUser123!").await;

    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "branding-admin@acme.test")
        .await
        .expect("grant admin");

    // 1. Default public branding reflects Obsidian Forge defaults & unknown tenant yields 404.
    let def = app.get("/auth/branding").await;
    def.assert_status(200);
    assert_eq!(def.json()["branding"]["customized"], json!(false));
    assert_eq!(def.json()["branding"]["layout"], json!("centered"));
    assert_eq!(
        def.json()["branding"]["login_methods"]["show_password"],
        json!(true)
    );
    app.get("/auth/branding?tenant=nonexistent-tenant-999")
        .await
        .assert_status(404);

    // 2. Non-admin users cannot access admin branding endpoints.
    app.get("/admin/branding")
        .with_cookies_from(&user_in)
        .await
        .assert_status(403);
    app.put("/admin/branding")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_in)
        .json(json!({ "brand_name": "Nope" }))
        .await
        .assert_status(403);

    // 3. Register two OIDC IdPs to test provider ordering on the public login page.
    let p1 = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Alpha SSO",
            "protocol": "oidc",
            "issuer_url": "https://alpha.example.test",
            "client_id": "alpha-client",
            "enabled": true
        }))
        .await;
    p1.assert_status(201);
    let p1_id = p1.json()["id"].as_str().unwrap().to_owned();

    let p2 = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Zulu SSO",
            "protocol": "oidc",
            "issuer_url": "https://zulu.example.test",
            "client_id": "zulu-client",
            "enabled": true
        }))
        .await;
    p2.assert_status(201);
    let p2_id = p2.json()["id"].as_str().unwrap().to_owned();

    // 4. Reject unsafe URLs, bad colors, invalid layout, and unsafe CSS variable keys/values.
    for bad_payload in [
        json!({ "logo_url": "javascript:alert(1)" }),
        json!({ "accent_color": "#xyz" }),
        json!({ "layout": "custom-raw-html" }),
        json!({ "custom_css_vars": { "--not-vs-var": "#fff" } }),
        json!({ "custom_css_vars": { "--vs-bg": "url(https://evil.test/x.png)" } }),
    ] {
        app.put("/admin/branding")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin_in)
            .json(bad_payload)
            .await
            .assert_status(400);
    }

    // 5. Save valid Universal Login customization and verify public resolution + SSO ordering.
    let save = app
        .put("/admin/branding")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "brand_name": "Acme Forge Identity",
            "tagline": "Enterprise workspace sign-in",
            "logo_url": "/assets/acme-logo.png",
            "favicon_url": "https://cdn.acme.test/favicon.ico",
            "background_color": "#111827",
            "surface_color": "#1f2937",
            "accent_color": "#38bdf8",
            "button_color": "#0284c7",
            "button_text_color": "#ffffff",
            "text_color": "#f9fafb",
            "layout": "split",
            "welcome_banner": "Scheduled maintenance tonight at 02:00 UTC.",
            "footer_text": "Protected by Acme Security",
            "privacy_url": "https://acme.test/privacy",
            "terms_url": "https://acme.test/terms",
            "support_url": "https://support.acme.test",
            "custom_css_vars": {
                "--vs-card-radius": "16px"
            },
            "login_methods": {
                "show_password": true,
                "show_passkey": false,
                "show_register": false,
                "provider_order": [p2_id, p1_id]
            }
        }))
        .await;
    save.assert_status(200);
    assert_eq!(save.json()["customized"], json!(true));
    assert_eq!(save.json()["brand_name"], json!("Acme Forge Identity"));
    assert_eq!(save.json()["layout"], json!("split"));

    let pub_slug = def.json()["tenant_slug"].as_str().unwrap().to_owned();
    let custom_pub = app.get(format!("/auth/branding?tenant={pub_slug}")).await;
    custom_pub.assert_status(200);
    assert_eq!(
        custom_pub.json()["branding"]["brand_name"],
        json!("Acme Forge Identity")
    );
    assert_eq!(custom_pub.json()["branding"]["layout"], json!("split"));
    assert_eq!(
        custom_pub.json()["branding"]["custom_css_vars"]["--vs-card-radius"],
        json!("16px")
    );
    assert_eq!(
        custom_pub.json()["branding"]["login_methods"]["show_passkey"],
        json!(false)
    );
    assert_eq!(custom_pub.json()["providers"][0]["id"], json!(p2_id));
    assert_eq!(custom_pub.json()["providers"][1]["id"], json!(p1_id));

    // 6. Reset branding reverts cleanly back to Obsidian Forge defaults.
    app.delete("/admin/branding")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await
        .assert_status(204);

    let after_reset = app.get("/auth/branding").await;
    after_reset.assert_status(200);
    assert_eq!(after_reset.json()["branding"]["customized"], json!(false));
    assert_eq!(after_reset.json()["branding"]["brand_name"], json!(""));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn mail_providers_crud_secret_encryption_and_dispatch_work() {
    let (mock_base, captured) = spawn_mock_mail_server().await;

    // Verify SSRF block when outpost_allow_private = false.
    let mut cfg_strict = VaelspireBootstrapConfig::for_testing();
    cfg_strict.outpost_allow_private = false;
    let strict_app = build_application(cfg_strict).expect("strict app");
    let strict_admin = sign_up_and_in(&strict_app, "strict-mail@acme.test", "StrictMail123!").await;
    let strict_auth = strict_app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&strict_auth, "strict-mail@acme.test")
        .await
        .expect("grant admin");
    strict_app
        .post("/admin/mail/providers")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&strict_admin)
        .json(json!({
            "name": "Blocked Loopback Webhook",
            "kind": "webhook",
            "from_email": "noreply@acme.test",
            "config": { "url": format!("{mock_base}/mail-hook") }
        }))
        .await
        .assert_status(400);

    // Main test app with mock loopback enabled.
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.outpost_allow_private = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "mail-admin@acme.test", "MailAdmin123!").await;
    let user_in = sign_up_and_in(&app, "mail-user@acme.test", "MailUser123!").await;

    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "mail-admin@acme.test")
        .await
        .expect("grant admin");

    // Non-admin blocked.
    app.get("/admin/mail/providers")
        .with_cookies_from(&user_in)
        .await
        .assert_status(403);

    // Reject missing secret for API providers and bad sender emails.
    app.post("/admin/mail/providers")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Missing Key",
            "kind": "resend",
            "from_email": "noreply@acme.test",
            "secret": "",
            "config": {}
        }))
        .await
        .assert_status(400);
    app.post("/admin/mail/providers")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Bad Sender",
            "kind": "console",
            "from_email": "not-an-email",
            "config": {}
        }))
        .await
        .assert_status(400);

    // Create and dispatch across HTTP + Console providers + SMTP configuration.
    let provider_cases = [
        (
            "Resend Mock",
            "resend",
            "re_secret_111",
            json!({ "api_base_url": mock_base }),
        ),
        (
            "Postmark Mock",
            "postmark",
            "pm_secret_222",
            json!({ "api_base_url": mock_base }),
        ),
        (
            "SendGrid Mock",
            "sendgrid",
            "SG.secret_333",
            json!({ "api_base_url": mock_base }),
        ),
        (
            "Mailgun Mock",
            "mailgun",
            "key-mg-444",
            json!({ "domain": "mg.acme.test", "region": "us", "api_base_url": mock_base }),
        ),
        (
            "Webhook Mock",
            "webhook",
            "wh_secret_555",
            json!({ "url": format!("{mock_base}/mail-hook") }),
        ),
        ("Console Log", "console", "", json!({})),
    ];

    let mut created_ids = Vec::new();
    for (idx, (name, kind, secret, config)) in provider_cases.iter().enumerate() {
        let create = app
            .post("/admin/mail/providers")
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin_in)
            .json(json!({
                "name": name,
                "kind": kind,
                "from_email": "auth@acme.test",
                "from_name": "Acme Auth",
                "reply_to": "support@acme.test",
                "secret": secret,
                "config": config,
                "is_default": idx == 0,
                "enabled": true
            }))
            .await;
        create.assert_status(201);
        let pid = create.json()["id"].as_str().unwrap().to_owned();
        assert!(create.json().get("secret").is_none());
        assert_eq!(create.json()["has_secret"], json!(!secret.is_empty()));

        let test_res = app
            .post(format!("/admin/mail/providers/{pid}/test"))
            .cookie("neotales.csrf", CSRF)
            .header("x-csrf-token", CSRF)
            .with_cookies_from(&admin_in)
            .json(json!({
                "to": "alice@example.org",
                "subject": format!("Probe {kind}")
            }))
            .await;
        test_res.assert_status(200);
        assert_eq!(test_res.json()["ok"], json!(true));
        assert_eq!(test_res.json()["status"], json!("ok"));
        created_ids.push(pid);
    }

    // Verify captured HTTP payloads for all 5 HTTP providers.
    {
        let log = captured.lock().unwrap();
        assert_eq!(log.len(), 5);
        assert_eq!(log[0].path, "/emails");
        assert_eq!(log[0].auth, "Bearer re_secret_111");
        assert!(log[0].body.contains("alice@example.org"));

        assert_eq!(log[1].path, "/email");
        assert_eq!(log[1].postmark_token, "pm_secret_222");

        assert_eq!(log[2].path, "/v3/mail/send");
        assert_eq!(log[2].auth, "Bearer SG.secret_333");

        assert_eq!(log[3].path, "/v3/mg.acme.test/messages");
        assert!(log[3].auth.starts_with("Basic "));
        assert!(log[3].body.contains("alice%40example.org"));

        assert_eq!(log[4].path, "/mail-hook");
        assert_eq!(log[4].auth, "Bearer wh_secret_555");
    }

    // Create an SMTP provider too (config validation + secret encryption check without live MTA).
    let smtp_res = app
        .post("/admin/mail/providers")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Primary SMTP",
            "kind": "smtp",
            "from_email": "auth@acme.test",
            "from_name": "Acme Auth",
            "secret": "smtp_app_password",
            "config": {
                "host": "smtp.acme.test",
                "port": 587,
                "tls_mode": "starttls",
                "username": "postmaster@acme.test"
            },
            "is_default": false,
            "enabled": true
        }))
        .await;
    smtp_res.assert_status(201);
    let smtp_id = smtp_res.json()["id"].as_str().unwrap().to_owned();

    // Inspect SQLite directly to ensure secrets are stored encrypted with `enc:v1:`.
    let dbapi = app.resolve::<DbapiManager>().await;
    let pool = dbapi.default_pool().expect("pool");
    let enc_rows = vaelspire_app::ext_store::fetch_all(
        &*pool,
        "SELECT name, secret_enc FROM vs_mail_provider",
        &[],
    )
    .await
    .expect("query vs_mail_provider");
    assert_eq!(enc_rows.len(), 7);
    for row in &enc_rows {
        let name: String = row.read("name").unwrap();
        let enc: String = row.read("secret_enc").unwrap();
        if name == "Console Log" {
            assert_eq!(enc, "");
        } else {
            assert!(
                enc.starts_with("enc:v1:"),
                "expected enc:v1: ciphertext for {name}, got {enc}"
            );
            assert!(!enc.contains("secret"));
            assert!(!enc.contains("password"));
        }
    }

    // PATCH retains encrypted secret when omitted and promotes new default cleanly.
    let patch_res = app
        .patch(format!("/admin/mail/providers/{smtp_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Primary SMTP Relay",
            "is_default": true
        }))
        .await;
    patch_res.assert_status(200);
    assert_eq!(patch_res.json()["name"], json!("Primary SMTP Relay"));
    assert_eq!(patch_res.json()["is_default"], json!(true));
    assert_eq!(patch_res.json()["has_secret"], json!(true));

    // List providers shows `last_test_status: "ok"` on tested providers and never exposes secrets.
    let list_res = app
        .get("/admin/mail/providers")
        .with_cookies_from(&admin_in)
        .await;
    list_res.assert_status(200);
    let providers = list_res.json()["providers"].as_array().unwrap().clone();
    assert_eq!(providers.len(), 7);
    assert!(providers.iter().all(|p| p.get("secret").is_none()));
    let tested_resend = providers
        .iter()
        .find(|p| p["id"] == Value::String(created_ids[0].clone()))
        .unwrap();
    assert_eq!(tested_resend["last_test_status"], json!("ok"));

    // Delete one provider and confirm removal.
    app.delete(format!("/admin/mail/providers/{smtp_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await
        .assert_status(204);

    let after_del = app
        .get("/admin/mail/providers")
        .with_cookies_from(&admin_in)
        .await;
    after_del.assert_status(200);
    assert_eq!(after_del.json()["providers"].as_array().unwrap().len(), 6);
}
