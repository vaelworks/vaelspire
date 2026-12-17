//! End-to-end integration tests for pure OAuth 2.0 social/upstream providers:
//! - GitHub (`github`: form-encoded token response + `/user` missing email -> `/user/emails` verified primary fallback)
//! - X / Twitter (`x`: `client_secret_basic` + PKCE `S256` verification + nested `data.*` claims)
//! - Generic OAuth 2.0 (`oauth2`: JSON token + custom attributes + CSRF state cookie enforcement)

use std::collections::HashMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-social-oauth2";

#[derive(Clone, Copy)]
enum MockKind {
    GitHub,
    X,
    Generic,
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

async fn spawn_oauth2_mock(
    kind: MockKind,
    expected_challenge: Arc<Mutex<Option<String>>>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let port = listener.local_addr().expect("addr").port();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let exp_ch = Arc::clone(&expected_challenge);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 16 * 1024];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut parts = raw.splitn(2, "\r\n\r\n");
                let head = parts.next().unwrap_or("");
                let body = parts.next().unwrap_or("");
                let first_line = head.lines().next().unwrap_or("");
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let auth_header = head
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                    .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_owned()))
                    .unwrap_or_default();

                let (status, ctype, resp_body) =
                    build_oauth2_mock_reply(kind, path, &auth_header, body, &exp_ch).await;

                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });

    format!("http://127.0.0.1:{port}")
}

fn mock_github_reply(
    path: &str,
    auth_header: &str,
    body: &str,
) -> (&'static str, &'static str, String) {
    match path {
        "/oauth/access_token" => {
            let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
                .into_owned()
                .collect();
            assert_eq!(form.get("client_id").map(String::as_str), Some("gh-cid"));
            assert_eq!(
                form.get("client_secret").map(String::as_str),
                Some("gh-secret")
            );
            (
                "200 OK",
                "application/x-www-form-urlencoded",
                "access_token=gh_tok_123&token_type=bearer&scope=read%3Auser%2Cuser%3Aemail"
                    .to_owned(),
            )
        }
        "/user" => {
            assert_eq!(auth_header, "Bearer gh_tok_123");
            (
                "200 OK",
                "application/json",
                json!({
                    "id": 987_654,
                    "login": "octo-dev",
                    "name": "Octo Developer",
                    "email": null
                })
                .to_string(),
            )
        }
        "/user/emails" => {
            assert_eq!(auth_header, "Bearer gh_tok_123");
            (
                "200 OK",
                "application/json",
                json!([
                    { "email": "unverified@acme.test", "primary": false, "verified": false },
                    { "email": "octo@acme.test", "primary": true, "verified": true }
                ])
                .to_string(),
            )
        }
        _ => ("404 Not Found", "application/json", "{}".to_owned()),
    }
}

async fn build_oauth2_mock_reply(
    kind: MockKind,
    path: &str,
    auth_header: &str,
    body: &str,
    exp_ch: &Arc<Mutex<Option<String>>>,
) -> (&'static str, &'static str, String) {
    match (kind, path) {
        (MockKind::GitHub, _) => mock_github_reply(path, auth_header, body),
        (MockKind::X, "/2/oauth2/token") => {
            let expected_basic = format!("Basic {}", B64_STD.encode("x-cid:x-secret"));
            assert_eq!(auth_header, expected_basic);
            let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
                .into_owned()
                .collect();
            let verifier = form.get("code_verifier").expect("pkce code_verifier");
            let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
            if let Some(exp) = exp_ch.lock().await.as_deref() {
                assert_eq!(challenge, exp);
            }
            (
                "200 OK",
                "application/json",
                json!({ "access_token": "x_tok_456", "token_type": "bearer" }).to_string(),
            )
        }
        (MockKind::X, p) if p.starts_with("/2/users/me") => {
            assert_eq!(auth_header, "Bearer x_tok_456");
            (
                "200 OK",
                "application/json",
                json!({
                    "data": {
                        "id": "x-user-42",
                        "name": "Alice on X",
                        "username": "alicex",
                        "confirmed_email": "alice@x-acme.test"
                    }
                })
                .to_string(),
            )
        }
        (MockKind::Generic, "/token") => (
            "200 OK",
            "application/json",
            json!({ "access_token": "gen_tok_789" }).to_string(),
        ),
        (MockKind::Generic, "/me") => (
            "200 OK",
            "application/json",
            json!({
                "sub": "gen-sub-1",
                "email": "bob@generic.test",
                "email_verified": true,
                "name": "Bob Generic"
            })
            .to_string(),
        ),
        _ => ("404 Not Found", "application/json", "{}".to_owned()),
    }
}

#[tokio::test]
async fn github_x_and_generic_oauth2_providers_complete_jit_sso_and_enforce_csrf() {
    let gh_base = spawn_oauth2_mock(MockKind::GitHub, Arc::new(Mutex::new(None))).await;
    let x_pkce_expected = Arc::new(Mutex::new(None));
    let x_base = spawn_oauth2_mock(MockKind::X, Arc::clone(&x_pkce_expected)).await;
    let gen_base = spawn_oauth2_mock(MockKind::Generic, Arc::new(Mutex::new(None))).await;

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.allow_insecure_upstream = true;
    let app = build_application(cfg).expect("build app");

    let admin = sign_up_and_in(&app, "oauth-admin@acme.test", "StrongPass!123").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "oauth-admin@acme.test")
        .await
        .expect("grant admin");

    // 1. Register GitHub, X, and generic OAuth2 providers.
    let (gh_id, x_id, gen_id) =
        register_social_providers(&app, &admin, &gh_base, &x_base, &gen_base).await;

    // Verify public branding advertises all 3 providers.
    let branding = app.get("/auth/branding").await;
    branding.assert_status(200);
    let provs = branding.json()["providers"]
        .as_array()
        .expect("providers")
        .clone();
    assert!(provs.iter().any(|p| p["protocol"] == "github"));
    assert!(provs.iter().any(|p| p["protocol"] == "x"));
    assert!(provs.iter().any(|p| p["protocol"] == "oauth2"));

    // 2. GitHub flow (form token + /user/emails verified fallback).
    let gh_start = app
        .get(format!("/auth/sso/{gh_id}/start"))
        .header("accept", "application/json")
        .await;
    gh_start.assert_status(200);
    let gh_state = gh_start.json()["state"]
        .as_str()
        .expect("gh state")
        .to_owned();

    let gh_cb = app
        .get(format!(
            "/auth/sso/{gh_id}/callback?code=gh-code&state={gh_state}"
        ))
        .with_cookies_from(&gh_start)
        .await;
    gh_cb.assert_status(200);
    assert_eq!(gh_cb.json()["email"], "octo@acme.test");
    assert_eq!(gh_cb.json()["jit_provisioned"], true);

    // 3. X flow (HTTP Basic token + PKCE S256 check + nested data.* claims).
    let x_start = app
        .get(format!("/auth/sso/{x_id}/start"))
        .header("accept", "application/json")
        .await;
    x_start.assert_status(200);
    let x_start_json = x_start.json();
    let x_state = x_start_json["state"].as_str().expect("x state").to_owned();
    let auth_url = url::Url::parse(x_start_json["authorization_url"].as_str().unwrap()).unwrap();
    let challenge = auth_url
        .query_pairs()
        .find(|(k, _)| k == "code_challenge")
        .map(|(_, v)| v.into_owned())
        .expect("code_challenge");
    *x_pkce_expected.lock().await = Some(challenge);

    let x_cb = app
        .get(format!(
            "/auth/sso/{x_id}/callback?code=x-code&state={x_state}"
        ))
        .with_cookies_from(&x_start)
        .await;
    x_cb.assert_status(200);
    assert_eq!(x_cb.json()["email"], "alice@x-acme.test");

    // 4. Generic OAuth2 flow + CSRF missing-cookie rejection.
    let gen_start = app
        .get(format!("/auth/sso/{gen_id}/start"))
        .header("accept", "application/json")
        .await;
    gen_start.assert_status(200);
    let gen_state = gen_start.json()["state"]
        .as_str()
        .expect("gen state")
        .to_owned();

    let no_cookie_cb = app
        .get(format!(
            "/auth/sso/{gen_id}/callback?code=g-code&state={gen_state}"
        ))
        .await;
    no_cookie_cb.assert_status(401);

    let gen_cb = app
        .get(format!(
            "/auth/sso/{gen_id}/callback?code=g-code&state={gen_state}"
        ))
        .with_cookies_from(&gen_start)
        .await;
    gen_cb.assert_status(200);
    assert_eq!(gen_cb.json()["email"], "bob@generic.test");
}

async fn register_social_providers(
    app: &laravel::Application,
    admin: &laravel::testing::TestResponse,
    gh_base: &str,
    x_base: &str,
    gen_base: &str,
) -> (String, String, String) {
    let gh = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(admin)
        .json(json!({
            "name": "GitHub",
            "protocol": "github",
            "enabled": true,
            "client_id": "gh-cid",
            "client_secret": "gh-secret",
            "protocol_config": {
                "authorization_endpoint": format!("{gh_base}/login/oauth/authorize"),
                "token_endpoint": format!("{gh_base}/oauth/access_token"),
                "userinfo_endpoint": format!("{gh_base}/user"),
                "emails_endpoint": format!("{gh_base}/user/emails")
            }
        }))
        .await;
    gh.assert_status(201);
    let gh_id = gh.json()["id"].as_str().expect("gh id").to_owned();

    let x_idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(admin)
        .json(json!({
            "name": "X",
            "protocol": "x",
            "enabled": true,
            "client_id": "x-cid",
            "client_secret": "x-secret",
            "protocol_config": {
                "authorization_endpoint": format!("{x_base}/i/oauth2/authorize"),
                "token_endpoint": format!("{x_base}/2/oauth2/token"),
                "userinfo_endpoint": format!("{x_base}/2/users/me?user.fields=id,name,username,confirmed_email")
            }
        }))
        .await;
    x_idp.assert_status(201);
    let x_id = x_idp.json()["id"].as_str().expect("x id").to_owned();

    let gen_idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(admin)
        .json(json!({
            "name": "Custom Partner",
            "protocol": "oauth2",
            "enabled": true,
            "client_id": "gen-cid",
            "client_secret": "gen-secret",
            "protocol_config": {
                "authorization_endpoint": format!("{gen_base}/authorize"),
                "token_endpoint": format!("{gen_base}/token"),
                "userinfo_endpoint": format!("{gen_base}/me")
            }
        }))
        .await;
    gen_idp.assert_status(201);
    let gen_id = gen_idp.json()["id"].as_str().expect("gen id").to_owned();

    (gh_id, x_id, gen_id)
}
