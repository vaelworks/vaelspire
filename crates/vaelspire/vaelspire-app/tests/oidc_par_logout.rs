//! Integration tests for:
//! 1. `/oauth2/userinfo` `401` `WWW-Authenticate: Bearer resource_metadata="..."`
//! 2. RFC 9126 Pushed Authorization Requests (`POST /oauth2/par` + single-use `request_uri`)
//! 3. OIDC Back-Channel Logout 1.0 (`POST /oauth2/logout` + signed `logout+jwt` delivery)

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vaelspire_app::agent_oauth::verify_jws_with_jwk;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-par-logout";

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

async fn spawn_backchannel_logout_mock() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 16 * 1024];
                if let Ok(n) = stream.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
                    cap.lock().await.push(body);
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });

    (
        format!("http://127.0.0.1:{}/bc-logout", addr.port()),
        captured,
    )
}

#[tokio::test]
async fn userinfo_prm_header_rfc9126_par_and_backchannel_logout_work() {
    let (bc_url, received_logouts) = spawn_backchannel_logout_mock().await;

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.allow_insecure_upstream = true;
    let app = build_application(cfg).expect("build app");

    // 1. `/oauth2/userinfo` unauthenticated & invalid-token 401 include resource_metadata.
    let no_auth = app.get("/oauth2/userinfo").await;
    no_auth.assert_status(401);
    let no_auth_www = no_auth
        .header("www-authenticate")
        .expect("www-authenticate missing token");
    assert!(
        no_auth_www.contains(
            "Bearer resource_metadata=\"http://127.0.0.1:8080/.well-known/oauth-protected-resource\"",
        ),
        "unexpected www-authenticate: {no_auth_www}"
    );
    assert!(!no_auth_www.contains("error=\"invalid_token\""));

    let bad_auth = app
        .get("/oauth2/userinfo")
        .header("authorization", "Bearer definitely-invalid-token")
        .await;
    bad_auth.assert_status(401);
    let bad_auth_www = bad_auth
        .header("www-authenticate")
        .expect("www-authenticate invalid token");
    assert!(
        bad_auth_www.contains(
            "resource_metadata=\"http://127.0.0.1:8080/.well-known/oauth-protected-resource\""
        ),
        "unexpected invalid-token www-authenticate: {bad_auth_www}"
    );
    assert!(bad_auth_www.contains("error=\"invalid_token\""));

    // 2. Register admin & confidential client with backchannel_logout_uri.
    let signin = sign_up_and_in(&app, "par-admin@oidc.test", "StrongParPassword1!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "par-admin@oidc.test")
        .await
        .expect("grant admin");

    let created = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "client_id": "par-app",
            "name": "PAR & Logout App",
            "confidential": true,
            "redirect_uris": ["https://par-app.test/callback"],
            "allowed_scopes": ["openid", "email", "profile"],
            "backchannel_logout_uri": bc_url
        }))
        .await;
    created.assert_status(201);
    let client_secret = created.json()["client_secret"]
        .as_str()
        .expect("client_secret")
        .to_owned();

    // Discovery advertises PAR and back-channel logout support.
    let disc = app.get("/.well-known/openid-configuration").await;
    disc.assert_status(200);
    let disc_json = disc.json();
    assert_eq!(
        disc_json["pushed_authorization_request_endpoint"],
        "http://127.0.0.1:8080/oauth2/par"
    );
    assert_eq!(disc_json["backchannel_logout_supported"], true);
    assert_eq!(disc_json["backchannel_logout_session_supported"], true);

    // 3. RFC 9126 PAR push + single-use authorization lookup.
    verify_par_flow(&app, &signin, &client_secret).await;

    // 4. OIDC Back-Channel Logout 1.0 dispatch + logout+jwt verification.
    verify_backchannel_logout_flow(&app, &signin, &received_logouts).await;
}

async fn verify_par_flow(
    app: &laravel::Application,
    signin: &laravel::testing::TestResponse,
    client_secret: &str,
) {
    let verifier = "rfc9126-par-verifier-0123456789abcdef0123456789abcdef";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let par_resp = app
        .post("/oauth2/par")
        .json(json!({
            "response_type": "code",
            "client_id": "par-app",
            "client_secret": client_secret,
            "redirect_uri": "https://par-app.test/callback",
            "scope": "openid email",
            "state": "par-state-123",
            "nonce": "par-nonce-456",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .await;
    par_resp.assert_status(201);
    let request_uri = par_resp.json()["request_uri"]
        .as_str()
        .expect("request_uri")
        .to_owned();
    assert!(request_uri.starts_with("urn:ietf:params:oauth:request_uri:"));

    // Wrong client_id cannot consume another client's PAR request_uri.
    let wrong_cid = app
        .get(format!(
            "/oauth2/authorize?client_id=other-client&request_uri={request_uri}"
        ))
        .with_cookies_from(signin)
        .await;
    wrong_cid.assert_status(400);

    // Push a second PAR and consume it properly.
    let par_resp2 = app
        .post("/oauth2/par")
        .json(json!({
            "response_type": "code",
            "client_id": "par-app",
            "client_secret": client_secret,
            "redirect_uri": "https://par-app.test/callback",
            "scope": "openid email",
            "state": "par-state-ok",
            "nonce": "par-nonce-ok",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .await;
    par_resp2.assert_status(201);
    let req_uri_2 = par_resp2.json()["request_uri"]
        .as_str()
        .expect("request_uri 2")
        .to_owned();

    let authz = app
        .get(format!(
            "/oauth2/authorize?client_id=par-app&request_uri={req_uri_2}"
        ))
        .with_cookies_from(signin)
        .await;
    authz.assert_status(200);
    let authz_json = authz.json();
    assert_eq!(authz_json["consent_required"], true);
    assert_eq!(authz_json["redirect_uri"], "https://par-app.test/callback");
    assert_eq!(authz_json["scope"], "openid email");
    assert_eq!(authz_json["state"], "par-state-ok");
    assert_eq!(authz_json["nonce"], "par-nonce-ok");

    // Replaying consumed request_uri fails (single-use).
    let replay = app
        .get(format!(
            "/oauth2/authorize?client_id=par-app&request_uri={req_uri_2}"
        ))
        .with_cookies_from(signin)
        .await;
    replay.assert_status(400);
}

async fn verify_backchannel_logout_flow(
    app: &laravel::Application,
    signin: &laravel::testing::TestResponse,
    received_logouts: &Arc<Mutex<Vec<String>>>,
) {
    let logout_resp = app
        .post("/oauth2/logout")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(signin)
        .json(json!({ "sid": "sess-par-1" }))
        .await;
    logout_resp.assert_status(200);
    let logout_json = logout_resp.json();
    assert_eq!(logout_json["dispatched"], 1);
    assert_eq!(logout_json["succeeded"], 1);
    assert_eq!(logout_json["failed"], 0);

    let captured = received_logouts.lock().await;
    assert_eq!(captured.len(), 1);
    let form_pairs: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(captured[0].as_bytes())
            .into_owned()
            .collect();
    let logout_token = form_pairs.get("logout_token").expect("logout_token param");

    let jwks_resp = app.get("/.well-known/jwks.json").await;
    jwks_resp.assert_status(200);
    let jwks = jwks_resp.json();
    let keys = jwks["keys"].as_array().expect("jwks keys");
    let decoded = keys
        .iter()
        .find_map(|jwk| verify_jws_with_jwk(logout_token, jwk, &["ES384", "EdDSA"]).ok());
    let (hdr, claims): (Value, Value) = decoded.expect("valid signed logout_token");
    assert_eq!(hdr["typ"], "logout+jwt");
    assert_eq!(claims["aud"], "par-app");
    assert_eq!(claims["sid"], "sess-par-1");
    assert!(
        claims.get("nonce").is_none(),
        "logout_token MUST omit nonce"
    );
    assert_eq!(
        claims["events"]["http://schemas.openid.net/event/backchannel-logout"],
        json!({})
    );
}
