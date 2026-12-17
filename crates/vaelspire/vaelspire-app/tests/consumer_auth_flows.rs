//! End-to-end tests for consumer auth & proof-delivery flows wired via `.on_proof(...)` ->
//! `mail::send_email_with_options`:
//! 1. Logged-in `POST /password/change`
//! 2. Logged-in `POST /email/change`
//! 3. `POST /email/verify/request` -> webhook proof -> `POST /email/verify`
//! 4. `POST /email/sign-in/request` -> webhook proof -> `POST /email/sign-in`
//! 5. `POST /password/reset/request` -> webhook proof -> `POST /password/reset`

use std::sync::Arc;
use std::time::Duration;

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use vaelspire_app::{VaelspireBootstrapConfig, build_application};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-consumer-auth";

async fn spawn_mail_webhook_mock() -> (String, Arc<Mutex<Vec<Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
    let port = listener.local_addr().expect("addr").port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_clone);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 16 * 1024];
                if let Ok(n) = stream.read(&mut buf).await {
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    if let Some(body) = raw.split("\r\n\r\n").nth(1)
                        && let Ok(val) = serde_json::from_str::<Value>(body)
                    {
                        cap.lock().await.push(val);
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\nok")
                    .await;
            });
        }
    });

    (format!("http://127.0.0.1:{port}/mail-hook"), captured)
}

async fn wait_for_proof_token(captured: &Arc<Mutex<Vec<Value>>>, idx: usize) -> String {
    for _ in 0..80 {
        let guard = captured.lock().await;
        if let Some(msg) = guard.get(idx) {
            let text = msg["text"].as_str().expect("email text body");
            let token = text
                .lines()
                .rev()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .expect("token line in email body")
                .to_owned();
            return token;
        }
        drop(guard);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for proof email #{idx}");
}

#[tokio::test]
async fn proof_delivery_password_change_email_change_verify_otp_and_reset_work() {
    let (hook_url, captured) = spawn_mail_webhook_mock().await;

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.allow_insecure_upstream = true;
    cfg.outpost_allow_private = true;
    let app = build_application(cfg).expect("build app");

    // 1. Register admin & configure default webhook mail provider.
    app.post("/sign-up")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alice@consumer.test", "password": "InitialPassword1!" }))
        .await
        .assert_status(201);

    let signin = app
        .post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alice@consumer.test", "password": "InitialPassword1!" }))
        .await;
    signin.assert_status(200);

    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "alice@consumer.test")
        .await
        .expect("grant admin");

    let mail_prov = app
        .post("/admin/mail/providers")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "name": "Local Hook",
            "kind": "webhook",
            "from_email": "auth@consumer.test",
            "config": { "url": hook_url },
            "is_default": true,
            "enabled": true
        }))
        .await;
    mail_prov.assert_status(201);

    // 2. Logged-in password change & email change.
    app.post("/password/change")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({
            "current_password": "InitialPassword1!",
            "new_password": "RotatedPassword2!"
        }))
        .await
        .assert_status(204);

    app.post("/email/change")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&signin)
        .json(json!({ "email": "alice-new@consumer.test" }))
        .await
        .assert_status(204);

    verify_proof_flows(&app, &captured).await;
}

async fn verify_proof_flows(app: &laravel::Application, captured: &Arc<Mutex<Vec<Value>>>) {
    // 3. Verify email proof delivery & confirmation.
    app.post("/email/verify/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alice-new@consumer.test" }))
        .await
        .assert_status(202);
    let verify_tok = wait_for_proof_token(captured, 0).await;

    let verified = app
        .post("/email/verify")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "token": verify_tok }))
        .await;
    verified.assert_status(200);

    // 4. Passwordless email sign-in proof delivery & login.
    app.post("/email/sign-in/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alice-new@consumer.test" }))
        .await
        .assert_status(202);
    let otp_tok = wait_for_proof_token(captured, 1).await;

    let otp_login = app
        .post("/email/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "token": otp_tok }))
        .await;
    otp_login.assert_status(200);
    assert!(otp_login.cookie("neotales.session").is_some());

    // 5. Password reset request -> proof delivery -> reset -> sign-in with new password.
    app.post("/password/reset/request")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "alice-new@consumer.test" }))
        .await
        .assert_status(202);
    let reset_tok = wait_for_proof_token(captured, 2).await;

    app.post("/password/reset")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({
            "token": reset_tok,
            "password": "FinalResetPassword3!"
        }))
        .await
        .assert_status(204);

    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({
            "email": "alice-new@consumer.test",
            "password": "FinalResetPassword3!"
        }))
        .await
        .assert_status(200);
}
