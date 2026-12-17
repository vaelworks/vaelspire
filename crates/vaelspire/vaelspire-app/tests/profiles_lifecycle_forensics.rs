//! End-to-end integration tests for:
//! - Pure-Rust 256×256 PNG resizing for app icons & user avatars + Gravatar URLs
//! - Multi-email contact books, verification, secondary email sign-in, primary promotion
//! - Strict E.164 international phone normalization
//! - Tagged addresses (`billing`, `shipping`, etc.)
//! - Per-tenant profile requirements, pseudonym uniqueness, & pseudonym sign-in toggle
//! - Account lifecycle (`locked` timed/indefinite, `banned`, `disabled`, `soft_deleted`, `restore`)
//! - Inactivity auto-disablement (`inactivity_disable_days` + sweep)
//! - GDPR Article 20 export & Article 17 hard erasure retaining UPPERCASE SHA-256 forensic hashes.

use std::io::Cursor;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use image::{GenericImageView as _, ImageBuffer, ImageFormat, ImageReader, Rgba};
use laravel::testing::prelude::*;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use vaelspire_app::{
    ForensicIdentityKind, VaelspireBootstrapConfig, build_application, ext_store,
    forensic_identity_hash,
};
use vaelx_auth_core::Timestamp;
use vaelx_laravel_dbapi::DbapiManager;

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-profiles-test";

fn sample_png_bytes(width: u32, height: u32) -> Vec<u8> {
    let img: ImageBuffer<Rgba<u8>, Vec<u8>> = ImageBuffer::from_fn(width, height, |x, y| {
        Rgba([
            u8::try_from(x % 250).unwrap_or(0),
            u8::try_from(y % 250).unwrap_or(0),
            40,
            255,
        ])
    });
    let mut out = Vec::new();
    img.write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
        .expect("encode png");
    out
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
async fn profiles_icons_contacts_lifecycle_and_forensics_work_end_to_end() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_oidc = true;
    cfg.enable_proxy_apps = true;
    let app = build_application(cfg).expect("app");

    let admin_signin = sign_up_and_in(&app, "admin@vael.test", "AdminPassword123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "admin@vael.test")
        .await
        .expect("grant admin");

    let user_signin = sign_up_and_in(&app, "Alice.Primary@vael.test", "AlicePassword123!").await;
    let alice_id = app
        .get("/portal/me")
        .with_cookies_from(&user_signin)
        .await
        .json()["user"]["id"]
        .as_str()
        .expect("alice id")
        .to_owned();

    // 1. Register an OIDC app + upload a non-square 600x300 icon -> resized to exact 256x256 PNG.
    let client_res = app
        .post("/admin/oidc/clients")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({
            "client_id": "forge-console",
            "name": "Forge Console",
            "confidential": false,
            "redirect_uris": ["http://localhost:8080/callback"],
            "allowed_scopes": ["openid", "email", "profile"]
        }))
        .await;
    client_res.assert_status(201);

    let big_png = sample_png_bytes(600, 300);
    let icon_up = app
        .put("/admin/apps/forge-console/icon")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .header("content-type", "image/png")
        .body(big_png.clone())
        .await;
    icon_up.assert_status(200);
    assert_eq!(icon_up.json()["width"], 256);
    assert_eq!(icon_up.json()["height"], 256);

    let fetched_icon = app.get("/apps/forge-console/icon").await;
    fetched_icon.assert_status(200);
    assert_eq!(fetched_icon.header("content-type"), Some("image/png"));
    assert_eq!(
        fetched_icon.header("x-content-type-options"),
        Some("nosniff")
    );
    let expected_icon_sha = icon_up.json()["sha256"]
        .as_str()
        .expect("icon sha")
        .to_owned();
    assert_eq!(
        fetched_icon.header("etag"),
        Some(format!("\"{expected_icon_sha}\"").as_str())
    );
    let dbapi = app.resolve::<DbapiManager>().await;
    let pool = dbapi.default_pool().expect("pool");
    let icon_row = ext_store::fetch_one(
        &*pool,
        "SELECT icon_png_b64 FROM vs_app_icon WHERE app_id = ?",
        &[neotales_dbapi::Parameter::text("forge-console")],
    )
    .await
    .expect("app icon row");
    let icon_b64 = icon_row.read::<String>("icon_png_b64").expect("b64");
    let decoded_app_icon = ImageReader::new(Cursor::new(B64.decode(icon_b64).expect("decode b64")))
        .with_guessed_format()
        .expect("guess png")
        .decode()
        .expect("decode 256x256 png");
    assert_eq!(decoded_app_icon.dimensions(), (256, 256));

    let portal_apps = app
        .get("/portal/apps")
        .with_cookies_from(&user_signin)
        .await;
    portal_apps.assert_status(200);
    assert!(
        portal_apps.json()["apps"]
            .as_array()
            .expect("apps array")
            .iter()
            .any(|a| a["id"] == "forge-console" && a["icon_url"].is_string())
    );

    // 2. Upload user 256x256 PNG avatar + verify Gravatar switch option.
    let avatar_up = app
        .put("/account/avatar")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .header("content-type", "image/png")
        .body(big_png)
        .await;
    avatar_up.assert_status(200);
    assert_eq!(avatar_up.json()["width"], 256);

    let fetched_avatar = app.get(format!("/users/{alice_id}/avatar")).await;
    fetched_avatar.assert_status(200);
    assert_eq!(fetched_avatar.header("content-type"), Some("image/png"));
    let parsed_user_id = vaelx_auth_core::Id::parse_str(&alice_id).expect("parse alice id");
    let user_param = ext_store::id_param(parsed_user_id).expect("id param");
    let avatar_row = ext_store::fetch_one(
        &*pool,
        "SELECT avatar_png_b64 FROM vs_user_profile WHERE user_id = ?",
        std::slice::from_ref(&user_param),
    )
    .await
    .expect("avatar row");
    let avatar_b64 = avatar_row.read::<String>("avatar_png_b64").expect("b64");
    let decoded_avatar = ImageReader::new(Cursor::new(B64.decode(avatar_b64).expect("decode b64")))
        .with_guessed_format()
        .expect("guess avatar png")
        .decode()
        .expect("decode avatar png");
    assert_eq!(decoded_avatar.dimensions(), (256, 256));

    // Switch to Gravatar -> computed SHA-256 gravatar URL returned in profile.
    let grav_put = app
        .put("/account/profile")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "avatar_mode": "gravatar" }))
        .await;
    grav_put.assert_status(200);
    let expected_grav_hash = hex::encode(Sha256::digest(b"alice.primary@vael.test"));
    let grav_url = grav_put.json()["profile"]["avatar_url"]
        .as_str()
        .expect("gravatar url")
        .to_owned();
    assert!(grav_url.contains(&expected_grav_hash));

    // 3. Configure strict tenant policy requirements + enforce them cleanly.
    let pol_res = app
        .put("/admin/profile-policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({
            "require_name": true,
            "require_dob": true,
            "require_phone": true,
            "require_address": true,
            "require_country": true,
            "require_pseudonym": true,
            "allow_pseudonym_login": true,
            "allow_gravatar": true,
            "inactivity_disable_days": 30,
            "default_delete_mode": "soft"
        }))
        .await;
    pol_res.assert_status(200);

    // Updating profile before phone/address/DOB/country/pseudonym are present fails validation.
    app.put("/account/profile")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "first_name": "Alice", "last_name": "Vael" }))
        .await
        .assert_status(400);

    // 4. International E.164 phone normalization & validation.
    app.post("/account/phones")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "phone": "415-555-2671", "label": "mobile" }))
        .await
        .assert_status(400);
    app.post("/account/phones")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "phone": "+01234567", "label": "bad" }))
        .await
        .assert_status(400);

    let ph_us = app
        .post("/account/phones")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "phone": "+1 (415) 555-2671", "label": "work", "is_primary": true }))
        .await;
    ph_us.assert_status(201);
    assert_eq!(ph_us.json()["phone_e164"], "+14155552671");

    let uk_phone = app
        .post("/account/phones")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "phone": "+44 20 7946 0958", "label": "uk" }))
        .await;
    uk_phone.assert_status(201);
    assert_eq!(uk_phone.json()["phone_e164"], "+442079460958");

    // 5. Tagged addresses (billing + shipping + PATCH update).
    let addr_res = app
        .post("/account/addresses")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({
            "label": "HQ",
            "tags": ["Billing", "Shipping"],
            "recipient_name": "Alice Vael",
            "line1": "100 Dragon Spire Way",
            "city": "Austin",
            "region": "TX",
            "postal_code": "78701",
            "country": "us"
        }))
        .await;
    addr_res.assert_status(201);
    let addr_id = addr_res.json()["id"].as_str().expect("addr id").to_owned();
    assert_eq!(addr_res.json()["country"], "US");
    assert_eq!(addr_res.json()["tags"], json!(["billing", "shipping"]));

    let addr_patch = app
        .patch(format!("/account/addresses/{addr_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "tags": ["billing"] }))
        .await;
    addr_patch.assert_status(200);
    assert_eq!(addr_patch.json()["tags"], json!(["billing"]));

    // 6. Save full profile with middle name, DOB, country, social links, & pseudonym.
    let prof_save = app
        .put("/account/profile")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({
            "first_name": "Alice",
            "middle_name": "M.",
            "last_name": "Vael",
            "pseudonym": "Dragon_Alice",
            "date_of_birth": "1994-05-12",
            "country": "us",
            "social_links": [{ "platform": "github", "value": "@dragon-alice" }]
        }))
        .await;
    prof_save.assert_status(200);
    assert_eq!(prof_save.json()["profile"]["pseudonym"], "Dragon_Alice");
    assert_eq!(prof_save.json()["profile"]["country"], "US");

    // Sign in with pseudonym (mixed case) succeeds while allow_pseudonym_login is true.
    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "dragon_alice", "password": "AlicePassword123!" }))
        .await
        .assert_status(200);

    // Toggle allow_pseudonym_login = false -> pseudonym login denied cleanly (403).
    app.put("/admin/profile-policy")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({
            "require_name": true,
            "require_dob": true,
            "require_phone": true,
            "require_address": true,
            "require_country": true,
            "require_pseudonym": true,
            "allow_pseudonym_login": false,
            "allow_gravatar": true,
            "inactivity_disable_days": 30,
            "default_delete_mode": "soft"
        }))
        .await
        .assert_status(200);

    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "dragon_alice", "password": "AlicePassword123!" }))
        .await
        .assert_status(403);

    // 7. Secondary email add, verify, sign in using secondary verified email, and promote to primary.
    let sec_add = app
        .post("/account/emails")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "email": "Alice.Backup@vael.test" }))
        .await;
    sec_add.assert_status(201);
    let sec_id = sec_add.json()["id"].as_str().expect("sec id").to_owned();

    let req_ver = app
        .post(format!("/account/emails/{sec_id}/verify-request"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({}))
        .await;
    req_ver.assert_status(200);
    let v_tok = req_ver.json()["verification_token"]
        .as_str()
        .expect("dev token")
        .to_owned();

    app.post("/account/emails/verify")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({ "token": v_tok }))
        .await
        .assert_status(200);

    // Sign in with verified secondary email.
    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "Alice.Backup@vael.test", "password": "AlicePassword123!" }))
        .await
        .assert_status(200);

    // Promote secondary email to primary.
    let promote = app
        .post(format!("/account/emails/{sec_id}/primary"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&user_signin)
        .json(json!({}))
        .await;
    promote.assert_status(200);
    assert_eq!(promote.json()["primary_email"], "Alice.Backup@vael.test");

    // 8. GDPR export contains rich profile, emails, phones, and addresses.
    let export_res = app
        .get("/account/export")
        .with_cookies_from(&user_signin)
        .await;
    export_res.assert_status(200);
    let exp_json = export_res.json();
    assert_eq!(exp_json["profile"]["pseudonym"], "Dragon_Alice");
    assert_eq!(exp_json["phones"].as_array().expect("phones").len(), 2);
    assert_eq!(exp_json["addresses"].as_array().expect("addrs").len(), 1);
    assert!(exp_json["emails"].as_array().expect("emails").len() >= 2);

    // 9. Lifecycle transitions: lock (blocks sign-in + revokes session) -> active -> ban -> active
    //    -> soft_delete -> restore -> inactivity sweep.
    app.patch(format!("/admin/users/{alice_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "status": "locked", "reason": "brute_force", "lock_minutes": 15 }))
        .await
        .assert_status(200);

    // Existing session was revoked on lock.
    app.get("/portal/me")
        .with_cookies_from(&user_signin)
        .await
        .assert_status(401);

    // Sign-in fails with 423 Locked.
    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "Alice.Backup@vael.test", "password": "AlicePassword123!" }))
        .await
        .assert_status(423);

    // Unlock -> ban -> unlock -> soft delete -> restore.
    app.patch(format!("/admin/users/{alice_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "status": "banned", "reason": "abuse" }))
        .await
        .assert_status(200);
    app.post("/sign-in")
        .header("origin", LOCAL_ORIGIN)
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .json(json!({ "email": "Alice.Backup@vael.test", "password": "AlicePassword123!" }))
        .await
        .assert_status(403);

    app.patch(format!("/admin/users/{alice_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "status": "active" }))
        .await
        .assert_status(200);

    // Soft delete & restore.
    let soft_del = app
        .delete(format!(
            "/admin/users/{alice_id}?mode=soft&reason=temp_leave"
        ))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .await;
    soft_del.assert_status(200);
    assert_eq!(soft_del.json()["status"], "soft_deleted");

    app.post(format!("/admin/users/{alice_id}/restore"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({}))
        .await
        .assert_status(200);

    // Backdate last_activity_at 45 days ago -> inactivity sweep disables Alice (policy = 30 days).
    let stale_dt = Timestamp::now_utc() - time::Duration::days(45);
    let stale_str = stale_dt
        .format(&time::format_description::well_known::Rfc3339)
        .expect("rfc3339");
    ext_store::exec(
        &*pool,
        "UPDATE vs_user_profile SET last_activity_at = ? WHERE user_id = ?",
        &[neotales_dbapi::Parameter::text(stale_str), user_param],
    )
    .await
    .expect("backdate last_activity_at");

    let sweep = app
        .post("/admin/users/inactivity-sweep")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({}))
        .await;
    sweep.assert_status(200);
    assert!(
        sweep.json()["disabled_user_ids"]
            .as_array()
            .expect("disabled ids")
            .iter()
            .any(|v| v == alice_id.as_str())
    );

    // 10. Hard delete (GDPR Right to Be Forgotten) scrubs PII & retains UPPERCASE forensic hashes.
    let hard_del = app
        .delete(format!(
            "/admin/users/{alice_id}?mode=hard&reason=gdpr_request"
        ))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .await;
    hard_del.assert_status(200);
    assert_eq!(hard_del.json()["status"], "forgotten");

    app.get(format!("/admin/users/{alice_id}"))
        .with_cookies_from(&admin_signin)
        .await
        .assert_status(404);

    let forgotten_list = app
        .get("/admin/users?status=forgotten")
        .with_cookies_from(&admin_signin)
        .await;
    forgotten_list.assert_status(200);
    assert!(
        forgotten_list.json()["users"]
            .as_array()
            .expect("users")
            .iter()
            .any(|u| u["id"] == alice_id && u["lifecycle_status"] == "forgotten")
    );

    let user_id_check = ext_store::id_param(parsed_user_id).expect("id param");
    assert_eq!(
        ext_store::fetch_all(
            &*pool,
            "SELECT id FROM vs_user_phone WHERE user_id = ?",
            std::slice::from_ref(&user_id_check),
        )
        .await
        .unwrap_or_default()
        .len(),
        0
    );
    assert_eq!(
        ext_store::fetch_all(
            &*pool,
            "SELECT id FROM vs_user_address WHERE user_id = ?",
            std::slice::from_ref(&user_id_check),
        )
        .await
        .unwrap_or_default()
        .len(),
        0
    );
    assert_eq!(
        ext_store::fetch_all(
            &*pool,
            "SELECT id FROM vs_user_email WHERE user_id = ?",
            std::slice::from_ref(&user_id_check),
        )
        .await
        .unwrap_or_default()
        .len(),
        0
    );

    // Forensic lookups work for UPPERCASE-hashed email (both primary & previous primary), E.164 phone,
    // pseudonym, and raw SHA-256 hex digest!
    let expected_email_hash =
        forensic_identity_hash(ForensicIdentityKind::Email, "ALICE.BACKUP@VAEL.TEST")
            .expect("email hash");
    let look_email = app
        .post("/admin/forensics/lookup")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "kind": "email", "value": "alice.backup@vael.test" }))
        .await;
    look_email.assert_status(200);
    assert_eq!(look_email.json()["query_hash"], expected_email_hash);
    assert!(
        look_email.json()["matches"]
            .as_array()
            .expect("email matches")
            .iter()
            .any(|m| m["user_id"] == alice_id && m["deletion_mode"] == "hard")
    );

    let look_phone = app
        .post("/admin/forensics/lookup")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "kind": "phone", "value": "+1 415-555-2671" }))
        .await;
    look_phone.assert_status(200);
    assert_ne!(
        look_phone.json()["matches"]
            .as_array()
            .expect("phone matches")
            .len(),
        0
    );

    let look_pseudo = app
        .post("/admin/forensics/lookup")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "kind": "pseudonym", "value": "DRAGON_ALICE" }))
        .await;
    look_pseudo.assert_status(200);
    assert_ne!(
        look_pseudo.json()["matches"]
            .as_array()
            .expect("pseudo matches")
            .len(),
        0
    );

    let look_raw = app
        .post("/admin/forensics/lookup")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_signin)
        .json(json!({ "kind": "email", "hash": expected_email_hash }))
        .await;
    look_raw.assert_status(200);
    assert_ne!(
        look_raw.json()["matches"]
            .as_array()
            .expect("raw matches")
            .len(),
        0
    );
}
