//! Integration tests for SAML 2.0 / SAMLP X.509 certificates, outbound SP-initiated SSO,
//! inbound SAML SP federation with XSW defenses, attribute/claim mapping, and Azure AD / Entra ID.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use laravel::testing::prelude::*;
use miniz_oxide::deflate::compress_to_vec;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vaelspire_app::{
    AttributeMapping, SamlCertAlg, TenantSamlSigner, VaelspireBootstrapConfig, build_application,
    build_signed_saml_response_with_signer, exc_c14n_element, generate_self_signed_saml_cert,
    parse_saml_idp_metadata, parse_x509_pem_bundle, verify_signature_with_cert,
};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-saml-azure-mapping";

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

fn verify_saml_xml_against_cert_pem(xml: &str, cert_pem: &str, expected_irt: Option<&str>) {
    let certs = parse_x509_pem_bundle(cert_pem).expect("parse cert pem");
    let cert = &certs[0];
    let doc = roxmltree::Document::parse(xml).expect("parse SAMLResponse XML");
    let root = doc.root_element();
    if let Some(irt) = expected_irt {
        assert_eq!(root.attribute("InResponseTo"), Some(irt));
    }
    let assertion = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Assertion")
        .expect("Assertion");
    let sig_node = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Signature")
        .expect("Signature");
    let signed_info = sig_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SignedInfo")
        .expect("SignedInfo");
    let sig_alg = signed_info
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SignatureMethod")
        .and_then(|n| n.attribute("Algorithm"))
        .expect("SignatureMethod");
    let sig_b64 = sig_node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SignatureValue")
        .and_then(|n| n.text())
        .expect("SignatureValue")
        .trim();
    let sig_bytes = B64.decode(sig_b64.as_bytes()).expect("b64 sig");
    let canon_si = exc_c14n_element(xml, signed_info, false, &[]);
    assert!(
        verify_signature_with_cert(cert, sig_alg, canon_si.as_bytes(), &sig_bytes),
        "XML-DSig signature must verify against active X.509 certificate"
    );
    let _ = assertion;
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn outbound_saml_x509_certs_metadata_rotation_and_sp_initiated_sso() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_saml = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "saml-cert-admin@acme.test", "CertAdminPass123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "saml-cert-admin@acme.test")
        .await
        .expect("grant admin");

    // 1. Platform default X.509 cert exists & appears in /saml/metadata.
    let list_0 = app
        .get("/admin/saml/certs")
        .with_cookies_from(&admin_in)
        .await;
    list_0.assert_status(200);
    assert_eq!(
        list_0.json()["default_certificate"]["is_active"],
        json!(true)
    );
    let meta_0 = app.get("/saml/metadata").await;
    meta_0.assert_status(200);
    let parsed_meta_0 = parse_saml_idp_metadata(&meta_0.text()).expect("parse default metadata");
    assert_eq!(parsed_meta_0.signing_certs_pem.len(), 1);
    assert!(parsed_meta_0.sso_redirect_url.is_some());
    assert!(parsed_meta_0.sso_post_url.is_some());

    // 2. Generate P-256 and Ed25519 certs and verify import rejects mismatched cert/key.
    let gen_p256 = app
        .post("/admin/saml/certs/generate")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Tenant P-256 Signing",
            "algorithm": "ecdsa-p256",
            "validity_days": 180,
            "activate": false
        }))
        .await;
    gen_p256.assert_status(201);
    let p256_id = gen_p256.json()["id"].as_str().unwrap().to_owned();
    let p256_cert_pem = gen_p256.json()["cert_pem"].as_str().unwrap().to_owned();
    assert!(gen_p256.json().get("private_key_pem").is_none());

    let (ext_cert_pem, ext_key_pem, _) =
        generate_self_signed_saml_cert("ext.acme.test", SamlCertAlg::EcdsaP384, 90).unwrap();
    let (_other_cert_pem, wrong_key_pem, _) =
        generate_self_signed_saml_cert("wrong.acme.test", SamlCertAlg::EcdsaP384, 90).unwrap();

    // Mismatched private key must fail with 400.
    app.post("/admin/saml/certs/import")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Mismatched",
            "cert_pem": ext_cert_pem,
            "private_key_pem": wrong_key_pem.as_str(),
            "activate": true
        }))
        .await
        .assert_status(400);

    // Matching cert + key import succeeds.
    let imp = app
        .post("/admin/saml/certs/import")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Imported P-384",
            "cert_pem": ext_cert_pem,
            "private_key_pem": ext_key_pem.as_str(),
            "activate": true
        }))
        .await;
    imp.assert_status(201);
    let imp_id = imp.json()["id"].as_str().unwrap().to_owned();

    // Activate P-256 cert instead.
    app.post(format!("/admin/saml/certs/{p256_id}/activate"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await
        .assert_status(200);

    let meta_1 = app.get("/saml/metadata").await;
    meta_1.assert_status(200);
    let parsed_meta_1 = parse_saml_idp_metadata(&meta_1.text()).expect("parse rotated metadata");
    assert_eq!(parsed_meta_1.signing_certs_pem.len(), 2);

    // Delete standby imported cert.
    app.delete(format!("/admin/saml/certs/{imp_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await
        .assert_status(204);

    // 3. Register SAML SP with custom NameIDFormat & outbound attribute map.
    app.post("/admin/saml/sps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Wiki SP",
            "audience": "https://wiki.acme.test/saml",
            "acs_url": "https://wiki.acme.test/saml/acs",
            "name_id_format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
            "attribute_mapping": {
                "email": ["mail"],
                "roles": ["app_roles"]
            }
        }))
        .await
        .assert_status(201);

    // 4. SP-initiated HTTP-Redirect SAMLRequest (DEFLATE + Base64).
    let authn_get = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_sp_req_get_1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" AssertionConsumerServiceURL="https://wiki.acme.test/saml/acs"><saml:Issuer>https://wiki.acme.test/saml</saml:Issuer></samlp:AuthnRequest>"#;
    let deflated_b64 = B64.encode(compress_to_vec(authn_get.as_bytes(), 6));
    let mut qs = url::form_urlencoded::Serializer::new(String::new());
    qs.append_pair("SAMLRequest", &deflated_b64)
        .append_pair("RelayState", "rs-get-1");
    let get_resp = app
        .get(format!("/saml/sso?{}", qs.finish()))
        .header("accept", "application/json")
        .with_cookies_from(&admin_in)
        .await;
    get_resp.assert_status(200);
    let get_xml = get_resp.json()["xml"].as_str().unwrap().to_owned();
    assert!(get_xml.contains("<ds:X509Certificate>"));
    assert!(get_xml.contains("Name=\"mail\""));
    verify_saml_xml_against_cert_pem(&get_xml, &p256_cert_pem, Some("_sp_req_get_1"));

    // 5. SP-initiated HTTP-POST SAMLRequest (plain Base64 XML, ACS resolved from SP registry).
    let authn_post = r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_sp_req_post_2" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://wiki.acme.test/saml</saml:Issuer></samlp:AuthnRequest>"#;
    let post_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLRequest", &B64.encode(authn_post.as_bytes()))
        .append_pair("RelayState", "rs-post-2")
        .finish();
    let post_resp = app
        .post("/saml/sso")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .with_cookies_from(&admin_in)
        .body(post_body)
        .await;
    post_resp.assert_status(200);
    let post_xml = post_resp.json()["xml"].as_str().unwrap().to_owned();
    verify_saml_xml_against_cert_pem(&post_xml, &p256_cert_pem, Some("_sp_req_post_2"));
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn inbound_saml_sp_federation_mapping_rbac_and_xsw_defenses() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_org_portal = true;
    cfg.enable_roles = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "saml-sp-admin@acme.test", "SamlSpAdmin123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "saml-sp-admin@acme.test")
        .await
        .expect("grant admin");

    // Create target RBAC role for group-to-role mapping.
    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({ "name": "saml-eng", "description": "Engineering role via SAML" }))
        .await
        .assert_status(201);

    let (idp_cert_pem, idp_key_pem, idp_parsed_cert) =
        generate_self_signed_saml_cert("idp.partner.test", SamlCertAlg::EcdsaP256, 365).unwrap();
    let (idp_signer, _) = TenantSamlSigner::from_pem(&idp_cert_pem, &idp_key_pem).unwrap();

    let (wrong_cert_pem, wrong_key_pem, _) =
        generate_self_signed_saml_cert("evil.partner.test", SamlCertAlg::EcdsaP256, 365).unwrap();
    let (wrong_signer, _) = TenantSamlSigner::from_pem(&wrong_cert_pem, &wrong_key_pem).unwrap();

    let partner_meta = format!(
        r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.partner.test/saml">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.partner.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
        idp_parsed_cert.cert_b64
    );

    // Privilege escalation guard: mapping to super_admin must be rejected with 400.
    app.post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Evil Esc IdP",
            "protocol": "saml",
            "metadata_xml": partner_meta,
            "attribute_mapping": {
                "group_role_map": { "Admins": "super_admin" }
            },
            "enabled": true
        }))
        .await
        .assert_status(400);

    // Valid SAML IdP registration auto-extracts EntityID, SSO URL, and X.509 cert from metadata XML.
    let idp_res = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Partner SAML",
            "protocol": "saml",
            "metadata_xml": partner_meta,
            "jit_provisioning": true,
            "default_role": "member",
            "attribute_mapping": {
                "email": ["corpMail"],
                "external_id": ["empId"],
                "groups": ["memberOf"],
                "group_role_map": { "CorpEng": "saml-eng" },
                "trust_idp_email_verified": true
            },
            "enabled": true
        }))
        .await;
    idp_res.assert_status(201);
    let idp_id = idp_res.json()["id"].as_str().unwrap().to_owned();
    let sp_entity_id = idp_res.json()["sp_metadata_url"]
        .as_str()
        .unwrap()
        .to_owned();
    let acs_url = idp_res.json()["acs_url"].as_str().unwrap().to_owned();

    // SP Metadata & IdP test endpoint work cleanly.
    let sp_meta = app.get(format!("/auth/sso/saml/{idp_id}/metadata")).await;
    sp_meta.assert_status(200);
    assert!(sp_meta.text().contains("SPSSODescriptor"));
    assert!(sp_meta.text().contains(&acs_url));

    let probe = app
        .post(format!("/org/portal/idps/{idp_id}/test"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await;
    probe.assert_status(200);
    assert_eq!(probe.json()["ok"], json!(true));

    // Start SP-initiated SAML flow.
    let start = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start.assert_status(200);
    assert_eq!(start.json()["protocol"], json!("saml"));
    assert_eq!(start.json()["binding"], json!("redirect"));
    let req_id = start.json()["request_id"].as_str().unwrap().to_owned();
    let relay_state = start.json()["relay_state"].as_str().unwrap().to_owned();

    // Helper outbound mapping matching partner IdP attribute names.
    let mut partner_attr_names = AttributeMapping::for_protocol("saml");
    partner_attr_names.email = vec!["corpMail".to_owned()];
    partner_attr_names.external_id = vec!["empId".to_owned()];
    partner_attr_names.groups = vec!["memberOf".to_owned()];

    let now = vaelx_auth_core::Timestamp::now_utc();
    let uid = vaelx_auth_core::Id::now_v7();

    // Security negatives:
    // a) Unsolicited response without InResponseTo rejected when allow_idp_initiated = false.
    let unsolicited = build_signed_saml_response_with_signer(
        &idp_signer,
        "https://idp.partner.test/saml",
        &acs_url,
        &sp_entity_id,
        uid,
        "alice@partner.acme.test",
        &[],
        &["CorpEng".to_owned()],
        now,
        None,
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        Some(&partner_attr_names),
    )
    .unwrap();
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", &unsolicited.saml_response_b64)
                .finish(),
        )
        .await
        .assert_status(401);

    // Construct valid response bound to `req_id` & test tamper/wrong-cert/XSW/wrong-audience before consuming req_id!
    let valid_signed = build_signed_saml_response_with_signer(
        &idp_signer,
        "https://idp.partner.test/saml",
        &acs_url,
        &sp_entity_id,
        uid,
        "alice@partner.acme.test",
        &[],
        &["CorpEng".to_owned()],
        now,
        Some(&req_id),
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        Some(&partner_attr_names),
    )
    .unwrap();

    // b) Wrong signing cert rejected (req_id is still preserved until InResponseTo step? Note signature check runs BEFORE take_saml_sp_pending!).
    let wrong_cert_signed = build_signed_saml_response_with_signer(
        &wrong_signer,
        "https://idp.partner.test/saml",
        &acs_url,
        &sp_entity_id,
        uid,
        "alice@partner.acme.test",
        &[],
        &["CorpEng".to_owned()],
        now,
        Some(&req_id),
        "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        Some(&partner_attr_names),
    )
    .unwrap();
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", &wrong_cert_signed.saml_response_b64)
                .append_pair("RelayState", &relay_state)
                .finish(),
        )
        .await
        .assert_status(401);

    // c) XSW decoy Assertion injected rejected.
    let xsw_xml = valid_signed.xml.replacen(
        "<ds:Signature",
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_decoy\" Version=\"2.0\"></saml:Assertion><ds:Signature",
        1,
    );
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", &B64.encode(xsw_xml.as_bytes()))
                .append_pair("RelayState", &relay_state)
                .finish(),
        )
        .await
        .assert_status(401);

    // d) Tampered email inside XML rejected.
    let tampered_xml = valid_signed
        .xml
        .replace("alice@partner.acme.test", "mallory@partner.acme.test");
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", &B64.encode(tampered_xml.as_bytes()))
                .append_pair("RelayState", &relay_state)
                .finish(),
        )
        .await
        .assert_status(401);

    // e) Valid SAMLResponse completes JIT signup, maps CorpEng -> saml-eng, and authenticates session!
    let ok_cb = app
        .post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", &valid_signed.saml_response_b64)
                .append_pair("RelayState", &relay_state)
                .finish(),
        )
        .await;
    ok_cb.assert_status(200);
    assert_eq!(ok_cb.json()["jit_provisioned"], json!(true));
    assert_eq!(ok_cb.json()["email"], json!("alice@partner.acme.test"));
    assert_eq!(ok_cb.json()["mapped_roles"], json!(["saml-eng"]));

    let alice_id = ok_cb.json()["user_id"].as_str().unwrap().to_owned();
    app.get("/forward-auth")
        .with_cookies_from(&ok_cb)
        .await
        .assert_status(200);

    let eff = app
        .get(format!("/admin/rbac/users/{alice_id}/effective"))
        .with_cookies_from(&admin_in)
        .await;
    eff.assert_status(200);
    let roles_json = eff.json()["roles"].as_array().unwrap().clone();
    assert!(
        roles_json.iter().any(|r| r == &json!("saml-eng")),
        "expected saml-eng RBAC role to be assigned on JIT SAML login: {roles_json:?}"
    );

    // f) Replaying the same response must fail (single-use InResponseTo & assertion_id replay guard).
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("SAMLResponse", &valid_signed.saml_response_b64)
                .append_pair("RelayState", &relay_state)
                .finish(),
        )
        .await
        .assert_status(401);

    // g) Switch binding to HTTP-POST via PATCH -> start returns auto-submitting POST form.
    app.patch(format!("/org/portal/idps/{idp_id}"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "protocol_config": { "binding": "post", "entity_id": "https://idp.partner.test/saml", "sso_url": "https://idp.partner.test/sso" }
        }))
        .await
        .assert_status(200);

    let post_start = app.get(format!("/auth/sso/{idp_id}/start")).await;
    post_start.assert_status(200);
    assert!(post_start.text().contains("<form method=\"post\""));
    assert!(post_start.text().contains("name=\"SAMLRequest\""));
}

#[allow(clippy::too_many_lines)]
async fn spawn_mock_entra_server() -> (String, Arc<Mutex<String>>, Arc<Mutex<String>>) {
    use p384::ecdsa::{Signature as P384Sig, signature::Signer as _};

    let sk = p384::ecdsa::SigningKey::from_slice(&[0x27_u8; 48]).expect("p384 key");
    let pt = sk.verifying_key().to_sec1_point(false);
    let bytes = pt.as_bytes();
    let jwk_x = URL_SAFE_NO_PAD.encode(&bytes[1..49]);
    let jwk_y = URL_SAFE_NO_PAD.encode(&bytes[49..97]);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let base_cl = base.clone();
    let nonce_cell = Arc::new(Mutex::new(String::new()));
    let tid_cell = Arc::new(Mutex::new(
        "11111111-1111-1111-1111-111111111111".to_owned(),
    ));
    let nc = Arc::clone(&nonce_cell);
    let tc = Arc::clone(&tid_cell);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let b = base_cl.clone();
            let nonce_ref = Arc::clone(&nc);
            let tid_ref = Arc::clone(&tc);
            let sk = sk.clone();
            let (jx, jy) = (jwk_x.clone(), jwk_y.clone());
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let raw = String::from_utf8_lossy(&buf[..n]);
                let path = raw
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                let (ct, body) = match path {
                    "/organizations/v2.0/.well-known/openid-configuration" => (
                        "application/json",
                        json!({
                            "issuer": format!("{b}/{{tenantid}}/v2.0"),
                            "authorization_endpoint": format!("{b}/organizations/oauth2/v2.0/authorize"),
                            "token_endpoint": format!("{b}/organizations/oauth2/v2.0/token"),
                            "jwks_uri": format!("{b}/discovery/v2.0/keys")
                        })
                        .to_string(),
                    ),
                    "/discovery/v2.0/keys" => (
                        "application/json",
                        json!({
                            "keys": [{ "kty": "EC", "crv": "P-384", "kid": "entra-es384", "use": "sig", "x": jx, "y": jy }]
                        })
                        .to_string(),
                    ),
                    "/organizations/oauth2/v2.0/token" => {
                        let tid = tid_ref.lock().unwrap().clone();
                        let nonce = nonce_ref.lock().unwrap().clone();
                        let exp = time::OffsetDateTime::now_utc().unix_timestamp() + 300;
                        let hdr = URL_SAFE_NO_PAD.encode(
                            json!({ "alg": "ES384", "kid": "entra-es384", "typ": "JWT" })
                                .to_string()
                                .as_bytes(),
                        );
                        let pay = URL_SAFE_NO_PAD.encode(
                            json!({
                                "iss": format!("{b}/{tid}/v2.0"),
                                "sub": "pair-wise-sub",
                                "oid": "entra-oid-777",
                                "tid": tid,
                                "aud": "entra-client-1",
                                "exp": exp,
                                "nonce": nonce,
                                "preferred_username": "entra.dev@contoso.test",
                                "name": "Entra Developer",
                                "groups": ["entra-grp-ops"]
                            })
                            .to_string()
                            .as_bytes(),
                        );
                        let si = format!("{hdr}.{pay}");
                        let sig: P384Sig = sk.sign(si.as_bytes());
                        let id_token = format!("{si}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
                        (
                            "application/json",
                            json!({ "access_token": "at-entra", "id_token": id_token, "token_type": "Bearer" })
                                .to_string(),
                        )
                    }
                    _ => ("text/plain", "not found".to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    (base, nonce_cell, tid_cell)
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn azure_ad_entra_multi_tenant_oid_upn_mapping_and_preview() {
    let (mock_base, nonce_cell, tid_cell) = spawn_mock_entra_server().await;
    let cfg = VaelspireBootstrapConfig::for_testing();
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "entra-admin@contoso.test", "EntraAdminPass123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "entra-admin@contoso.test")
        .await
        .expect("grant admin");

    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({ "name": "entra-operator", "description": "Entra mapped operator" }))
        .await
        .assert_status(201);

    // 1. Default issuer derivation for cloud=global without explicit issuer_url works cleanly.
    let auto_idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Entra Auto Issuer",
            "protocol": "azure_ad",
            "client_id": "auto-cid",
            "protocol_config": { "azure_tenant_id": "contoso.onmicrosoft.com", "cloud": "global" },
            "enabled": false
        }))
        .await;
    auto_idp.assert_status(201);
    assert_eq!(
        auto_idp.json()["issuer_url"],
        json!("https://login.microsoftonline.com/contoso.onmicrosoft.com/v2.0")
    );

    // 2. Register Entra IdP pointed at mock multi-tenant {tenantid} discovery server with allowed_tenant_ids.
    let allowed_tid = "11111111-1111-1111-1111-111111111111";
    let idp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Microsoft Entra Contoso",
            "protocol": "azure_ad",
            "issuer_url": format!("{mock_base}/organizations/v2.0"),
            "client_id": "entra-client-1",
            "client_secret": "entra-sec-1",
            "protocol_config": {
                "azure_tenant_id": "organizations",
                "cloud": "global",
                "allowed_tenant_ids": [allowed_tid]
            },
            "attribute_mapping": {
                "group_role_map": { "entra-grp-ops": "entra-operator" }
            },
            "enabled": true
        }))
        .await;
    idp.assert_status(201);
    let idp_id = idp.json()["id"].as_str().unwrap().to_owned();

    // Preview claim mapping endpoint resolves oid, preferred_username, and group_role_map cleanly.
    let preview = app
        .post(format!("/org/portal/idps/{idp_id}/preview-mapping"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "claims": {
                "oid": "oid-preview-1",
                "upn": "Preview.User@Contoso.test",
                "groups": ["entra-grp-ops"]
            }
        }))
        .await;
    preview.assert_status(200);
    assert_eq!(
        preview.json()["resolved"]["external_id"],
        json!("oid-preview-1")
    );
    assert_eq!(
        preview.json()["resolved"]["email"],
        json!("preview.user@contoso.test")
    );
    assert_eq!(
        preview.json()["resolved"]["mapped_vaelspire_roles"],
        json!(["entra-operator"])
    );

    // 3. Unauthorized tenant `tid` is rejected with 403 even with valid ES384 signature.
    *tid_cell.lock().unwrap() = "99999999-9999-9999-9999-999999999999".to_owned();
    let start_bad = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start_bad.assert_status(200);
    let auth_url_bad =
        url::Url::parse(start_bad.json()["authorization_url"].as_str().unwrap()).unwrap();
    let state_bad = auth_url_bad
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let nonce_bad = auth_url_bad
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .unwrap()
        .1
        .into_owned();
    *nonce_cell.lock().unwrap() = nonce_bad;

    app.get(format!(
        "/auth/sso/{idp_id}/callback?code=c1&state={state_bad}"
    ))
    .cookie("vs_sso_state", state_bad)
    .await
    .assert_status(403);

    // 4. Allowed Entra tenant `tid` matches {tenantid} template, resolves `oid` + `preferred_username`, and grants `entra-operator`.
    *tid_cell.lock().unwrap() = allowed_tid.to_owned();
    let start_ok = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start_ok.assert_status(200);
    let auth_url_ok =
        url::Url::parse(start_ok.json()["authorization_url"].as_str().unwrap()).unwrap();
    let state_ok = auth_url_ok
        .query_pairs()
        .find(|(k, _)| k == "state")
        .unwrap()
        .1
        .into_owned();
    let nonce_ok = auth_url_ok
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .unwrap()
        .1
        .into_owned();
    *nonce_cell.lock().unwrap() = nonce_ok;

    let cb_ok = app
        .get(format!(
            "/auth/sso/{idp_id}/callback?code=c2&state={state_ok}"
        ))
        .cookie("vs_sso_state", state_ok)
        .await;
    cb_ok.assert_status(200);
    assert_eq!(cb_ok.json()["email"], json!("entra.dev@contoso.test"));
    assert_eq!(cb_ok.json()["mapped_roles"], json!(["entra-operator"]));

    let entra_uid = cb_ok.json()["user_id"].as_str().unwrap().to_owned();
    let eff = app
        .get(format!("/admin/rbac/users/{entra_uid}/effective"))
        .with_cookies_from(&admin_in)
        .await;
    eff.assert_status(200);
    assert!(
        eff.json()["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == &json!("entra-operator"))
    );
}
