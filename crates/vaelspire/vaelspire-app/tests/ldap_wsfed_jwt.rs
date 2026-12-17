//! Integration tests for LDAP/LDAPS directory login, WS-Federation passive SSO
//! (SAML 1.1 & SAML 2.0), and Federated JWT `IdPs` (pinned X.509 PEM, remote JWKS, HMAC).

#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use laravel::testing::prelude::*;
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::json;
use sha2::{Digest as _, Sha384};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vaelspire_app::{
    AttributeMapping, SamlCertAlg, TenantSamlSigner, VaelspireBootstrapConfig, build_application,
    exc_c14n_element, generate_self_signed_saml_cert,
};

const LOCAL_ORIGIN: &str = "http://localhost:3000";
const CSRF: &str = "csrf-ldap-wsfed-jwt";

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

// ---------------------------------------------------------------------------
// Minimal BER helpers for in-process mock LDAPv3 server
// ---------------------------------------------------------------------------

fn ber_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(body.len() as u8);
    } else {
        let len_bytes = body.len().to_be_bytes();
        let start = len_bytes
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(len_bytes.len() - 1);
        let octets = &len_bytes[start..];
        #[allow(clippy::cast_possible_truncation)]
        out.push(0x80 | (octets.len() as u8));
        out.extend_from_slice(octets);
    }
    out.extend_from_slice(body);
    out
}

fn ber_int(val: i64) -> Vec<u8> {
    if val == 0 {
        return ber_tlv(0x02, &[0]);
    }
    let bytes = val.to_be_bytes();
    let mut i = 0;
    while i < bytes.len() - 1
        && ((bytes[i] == 0 && bytes[i + 1] & 0x80 == 0)
            || (bytes[i] == 0xff && bytes[i + 1] & 0x80 != 0))
    {
        i += 1;
    }
    ber_tlv(0x02, &bytes[i..])
}

fn ber_enum(val: i64) -> Vec<u8> {
    let mut v = ber_int(val);
    v[0] = 0x0a;
    v
}

fn ber_octet(bytes: &[u8]) -> Vec<u8> {
    ber_tlv(0x04, bytes)
}

fn ber_seq(inner: &[u8]) -> Vec<u8> {
    ber_tlv(0x30, inner)
}

fn ber_set(inner: &[u8]) -> Vec<u8> {
    ber_tlv(0x31, inner)
}

fn parse_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&lb, after_lb) = rest.split_first()?;
    let (len, body_start) = if lb & 0x80 == 0 {
        (usize::from(lb), after_lb)
    } else {
        let n = usize::from(lb & 0x7f);
        if n == 0 || n > 4 || after_lb.len() < n {
            return None;
        }
        let mut l = 0_usize;
        for &b in &after_lb[..n] {
            l = (l << 8) | usize::from(b);
        }
        (l, &after_lb[n..])
    };
    if body_start.len() < len {
        return None;
    }
    let (body, rem) = body_start.split_at(len);
    Some((tag, body, rem))
}

fn decode_int(bytes: &[u8]) -> i64 {
    let mut v = if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        -1_i64
    } else {
        0_i64
    };
    for &b in bytes {
        v = (v << 8) | i64::from(b);
    }
    v
}

fn encode_ldap_msg(msg_id: i64, op: &[u8]) -> Vec<u8> {
    let mut inner = ber_int(msg_id);
    inner.extend_from_slice(op);
    ber_seq(&inner)
}

fn encode_ldap_result(tag: u8, result_code: i64, diag: &str) -> Vec<u8> {
    let mut inner = ber_enum(result_code);
    inner.extend_from_slice(&ber_octet(b""));
    inner.extend_from_slice(&ber_octet(diag.as_bytes()));
    ber_tlv(tag, &inner)
}

fn encode_search_entry(dn: &str, attrs: &[(&str, &[&str])]) -> Vec<u8> {
    let mut attr_seq = Vec::new();
    for (name, vals) in attrs {
        let mut vals_buf = Vec::new();
        for v in *vals {
            vals_buf.extend_from_slice(&ber_octet(v.as_bytes()));
        }
        let mut pa = ber_octet(name.as_bytes());
        pa.extend_from_slice(&ber_set(&vals_buf));
        attr_seq.extend_from_slice(&ber_seq(&pa));
    }
    let mut inner = ber_octet(dn.as_bytes());
    inner.extend_from_slice(&ber_seq(&attr_seq));
    ber_tlv(0x64, &inner)
}

fn filter_contains_literal_bytes(filter_ber: &[u8], target: &[u8]) -> bool {
    filter_ber.windows(target.len()).any(|w| w == target)
}

fn filter_has_substring_node(filter_ber: &[u8]) -> bool {
    let Some((tag, body, _)) = parse_tlv(filter_ber) else {
        return false;
    };
    if tag == 0xa4 {
        return true;
    }
    if matches!(tag, 0xa0 | 0xa1) {
        let mut cur = body;
        while let Some((_, child, rem)) = parse_tlv(cur) {
            let full_child_len = cur.len() - rem.len();
            if filter_has_substring_node(&cur[..full_child_len]) {
                return true;
            }
            let _ = child;
            cur = rem;
        }
    }
    false
}

#[allow(clippy::too_many_lines)]
async fn spawn_mock_ldap_server() -> (u16, Arc<Mutex<Vec<String>>>, Arc<Mutex<bool>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("ldap bind");
    let port = listener.local_addr().expect("ldap addr").port();
    let observed_binds = Arc::new(Mutex::new(Vec::<String>::new()));
    let saw_substring_injection = Arc::new(Mutex::new(false));
    let binds_ref = Arc::clone(&observed_binds);
    let inj_ref = Arc::clone(&saw_substring_injection);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let binds = Arc::clone(&binds_ref);
            let inj = Arc::clone(&inj_ref);
            tokio::spawn(async move {
                loop {
                    let mut hdr = [0_u8; 2];
                    if sock.read_exact(&mut hdr).await.is_err() {
                        break;
                    }
                    if hdr[0] != 0x30 {
                        break;
                    }
                    let len = if hdr[1] & 0x80 == 0 {
                        usize::from(hdr[1])
                    } else {
                        let n = usize::from(hdr[1] & 0x7f);
                        let mut lb = [0_u8; 4];
                        if n == 0 || n > 4 || sock.read_exact(&mut lb[..n]).await.is_err() {
                            break;
                        }
                        let mut v = 0_usize;
                        for &b in &lb[..n] {
                            v = (v << 8) | usize::from(b);
                        }
                        v
                    };
                    let mut body = vec![0_u8; len];
                    if sock.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let Some((0x02, id_bytes, op_bytes)) = parse_tlv(&body) else {
                        break;
                    };
                    let msg_id = decode_int(id_bytes);
                    let Some((op_tag, op_body, _)) = parse_tlv(op_bytes) else {
                        break;
                    };

                    match op_tag {
                        0x60 => {
                            // BindRequest
                            let Some((_, _, rem)) = parse_tlv(op_body) else {
                                break;
                            };
                            let Some((_, dn_bytes, rem)) = parse_tlv(rem) else {
                                break;
                            };
                            let Some((auth_tag, pw_bytes, _)) = parse_tlv(rem) else {
                                break;
                            };
                            let dn = String::from_utf8_lossy(dn_bytes).into_owned();
                            let pw = if auth_tag == 0x80 {
                                String::from_utf8_lossy(pw_bytes).into_owned()
                            } else {
                                String::new()
                            };
                            binds.lock().unwrap().push(dn.clone());
                            let ok = (dn == "cn=readonly,dc=acme,dc=test"
                                && pw == "service-bind-secret")
                                || (dn == "uid=alice,ou=users,dc=acme,dc=test"
                                    && pw == "AliceLdapPass!99");
                            let resp = encode_ldap_msg(
                                msg_id,
                                &encode_ldap_result(
                                    0x61,
                                    if ok { 0 } else { 49 },
                                    if ok { "" } else { "invalid credentials" },
                                ),
                            );
                            let _ = sock.write_all(&resp).await;
                        }
                        0x63 => {
                            // SearchRequest
                            let Some((_, base_bytes, rem)) = parse_tlv(op_body) else {
                                break;
                            };
                            let mut cur = rem;
                            for _ in 0..5 {
                                let Some((_, _, next)) = parse_tlv(cur) else {
                                    break;
                                };
                                cur = next;
                            }
                            let Some((_, _, attrs_rem)) = parse_tlv(cur) else {
                                break;
                            };
                            let filter_len = cur.len() - attrs_rem.len();
                            let filter_ber = &cur[..filter_len];
                            if filter_has_substring_node(filter_ber) {
                                *inj.lock().unwrap() = true;
                            }
                            let base = String::from_utf8_lossy(base_bytes);
                            if base == "dc=acme,dc=test"
                                && (filter_contains_literal_bytes(filter_ber, b"alice@acme.test")
                                    || filter_contains_literal_bytes(filter_ber, b"alice"))
                                && !filter_contains_literal_bytes(filter_ber, b"*)(uid=*")
                            {
                                let entry = encode_search_entry(
                                    "uid=alice,ou=users,dc=acme,dc=test",
                                    &[
                                        ("mail", &["alice@acme.test"]),
                                        ("entryUUID", &["ldap-alice-uuid-1"]),
                                        ("displayName", &["Alice Directory"]),
                                        ("memberOf", &["cn=devs,ou=groups,dc=acme,dc=test"]),
                                    ],
                                );
                                let _ = sock.write_all(&encode_ldap_msg(msg_id, &entry)).await;
                            } else if base == "ou=groups,dc=acme,dc=test"
                                && filter_contains_literal_bytes(
                                    filter_ber,
                                    b"uid=alice,ou=users,dc=acme,dc=test",
                                )
                            {
                                let entry = encode_search_entry(
                                    "cn=engineering,ou=groups,dc=acme,dc=test",
                                    &[("cn", &["engineering"])],
                                );
                                let _ = sock.write_all(&encode_ldap_msg(msg_id, &entry)).await;
                            }
                            let done = encode_ldap_msg(msg_id, &encode_ldap_result(0x65, 0, ""));
                            let _ = sock.write_all(&done).await;
                        }
                        _ => break, // UnbindRequest (0x42) or unexpected op
                    }
                }
            });
        }
    });

    (port, observed_binds, saw_substring_injection)
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn ldap_directory_login_maps_groups_escapes_filters_and_rejects_bad_creds() {
    let (ldap_port, observed_binds, saw_substring_inj) = spawn_mock_ldap_server().await;

    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_org_portal = true;
    cfg.enable_roles = true;
    cfg.allow_insecure_upstream = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "ldap-admin@acme.test", "LdapAdminPass123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "ldap-admin@acme.test")
        .await
        .expect("grant admin");

    app.post("/admin/rbac/roles")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({ "name": "ldap-eng", "description": "Engineering role via LDAP" }))
        .await
        .assert_status(201);

    let mut mapping = AttributeMapping::for_protocol("ldap");
    mapping
        .group_role_map
        .insert("engineering".to_owned(), "ldap-eng".to_owned());
    mapping.sync_roles_on_login = true;

    let create_resp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Corporate LDAP",
            "protocol": "ldap",
            "client_secret": "service-bind-secret",
            "jit_provisioning": true,
            "default_role": "member",
            "enabled": true,
            "attribute_mapping": mapping,
            "protocol_config": {
                "host": "127.0.0.1",
                "port": ldap_port,
                "tls_mode": "none",
                "allow_insecure_plain": true,
                "base_dn": "dc=acme,dc=test",
                "bind_dn": "cn=readonly,dc=acme,dc=test",
                "group_base_dn": "ou=groups,dc=acme,dc=test",
                "group_filter": "(member={dn})",
                "group_name_attr": "cn"
            }
        }))
        .await;
    create_resp.assert_status(201);
    let idp_id = create_resp.json()["id"].as_str().unwrap().to_owned();

    // Probe live LDAP TCP service-account bind.
    let probe = app
        .post(format!("/org/portal/idps/{idp_id}/test"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await;
    probe.assert_status(200);
    assert_eq!(probe.json()["ok"], json!(true));

    // Empty password rejected.
    app.post(format!("/auth/sso/{idp_id}/ldap/login"))
        .json(json!({ "username": "alice@acme.test", "password": "" }))
        .await
        .assert_status(401);

    // Wrong password rejected.
    app.post(format!("/auth/sso/{idp_id}/ldap/login"))
        .json(json!({ "username": "alice@acme.test", "password": "wrong-password" }))
        .await
        .assert_status(401);

    // RFC 4515 filter injection attempt rejected and never emitted as BER substring node.
    app.post(format!("/auth/sso/{idp_id}/ldap/login"))
        .json(json!({ "username": "*)(uid=*", "password": "AliceLdapPass!99" }))
        .await
        .assert_status(401);
    assert!(
        !*saw_substring_inj.lock().unwrap(),
        "RFC 4515 escaping must prevent substring/composite filter injection"
    );

    // Valid directory login JIT-provisions Alice, maps `engineering` -> `ldap-eng`, issues session.
    let ok_login = app
        .post(format!("/auth/sso/{idp_id}/ldap/login"))
        .json(json!({ "username": "alice", "password": "AliceLdapPass!99" }))
        .await;
    ok_login.assert_status(200);
    assert_eq!(ok_login.json()["email"], json!("alice@acme.test"));
    assert_eq!(ok_login.json()["jit_provisioned"], json!(true));
    assert_eq!(ok_login.json()["mapped_roles"], json!(["ldap-eng"]));

    app.get("/forward-auth")
        .with_cookies_from(&ok_login)
        .await
        .assert_status(200);

    let alice_id = ok_login.json()["user_id"].as_str().unwrap().to_owned();
    let eff = app
        .get(format!("/admin/rbac/users/{alice_id}/effective"))
        .with_cookies_from(&admin_in)
        .await;
    eff.assert_status(200);
    assert!(
        eff.json()["roles"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == &json!("ldap-eng"))
    );
    assert!(
        observed_binds
            .lock()
            .unwrap()
            .iter()
            .any(|d| d == "uid=alice,ou=users,dc=acme,dc=test")
    );
}

// ---------------------------------------------------------------------------
// WS-Federation SAML 1.1 & SAML 2.0 integration tests
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn build_signed_wsfed_rstr(
    signer: &TenantSamlSigner,
    issuer: &str,
    audience: &str,
    assertion_id: &str,
    saml1: bool,
    email: &str,
    group: &str,
    wrap_xsw_decoy: bool,
) -> String {
    let now = time::OffsetDateTime::now_utc();
    let fmt = &time::format_description::well_known::Rfc3339;
    let issue_instant = now.format(fmt).unwrap();
    let not_before = (now - time::Duration::seconds(30)).format(fmt).unwrap();
    let not_after = (now + time::Duration::minutes(5)).format(fmt).unwrap();

    let unsigned_assertion = if saml1 {
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:1.0:assertion" MajorVersion="1" MinorVersion="1" AssertionID="{assertion_id}" Issuer="{issuer}" IssueInstant="{issue_instant}"><saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}"><saml:AudienceRestrictionCondition><saml:Audience>{audience}</saml:Audience></saml:AudienceRestrictionCondition></saml:Conditions><saml:AuthenticationStatement AuthenticationMethod="urn:oasis:names:tc:SAML:1.0:am:password" AuthenticationInstant="{issue_instant}"><saml:Subject><saml:NameIdentifier>{email}</saml:NameIdentifier></saml:Subject></saml:AuthenticationStatement><saml:AttributeStatement><saml:Subject><saml:NameIdentifier>{email}</saml:NameIdentifier></saml:Subject><saml:Attribute AttributeName="emailaddress" AttributeNamespace="http://schemas.xmlsoap.org/ws/2005/05/identity/claims"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute AttributeName="Group" AttributeNamespace="http://schemas.xmlsoap.org/claims"><saml:AttributeValue>{group}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        )
    } else {
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{assertion_id}" Version="2.0" IssueInstant="{issue_instant}"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{email}</saml:NameID></saml:Subject><saml:Conditions NotBefore="{not_before}" NotOnOrAfter="{not_after}"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AttributeStatement><saml:Attribute Name="http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute><saml:Attribute Name="http://schemas.xmlsoap.org/claims/Group"><saml:AttributeValue>{group}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#
        )
    };

    let doc_u = roxmltree::Document::parse(&unsigned_assertion).expect("unsigned xml");
    let canon_assertion = exc_c14n_element(&unsigned_assertion, doc_u.root_element(), true, &[]);
    let digest = B64.encode(Sha384::digest(canon_assertion.as_bytes()));

    let sig_method = signer.xml_sig_method_uri();
    let digest_method = signer.xml_digest_method_uri();
    let signed_info_xml = format!(
        r##"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{sig_method}"/><ds:Reference URI="#{assertion_id}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{digest_method}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"##
    );
    let si_doc = roxmltree::Document::parse(&signed_info_xml).expect("signed info xml");
    let canon_si = exc_c14n_element(&signed_info_xml, si_doc.root_element(), false, &[]);
    let sig_bytes = signer
        .sign_xml_bytes(canon_si.as_bytes())
        .expect("sign SignedInfo");
    let sig_b64 = B64.encode(&sig_bytes);
    let cert_b64 = &signer.cert_b64;

    let ds_sig = format!(
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info_xml}<ds:SignatureValue>{sig_b64}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"#
    );
    let signed_assertion = unsigned_assertion
        .strip_suffix("</saml:Assertion>")
        .map(|prefix| format!("{prefix}{ds_sig}</saml:Assertion>"))
        .expect("closing tag");

    let inner_body = if wrap_xsw_decoy {
        format!(
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_evil_decoy" Version="2.0" IssueInstant="{issue_instant}"><saml:Issuer>{issuer}</saml:Issuer><saml:Subject><saml:NameID>evil@attacker.test</saml:NameID></saml:Subject></saml:Assertion>{signed_assertion}"#
        )
    } else {
        signed_assertion
    };

    format!(
        r#"<t:RequestSecurityTokenResponse xmlns:t="http://schemas.xmlsoap.org/ws/2005/02/trust"><t:RequestedSecurityToken>{inner_body}</t:RequestedSecurityToken></t:RequestSecurityTokenResponse>"#
    )
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn wsfed_saml11_and_saml20_tokens_verify_and_block_tamper_xsw_replay() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_org_portal = true;
    cfg.allow_insecure_upstream = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "wsfed-admin@acme.test", "WsFedAdminPass123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "wsfed-admin@acme.test")
        .await
        .expect("grant admin");

    let (idp_cert_pem, idp_key_pem, _) =
        generate_self_signed_saml_cert("adfs.partner.test", SamlCertAlg::EcdsaP384, 365)
            .expect("idp cert");
    let (idp_signer, idp_cert) =
        TenantSamlSigner::from_pem(&idp_cert_pem, &idp_key_pem).expect("idp signer");

    let (wrong_cert_pem, wrong_key_pem, _) =
        generate_self_signed_saml_cert("wrong.partner.test", SamlCertAlg::EcdsaP384, 365)
            .expect("wrong cert");
    let (wrong_signer, _) =
        TenantSamlSigner::from_pem(&wrong_cert_pem, &wrong_key_pem).expect("wrong signer");

    let meta_xml = format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://adfs.partner.test/adfs/services/trust"><RoleDescriptor xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706" xsi:type="fed:SecurityTokenServiceType" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706"><KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor><fed:PassiveRequestorEndpoint><EndpointReference xmlns="http://www.w3.org/2005/08/addressing"><Address>https://adfs.partner.test/adfs/ls/</Address></EndpointReference></fed:PassiveRequestorEndpoint></RoleDescriptor></EntityDescriptor>"#,
        idp_cert.cert_b64
    );

    let mut mapping = AttributeMapping::for_protocol("wsfed");
    mapping
        .group_role_map
        .insert("ws-admins".to_owned(), "wsfed-ops".to_owned());
    mapping.sync_roles_on_login = true;

    let create_resp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Partner ADFS WS-Fed",
            "protocol": "wsfed",
            "metadata_xml": meta_xml,
            "jit_provisioning": true,
            "default_role": "member",
            "enabled": true,
            "attribute_mapping": mapping,
            "protocol_config": {
                "realm": "urn:vaelspire:wsfed:rp"
            }
        }))
        .await;
    create_resp.assert_status(201);
    let idp_id = create_resp.json()["id"].as_str().unwrap().to_owned();

    let probe = app
        .post(format!("/org/portal/idps/{idp_id}/test"))
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .await;
    probe.assert_status(200);
    assert_eq!(probe.json()["ok"], json!(true));

    // Start WS-Fed sign-in flow.
    let start = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start.assert_status(200);
    let wctx = start.json()["wctx"].as_str().unwrap().to_owned();
    assert_eq!(start.json()["realm"], json!("urn:vaelspire:wsfed:rp"));

    let valid_rstr_v2 = build_signed_wsfed_rstr(
        &idp_signer,
        "https://adfs.partner.test/adfs/services/trust",
        "urn:vaelspire:wsfed:rp",
        "_wsfed_assert_v2_1",
        false,
        "bob@adfs.acme.test",
        "ws-admins",
        false,
    );

    // Negative 1: wrong wctx rejected BEFORE valid token consumes wctx? Actually check_wctx fails and removes wrong token (not ours!).
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &valid_rstr_v2)
                .append_pair("wctx", "forged-wctx")
                .finish(),
        )
        .await
        .assert_status(401);

    // Start fresh wctx because negative checks consume pending state when matching wctx is supplied!
    let start_wrong_cert = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    let wctx_wrong = start_wrong_cert.json()["wctx"].as_str().unwrap().to_owned();
    let wrong_cert_rstr = build_signed_wsfed_rstr(
        &wrong_signer,
        "https://adfs.partner.test/adfs/services/trust",
        "urn:vaelspire:wsfed:rp",
        "_wsfed_wrong_cert",
        false,
        "bob@adfs.acme.test",
        "ws-admins",
        false,
    );
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &wrong_cert_rstr)
                .append_pair("wctx", &wctx_wrong)
                .finish(),
        )
        .await
        .assert_status(401);

    // Wrong realm/audience rejected.
    let start_bad_aud = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    let wctx_aud = start_bad_aud.json()["wctx"].as_str().unwrap().to_owned();
    let bad_aud_rstr = build_signed_wsfed_rstr(
        &idp_signer,
        "https://adfs.partner.test/adfs/services/trust",
        "urn:evil:rp",
        "_wsfed_bad_aud",
        false,
        "bob@adfs.acme.test",
        "ws-admins",
        false,
    );
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &bad_aud_rstr)
                .append_pair("wctx", &wctx_aud)
                .finish(),
        )
        .await
        .assert_status(401);

    // XSW decoy assertion rejected.
    let start_xsw = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    let wctx_xsw = start_xsw.json()["wctx"].as_str().unwrap().to_owned();
    let xsw_rstr = build_signed_wsfed_rstr(
        &idp_signer,
        "https://adfs.partner.test/adfs/services/trust",
        "urn:vaelspire:wsfed:rp",
        "_wsfed_xsw",
        false,
        "bob@adfs.acme.test",
        "ws-admins",
        true,
    );
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &xsw_rstr)
                .append_pair("wctx", &wctx_xsw)
                .finish(),
        )
        .await
        .assert_status(401);

    // Valid SAML 2.0 WS-Fed login succeeds.
    let ok_v2 = app
        .post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &valid_rstr_v2)
                .append_pair("wctx", &wctx)
                .finish(),
        )
        .await;
    ok_v2.assert_status(200);
    assert_eq!(ok_v2.json()["email"], json!("bob@adfs.acme.test"));
    assert_eq!(ok_v2.json()["mapped_roles"], json!(["wsfed-ops"]));
    app.get("/forward-auth")
        .with_cookies_from(&ok_v2)
        .await
        .assert_status(200);

    // Replay same SAML 2.0 token rejected (single-use wctx + assertion_id).
    app.post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &valid_rstr_v2)
                .append_pair("wctx", &wctx)
                .finish(),
        )
        .await
        .assert_status(401);

    // Valid SAML 1.1 WS-Fed token succeeds too!
    let start_v1 = app
        .get(format!("/auth/sso/{idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start_v1.assert_status(200);
    let wctx_v1 = start_v1.json()["wctx"].as_str().unwrap().to_owned();
    let valid_rstr_v1 = build_signed_wsfed_rstr(
        &idp_signer,
        "https://adfs.partner.test/adfs/services/trust",
        "urn:vaelspire:wsfed:rp",
        "_wsfed_assert_v1_1",
        true,
        "carol@adfs.acme.test",
        "ws-admins",
        false,
    );
    let ok_v1 = app
        .post(format!("/auth/sso/{idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("wa", "wsignin1.0")
                .append_pair("wresult", &valid_rstr_v1)
                .append_pair("wctx", &wctx_v1)
                .finish(),
        )
        .await;
    ok_v1.assert_status(200);
    assert_eq!(ok_v1.json()["email"], json!("carol@adfs.acme.test"));
    assert_eq!(ok_v1.json()["mapped_roles"], json!(["wsfed-ops"]));
    app.get("/forward-auth")
        .with_cookies_from(&ok_v1)
        .await
        .assert_status(200);
}

// ---------------------------------------------------------------------------
// Federated JWT IdP integration tests
// ---------------------------------------------------------------------------

fn decode_pem_block(pem_str: &str) -> Vec<u8> {
    let body: String = pem_str
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .map(str::trim)
        .collect();
    B64.decode(body.as_bytes()).expect("pem base64")
}

fn sign_es384_jwt(kp: &EcdsaKeyPair, kid: Option<&str>, claims: &serde_json::Value) -> String {
    let hdr = if let Some(k) = kid {
        json!({ "alg": "ES384", "typ": "JWT", "kid": k })
    } else {
        json!({ "alg": "ES384", "typ": "JWT" })
    };
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = kp
        .sign(&SystemRandom::new(), signing_input.as_bytes())
        .expect("es384 sign");
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{signing_input}.{s_b64}")
}

fn sign_hs256_jwt(secret: &[u8], claims: &serde_json::Value) -> String {
    let hdr = json!({ "alg": "HS256", "typ": "JWT" });
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&hdr).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{h_b64}.{p_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(tag.as_ref());
    format!("{signing_input}.{s_b64}")
}

async fn spawn_jwks_server(jwks_body: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("jwks bind");
    let port = listener.local_addr().expect("jwks addr").port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let body = jwks_body.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    format!("http://127.0.0.1:{port}/.well-known/jwks.json")
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn federated_jwt_supports_pem_jwks_hmac_and_blocks_none_confusion_replay() {
    let mut cfg = VaelspireBootstrapConfig::for_testing();
    cfg.enable_org_portal = true;
    cfg.allow_insecure_upstream = true;
    let app = build_application(cfg).expect("app");

    let admin_in = sign_up_and_in(&app, "jwt-admin@acme.test", "JwtAdminPass123!").await;
    let auth = app.resolve::<vaelx_laravel_auth::VaelAuth>().await;
    vaelspire_app::rbac::grant_admin_role_by_email(&auth, "jwt-admin@acme.test")
        .await
        .expect("grant admin");

    let (cert_pem, key_pem, _) =
        generate_self_signed_saml_cert("jwt.partner.test", SamlCertAlg::EcdsaP384, 365)
            .expect("jwt cert");
    let pkcs8_der = decode_pem_block(&key_pem);
    let rng = SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8_der, &rng)
        .expect("es384 kp");

    let now_ts = time::OffsetDateTime::now_utc().unix_timestamp();

    // 1. Pinned X.509 PEM JWT IdP (direct POST /auth/sso/{id}/jwt + require_jti).
    let mut mapping = AttributeMapping::for_protocol("jwt");
    mapping
        .group_role_map
        .insert("jwt-devs".to_owned(), "jwt-eng".to_owned());
    mapping.sync_roles_on_login = true;

    let pem_idp_resp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Partner Pinned JWT",
            "protocol": "jwt",
            "issuer_url": "https://jwt.partner.test",
            "client_id": "vaelspire-jwt-client",
            "idp_cert_pem": cert_pem,
            "jit_provisioning": true,
            "default_role": "member",
            "enabled": true,
            "attribute_mapping": mapping,
            "protocol_config": {
                "audience": "vaelspire-jwt-client",
                "allowed_algs": ["ES384"],
                "require_jti": true
            }
        }))
        .await;
    pem_idp_resp.assert_status(201);
    let pem_idp_id = pem_idp_resp.json()["id"].as_str().unwrap().to_owned();

    // Reject alg: "none".
    let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let none_payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "iss": "https://jwt.partner.test",
            "aud": "vaelspire-jwt-client",
            "sub": "jwt-u1",
            "email": "eve@partner.test",
            "jti": "jti-none-1",
            "exp": now_ts + 300
        }))
        .unwrap(),
    );
    app.post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": format!("{none_hdr}.{none_payload}.") }))
        .await
        .assert_status(401);

    // Reject HMAC algorithm-confusion (HS256 signed with PEM bytes on ES384 PEM IdP).
    let confusion_tok = sign_hs256_jwt(
        cert_pem.as_bytes(),
        &json!({
            "iss": "https://jwt.partner.test",
            "aud": "vaelspire-jwt-client",
            "sub": "jwt-u1",
            "email": "eve@partner.test",
            "jti": "jti-conf-1",
            "exp": now_ts + 300
        }),
    );
    app.post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": confusion_tok }))
        .await
        .assert_status(401);

    // Reject wrong audience.
    let bad_aud_tok = sign_es384_jwt(
        &kp,
        None,
        &json!({
            "iss": "https://jwt.partner.test",
            "aud": "wrong-aud",
            "sub": "jwt-u1",
            "email": "dave@partner.test",
            "jti": "jti-bad-aud",
            "exp": now_ts + 300
        }),
    );
    app.post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": bad_aud_tok }))
        .await
        .assert_status(401);

    // Reject wrong issuer.
    let bad_iss_tok = sign_es384_jwt(
        &kp,
        None,
        &json!({
            "iss": "https://evil.partner.test",
            "aud": "vaelspire-jwt-client",
            "sub": "jwt-u1",
            "email": "dave@partner.test",
            "jti": "jti-bad-iss",
            "exp": now_ts + 300
        }),
    );
    app.post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": bad_iss_tok }))
        .await
        .assert_status(401);

    // Reject expired exp.
    let exp_tok = sign_es384_jwt(
        &kp,
        None,
        &json!({
            "iss": "https://jwt.partner.test",
            "aud": "vaelspire-jwt-client",
            "sub": "jwt-u1",
            "email": "dave@partner.test",
            "jti": "jti-exp-1",
            "exp": now_ts - 600
        }),
    );
    app.post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": exp_tok }))
        .await
        .assert_status(401);

    // Valid PEM ES384 direct exchange succeeds and enforces jti replay rejection on reuse.
    let valid_pem_tok = sign_es384_jwt(
        &kp,
        None,
        &json!({
            "iss": "https://jwt.partner.test",
            "aud": "vaelspire-jwt-client",
            "sub": "jwt-dave-1",
            "email": "dave@partner.test",
            "name": "Dave JWT",
            "groups": ["jwt-devs"],
            "jti": "jti-once-123",
            "exp": now_ts + 300
        }),
    );
    let ok_pem = app
        .post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": valid_pem_tok }))
        .await;
    ok_pem.assert_status(200);
    assert_eq!(ok_pem.json()["email"], json!("dave@partner.test"));
    assert_eq!(ok_pem.json()["mapped_roles"], json!(["jwt-eng"]));

    app.post(format!("/auth/sso/{pem_idp_id}/jwt"))
        .json(json!({ "token": valid_pem_tok }))
        .await
        .assert_status(401);

    // 2. Remote JWKS JWT IdP + browser callback (`start` + `callback` with state cookie).
    let pub_bytes = kp.public_key().as_ref();
    assert_eq!(pub_bytes.len(), 97);
    let jwks_json = json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-384",
            "alg": "ES384",
            "kid": "k-es384-1",
            "x": URL_SAFE_NO_PAD.encode(&pub_bytes[1..49]),
            "y": URL_SAFE_NO_PAD.encode(&pub_bytes[49..97]),
        }]
    })
    .to_string();
    let jwks_uri = spawn_jwks_server(jwks_json).await;

    let jwks_idp_resp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Partner JWKS JWT",
            "protocol": "jwt",
            "issuer_url": "https://jwks.partner.test",
            "client_id": "vaelspire-jwks-client",
            "jit_provisioning": true,
            "default_role": "member",
            "enabled": true,
            "protocol_config": {
                "login_url": "https://jwks.partner.test/login",
                "jwks_uri": jwks_uri,
                "token_param": "id_token",
                "allowed_algs": ["ES384"]
            }
        }))
        .await;
    jwks_idp_resp.assert_status(201);
    let jwks_idp_id = jwks_idp_resp.json()["id"].as_str().unwrap().to_owned();

    let start_jwt = app
        .get(format!("/auth/sso/{jwks_idp_id}/start"))
        .header("accept", "application/json")
        .await;
    start_jwt.assert_status(200);
    let state_val = start_jwt.json()["state"].as_str().unwrap().to_owned();

    let jwks_tok = sign_es384_jwt(
        &kp,
        Some("k-es384-1"),
        &json!({
            "iss": "https://jwks.partner.test",
            "aud": "vaelspire-jwks-client",
            "sub": "jwks-erin-1",
            "email": "erin@partner.test",
            "exp": now_ts + 300
        }),
    );
    let cb_jwks = app
        .post(format!("/auth/sso/{jwks_idp_id}/callback"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .with_cookies_from(&start_jwt)
        .body(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("id_token", &jwks_tok)
                .append_pair("state", &state_val)
                .finish(),
        )
        .await;
    cb_jwks.assert_status(200);
    assert_eq!(cb_jwks.json()["email"], json!("erin@partner.test"));

    // 3. HMAC HS256 JWT IdP succeeds only when HS256 is explicitly allowed.
    let hmac_secret = b"super-strong-hmac-partner-secret-32b!";
    let hmac_idp_resp = app
        .post("/org/portal/idps")
        .cookie("neotales.csrf", CSRF)
        .header("x-csrf-token", CSRF)
        .with_cookies_from(&admin_in)
        .json(json!({
            "name": "Partner HMAC JWT",
            "protocol": "jwt",
            "issuer_url": "https://hmac.partner.test",
            "client_id": "vaelspire-hmac-client",
            "client_secret": std::str::from_utf8(hmac_secret).unwrap(),
            "jit_provisioning": true,
            "default_role": "member",
            "enabled": true,
            "protocol_config": {
                "allowed_algs": ["HS256"]
            }
        }))
        .await;
    hmac_idp_resp.assert_status(201);
    let hmac_idp_id = hmac_idp_resp.json()["id"].as_str().unwrap().to_owned();

    let hs256_tok = sign_hs256_jwt(
        hmac_secret,
        &json!({
            "iss": "https://hmac.partner.test",
            "aud": "vaelspire-hmac-client",
            "sub": "hmac-frank-1",
            "email": "frank@partner.test",
            "exp": now_ts + 300
        }),
    );
    let ok_hmac = app
        .post(format!("/auth/sso/{hmac_idp_id}/jwt"))
        .json(json!({ "token": hs256_tok }))
        .await;
    ok_hmac.assert_status(200);
    assert_eq!(ok_hmac.json()["email"], json!("frank@partner.test"));
}
