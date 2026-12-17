//! SAML 2.0 X.509 certificate generation/parsing, XML-DSig multi-algorithm signing/verification,
//! Exclusive XML Canonicalization (`xml-exc-c14n`), and `IDPSSODescriptor` metadata parsing.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use ::time::{Duration, OffsetDateTime};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use p384::pkcs8::EncodePrivateKey as _;
use rcgen::{
    CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
    PKCS_ED25519,
};
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, ED25519,
    EcdsaKeyPair, Ed25519KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA384,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
    VerificationAlgorithm,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use x509_parser::oid_registry::{
    OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_NIST_EC_P384, OID_PKCS1_RSAENCRYPTION,
    OID_SIG_ED25519,
};
use x509_parser::parse_x509_certificate;
use x509_parser::pem::Pem;
use zeroize::Zeroizing;

use crate::saml::SamlSigningKey;

const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const NS_SAML_PROTO: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";

/// Supported X.509 signing key algorithms for SAML 2.0 certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SamlCertAlg {
    /// ECDSA NIST P-384 with SHA-384 (`ecdsa-sha384`).
    #[default]
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,
    /// ECDSA NIST P-256 with SHA-256 (`ecdsa-sha256`).
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
    /// `Ed25519` (`eddsa-ed25519`).
    #[serde(rename = "ed25519")]
    Ed25519,
    /// RSA PKCS#1 v1.5 with SHA-256 (`rsa-sha256`, supported via PEM import).
    #[serde(rename = "rsa-sha256")]
    RsaSha256,
}

impl SamlCertAlg {
    /// Canonical lowercase storage identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ecdsa-p384",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::Ed25519 => "ed25519",
            Self::RsaSha256 => "rsa-sha256",
        }
    }

    /// Parses a certificate algorithm string case-insensitively.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ecdsa-p384" | "ecdsa_p384" | "p384" => Some(Self::EcdsaP384),
            "ecdsa-p256" | "ecdsa_p256" | "p256" => Some(Self::EcdsaP256),
            "ed25519" => Some(Self::Ed25519),
            "rsa-sha256" | "rsa_sha256" | "rsa" => Some(Self::RsaSha256),
            _ => None,
        }
    }
}

/// Extracted public key from an X.509 `SubjectPublicKeyInfo` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X509PublicKey {
    /// DER-encoded PKCS#1 `RSAPublicKey`.
    RsaPkcs1(Vec<u8>),
    /// Uncompressed NIST P-256 EC point (`65` bytes).
    EcdsaP256(Vec<u8>),
    /// Uncompressed NIST P-384 EC point (`97` bytes).
    EcdsaP384(Vec<u8>),
    /// Raw `Ed25519` public key (`32` bytes).
    Ed25519([u8; 32]),
}

/// Parsed X.509 certificate metadata and verification key.
#[derive(Debug, Clone)]
pub struct ParsedX509Cert {
    /// Raw DER-encoded certificate bytes.
    pub der: Vec<u8>,
    /// PEM-encoded certificate block (`-----BEGIN CERTIFICATE-----...`).
    pub pem: String,
    /// Single-line Base64 DER string suitable for `<ds:X509Certificate>`.
    pub cert_b64: String,
    /// Formatted X.500 Subject DN.
    pub subject: String,
    /// Formatted X.500 Issuer DN.
    pub issuer: String,
    /// Certificate serial number in lowercase hexadecimal.
    pub serial_hex: String,
    /// Colon-free lowercase SHA-256 fingerprint over DER bytes.
    pub fingerprint_sha256: String,
    /// Certificate validity start instant.
    pub not_before: OffsetDateTime,
    /// Certificate validity end instant.
    pub not_after: OffsetDateTime,
    /// Identified signing key algorithm.
    pub algorithm: SamlCertAlg,
    /// Extracted public verification key.
    pub public_key: X509PublicKey,
}

impl ParsedX509Cert {
    /// Returns `true` when `now` falls within `[not_before - 60s, not_after + 60s]`.
    #[must_use]
    pub fn is_currently_valid(&self, now: OffsetDateTime) -> bool {
        let skew = Duration::seconds(60);
        now + skew >= self.not_before && now - skew <= self.not_after
    }
}

/// Formats raw DER bytes as a wrapped PEM certificate block.
#[must_use]
pub fn format_cert_pem(der: &[u8]) -> String {
    let b64 = B64.encode(der);
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Parses a DER-encoded X.509 certificate.
///
/// # Errors
/// Returns a descriptive error if the DER certificate is malformed or uses an unsupported key type.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedX509Cert, String> {
    if der.is_empty() || der.len() > 65_536 {
        return Err("X.509 certificate DER size out of bounds".to_owned());
    }
    let (_, cert) = parse_x509_certificate(der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;

    let spki = cert.public_key();
    let alg_oid = &spki.algorithm.algorithm;
    let raw_key = spki.subject_public_key.data.as_ref();

    let (algorithm, public_key) = if *alg_oid == OID_PKCS1_RSAENCRYPTION {
        (
            SamlCertAlg::RsaSha256,
            X509PublicKey::RsaPkcs1(raw_key.to_vec()),
        )
    } else if *alg_oid == OID_KEY_TYPE_EC_PUBLIC_KEY {
        let curve_oid = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|any| any.as_oid().ok())
            .ok_or_else(|| "EC X.509 certificate missing named curve OID".to_owned())?;
        if curve_oid == OID_EC_P256 {
            (
                SamlCertAlg::EcdsaP256,
                X509PublicKey::EcdsaP256(raw_key.to_vec()),
            )
        } else if curve_oid == OID_NIST_EC_P384 {
            (
                SamlCertAlg::EcdsaP384,
                X509PublicKey::EcdsaP384(raw_key.to_vec()),
            )
        } else {
            return Err(format!(
                "unsupported EC curve OID in X.509 cert: {curve_oid}"
            ));
        }
    } else if *alg_oid == OID_SIG_ED25519 {
        let pk: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| "invalid Ed25519 public key length in X.509 cert".to_owned())?;
        (SamlCertAlg::Ed25519, X509PublicKey::Ed25519(pk))
    } else {
        return Err(format!(
            "unsupported X.509 public key algorithm OID: {alg_oid}"
        ));
    };

    let fingerprint_sha256 = hex::encode(Sha256::digest(der));
    Ok(ParsedX509Cert {
        der: der.to_vec(),
        pem: format_cert_pem(der),
        cert_b64: B64.encode(der),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        serial_hex: cert.raw_serial_as_string(),
        fingerprint_sha256,
        not_before: cert.validity().not_before.to_datetime(),
        not_after: cert.validity().not_after.to_datetime(),
        algorithm,
        public_key,
    })
}

/// Parses 1 to 8 X.509 certificates from a PEM bundle (or a bare single-block Base64 DER string).
///
/// # Errors
/// Returns an error if the input exceeds limits, contains no valid certificates, or fails X.509 parsing.
pub fn parse_x509_pem_bundle(input: &str) -> Result<Vec<ParsedX509Cert>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("X.509 certificate input cannot be empty".to_owned());
    }
    if trimmed.len() > 131_072 {
        return Err("X.509 certificate bundle exceeds 128 KiB limit".to_owned());
    }

    if !trimmed.contains("-----BEGIN") {
        let cleaned: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        let der = B64
            .decode(cleaned.as_bytes())
            .map_err(|_| "invalid Base64 X.509 certificate".to_owned())?;
        return Ok(vec![parse_x509_der(&der)?]);
    }

    let mut certs = Vec::new();
    for item in Pem::iter_from_buffer(trimmed.as_bytes()) {
        let pem = item.map_err(|e| format!("malformed PEM block: {e}"))?;
        if pem.label.eq_ignore_ascii_case("CERTIFICATE")
            || pem.label.eq_ignore_ascii_case("X509 CERTIFICATE")
        {
            certs.push(parse_x509_der(&pem.contents)?);
            if certs.len() > 8 {
                return Err("X.509 certificate bundle exceeds maximum of 8 certificates".to_owned());
            }
        }
    }
    if certs.is_empty() {
        return Err("no CERTIFICATE blocks found in PEM bundle".to_owned());
    }
    Ok(certs)
}

fn build_rcgen_params(common_name: &str, validity_days: u32) -> Result<CertificateParams, String> {
    let cn = common_name.trim();
    if cn.is_empty() || cn.len() > 255 || cn.chars().any(char::is_control) {
        return Err("certificate common_name must be 1..=255 printable characters".to_owned());
    }
    let days = i64::from(validity_days.clamp(1, 3650));
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|e| format!("failed to build cert params: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, cn);
    params
        .distinguished_name
        .push(DnType::OrganizationName, "Vaelspire Identity");
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(days);
    Ok(params)
}

/// Generates a new self-signed SAML X.509 certificate + PKCS#8 private key PEM pair.
///
/// # Errors
/// Returns an error if `alg` is [`SamlCertAlg::RsaSha256`] (use PEM import for RSA keys) or generation fails.
pub fn generate_self_signed_saml_cert(
    common_name: &str,
    alg: SamlCertAlg,
    validity_days: u32,
) -> Result<(String, Zeroizing<String>, ParsedX509Cert), String> {
    let rcgen_alg = match alg {
        SamlCertAlg::EcdsaP384 => &PKCS_ECDSA_P384_SHA384,
        SamlCertAlg::EcdsaP256 => &PKCS_ECDSA_P256_SHA256,
        SamlCertAlg::Ed25519 => &PKCS_ED25519,
        SamlCertAlg::RsaSha256 => {
            return Err(
                "RSA certificate generation is not built-in; import a generated RSA PEM certificate/keypair or choose ecdsa-p384 / ecdsa-p256 / ed25519".to_owned(),
            );
        }
    };
    let params = build_rcgen_params(common_name, validity_days)?;
    let key_pair = KeyPair::generate_for(rcgen_alg)
        .map_err(|e| format!("failed to generate SAML keypair: {e}"))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("failed to self-sign SAML X.509 cert: {e}"))?;
    let cert_pem = cert.pem();
    let priv_pem = Zeroizing::new(key_pair.serialize_pem());
    let parsed = parse_x509_der(cert.der().as_ref())?;
    Ok((cert_pem, priv_pem, parsed))
}

/// Derives a self-signed X.509 certificate wrapping Vaelspire's deterministic [`SamlSigningKey`].
///
/// # Errors
/// Returns an error if key wrapping or certificate generation fails.
pub fn derive_default_x509_cert_for_key(
    issuer: &str,
    key: &SamlSigningKey,
) -> Result<ParsedX509Cert, String> {
    let cn = url::Url::parse(issuer.trim())
        .ok()
        .and_then(|u| u.host_str().map(ToOwned::to_owned))
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "vaelspire-saml".to_owned());

    let (pkcs8_der, rcgen_alg): (Zeroizing<Vec<u8>>, &'static rcgen::SignatureAlgorithm) = match key
    {
        SamlSigningKey::EcdsaP384(sk) => {
            let doc = sk
                .to_pkcs8_der()
                .map_err(|e| format!("failed to encode P-384 PKCS#8 key: {e}"))?;
            (
                Zeroizing::new(doc.as_bytes().to_vec()),
                &PKCS_ECDSA_P384_SHA384,
            )
        }
        SamlSigningKey::Ed25519(sk) => {
            // RFC 8410 Ed25519 PKCS#8 v1 wrapper (48 bytes total).
            let mut der = Vec::with_capacity(48);
            der.extend_from_slice(&[
                0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
                0x04, 0x20,
            ]);
            der.extend_from_slice(sk.as_bytes());
            (Zeroizing::new(der), &PKCS_ED25519)
        }
    };

    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8_der.as_slice()));
    let rc_kp = KeyPair::from_der_and_sign_algo(&key_der, rcgen_alg)
        .map_err(|e| format!("failed to wrap default SAML keypair for X.509: {e}"))?;
    let params = build_rcgen_params(&cn, 1825)?;
    let cert = params
        .self_signed(&rc_kp)
        .map_err(|e| format!("failed to self-sign default SAML cert: {e}"))?;
    parse_x509_der(cert.der().as_ref())
}

#[derive(Clone)]
enum SignerBackend {
    EcdsaP384(Arc<EcdsaKeyPair>),
    EcdsaP256(Arc<EcdsaKeyPair>),
    Ed25519(Arc<Ed25519KeyPair>),
    RsaSha256(Arc<RsaKeyPair>),
}

/// Active tenant or platform X.509 XML-DSig signer capable of signing `<ds:SignedInfo>`.
#[derive(Clone)]
pub struct TenantSamlSigner {
    backend: SignerBackend,
    /// Signing certificate algorithm.
    pub algorithm: SamlCertAlg,
    /// Single-line Base64 DER certificate bytes for `<ds:X509Certificate>`.
    pub cert_b64: String,
    /// Prefixed `<ds:KeyName>` hint.
    pub key_name: String,
}

impl fmt::Debug for TenantSamlSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TenantSamlSigner")
            .field("algorithm", &self.algorithm)
            .field("key_name", &self.key_name)
            .finish_non_exhaustive()
    }
}

fn decode_pkcs8_pem(pem_str: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let trimmed = pem_str.trim();
    if trimmed.is_empty() {
        return Err("private key PEM cannot be empty".to_owned());
    }
    for item in Pem::iter_from_buffer(trimmed.as_bytes()) {
        let pem = item.map_err(|e| format!("malformed private key PEM: {e}"))?;
        if pem.label.eq_ignore_ascii_case("PRIVATE KEY") {
            return Ok(Zeroizing::new(pem.contents));
        }
    }
    Err("expected PKCS#8 PEM block labeled 'PRIVATE KEY'".to_owned())
}

impl TenantSamlSigner {
    /// Builds a signer directly from the deterministic [`SamlSigningKey`] + [`ParsedX509Cert`].
    ///
    /// # Errors
    /// Returns an error if key conversion fails.
    pub fn from_platform_key(key: &SamlSigningKey, cert: &ParsedX509Cert) -> Result<Self, String> {
        let rng = SystemRandom::new();
        let backend = match key {
            SamlSigningKey::EcdsaP384(sk) => {
                let der = Zeroizing::new(
                    sk.to_pkcs8_der()
                        .map_err(|e| format!("P-384 key export failed: {e}"))?
                        .as_bytes()
                        .to_vec(),
                );
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &der, &rng)
                    .map_err(|e| format!("P-384 ring key error: {e}"))?;
                SignerBackend::EcdsaP384(Arc::new(kp))
            }
            SamlSigningKey::Ed25519(sk) => {
                let vk = sk.verifying_key();
                let kp = Ed25519KeyPair::from_seed_and_public_key(sk.as_bytes(), vk.as_bytes())
                    .map_err(|e| format!("Ed25519 ring key error: {e}"))?;
                SignerBackend::Ed25519(Arc::new(kp))
            }
        };
        Ok(Self {
            backend,
            algorithm: cert.algorithm,
            cert_b64: cert.cert_b64.clone(),
            key_name: key.metadata_key_name(),
        })
    }

    /// Parses a certificate PEM and PKCS#8 private key PEM, cryptographically verifying
    /// that the private key matches the certificate's public key.
    ///
    /// # Errors
    /// Returns an error on malformed PEM, unsupported algorithm, or cert/private-key mismatch.
    pub fn from_pem(
        cert_pem: &str,
        private_key_pem: &str,
    ) -> Result<(Self, ParsedX509Cert), String> {
        let certs = parse_x509_pem_bundle(cert_pem)?;
        let cert = certs.into_iter().next().ok_or("missing certificate")?;
        let pkcs8 = decode_pkcs8_pem(private_key_pem)?;
        let rng = SystemRandom::new();

        let backend = match cert.algorithm {
            SamlCertAlg::EcdsaP384 => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8, &rng)
                    .map_err(|_| {
                    "PKCS#8 private key does not match ECDSA P-384 certificate".to_owned()
                })?;
                SignerBackend::EcdsaP384(Arc::new(kp))
            }
            SamlCertAlg::EcdsaP256 => {
                let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                    .map_err(|_| {
                    "PKCS#8 private key does not match ECDSA P-256 certificate".to_owned()
                })?;
                SignerBackend::EcdsaP256(Arc::new(kp))
            }
            SamlCertAlg::Ed25519 => {
                let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&pkcs8).map_err(|_| {
                    "PKCS#8 private key does not match Ed25519 certificate".to_owned()
                })?;
                SignerBackend::Ed25519(Arc::new(kp))
            }
            SamlCertAlg::RsaSha256 => {
                let kp = RsaKeyPair::from_pkcs8(&pkcs8)
                    .map_err(|_| "PKCS#8 private key is not a valid RSA key".to_owned())?;
                SignerBackend::RsaSha256(Arc::new(kp))
            }
        };

        let signer = Self {
            backend,
            algorithm: cert.algorithm,
            cert_b64: cert.cert_b64.clone(),
            key_name: format!("vaelspire-x509:{}", cert.fingerprint_sha256),
        };

        // Sign and verify a challenge to prove private key matches certificate public key.
        let challenge = b"vaelspire-saml-keypair-proof";
        let proof = signer.sign_xml_bytes(challenge)?;
        if !verify_signature_with_cert(&cert, signer.xml_sig_method_uri(), challenge, &proof) {
            return Err("private key does not match X.509 certificate public key".to_owned());
        }

        Ok((signer, cert))
    }

    /// Returns XML-DSig `SignatureMethod/@Algorithm` URI.
    #[must_use]
    pub const fn xml_sig_method_uri(&self) -> &'static str {
        match self.algorithm {
            SamlCertAlg::EcdsaP384 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
            SamlCertAlg::EcdsaP256 => "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
            SamlCertAlg::Ed25519 => "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519",
            SamlCertAlg::RsaSha256 => "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
        }
    }

    /// Returns XML-DSig `DigestMethod/@Algorithm` URI paired with the signing key.
    #[must_use]
    pub const fn xml_digest_method_uri(&self) -> &'static str {
        match self.algorithm {
            SamlCertAlg::EcdsaP384 => "http://www.w3.org/2001/04/xmlenc#sha384",
            SamlCertAlg::EcdsaP256 | SamlCertAlg::Ed25519 | SamlCertAlg::RsaSha256 => {
                "http://www.w3.org/2001/04/xmlenc#sha256"
            }
        }
    }

    /// Signs canonicalized `<ds:SignedInfo>` bytes.
    ///
    /// # Errors
    /// Returns an error if cryptographic signing fails.
    pub fn sign_xml_bytes(&self, signed_info_bytes: &[u8]) -> Result<Vec<u8>, String> {
        let rng = SystemRandom::new();
        match &self.backend {
            SignerBackend::EcdsaP384(kp) | SignerBackend::EcdsaP256(kp) => kp
                .sign(&rng, signed_info_bytes)
                .map(|sig| sig.as_ref().to_vec())
                .map_err(|_| "ECDSA XML signing failed".to_owned()),
            SignerBackend::Ed25519(kp) => Ok(kp.sign(signed_info_bytes).as_ref().to_vec()),
            SignerBackend::RsaSha256(kp) => {
                let mut out = vec![0_u8; kp.public().modulus_len()];
                kp.sign(&RSA_PKCS1_SHA256, &rng, signed_info_bytes, &mut out)
                    .map_err(|_| "RSA XML signing failed".to_owned())?;
                Ok(out)
            }
        }
    }
}

/// Verifies an XML-DSig signature using a parsed X.509 certificate's public key.
/// Rejects SHA-1 algorithms explicitly.
#[must_use]
pub fn verify_signature_with_cert(
    cert: &ParsedX509Cert,
    sig_alg_uri: &str,
    signed_info_bytes: &[u8],
    sig_bytes: &[u8],
) -> bool {
    let candidates: Vec<(&'static dyn VerificationAlgorithm, &[u8])> =
        match (sig_alg_uri.trim(), &cert.public_key) {
            ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", X509PublicKey::RsaPkcs1(pk)) => {
                vec![(&RSA_PKCS1_2048_8192_SHA256, pk.as_slice())]
            }
            ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha384", X509PublicKey::RsaPkcs1(pk)) => {
                vec![(&RSA_PKCS1_2048_8192_SHA384, pk.as_slice())]
            }
            ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", X509PublicKey::RsaPkcs1(pk)) => {
                vec![(&RSA_PKCS1_2048_8192_SHA512, pk.as_slice())]
            }
            (
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
                X509PublicKey::EcdsaP256(pk),
            ) => {
                vec![
                    (&ECDSA_P256_SHA256_FIXED, pk.as_slice()),
                    (&ECDSA_P256_SHA256_ASN1, pk.as_slice()),
                ]
            }
            (
                "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384",
                X509PublicKey::EcdsaP384(pk),
            ) => {
                vec![
                    (&ECDSA_P384_SHA384_FIXED, pk.as_slice()),
                    (&ECDSA_P384_SHA384_ASN1, pk.as_slice()),
                ]
            }
            (
                "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519",
                X509PublicKey::Ed25519(pk),
            ) => {
                vec![(&ED25519, pk.as_slice())]
            }
            _ => return false,
        };

    candidates.into_iter().any(|(alg, pk)| {
        UnparsedPublicKey::new(alg, pk)
            .verify(signed_info_bytes, sig_bytes)
            .is_ok()
    })
}

fn escape_c14n_attr(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

fn escape_c14n_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
}

fn extract_raw_qname<'a>(
    xml: &'a str,
    node: roxmltree::Node<'a, 'a>,
) -> (Option<&'a str>, &'a str) {
    let slice = xml.get(node.range()).unwrap_or("");
    if let Some(after_lt) = slice.strip_prefix('<') {
        let qname_end = after_lt
            .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .unwrap_or(after_lt.len());
        let qname = &after_lt[..qname_end];
        if !qname.is_empty() {
            if let Some((p, local)) = qname.split_once(':') {
                return (Some(p), local);
            }
            return (None, qname);
        }
    }
    (
        node.tag_name()
            .namespace()
            .and_then(|uri| node.lookup_prefix(uri))
            .filter(|p| !p.is_empty()),
        node.tag_name().name(),
    )
}

fn extract_attr_qname<'a>(
    xml: &'a str,
    node: roxmltree::Node<'a, 'a>,
    attr: roxmltree::Attribute<'a, 'a>,
) -> (Option<&'a str>, &'a str) {
    let qname = xml.get(attr.range_qname()).unwrap_or(attr.name());
    if let Some((p, local)) = qname.split_once(':') {
        return (Some(p), local);
    }
    (
        attr.namespace()
            .and_then(|uri| node.lookup_prefix(uri))
            .filter(|p| !p.is_empty()),
        attr.name(),
    )
}

#[allow(clippy::too_many_lines)]
fn c14n_recurse(
    xml: &str,
    node: roxmltree::Node<'_, '_>,
    skip_enveloped_sig: bool,
    inclusive_prefixes: &[&str],
    rendered_ns: &BTreeMap<String, String>,
    is_root: bool,
    out: &mut String,
) {
    if !node.is_element() {
        if node.is_text()
            && let Some(text) = node.text()
        {
            escape_c14n_text(text, out);
        }
        return;
    }

    if skip_enveloped_sig
        && node.tag_name().name() == "Signature"
        && node.tag_name().namespace() == Some(NS_DS)
    {
        return;
    }

    let (elem_prefix, elem_local) = extract_raw_qname(xml, node);
    let mut utilized: Vec<String> = Vec::new();
    utilized.push(elem_prefix.unwrap_or("").to_owned());

    let mut attrs: Vec<(Option<&str>, &str, &str, &str)> = Vec::new();
    for attr in node.attributes() {
        let (ap, al) = extract_attr_qname(xml, node, attr);
        if let Some(p) = ap
            && !utilized.iter().any(|x| x == p)
        {
            utilized.push(p.to_owned());
        }
        attrs.push((ap, al, attr.namespace().unwrap_or(""), attr.value()));
    }

    if is_root {
        for &inc in inclusive_prefixes {
            let key = if inc == "#default" { "" } else { inc };
            if !utilized.iter().any(|x| x == key) {
                utilized.push(key.to_owned());
            }
        }
    }

    let mut next_rendered = rendered_ns.clone();
    let mut ns_to_emit: Vec<(String, String)> = Vec::new();
    for p in &utilized {
        if p == "xml" {
            continue;
        }
        let lookup_key = if p.is_empty() { None } else { Some(p.as_str()) };
        let uri = node.lookup_namespace_uri(lookup_key).unwrap_or("");
        if p.is_empty() && uri.is_empty() {
            if rendered_ns.get("").is_some_and(|v| !v.is_empty()) {
                next_rendered.insert(String::new(), String::new());
                ns_to_emit.push((String::new(), String::new()));
            }
            continue;
        }
        if !uri.is_empty() && rendered_ns.get(p).map(String::as_str) != Some(uri) {
            next_rendered.insert(p.clone(), uri.to_owned());
            ns_to_emit.push((p.clone(), uri.to_owned()));
        }
    }

    ns_to_emit.sort_by(|a, b| a.0.cmp(&b.0));
    attrs.sort_by(|a, b| (a.2, a.1).cmp(&(b.2, b.1)));

    out.push('<');
    if let Some(p) = elem_prefix {
        out.push_str(p);
        out.push(':');
    }
    out.push_str(elem_local);

    for (prefix, uri) in ns_to_emit {
        if prefix.is_empty() {
            out.push_str(" xmlns=\"");
        } else {
            out.push_str(" xmlns:");
            out.push_str(&prefix);
            out.push_str("=\"");
        }
        escape_c14n_attr(&uri, out);
        out.push('"');
    }

    for (ap, al, _ns_uri, val) in attrs {
        out.push(' ');
        if let Some(p) = ap {
            out.push_str(p);
            out.push(':');
        }
        out.push_str(al);
        out.push_str("=\"");
        escape_c14n_attr(val, out);
        out.push('"');
    }
    out.push('>');

    for child in node.children() {
        c14n_recurse(
            xml,
            child,
            skip_enveloped_sig,
            inclusive_prefixes,
            &next_rendered,
            false,
            out,
        );
    }

    out.push_str("</");
    if let Some(p) = elem_prefix {
        out.push_str(p);
        out.push(':');
    }
    out.push_str(elem_local);
    out.push('>');
}

/// Applies Exclusive XML Canonicalization (`http://www.w3.org/2001/10/xml-exc-c14n#`) to `node`.
///
/// When `skip_enveloped_sig` is `true`, `<ds:Signature>` nodes inside the canonicalized subtree
/// are omitted per the XML-DSig enveloped signature transform.
#[must_use]
pub fn exc_c14n_element(
    xml: &str,
    node: roxmltree::Node<'_, '_>,
    skip_enveloped_sig: bool,
    inclusive_prefixes: &[&str],
) -> String {
    let mut out = String::with_capacity(xml.get(node.range()).map_or(256, str::len));
    let rendered = BTreeMap::new();
    c14n_recurse(
        xml,
        node,
        skip_enveloped_sig,
        inclusive_prefixes,
        &rendered,
        true,
        &mut out,
    );
    out
}

/// Parsed fields from an upstream SAML 2.0 `IDPSSODescriptor` XML metadata document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedSamlIdpMetadata {
    /// Upstream `EntityDescriptor/@entityID`.
    pub entity_id: String,
    /// Upstream `SingleSignOnService` location for `HTTP-Redirect`, if present.
    pub sso_redirect_url: Option<String>,
    /// Upstream `SingleSignOnService` location for `HTTP-POST`, if present.
    pub sso_post_url: Option<String>,
    /// Upstream `SingleLogoutService` location, if present.
    pub slo_url: Option<String>,
    /// Extracted PEM-encoded X.509 signing certificates from `<md:KeyDescriptor>`.
    pub signing_certs_pem: Vec<String>,
}

/// Parses SAML 2.0 `IDPSSODescriptor` metadata XML safely using `roxmltree`.
///
/// # Errors
/// Returns an error if the XML is malformed, not an `EntityDescriptor`/`IDPSSODescriptor`,
/// or exceeds size bounds.
pub fn parse_saml_idp_metadata(xml: &str) -> Result<ParsedSamlIdpMetadata, String> {
    let trimmed = xml.trim();
    if trimmed.is_empty() {
        return Err("SAML metadata XML cannot be empty".to_owned());
    }
    if trimmed.len() > 512 * 1024 {
        return Err("SAML metadata XML exceeds 512 KiB limit".to_owned());
    }
    let doc = roxmltree::Document::parse(trimmed)
        .map_err(|e| format!("invalid SAML metadata XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "EntityDescriptor" {
        return Err("SAML metadata root element must be EntityDescriptor".to_owned());
    }
    let entity_id = root
        .attribute("entityID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SAML metadata EntityDescriptor missing entityID".to_owned())?
        .to_owned();

    let idp_desc = doc
        .descendants()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == "IDPSSODescriptor"
                && n.tag_name().namespace() == Some(NS_MD)
        })
        .ok_or_else(|| "SAML metadata missing IDPSSODescriptor".to_owned())?;

    let mut sso_redirect_url = None;
    let mut sso_post_url = None;
    let mut slo_url = None;
    let mut signing_certs_pem = Vec::new();

    for node in idp_desc.descendants() {
        if !node.is_element() {
            continue;
        }
        let name = node.tag_name().name();
        if name == "SingleSignOnService" {
            let binding = node.attribute("Binding").unwrap_or("");
            let loc = node.attribute("Location").map_or("", str::trim);
            if !loc.is_empty() {
                if binding.ends_with("HTTP-Redirect") && sso_redirect_url.is_none() {
                    sso_redirect_url = Some(loc.to_owned());
                } else if binding.ends_with("HTTP-POST") && sso_post_url.is_none() {
                    sso_post_url = Some(loc.to_owned());
                }
            }
        } else if name == "SingleLogoutService" && slo_url.is_none() {
            if let Some(loc) = node
                .attribute("Location")
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                slo_url = Some(loc.to_owned());
            }
        } else if name == "X509Certificate"
            && let Some(raw_b64) = node.text()
        {
            let cleaned: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
            if let Ok(der) = B64.decode(cleaned.as_bytes())
                && let Ok(parsed) = parse_x509_der(&der)
                && !signing_certs_pem.contains(&parsed.pem)
            {
                signing_certs_pem.push(parsed.pem);
            }
        }
    }

    Ok(ParsedSamlIdpMetadata {
        entity_id,
        sso_redirect_url,
        sso_post_url,
        slo_url,
        signing_certs_pem,
    })
}

/// Checks whether `xml` is a well-formed SAML `AuthnRequest` and extracts `(id, issuer, acs_url)`.
///
/// # Errors
/// Returns an error if XML parsing fails or required `AuthnRequest` attributes are missing.
pub fn parse_authn_request_xml(xml: &str) -> Result<(String, String, Option<String>), String> {
    if xml.len() > 256 * 1024 {
        return Err("SAMLRequest XML exceeds 256 KiB limit".to_owned());
    }
    let doc = roxmltree::Document::parse(xml)
        .map_err(|e| format!("invalid SAML AuthnRequest XML: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "AuthnRequest"
        || root.tag_name().namespace() != Some(NS_SAML_PROTO)
    {
        return Err("SAMLRequest root must be samlp:AuthnRequest".to_owned());
    }
    let req_id = root
        .attribute("ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AuthnRequest missing ID attribute".to_owned())?
        .to_owned();
    let acs_url = root
        .attribute("AssertionConsumerServiceURL")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let issuer = doc
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == "Issuer")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "AuthnRequest missing Issuer element".to_owned())?
        .to_owned();
    let _ = NS_XML;
    Ok((req_id, issuer, acs_url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::{SamlSigningAlg, derive_saml_key_for_alg};

    #[test]
    fn generates_and_wraps_x509_certs_across_ecdsa_and_ed25519() {
        for alg in [
            SamlCertAlg::EcdsaP384,
            SamlCertAlg::EcdsaP256,
            SamlCertAlg::Ed25519,
        ] {
            let (cert_pem, key_pem, parsed) =
                generate_self_signed_saml_cert("idp.acme.test", alg, 365).expect("generate cert");
            assert_eq!(parsed.algorithm, alg);
            assert!(parsed.is_currently_valid(OffsetDateTime::now_utc()));

            let (signer, parsed_again) =
                TenantSamlSigner::from_pem(&cert_pem, &key_pem).expect("load signer from PEM");
            assert_eq!(parsed_again.fingerprint_sha256, parsed.fingerprint_sha256);

            let sig = signer.sign_xml_bytes(b"<ds:SignedInfo/>").expect("sign");
            assert!(verify_signature_with_cert(
                &parsed,
                signer.xml_sig_method_uri(),
                b"<ds:SignedInfo/>",
                &sig
            ));
        }

        for alg in [SamlSigningAlg::EcdsaP384, SamlSigningAlg::Ed25519] {
            let key = derive_saml_key_for_alg(&[0x55_u8; 32], alg);
            let cert = derive_default_x509_cert_for_key("https://auth.vaelspire.test", &key)
                .expect("cert");
            let signer = TenantSamlSigner::from_platform_key(&key, &cert).expect("platform signer");
            let sig = signer.sign_xml_bytes(b"payload").expect("sign");
            assert!(verify_signature_with_cert(
                &cert,
                signer.xml_sig_method_uri(),
                b"payload",
                &sig
            ));
        }
    }

    #[test]
    fn exc_c14n_strips_enveloped_sig_and_sorts_attrs_and_namespaces() {
        let xml = r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_r1">
  <saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" ID="_a1" b="2" a="1"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignatureValue>abc</ds:SignatureValue></ds:Signature><saml:Issuer>https://idp.test</saml:Issuer></saml:Assertion>
</samlp:Response>"#;
        let doc = roxmltree::Document::parse(xml).unwrap();
        let assertion = doc
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "Assertion")
            .unwrap();
        let canon = exc_c14n_element(xml, assertion, true, &[]);
        assert!(!canon.contains("Signature"));
        assert_eq!(
            canon,
            r#"<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1" Version="2.0" a="1" b="2"><saml:Issuer>https://idp.test</saml:Issuer></saml:Assertion>"#
        );
    }

    #[test]
    fn parses_idp_metadata_xml_extracting_endpoints_and_certs() {
        let (_pem, _key, parsed) =
            generate_self_signed_saml_cert("sso.partner.test", SamlCertAlg::EcdsaP256, 30).unwrap();
        let meta = format!(
            r#"<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sso.partner.test/saml">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://sso.partner.test/sso/redirect"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sso.partner.test/sso/post"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#,
            parsed.cert_b64
        );
        let parsed_meta = parse_saml_idp_metadata(&meta).unwrap();
        assert_eq!(parsed_meta.entity_id, "https://sso.partner.test/saml");
        assert_eq!(
            parsed_meta.sso_redirect_url.as_deref(),
            Some("https://sso.partner.test/sso/redirect")
        );
        assert_eq!(
            parsed_meta.sso_post_url.as_deref(),
            Some("https://sso.partner.test/sso/post")
        );
        assert_eq!(parsed_meta.signing_certs_pem.len(), 1);
    }
}
