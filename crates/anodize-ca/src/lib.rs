use std::time::SystemTime;

use anodize_hsm::{Hsm, KeyHandle, SignMech};
use der::asn1::{Ia5String, ObjectIdentifier, OctetString, Uint};
use der::oid::AssociatedOid;
use der::{Decode, Encode};
use p384::{
    ecdsa::{
        signature::{self, Keypair, Signer},
        DerSignature, VerifyingKey,
    },
    pkcs8::DecodePublicKey,
};
use spki::{AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, SubjectPublicKeyInfoRef};
use thiserror::Error;
use x509_cert::{
    builder::{profile::BuilderProfile, Builder, CertificateBuilder},
    certificate::{Certificate, TbsCertificate},
    crl::{CertificateList, RevokedCert, TbsCertList},
    ext::{
        pkix::{
            crl::{dp::DistributionPoint, CrlDistributionPoints, CrlNumber},
            name::{DistributionPointName, GeneralName},
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
        },
        Extension, ToExtension,
    },
    name::Name,
    request::{CertReq, ExtensionReq},
    serial_number::SerialNumber,
    time::{Time, Validity},
    Version,
};

pub use x509_cert::ext::pkix::CrlReason;

// ECDSA signature algorithm OIDs
const ECDSA_WITH_SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_WITH_SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

// RSA PKCS#1 v1.5 signature algorithm OIDs
const SHA256_WITH_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const SHA384_WITH_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const SHA512_WITH_RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");

// Ed25519 signature algorithm OID (also used as the SPKI algorithm OID)
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

// SPKI algorithm OIDs
const EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const RSA_ENCRYPTION_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const SECP256R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");

/// Key type identified from the SPKI algorithm parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyType {
    EcP256,
    EcP384,
    Rsa,
    Ed25519,
}

/// Hash algorithm identified from the signature algorithm OID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigHash {
    Sha256,
    Sha384,
    Sha512,
    None,
}

/// Extract the key type from a DER-encoded SubjectPublicKeyInfo.
fn spki_key_type(spki_der: &[u8]) -> Result<KeyType, CaError> {
    let spki = spki::SubjectPublicKeyInfoOwned::from_der(spki_der)
        .map_err(|_| CaError::CsrSignatureInvalid)?;
    match spki.algorithm.oid {
        EC_PUBLIC_KEY_OID => {
            let params =
                spki.algorithm.parameters.as_ref().ok_or_else(|| {
                    CaError::CsrAlgorithmUnsupported("missing EC parameters".into())
                })?;
            let curve_oid: ObjectIdentifier = params
                .decode_as()
                .map_err(|_| CaError::CsrAlgorithmUnsupported("bad EC parameters".into()))?;
            match curve_oid {
                SECP256R1_OID => Ok(KeyType::EcP256),
                SECP384R1_OID => Ok(KeyType::EcP384),
                other => Err(CaError::CsrAlgorithmUnsupported(format!(
                    "unsupported curve {other}"
                ))),
            }
        }
        RSA_ENCRYPTION_OID => Ok(KeyType::Rsa),
        ED25519_OID => Ok(KeyType::Ed25519),
        other => Err(CaError::CsrAlgorithmUnsupported(format!(
            "unsupported SPKI algorithm {other}"
        ))),
    }
}

const ID_EXTENSION_REQ: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.14");

// OIDs allowed in CSR extension requests. Anything else causes rejection.
const ALLOWED_EXTENSION_OIDS: &[ObjectIdentifier] = &[
    ObjectIdentifier::new_unwrap("2.5.29.19"), // BasicConstraints
    ObjectIdentifier::new_unwrap("2.5.29.15"), // KeyUsage
    ObjectIdentifier::new_unwrap("2.5.29.14"), // SubjectKeyIdentifier
    ObjectIdentifier::new_unwrap("2.5.29.35"), // AuthorityKeyIdentifier
    ObjectIdentifier::new_unwrap("2.5.29.31"), // CRLDistributionPoints
];

#[derive(Debug, Error)]
pub enum CaError {
    #[error("HSM error: {0}")]
    Hsm(#[from] anodize_hsm::HsmError),
    #[error("SPKI decode failed: {0}")]
    SpkiDecode(String),
    #[error("X.509 build failed: {0}")]
    X509Build(String),
    #[error("CSR signature invalid")]
    CsrSignatureInvalid,
    #[error("CSR uses unsupported signature algorithm: {0}")]
    CsrAlgorithmUnsupported(String),
    #[error("CSR contains rejected extension OID: {0}")]
    CsrExtensionRejected(String),
    #[error("DER error: {0}")]
    Der(String),
    #[error("serial number collision after {0} attempts — possible CSPRNG failure")]
    SerialCollision(u8),
}

impl CaError {
    /// Returns true when the root cause is that the HSM does not support
    /// CKM_ECDSA_SHA384 (Ubuntu SoftHSM2 2.6.x is compiled without it).
    pub fn is_mechanism_unsupported(&self) -> bool {
        match self {
            CaError::Hsm(anodize_hsm::HsmError::MechanismUnsupported(_)) => true,
            // The builder path stringifies the error chain, so check the rendered form.
            _ => self.to_string().contains("does not support mechanism"),
        }
    }
}

impl From<der::Error> for CaError {
    fn from(e: der::Error) -> Self {
        CaError::Der(e.to_string())
    }
}

impl From<x509_cert::builder::Error> for CaError {
    fn from(e: x509_cert::builder::Error) -> Self {
        CaError::X509Build(e.to_string())
    }
}

// ── Certificate profiles ────────────────────────────────────────────────────
//
// x509-cert 0.3 replaced the built-in `Profile::Root` / `Profile::SubCA` enum
// with the `BuilderProfile` trait and only ships CA/Browser-Forum and IEEE
// 802.1AR profiles. The two profiles below reproduce exactly what x509-cert
// 0.2 emitted for anodize's root and intermediate certificates, so issued
// certificates keep the same extension set, order and criticality:
//
//   root:   SubjectKeyIdentifier, BasicConstraints{cA} (critical),
//           KeyUsage{keyCertSign, cRLSign} (critical)
//   sub-CA: SubjectKeyIdentifier, AuthorityKeyIdentifier,
//           BasicConstraints{cA, pathLen} (critical),
//           KeyUsage{keyCertSign, cRLSign} (critical)

/// Self-signed root CA profile.
pub struct RootCaProfile {
    subject: Name,
}

impl RootCaProfile {
    pub fn new(subject: Name) -> Self {
        Self { subject }
    }
}

impl BuilderProfile for RootCaProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let mut extensions: Vec<Extension> = Vec::new();

        let skid = SubjectKeyIdentifier::try_from(spk)?;
        extensions.push((false, &skid).to_extension(subject, &extensions)?);

        let bc = BasicConstraints {
            ca: true,
            path_len_constraint: None,
        };
        extensions.push((true, &bc).to_extension(subject, &extensions)?);

        let ku = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
        extensions.push((true, &ku).to_extension(subject, &extensions)?);

        Ok(extensions)
    }
}

/// Intermediate (subordinate) CA profile, issued by `issuer`.
pub struct SubCaProfile {
    issuer: Name,
    subject: Name,
    path_len_constraint: Option<u8>,
    cdp: Option<CrlDistributionPoints>,
}

impl SubCaProfile {
    pub fn new(
        issuer: Name,
        subject: Name,
        path_len_constraint: Option<u8>,
        cdp: Option<CrlDistributionPoints>,
    ) -> Self {
        Self {
            issuer,
            subject,
            path_len_constraint,
            cdp,
        }
    }
}

impl BuilderProfile for SubCaProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let subject = tbs.subject();
        let mut extensions: Vec<Extension> = Vec::new();

        let skid = SubjectKeyIdentifier::try_from(spk)?;
        extensions.push((false, &skid).to_extension(subject, &extensions)?);

        // keyIdentifier = key identifier of the issuer's public key
        // (RFC 5280 §4.2.1.1 method 1), as x509-cert 0.2 derived it.
        let akid = AuthorityKeyIdentifier {
            key_identifier: Some(SubjectKeyIdentifier::try_from(issuer_spk)?.0),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        extensions.push((false, &akid).to_extension(subject, &extensions)?);

        let bc = BasicConstraints {
            ca: true,
            path_len_constraint: self.path_len_constraint,
        };
        extensions.push((true, &bc).to_extension(subject, &extensions)?);

        let ku = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);
        extensions.push((true, &ku).to_extension(subject, &extensions)?);

        // Added here and not through `CertificateBuilder::add_extension`, which
        // would put it first. It has been last since v0.1.0.
        if let Some(cdp) = &self.cdp {
            // Non-critical (RFC 5280 §4.2.1.13).
            extensions.push((false, cdp).to_extension(subject, &extensions)?);
        }

        Ok(extensions)
    }
}

/// Bridges the `Hsm` trait to the x509-cert builder signer API.
///
/// Signing uses `CKM_ECDSA_SHA384`: the full message is passed to the HSM
/// and the hash-then-sign operation occurs entirely inside the hardware boundary.
/// Raw private key material never crosses into this process.
pub struct P384HsmSigner<H: Hsm> {
    hsm: H,
    key_handle: KeyHandle,
    verifying_key: VerifyingKey,
}

impl<H: Hsm> P384HsmSigner<H> {
    pub fn new(hsm: H, key_handle: KeyHandle) -> Result<Self, CaError> {
        let spki_der = hsm.public_key_der(key_handle)?;
        let verifying_key = VerifyingKey::from_public_key_der(&spki_der)
            .map_err(|e| CaError::SpkiDecode(e.to_string()))?;
        Ok(Self {
            hsm,
            key_handle,
            verifying_key,
        })
    }
}

impl<H: Hsm> Keypair for P384HsmSigner<H> {
    type VerifyingKey = VerifyingKey;

    fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }
}

impl<H: Hsm> DynSignatureAlgorithmIdentifier for P384HsmSigner<H> {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        Ok(AlgorithmIdentifierOwned {
            oid: ECDSA_WITH_SHA384_OID,
            parameters: None,
        })
    }
}

impl<H: Hsm> Signer<DerSignature> for P384HsmSigner<H> {
    fn try_sign(&self, msg: &[u8]) -> Result<DerSignature, signature::Error> {
        tracing::debug!(msg_len = msg.len(), "P384HsmSigner: try_sign called");
        let raw_sig = self
            .hsm
            .sign(self.key_handle, SignMech::EcdsaSha384, msg)
            .map_err(|e| {
                tracing::error!(%e, "P384HsmSigner: HSM sign failed");
                signature::Error::from_source(e)
            })?;
        tracing::debug!(sig_len = raw_sig.len(), "P384HsmSigner: raw signature");
        // YubiHSM returns DER-encoded ECDSA signatures; SoftHSM returns P1363.
        // Try DER first, then P1363.
        let sig = p384::ecdsa::DerSignature::try_from(raw_sig.as_slice())
            .or_else(|_| {
                p384::ecdsa::Signature::try_from(raw_sig.as_slice()).map(|s| s.to_der())
            })
            .map_err(|e| {
                tracing::error!(%e, sig_len = raw_sig.len(), "P384HsmSigner: signature decode failed");
                signature::Error::from_source(e)
            })?;
        Ok(sig)
    }
}

/// Build a self-signed root CA certificate.
///
/// `validity_days` controls the certificate lifetime; 7305 (20 years) is the recommended default.
pub fn build_root_cert<H: Hsm>(
    signer: &P384HsmSigner<H>,
    common_name: &str,
    organization: &str,
    country: &str,
    state: Option<&str>,
    validity_days: u32,
) -> Result<Certificate, CaError> {
    use std::time::Duration;

    let subject = parse_dn(common_name, organization, country, state)?;
    let spki = spki::SubjectPublicKeyInfoOwned::from_key(&signer.verifying_key())
        .map_err(|e| CaError::X509Build(e.to_string()))?;

    let validity = Validity::from_now(Duration::from_secs(u64::from(validity_days) * 86400))
        .map_err(|e| CaError::Der(e.to_string()))?;

    let serial = generate_serial(&[])?;
    let builder = CertificateBuilder::new(RootCaProfile::new(subject), serial, validity, spki)?;

    Ok(builder.build::<_, DerSignature>(signer)?)
}

/// Verify a CSR's self-signature, dispatching on key type and hash independently.
///
/// The key type is determined from the SPKI algorithm parameters, and the hash
/// from the outer signature algorithm OID. This supports any valid pairing
/// rather than assuming a 1:1 OID ↔ key type mapping.
///
/// Supported:
/// - ECDSA: P-256 and P-384 × {SHA-256, SHA-384, SHA-512}
/// - RSA PKCS#1 v1.5: {SHA-256, SHA-384, SHA-512}
/// - Ed25519: pure signature (no hash parameter)
fn verify_csr_signature(csr: &CertReq) -> Result<(), CaError> {
    use sha2::Digest;

    let tbs_bytes = csr.info.to_der()?;
    let spki_der = csr.info.public_key.to_der()?;
    let sig_bytes = csr
        .signature
        .as_bytes()
        .ok_or(CaError::CsrSignatureInvalid)?;

    let hash = match csr.algorithm.oid {
        ECDSA_WITH_SHA256_OID | SHA256_WITH_RSA_OID => SigHash::Sha256,
        ECDSA_WITH_SHA384_OID | SHA384_WITH_RSA_OID => SigHash::Sha384,
        ECDSA_WITH_SHA512_OID | SHA512_WITH_RSA_OID => SigHash::Sha512,
        ED25519_OID => SigHash::None,
        other => return Err(CaError::CsrAlgorithmUnsupported(other.to_string())),
    };
    let key_type = spki_key_type(&spki_der)?;

    match key_type {
        KeyType::EcP256 | KeyType::EcP384 => {
            let prehash: Vec<u8> = match hash {
                SigHash::Sha256 => sha2::Sha256::digest(&tbs_bytes).to_vec(),
                SigHash::Sha384 => sha2::Sha384::digest(&tbs_bytes).to_vec(),
                SigHash::Sha512 => sha2::Sha512::digest(&tbs_bytes).to_vec(),
                SigHash::None => {
                    return Err(CaError::CsrAlgorithmUnsupported(
                        "ECDSA requires a hash algorithm".into(),
                    ))
                }
            };
            match key_type {
                KeyType::EcP256 => {
                    use p256::ecdsa::signature::hazmat::PrehashVerifier;
                    let vk = p256::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    let sig = p256::ecdsa::Signature::from_der(sig_bytes)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    vk.verify_prehash(&prehash, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                KeyType::EcP384 => {
                    use p384::ecdsa::signature::hazmat::PrehashVerifier;
                    let vk = p384::ecdsa::VerifyingKey::from_public_key_der(&spki_der)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    let sig = p384::ecdsa::Signature::from_der(sig_bytes)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    vk.verify_prehash(&prehash, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                _ => unreachable!(),
            }
        }
        KeyType::Rsa => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::signature::Verifier;
            let pub_key = rsa::RsaPublicKey::from_public_key_der(&spki_der)
                .map_err(|_| CaError::CsrSignatureInvalid)?;
            let sig = Signature::try_from(sig_bytes).map_err(|_| CaError::CsrSignatureInvalid)?;
            match hash {
                SigHash::Sha256 => {
                    let vk = VerifyingKey::<sha2::Sha256>::new(pub_key);
                    vk.verify(&tbs_bytes, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                SigHash::Sha384 => {
                    let vk = VerifyingKey::<sha2::Sha384>::new(pub_key);
                    vk.verify(&tbs_bytes, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                SigHash::Sha512 => {
                    let vk = VerifyingKey::<sha2::Sha512>::new(pub_key);
                    vk.verify(&tbs_bytes, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                SigHash::None => {
                    return Err(CaError::CsrAlgorithmUnsupported(
                        "RSA requires a hash algorithm".into(),
                    ))
                }
            }
        }
        KeyType::Ed25519 => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let vk = VerifyingKey::from_public_key_der(&spki_der)
                .map_err(|_| CaError::CsrSignatureInvalid)?;
            let sig = Signature::from_slice(sig_bytes).map_err(|_| CaError::CsrSignatureInvalid)?;
            vk.verify(&tbs_bytes, &sig)
                .map_err(|_| CaError::CsrSignatureInvalid)?;
        }
    }

    Ok(())
}

/// Sign an intermediate CA CSR, applying the hardcoded extension policy.
///
/// The CSR signature is verified **before** any fields are read. Extensions not
/// in the allowlist (BasicConstraints, KeyUsage, SKID, AKID, CDP) cause rejection.
pub fn sign_intermediate_csr<H: Hsm>(
    signer: &P384HsmSigner<H>,
    root_cert: &Certificate,
    csr_der: &[u8],
    path_len: Option<u8>,
    validity_days: u32,
    cdp_url: Option<&str>,
    existing_serials: &[SerialNumber],
) -> Result<Certificate, CaError> {
    use std::time::Duration;

    let csr = CertReq::from_der(csr_der).map_err(|e| CaError::Der(e.to_string()))?;

    // Verify the CSR self-signature BEFORE reading any other fields.
    verify_csr_signature(&csr)?;

    // Check extension policy before processing subject/key fields.
    for attr in csr.info.attributes.iter() {
        if attr.oid == ID_EXTENSION_REQ {
            for value in attr.values.iter() {
                let ext_req = value
                    .decode_as::<ExtensionReq>()
                    .map_err(|e| CaError::Der(e.to_string()))?;
                for ext in &ext_req.0 {
                    if !ALLOWED_EXTENSION_OIDS.contains(&ext.extn_id) {
                        return Err(CaError::CsrExtensionRejected(ext.extn_id.to_string()));
                    }
                }
            }
        }
    }

    let issuer = root_cert.tbs_certificate().subject().clone();
    let serial = generate_serial(existing_serials)?;
    let validity = Validity::from_now(Duration::from_secs(u64::from(validity_days) * 86400))
        .map_err(|e| CaError::Der(e.to_string()))?;

    let cdp = cdp_url.map(build_cdp).transpose()?;
    let builder = CertificateBuilder::new(
        SubCaProfile::new(issuer, csr.info.subject.clone(), path_len, cdp),
        serial,
        validity,
        csr.info.public_key.clone(),
    )?;

    Ok(builder.build::<_, DerSignature>(signer)?)
}

/// Map a free-text reason string to an RFC 5280 `CrlReason` code.
///
/// Recognised values, in any case and with or without separators (so the RFC
/// spelling "keyCompromise" works too): "key-compromise",
/// "ca-compromise", "affiliation-changed", "superseded",
/// "cessation-of-operation", "certificate-hold", "remove-from-crl",
/// "privilege-withdrawn", "aa-compromise". Unrecognised strings map to
/// `CrlReason::Unspecified`.
pub fn reason_str_to_crl_reason(s: &str) -> CrlReason {
    let letters: String = s
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match letters.as_str() {
        "keycompromise" => CrlReason::KeyCompromise,
        "cacompromise" => CrlReason::CaCompromise,
        "affiliationchanged" => CrlReason::AffiliationChanged,
        "superseded" => CrlReason::Superseded,
        "cessationofoperation" => CrlReason::CessationOfOperation,
        "certificatehold" => CrlReason::CertificateHold,
        "removefromcrl" => CrlReason::RemoveFromCRL,
        "privilegewithdrawn" => CrlReason::PrivilegeWithdrawn,
        "aacompromise" => CrlReason::AaCompromise,
        _ => CrlReason::Unspecified,
    }
}

/// Issue a CRL signed by the root CA.
///
/// `revoked` entries carry an optional RFC 5280 reason code; pass `None` to
/// omit the per-entry extension (reason treated as unspecified by relying
/// parties).
///
/// `crl_number` must be monotonically increasing across all CRLs issued by this CA.
/// Returns DER-encoded `CertificateList` bytes.
pub fn issue_crl<H: Hsm>(
    signer: &P384HsmSigner<H>,
    root_cert: &Certificate,
    revoked: &[(SerialNumber, SystemTime, Option<CrlReason>)],
    next_update: SystemTime,
    crl_number: u64,
) -> Result<Vec<u8>, CaError> {
    use spki::SignatureBitStringEncoding;

    let algorithm = signer
        .signature_algorithm_identifier()
        .map_err(|e| CaError::X509Build(e.to_string()))?;

    let this_update = Time::try_from(SystemTime::now()).map_err(|e| CaError::Der(e.to_string()))?;
    let next_update_time = Time::try_from(next_update).map_err(|e| CaError::Der(e.to_string()))?;

    let revoked_certificates = if revoked.is_empty() {
        None
    } else {
        let certs = revoked
            .iter()
            .map(|(serial, rev_time, reason)| {
                let crl_entry_extensions = match reason {
                    Some(r) => {
                        let reason_encoded = r.to_der()?;
                        let ext = Extension {
                            extn_id: CrlReason::OID,
                            critical: false,
                            extn_value: OctetString::new(reason_encoded)
                                .map_err(|e| CaError::Der(e.to_string()))?,
                        };
                        Some(vec![ext])
                    }
                    None => None,
                };
                Ok(RevokedCert {
                    serial_number: serial.clone(),
                    revocation_date: Time::try_from(*rev_time)
                        .map_err(|e| CaError::Der(e.to_string()))?,
                    crl_entry_extensions,
                })
            })
            .collect::<Result<Vec<_>, CaError>>()?;
        Some(certs)
    };

    let crl_extensions = Some(build_crl_extensions(root_cert, crl_number)?);

    let tbs_cert_list = TbsCertList {
        version: Version::V2,
        signature: algorithm.clone(),
        issuer: root_cert.tbs_certificate().subject().clone(),
        this_update,
        next_update: Some(next_update_time),
        revoked_certificates,
        crl_extensions,
    };

    let tbs_bytes = tbs_cert_list.to_der()?;
    let der_sig = Signer::<DerSignature>::try_sign(signer, &tbs_bytes)
        .map_err(|e| CaError::X509Build(e.to_string()))?;
    let signature = der_sig
        .to_bitstring()
        .map_err(|e| CaError::Der(e.to_string()))?;

    CertificateList {
        tbs_cert_list,
        signature_algorithm: algorithm,
        signature,
    }
    .to_der()
    .map_err(|e| CaError::Der(e.to_string()))
}

/// Build the standard CRL extensions: CRL Number and Authority Key Identifier.
fn build_crl_extensions(
    root_cert: &Certificate,
    crl_number: u64,
) -> Result<Vec<Extension>, CaError> {
    let crl_num_bytes = crl_number.to_be_bytes();
    let crl_num_uint = Uint::new(&crl_num_bytes).map_err(|e| CaError::Der(e.to_string()))?;
    let crl_num_encoded = CrlNumber(crl_num_uint).to_der()?;
    let crl_num_ext = Extension {
        extn_id: CrlNumber::OID,
        critical: false,
        extn_value: OctetString::new(crl_num_encoded).map_err(|e| CaError::Der(e.to_string()))?,
    };

    // Derive key_identifier from the root cert's SubjectKeyIdentifier extension.
    let key_id = root_cert
        .tbs_certificate()
        .extensions()
        .and_then(|exts| {
            exts.iter()
                .find(|ext| ext.extn_id == SubjectKeyIdentifier::OID)
        })
        .and_then(|ext| SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok())
        .map(|skid| skid.0);

    let akid = AuthorityKeyIdentifier {
        key_identifier: key_id,
        authority_cert_issuer: None,
        authority_cert_serial_number: None,
    };
    let akid_encoded = akid.to_der()?;
    let akid_ext = Extension {
        extn_id: AuthorityKeyIdentifier::OID,
        critical: false,
        extn_value: OctetString::new(akid_encoded).map_err(|e| CaError::Der(e.to_string()))?,
    };

    Ok(vec![crl_num_ext, akid_ext])
}

/// Generate a 128-bit random serial number that does not collide with any
/// previously-issued serial.  `existing` may be empty for the root cert.
/// Retries up to 8 times; returns `SerialCollision` on exhaustion (indicates
/// possible CSPRNG failure — astronomically unlikely under normal operation).
fn generate_serial(existing: &[SerialNumber]) -> Result<SerialNumber, CaError> {
    const MAX_ATTEMPTS: u8 = 8;
    for _ in 0..MAX_ATTEMPTS {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).map_err(|e| CaError::Der(e.to_string()))?;
        // RFC 5280 serial numbers are positive ASN.1 integers; clear the high bit to
        // keep the encoding non-negative without a leading 0x00 padding byte.
        bytes[0] &= 0x7f;
        // Ensure at least one non-zero byte so the integer isn't zero.
        bytes[0] |= 0x01;
        let candidate = SerialNumber::new(&bytes).map_err(|e| CaError::Der(e.to_string()))?;
        if !existing
            .iter()
            .any(|s| s.as_bytes() == candidate.as_bytes())
        {
            return Ok(candidate);
        }
    }
    Err(CaError::SerialCollision(MAX_ATTEMPTS))
}

fn parse_dn(
    cn: &str,
    org: &str,
    country: &str,
    state: Option<&str>,
) -> Result<x509_cert::name::Name, CaError> {
    use std::str::FromStr;
    let dn = match state {
        Some(st) => format!("CN={cn},O={org},ST={st},C={country}"),
        None => format!("CN={cn},O={org},C={country}"),
    };
    x509_cert::name::Name::from_str(&dn).map_err(|e| CaError::Der(e.to_string()))
}

// ── Offline verification helpers (used by anodize-validate) ─────────────

/// Verify the signature on a DER-encoded signed object (certificate or CRL)
/// against a given public key.
///
/// `tbs_bytes` is the DER-encoded TBS portion, `sig_bytes` the raw signature
/// octets, and `spki_der` the DER-encoded SubjectPublicKeyInfo of the signer.
fn verify_signature_over_tbs(
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    spki_der: &[u8],
    sig_alg_oid: ObjectIdentifier,
) -> Result<(), CaError> {
    use sha2::Digest;

    let hash = match sig_alg_oid {
        ECDSA_WITH_SHA256_OID | SHA256_WITH_RSA_OID => SigHash::Sha256,
        ECDSA_WITH_SHA384_OID | SHA384_WITH_RSA_OID => SigHash::Sha384,
        ECDSA_WITH_SHA512_OID | SHA512_WITH_RSA_OID => SigHash::Sha512,
        ED25519_OID => SigHash::None,
        other => return Err(CaError::CsrAlgorithmUnsupported(other.to_string())),
    };
    let key_type = spki_key_type(spki_der)?;

    match key_type {
        KeyType::EcP256 | KeyType::EcP384 => {
            let prehash: Vec<u8> = match hash {
                SigHash::Sha256 => sha2::Sha256::digest(tbs_bytes).to_vec(),
                SigHash::Sha384 => sha2::Sha384::digest(tbs_bytes).to_vec(),
                SigHash::Sha512 => sha2::Sha512::digest(tbs_bytes).to_vec(),
                SigHash::None => {
                    return Err(CaError::CsrAlgorithmUnsupported(
                        "ECDSA requires a hash algorithm".into(),
                    ))
                }
            };
            match key_type {
                KeyType::EcP256 => {
                    use p256::ecdsa::signature::hazmat::PrehashVerifier;
                    let vk = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    let sig = p256::ecdsa::Signature::from_der(sig_bytes)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    vk.verify_prehash(&prehash, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                KeyType::EcP384 => {
                    use p384::ecdsa::signature::hazmat::PrehashVerifier;
                    let vk = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    let sig = p384::ecdsa::Signature::from_der(sig_bytes)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                    vk.verify_prehash(&prehash, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                _ => unreachable!(),
            }
        }
        KeyType::Rsa => {
            use rsa::pkcs1v15::{Signature, VerifyingKey};
            use rsa::signature::Verifier;
            let pub_key = rsa::RsaPublicKey::from_public_key_der(spki_der)
                .map_err(|_| CaError::CsrSignatureInvalid)?;
            let sig = Signature::try_from(sig_bytes).map_err(|_| CaError::CsrSignatureInvalid)?;
            match hash {
                SigHash::Sha256 => {
                    let vk = VerifyingKey::<sha2::Sha256>::new(pub_key);
                    vk.verify(tbs_bytes, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                SigHash::Sha384 => {
                    let vk = VerifyingKey::<sha2::Sha384>::new(pub_key);
                    vk.verify(tbs_bytes, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                SigHash::Sha512 => {
                    let vk = VerifyingKey::<sha2::Sha512>::new(pub_key);
                    vk.verify(tbs_bytes, &sig)
                        .map_err(|_| CaError::CsrSignatureInvalid)?;
                }
                SigHash::None => {
                    return Err(CaError::CsrAlgorithmUnsupported(
                        "RSA requires a hash algorithm".into(),
                    ))
                }
            }
        }
        KeyType::Ed25519 => {
            use ed25519_dalek::{Signature, Verifier, VerifyingKey};
            let vk = VerifyingKey::from_public_key_der(spki_der)
                .map_err(|_| CaError::CsrSignatureInvalid)?;
            let sig = Signature::from_slice(sig_bytes).map_err(|_| CaError::CsrSignatureInvalid)?;
            vk.verify(tbs_bytes, &sig)
                .map_err(|_| CaError::CsrSignatureInvalid)?;
        }
    }

    Ok(())
}

/// Verify that a root certificate is validly self-signed.
pub fn verify_root_cert_self_signed(cert: &Certificate) -> Result<(), CaError> {
    let tbs_bytes = cert.tbs_certificate().to_der()?;
    let sig_bytes = cert
        .signature()
        .as_bytes()
        .ok_or(CaError::CsrSignatureInvalid)?;
    let spki_der = cert.tbs_certificate().subject_public_key_info().to_der()?;
    verify_signature_over_tbs(
        &tbs_bytes,
        sig_bytes,
        &spki_der,
        cert.signature_algorithm().oid,
    )
}

/// Verify that `cert` was signed by `issuer`.
pub fn verify_cert_issued_by(cert: &Certificate, issuer: &Certificate) -> Result<(), CaError> {
    let tbs_bytes = cert.tbs_certificate().to_der()?;
    let sig_bytes = cert
        .signature()
        .as_bytes()
        .ok_or(CaError::CsrSignatureInvalid)?;
    let spki_der = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    verify_signature_over_tbs(
        &tbs_bytes,
        sig_bytes,
        &spki_der,
        cert.signature_algorithm().oid,
    )
}

/// Verify that a DER-encoded CRL was signed by `issuer`.
pub fn verify_crl_issued_by(crl_der: &[u8], issuer: &Certificate) -> Result<(), CaError> {
    let crl: CertificateList =
        CertificateList::from_der(crl_der).map_err(|e| CaError::Der(e.to_string()))?;
    let tbs_bytes = crl.tbs_cert_list.to_der()?;
    let sig_bytes = crl
        .signature
        .as_bytes()
        .ok_or(CaError::CsrSignatureInvalid)?;
    let spki_der = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    verify_signature_over_tbs(
        &tbs_bytes,
        sig_bytes,
        &spki_der,
        crl.signature_algorithm.oid,
    )
}

/// Extract the CRL number from a DER-encoded CRL, if present.
pub fn extract_crl_number(crl_der: &[u8]) -> Result<Option<u64>, CaError> {
    let crl: CertificateList =
        CertificateList::from_der(crl_der).map_err(|e| CaError::Der(e.to_string()))?;
    if let Some(exts) = &crl.tbs_cert_list.crl_extensions {
        for ext in exts {
            if ext.extn_id == CrlNumber::OID {
                let crl_num = CrlNumber::from_der(ext.extn_value.as_bytes())
                    .map_err(|e| CaError::Der(e.to_string()))?;
                // CrlNumber wraps a Uint; convert to u64.
                let bytes = crl_num.0.as_bytes();
                let mut val = 0u64;
                for &b in bytes {
                    val = val.checked_shl(8).unwrap_or(0) | u64::from(b);
                }
                return Ok(Some(val));
            }
        }
    }
    Ok(None)
}

fn build_cdp(url: &str) -> Result<CrlDistributionPoints, CaError> {
    let uri = Ia5String::new(url).map_err(|e| CaError::Der(e.to_string()))?;
    let dp = DistributionPoint {
        distribution_point: Some(DistributionPointName::FullName(vec![
            GeneralName::UniformResourceIdentifier(uri),
        ])),
        reasons: None,
        crl_issuer: None,
    };
    Ok(CrlDistributionPoints(vec![dp]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crl_reason_accepts_every_common_spelling() {
        for s in ["keyCompromise", "key-compromise", "Key Compromise"] {
            assert_eq!(reason_str_to_crl_reason(s), CrlReason::KeyCompromise, "{s}");
        }
        assert_eq!(
            reason_str_to_crl_reason("lost the laptop"),
            CrlReason::Unspecified
        );
    }
}
