//! Pure-Rust ECDSA P-256 PKI, SPIFFE SAN URIs, CSR/X.509 signing/verification, and agent mTLS wire DTOs.

use core::fmt;

use chrono::{DateTime, TimeZone, Utc};
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{DerSignature, SigningKey as EcdsaSigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::RngCore;
use rand::rngs::OsRng;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, DnValue,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyIdMethod, KeyUsagePurpose, PublicKeyData, SanType,
    SerialNumber, SignatureAlgorithm, SigningKey as RcgenSigningKey, string::Ia5String,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;
use x509_parser::certificate::X509Certificate;
use x509_parser::certification_request::X509CertificationRequest;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::pem::parse_x509_pem;
use x509_parser::prelude::{FromDer, parse_x509_certificate};
use zeroize::Zeroizing;

use crate::ids::{NodeId, WorkspaceId};

/// Bootstrap agent enrollment bearer token prefix (`k8se_<workspace_uuid>_<64hex>`).
pub const ENROLL_TOKEN_PREFIX: &str = "k8se_";
const ENROLL_TOKEN_HEX_LEN: usize = 64;
const SPIFFE_TRUST_DOMAIN: &str = "k8sagents";
const ECDSA_SHA256_OID: &str = "1.2.840.10045.4.3.2";
const EC_PUBLIC_KEY_OID: &str = "1.2.840.10045.2.1";
const SECP256R1_OID: &str = "1.2.840.10045.3.1.7";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PkiError {
    #[error("invalid enrollment token: {0}")]
    InvalidEnrollToken(&'static str),
    #[error("PKI key error: {0}")]
    KeyError(String),
    #[error("CSR error: {0}")]
    CsrError(String),
    #[error("certificate error: {0}")]
    CertError(String),
    #[error("invalid SPIFFE URI: {0}")]
    InvalidSpiffeUri(String),
}

/// Pure-Rust ECDSA P-256 signing key compatible with `rcgen::SigningKey` without `ring`.
pub struct P256SigningKey {
    signing_key: EcdsaSigningKey,
    public_sec1: Vec<u8>,
}

impl P256SigningKey {
    /// Generates a fresh ECDSA P-256 keypair using OS CSPRNG.
    pub fn generate() -> Result<Self, PkiError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        for _ in 0..16 {
            OsRng.fill_bytes(&mut *raw);
            if let Ok(sk) = EcdsaSigningKey::from_bytes((&*raw).into()) {
                return Ok(Self::from_ecdsa_key(sk));
            }
        }
        Err(PkiError::KeyError(
            "failed to sample valid P-256 private scalar".to_string(),
        ))
    }

    /// Parses a PKCS#8 PEM-encoded ECDSA P-256 private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, PkiError> {
        let sk = EcdsaSigningKey::from_pkcs8_pem(pem)
            .map_err(|err| PkiError::KeyError(format!("invalid PKCS#8 P-256 PEM: {err}")))?;
        Ok(Self::from_ecdsa_key(sk))
    }

    /// Encodes the private key as PKCS#8 PEM wrapped in `Zeroizing`.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, PkiError> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|err| PkiError::KeyError(format!("encode PKCS#8 PEM failed: {err}")))
    }

    /// Computes RFC 7093 method-1 (truncated SHA-256 of SPKI DER) subject key identifier.
    pub fn subject_key_id(&self) -> Vec<u8> {
        truncated_sha256_spki(&self.subject_public_key_info())
    }

    fn from_ecdsa_key(signing_key: EcdsaSigningKey) -> Self {
        let vk = VerifyingKey::from(&signing_key);
        let public_sec1 = vk.to_encoded_point(false).as_bytes().to_vec();
        Self {
            signing_key,
            public_sec1,
        }
    }
}

impl fmt::Debug for P256SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P256SigningKey")
            .field("public_sec1_len", &self.public_sec1.len())
            .field("signing_key", &"[REDACTED]")
            .finish()
    }
}

impl PublicKeyData for P256SigningKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_sec1
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl RcgenSigningKey for P256SigningKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let sig: DerSignature = self.signing_key.sign(msg);
        Ok(sig.to_bytes().to_vec())
    }
}

/// Validated ECDSA P-256 public key extracted from a CSR for `rcgen` leaf signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P256PublicKey {
    public_sec1: Vec<u8>,
}

impl PublicKeyData for P256PublicKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public_sec1
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

/// Generated self-signed root CA certificate and private key PEM bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct GeneratedCa {
    pub cert_pem: String,
    pub key_pem: Zeroizing<String>,
}

impl fmt::Debug for GeneratedCa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedCa")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"[REDACTED]")
            .finish()
    }
}

/// Cryptographically verified CSR public key and extracted SANs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCsr {
    pub subject_public_key: P256PublicKey,
    pub spiffe_uris: Vec<String>,
    pub common_name: Option<String>,
}

/// Extracted metadata from a PEM-encoded X.509 certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertMetadata {
    pub serial: String,
    pub spiffe_ids: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// HTTP payload for `POST /api/v1/agents/enroll`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentEnrollRequest {
    pub hostname: String,
    pub csr_pem: String,
    pub agent_version: String,
}

/// HTTP payload for `POST /api/v1/agents/renew`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AgentRenewRequest {
    pub csr_pem: String,
}

/// Issued X.509 leaf certificate bundle returned by `/enroll` and `/renew`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentEnrollResponse {
    pub node_id: NodeId,
    pub workspace_id: WorkspaceId,
    pub serial: String,
    pub spiffe_id: String,
    pub cert_pem: String,
    pub ca_chain_pem: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Parses an agent enrollment token `k8se_<workspace_uuid>_<64hex>` and returns its `WorkspaceId`.
pub fn parse_enroll_token(raw: &str) -> Result<WorkspaceId, PkiError> {
    let rest = raw
        .strip_prefix(ENROLL_TOKEN_PREFIX)
        .ok_or(PkiError::InvalidEnrollToken("missing k8se_ prefix"))?;
    let (ws_str, secret_hex) = rest
        .split_once('_')
        .ok_or(PkiError::InvalidEnrollToken("missing workspace separator"))?;
    if secret_hex.len() != ENROLL_TOKEN_HEX_LEN
        || !secret_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(PkiError::InvalidEnrollToken(
            "secret suffix must be 64 hex chars",
        ));
    }
    let ws_uuid = Uuid::parse_str(ws_str)
        .map_err(|_| PkiError::InvalidEnrollToken("invalid workspace UUID"))?;
    Ok(WorkspaceId::from_uuid(ws_uuid))
}

/// Formats `spiffe://k8sagents/ws/<workspace_id>/hostname/<hostname>` for CSR enrollment requests.
pub fn format_enroll_spiffe_uri(
    workspace_id: WorkspaceId,
    hostname: &str,
) -> Result<String, PkiError> {
    let trimmed = hostname.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(PkiError::InvalidSpiffeUri(
            "hostname must be 1..=253 safe ASCII characters".to_string(),
        ));
    }
    Ok(format!(
        "spiffe://{SPIFFE_TRUST_DOMAIN}/ws/{workspace_id}/hostname/{trimmed}"
    ))
}

/// Formats `spiffe://k8sagents/ws/<workspace_id>/node/<node_id>` for issued leaf certificates.
pub fn format_node_spiffe_uri(workspace_id: WorkspaceId, node_id: NodeId) -> String {
    format!("spiffe://{SPIFFE_TRUST_DOMAIN}/ws/{workspace_id}/node/{node_id}")
}

/// Parses `spiffe://k8sagents/ws/<workspace_id>/node/<node_id>`.
pub fn parse_node_spiffe_uri(uri: &str) -> Result<(WorkspaceId, NodeId), PkiError> {
    match split_spiffe_segments(uri)? {
        ["ws", ws_str, "node", node_str] => {
            let ws_uuid = Uuid::parse_str(ws_str)
                .map_err(|_| PkiError::InvalidSpiffeUri("invalid workspace UUID".to_string()))?;
            let node_uuid = Uuid::parse_str(node_str)
                .map_err(|_| PkiError::InvalidSpiffeUri("invalid node UUID".to_string()))?;
            Ok((
                WorkspaceId::from_uuid(ws_uuid),
                NodeId::from_uuid(node_uuid),
            ))
        }
        _ => Err(PkiError::InvalidSpiffeUri(
            "expected spiffe://k8sagents/ws/<workspace_id>/node/<node_id>".to_string(),
        )),
    }
}

/// Parses `spiffe://k8sagents/ws/<workspace_id>/hostname/<hostname>`.
pub fn parse_enroll_spiffe_uri(uri: &str) -> Result<(WorkspaceId, String), PkiError> {
    match split_spiffe_segments(uri)? {
        ["ws", ws_str, "hostname", hostname] if !hostname.is_empty() => {
            let ws_uuid = Uuid::parse_str(ws_str)
                .map_err(|_| PkiError::InvalidSpiffeUri("invalid workspace UUID".to_string()))?;
            Ok((WorkspaceId::from_uuid(ws_uuid), hostname.to_string()))
        }
        _ => Err(PkiError::InvalidSpiffeUri(
            "expected spiffe://k8sagents/ws/<workspace_id>/hostname/<hostname>".to_string(),
        )),
    }
}

fn split_spiffe_segments(uri: &str) -> Result<[&str; 4], PkiError> {
    let prefix = format!("spiffe://{SPIFFE_TRUST_DOMAIN}/");
    let rest = uri.strip_prefix(&prefix).ok_or_else(|| {
        PkiError::InvalidSpiffeUri("URI must start with spiffe://k8sagents/".to_string())
    })?;
    let mut parts = rest.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some(a), Some(b), Some(c), Some(d), None) => Ok([a, b, c, d]),
        _ => Err(PkiError::InvalidSpiffeUri(
            "unexpected SPIFFE URI segment count".to_string(),
        )),
    }
}

fn truncated_sha256_spki(spki_der: &[u8]) -> Vec<u8> {
    Sha256::digest(spki_der)[..20].to_vec()
}

/// Generates a self-signed ECDSA P-256 root CA certificate and PKCS#8 private key.
pub fn generate_ca_cert(common_name: &str, valid_days: u32) -> Result<GeneratedCa, PkiError> {
    if common_name.trim().is_empty() {
        return Err(PkiError::CertError(
            "CA common_name cannot be empty".to_string(),
        ));
    }
    let key = P256SigningKey::generate()?;
    let (not_before, not_after) = validity_window(valid_days)?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());
    params.key_identifier_method = KeyIdMethod::PreSpecified(key.subject_key_id());

    let cert = params
        .self_signed(&key)
        .map_err(|err| PkiError::CertError(format!("CA self-sign failed: {err}")))?;
    Ok(GeneratedCa {
        cert_pem: cert.pem(),
        key_pem: key.to_pkcs8_pem()?,
    })
}

/// Generates a PKCS#10 PEM CSR signed by `signing_key` with the given SPIFFE SAN URI.
pub fn generate_agent_csr(
    signing_key: &P256SigningKey,
    common_name: &str,
    spiffe_uri: &str,
) -> Result<String, PkiError> {
    if common_name.trim().is_empty() {
        return Err(PkiError::CsrError(
            "CSR common_name cannot be empty".to_string(),
        ));
    }
    let uri = Ia5String::try_from(spiffe_uri)
        .map_err(|err| PkiError::InvalidSpiffeUri(format!("invalid IA5 URI: {err}")))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    params.distinguished_name = dn;
    params.subject_alt_names = vec![SanType::URI(uri)];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.key_identifier_method = KeyIdMethod::PreSpecified(signing_key.subject_key_id());

    let csr = params
        .serialize_request(signing_key)
        .map_err(|err| PkiError::CsrError(format!("CSR serialization failed: {err}")))?;
    csr.pem()
        .map_err(|err| PkiError::CsrError(format!("CSR PEM encode failed: {err}")))
}

/// Parses and cryptographically verifies an ECDSA P-256 PEM CSR, extracting SAN SPIFFE URIs.
pub fn verify_agent_csr(csr_pem: &str) -> Result<VerifiedCsr, PkiError> {
    let (rem, pem) = parse_x509_pem(csr_pem.as_bytes())
        .map_err(|err| PkiError::CsrError(format!("invalid CSR PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CsrError(
            "trailing data after CSR PEM block".to_string(),
        ));
    }
    if pem.label != "CERTIFICATE REQUEST" {
        return Err(PkiError::CsrError(format!(
            "unexpected PEM label `{}`",
            pem.label
        )));
    }
    let (der_rem, csr) = X509CertificationRequest::from_der(&pem.contents)
        .map_err(|err| PkiError::CsrError(format!("invalid CSR DER: {err}")))?;
    if !der_rem.is_empty() {
        return Err(PkiError::CsrError("trailing bytes in CSR DER".to_string()));
    }
    if csr.signature_algorithm.algorithm.to_id_string() != ECDSA_SHA256_OID {
        return Err(PkiError::CsrError(
            "CSR signature algorithm must be ECDSA-P256-SHA256".to_string(),
        ));
    }

    let info = &csr.certification_request_info;
    if info.subject_pki.algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY_OID {
        return Err(PkiError::CsrError(
            "CSR subject public key algorithm must be EC (1.2.840.10045.2.1)".to_string(),
        ));
    }
    let curve_oid = info
        .subject_pki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    if curve_oid.as_deref() != Some(SECP256R1_OID) {
        return Err(PkiError::CsrError(
            "CSR EC curve must be P-256 (1.2.840.10045.3.1.7)".to_string(),
        ));
    }
    let raw_key = info.subject_pki.subject_public_key.data.as_ref();
    let vk = VerifyingKey::from_sec1_bytes(raw_key)
        .map_err(|err| PkiError::CsrError(format!("invalid P-256 public key in CSR: {err}")))?;
    let sig = DerSignature::from_bytes(csr.signature_value.data.as_ref())
        .map_err(|err| PkiError::CsrError(format!("invalid DER signature in CSR: {err}")))?;
    vk.verify(info.raw, &sig)
        .map_err(|err| PkiError::CsrError(format!("CSR signature verification failed: {err}")))?;

    let subject_public_key = P256PublicKey {
        public_sec1: vk.to_encoded_point(false).as_bytes().to_vec(),
    };

    let mut spiffe_uris = Vec::new();
    if let Some(exts) = csr.requested_extensions() {
        for ext in exts {
            if let ParsedExtension::SubjectAlternativeName(san) = ext {
                for name in &san.general_names {
                    match name {
                        GeneralName::URI(uri) => spiffe_uris.push((*uri).to_string()),
                        _ => {
                            return Err(PkiError::CsrError(
                                "CSR SAN extension may only contain SPIFFE URI entries".to_string(),
                            ));
                        }
                    }
                }
            }
        }
    }
    if spiffe_uris.len() != 1 {
        return Err(PkiError::CsrError(format!(
            "CSR must contain exactly 1 SPIFFE SAN URI (found {})",
            spiffe_uris.len()
        )));
    }

    let common_name = info
        .subject
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(ToOwned::to_owned);

    Ok(VerifiedCsr {
        subject_public_key,
        spiffe_uris,
        common_name,
    })
}

/// Signs an agent client leaf certificate from a verified CSR using the cluster CA.
pub fn sign_agent_leaf_cert(
    ca_cert_pem: &str,
    ca_key_pem: &str,
    verified_csr: &VerifiedCsr,
    workspace_id: WorkspaceId,
    node_id: NodeId,
    valid_days: u32,
) -> Result<(String, CertMetadata), PkiError> {
    let ca_key = P256SigningKey::from_pkcs8_pem(ca_key_pem)?;
    let issuer = build_issuer_from_ca_pem(ca_cert_pem, ca_key)?;
    let (not_before, not_after) = validity_window(valid_days)?;

    let spiffe_str = format_node_spiffe_uri(workspace_id, node_id);
    let spiffe_uri = Ia5String::try_from(spiffe_str.as_str())
        .map_err(|err| PkiError::InvalidSpiffeUri(format!("invalid leaf SPIFFE URI: {err}")))?;

    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("node-{node_id}"));
    params.distinguished_name = dn;
    params.is_ca = IsCa::NoCa;
    params.subject_alt_names = vec![SanType::URI(spiffe_uri)];
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    params.use_authority_key_identifier_extension = true;
    params.key_identifier_method = KeyIdMethod::PreSpecified(truncated_sha256_spki(
        &verified_csr.subject_public_key.subject_public_key_info(),
    ));
    params.not_before = not_before;
    params.not_after = not_after;
    params.serial_number = Some(random_serial());

    let cert = params
        .signed_by(&verified_csr.subject_public_key, &issuer)
        .map_err(|err| PkiError::CertError(format!("sign leaf certificate failed: {err}")))?;
    let cert_pem = cert.pem();
    let metadata = extract_cert_metadata(&cert_pem)?;
    Ok((cert_pem, metadata))
}

/// Extracts serial hex, SPIFFE URIs, and validity bounds from a PEM-encoded X.509 certificate.
pub fn extract_cert_metadata(cert_pem: &str) -> Result<CertMetadata, PkiError> {
    let der = parse_single_cert_pem(cert_pem, "certificate")?;
    let x509 = parse_single_cert_der(&der, "certificate")?;
    cert_metadata_from_x509(&x509)
}

/// Verifies that the certificate's SubjectPublicKeyInfo (DER) matches `signing_key`.
pub fn verify_cert_matches_key(
    cert_pem: &str,
    signing_key: &P256SigningKey,
) -> Result<(), PkiError> {
    let der = parse_single_cert_pem(cert_pem, "certificate")?;
    let x509 = parse_single_cert_der(&der, "certificate")?;
    if x509.subject_pki.raw != signing_key.subject_public_key_info().as_slice() {
        return Err(PkiError::CertError(
            "certificate public key does not match private key SPKI".to_string(),
        ));
    }
    Ok(())
}

/// Validates an ECDSA P-256 CA certificate PEM (`ca=true`, active validity, optional matching key).
pub fn validate_ca_bundle(
    ca_cert_pem: &str,
    ca_key_pem: Option<&str>,
) -> Result<CertMetadata, PkiError> {
    let der = parse_single_cert_pem(ca_cert_pem, "CA")?;
    let ca_x509 = parse_single_cert_der(&der, "CA")?;
    let is_ca = ca_x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid CA BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(PkiError::CertError(
            "CA certificate must have BasicConstraints ca=true".to_string(),
        ));
    }
    let vk = extract_p256_verifying_key(&ca_x509, "CA")?;
    verify_ecdsa_p256_sig(&ca_x509, &vk, "CA self-signature")?;
    let meta = cert_metadata_from_x509(&ca_x509)?;
    let now = Utc::now();
    if now < meta.not_before || now > meta.not_after {
        return Err(PkiError::CertError(
            "CA certificate is outside its validity window".to_string(),
        ));
    }
    if let Some(key_pem) = ca_key_pem {
        let ca_key = P256SigningKey::from_pkcs8_pem(key_pem)?;
        if ca_x509.subject_pki.raw != ca_key.subject_public_key_info().as_slice() {
            return Err(PkiError::CertError(
                "CA private key does not match CA certificate public key".to_string(),
            ));
        }
    }
    Ok(meta)
}

/// Verifies a DER-encoded leaf certificate against an ECDSA P-256 CA PEM certificate.
pub fn verify_leaf_cert_der_against_ca(
    leaf_der: &[u8],
    ca_cert_pem: &str,
) -> Result<CertMetadata, PkiError> {
    let ca_der = parse_single_cert_pem(ca_cert_pem, "CA")?;
    let ca_x509 = parse_single_cert_der(&ca_der, "CA")?;
    let is_ca = ca_x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid CA BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(PkiError::CertError(
            "CA certificate must have BasicConstraints ca=true".to_string(),
        ));
    }
    let ca_vk = extract_p256_verifying_key(&ca_x509, "CA")?;
    verify_ecdsa_p256_sig(&ca_x509, &ca_vk, "CA self-signature")?;
    let ca_meta = cert_metadata_from_x509(&ca_x509)?;
    let now = Utc::now();
    if now < ca_meta.not_before || now > ca_meta.not_after {
        return Err(PkiError::CertError(
            "CA certificate is outside its validity window".to_string(),
        ));
    }

    let leaf_x509 = parse_single_cert_der(leaf_der, "leaf")?;
    let leaf_is_ca = leaf_x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid leaf BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if leaf_is_ca {
        return Err(PkiError::CertError(
            "agent client certificate must not have BasicConstraints ca=true".to_string(),
        ));
    }
    if leaf_x509.issuer() != ca_x509.subject() {
        return Err(PkiError::CertError(
            "client certificate issuer does not match configured agent CA".to_string(),
        ));
    }
    verify_ecdsa_p256_sig(&leaf_x509, &ca_vk, "client certificate CA signature")?;

    let eku = leaf_x509
        .extended_key_usage()
        .map_err(|err| PkiError::CertError(format!("invalid client certificate EKU: {err}")))?
        .ok_or_else(|| {
            PkiError::CertError("client certificate missing ExtendedKeyUsage extension".to_string())
        })?;
    if !eku.value.client_auth {
        return Err(PkiError::CertError(
            "client certificate EKU lacks id-kp-clientAuth".to_string(),
        ));
    }

    let meta = cert_metadata_from_x509(&leaf_x509)?;
    if now < meta.not_before || now > meta.not_after {
        return Err(PkiError::CertError(
            "client certificate is outside its validity window".to_string(),
        ));
    }
    Ok(meta)
}

/// Verifies a PEM-encoded leaf certificate against an ECDSA P-256 CA PEM certificate.
pub fn verify_leaf_cert_against_ca(
    leaf_cert_pem: &str,
    ca_cert_pem: &str,
) -> Result<CertMetadata, PkiError> {
    let der = parse_single_cert_pem(leaf_cert_pem, "client")?;
    verify_leaf_cert_der_against_ca(&der, ca_cert_pem)
}

/// Verifies a DER leaf certificate against the CA and parses its single `node` SPIFFE SAN URI.
pub fn verify_agent_node_cert_der_against_ca(
    leaf_der: &[u8],
    ca_cert_pem: &str,
) -> Result<(CertMetadata, WorkspaceId, NodeId), PkiError> {
    let meta = verify_leaf_cert_der_against_ca(leaf_der, ca_cert_pem)?;
    extract_single_node_spiffe(meta)
}

/// Verifies a PEM leaf certificate against the CA and parses its single `node` SPIFFE SAN URI.
pub fn verify_agent_node_cert_against_ca(
    leaf_cert_pem: &str,
    ca_cert_pem: &str,
) -> Result<(CertMetadata, WorkspaceId, NodeId), PkiError> {
    let meta = verify_leaf_cert_against_ca(leaf_cert_pem, ca_cert_pem)?;
    extract_single_node_spiffe(meta)
}

fn extract_single_node_spiffe(
    meta: CertMetadata,
) -> Result<(CertMetadata, WorkspaceId, NodeId), PkiError> {
    if meta.spiffe_ids.len() != 1 {
        return Err(PkiError::CertError(format!(
            "client certificate must carry exactly 1 SPIFFE SAN URI (found {})",
            meta.spiffe_ids.len()
        )));
    }
    let (workspace_id, node_id) = parse_node_spiffe_uri(&meta.spiffe_ids[0])?;
    Ok((meta, workspace_id, node_id))
}

fn build_issuer_from_ca_pem(
    ca_cert_pem: &str,
    ca_key: P256SigningKey,
) -> Result<Issuer<'static, P256SigningKey>, PkiError> {
    let der = parse_single_cert_pem(ca_cert_pem, "CA")?;
    let x509 = parse_single_cert_der(&der, "CA")?;
    let is_ca = x509
        .basic_constraints()
        .map_err(|err| PkiError::CertError(format!("invalid CA BasicConstraints: {err}")))?
        .is_some_and(|bc| bc.value.ca);
    if !is_ca {
        return Err(PkiError::CertError(
            "CA certificate must have BasicConstraints ca=true".to_string(),
        ));
    }
    if x509.subject_pki.raw != ca_key.subject_public_key_info().as_slice() {
        return Err(PkiError::CertError(
            "CA private key does not match CA certificate public key".to_string(),
        ));
    }

    let mut dn = DistinguishedName::new();
    for rdn in x509.subject().iter() {
        for attr in rdn.iter() {
            let oid: Vec<u64> = attr
                .attr_type()
                .iter()
                .ok_or_else(|| PkiError::CertError("invalid DN OID in CA certificate".to_string()))?
                .collect();
            let val = attr.as_str().map_err(|_| {
                PkiError::CertError("non-string DN attribute in CA certificate".to_string())
            })?;
            dn.push(DnType::from_oid(&oid), DnValue::Utf8String(val.to_string()));
        }
    }

    let ski = x509
        .iter_extensions()
        .find_map(|ext| match ext.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
            _ => None,
        })
        .unwrap_or_else(|| ca_key.subject_key_id());

    let mut params = CertificateParams::default();
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.key_identifier_method = KeyIdMethod::PreSpecified(ski);
    Ok(Issuer::new(params, ca_key))
}

fn parse_single_cert_pem(cert_pem: &str, label_ctx: &str) -> Result<Vec<u8>, PkiError> {
    let (rem, pem) = parse_x509_pem(cert_pem.as_bytes())
        .map_err(|err| PkiError::CertError(format!("invalid {label_ctx} PEM: {err}")))?;
    if !rem.trim_ascii().is_empty() {
        return Err(PkiError::CertError(format!(
            "trailing data or extra PEM blocks after {label_ctx} certificate"
        )));
    }
    if pem.label != "CERTIFICATE" {
        return Err(PkiError::CertError(format!(
            "unexpected {label_ctx} PEM label `{}`",
            pem.label
        )));
    }
    Ok(pem.contents)
}

fn parse_single_cert_der<'a>(
    der: &'a [u8],
    label_ctx: &str,
) -> Result<X509Certificate<'a>, PkiError> {
    let (rem, x509) = parse_x509_certificate(der)
        .map_err(|err| PkiError::CertError(format!("invalid {label_ctx} DER: {err}")))?;
    if !rem.is_empty() {
        return Err(PkiError::CertError(format!(
            "trailing bytes in {label_ctx} DER"
        )));
    }
    Ok(x509)
}

fn extract_p256_verifying_key(
    x509: &X509Certificate<'_>,
    label_ctx: &str,
) -> Result<VerifyingKey, PkiError> {
    let spki = &x509.subject_pki;
    if spki.algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY_OID {
        return Err(PkiError::CertError(format!(
            "{label_ctx} public key algorithm must be EC"
        )));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    if curve_oid.as_deref() != Some(SECP256R1_OID) {
        return Err(PkiError::CertError(format!(
            "{label_ctx} EC curve must be P-256"
        )));
    }
    VerifyingKey::from_sec1_bytes(spki.subject_public_key.data.as_ref())
        .map_err(|err| PkiError::CertError(format!("invalid P-256 key in {label_ctx}: {err}")))
}

fn verify_ecdsa_p256_sig(
    x509: &X509Certificate<'_>,
    issuer_vk: &VerifyingKey,
    context: &str,
) -> Result<(), PkiError> {
    if x509.signature_algorithm.algorithm.to_id_string() != ECDSA_SHA256_OID {
        return Err(PkiError::CertError(format!(
            "{context} algorithm must be ECDSA-SHA256"
        )));
    }
    let sig = DerSignature::from_bytes(x509.signature_value.data.as_ref())
        .map_err(|err| PkiError::CertError(format!("invalid DER signature ({context}): {err}")))?;
    issuer_vk
        .verify(x509.tbs_certificate.as_ref(), &sig)
        .map_err(|err| PkiError::CertError(format!("{context} verification failed: {err}")))
}

fn cert_metadata_from_x509(x509: &X509Certificate<'_>) -> Result<CertMetadata, PkiError> {
    let serial = hex::encode(x509.serial.to_bytes_be());
    let mut spiffe_ids = Vec::new();
    if let Ok(Some(san_ext)) = x509.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            if let GeneralName::URI(uri) = name {
                spiffe_ids.push((*uri).to_string());
            }
        }
    }
    let nb_ts = x509.validity().not_before.timestamp();
    let na_ts = x509.validity().not_after.timestamp();
    let not_before = Utc
        .timestamp_opt(nb_ts, 0)
        .single()
        .ok_or_else(|| PkiError::CertError(format!("invalid not_before timestamp {nb_ts}")))?;
    let not_after = Utc
        .timestamp_opt(na_ts, 0)
        .single()
        .ok_or_else(|| PkiError::CertError(format!("invalid not_after timestamp {na_ts}")))?;
    Ok(CertMetadata {
        serial,
        spiffe_ids,
        not_before,
        not_after,
    })
}

fn random_serial() -> SerialNumber {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes[0] = (bytes[0] & 0x7f) | 0x01;
    SerialNumber::from_slice(&bytes)
}

fn validity_window(valid_days: u32) -> Result<(OffsetDateTime, OffsetDateTime), PkiError> {
    if valid_days == 0 {
        return Err(PkiError::CertError(
            "valid_days must be greater than zero".to_string(),
        ));
    }
    let now = Utc::now().timestamp();
    let nb_sec = now.saturating_sub(60);
    let na_sec = now.saturating_add(i64::from(valid_days).saturating_mul(86_400));
    let nb = OffsetDateTime::from_unix_timestamp(nb_sec)
        .map_err(|err| PkiError::CertError(format!("invalid not_before: {err}")))?;
    let na = OffsetDateTime::from_unix_timestamp(na_sec)
        .map_err(|err| PkiError::CertError(format!("invalid not_after: {err}")))?;
    Ok((nb, na))
}

/// Subject/issuer/validity metadata extracted from arbitrary X.509 certificates (leaf or CA, RSA or ECDSA).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509CertDetails {
    pub serial: String,
    pub subject: String,
    pub issuer: String,
    pub spiffe_ids: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
}

/// Extracts X.509 subject, issuer, serial, SAN URIs, and validity bounds from raw DER bytes.
pub fn inspect_cert_der(der: &[u8]) -> Result<X509CertDetails, PkiError> {
    let x509 = parse_single_cert_der(der, "certificate")?;
    let base = cert_metadata_from_x509(&x509)?;
    Ok(X509CertDetails {
        serial: base.serial,
        subject: x509.subject().to_string(),
        issuer: x509.issuer().to_string(),
        spiffe_ids: base.spiffe_ids,
        not_before: base.not_before,
        not_after: base.not_after,
    })
}

/// Parses every `CERTIFICATE` block from a PEM bundle (supporting single leaf certs and multi-cert CA chains).
pub fn inspect_pem_certificates(pem_bytes: &[u8]) -> Result<Vec<X509CertDetails>, PkiError> {
    let mut out = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(pem_bytes) {
        let pem = item.map_err(|err| PkiError::CertError(format!("invalid PEM block: {err}")))?;
        if pem.label == "CERTIFICATE" {
            out.push(inspect_cert_der(&pem.contents)?);
        }
    }
    if out.is_empty() {
        return Err(PkiError::CertError(
            "PEM contains no CERTIFICATE blocks".to_owned(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ca_bundle_and_verifies_signed_node_leaf() -> Result<(), PkiError> {
        let ca = generate_ca_cert("k8sagents-test-ca", 30)?;
        let other_ca = generate_ca_cert("rogue-ca", 30)?;
        validate_ca_bundle(&ca.cert_pem, Some(&ca.key_pem))?;
        assert!(validate_ca_bundle(&ca.cert_pem, Some(&other_ca.key_pem)).is_err());

        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let key = P256SigningKey::generate()?;
        let enroll_uri = format_enroll_spiffe_uri(ws, "node-01")?;
        let csr = generate_agent_csr(&key, "node-01", &enroll_uri)?;
        let verified = verify_agent_csr(&csr)?;
        let (leaf_pem, signed_meta) =
            sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 7)?;

        let (meta, got_ws, got_node) = verify_agent_node_cert_against_ca(&leaf_pem, &ca.cert_pem)?;
        assert_eq!(meta.serial, signed_meta.serial);
        assert_eq!(got_ws, ws);
        assert_eq!(got_node, node);

        // Leaf signed by CA must be rejected when validated against a different CA
        assert!(verify_agent_node_cert_against_ca(&leaf_pem, &other_ca.cert_pem).is_err());
        // CA cert itself must not pass as an agent leaf cert
        assert!(verify_leaf_cert_against_ca(&ca.cert_pem, &ca.cert_pem).is_err());

        // Leaf without ExtendedKeyUsage or with ServerAuth-only EKU must be rejected
        let ca_sk = P256SigningKey::from_pkcs8_pem(&ca.key_pem)?;
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "k8sagents-test-ca");
        let mut ca_params = CertificateParams::default();
        ca_params.distinguished_name = ca_dn;
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let issuer = Issuer::new(ca_params, ca_sk);
        let spiffe = Ia5String::try_from(format_node_spiffe_uri(ws, node))
            .map_err(|e| PkiError::InvalidSpiffeUri(e.to_string()))?;

        let mut no_eku = CertificateParams::default();
        no_eku.is_ca = IsCa::NoCa;
        no_eku.serial_number = Some(SerialNumber::from(101_u64));
        no_eku.subject_alt_names = vec![SanType::URI(spiffe.clone())];
        let no_eku_cert = no_eku
            .signed_by(&verified.subject_public_key, &issuer)
            .map_err(|e| PkiError::CertError(e.to_string()))?;
        assert!(verify_agent_node_cert_against_ca(&no_eku_cert.pem(), &ca.cert_pem).is_err());

        let mut srv_only = CertificateParams::default();
        srv_only.is_ca = IsCa::NoCa;
        srv_only.serial_number = Some(SerialNumber::from(102_u64));
        srv_only.subject_alt_names = vec![SanType::URI(spiffe)];
        srv_only.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_cert = srv_only
            .signed_by(&verified.subject_public_key, &issuer)
            .map_err(|e| PkiError::CertError(e.to_string()))?;
        assert!(verify_agent_node_cert_against_ca(&srv_cert.pem(), &ca.cert_pem).is_err());
        Ok(())
    }
}
