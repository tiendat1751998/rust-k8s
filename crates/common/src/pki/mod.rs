//! Pure-Rust ECDSA P-256 PKI, SPIFFE SAN URIs, CSR/X.509 helpers, and agent mTLS wire DTOs.

mod certs;
mod verify;

use core::fmt;

use chrono::{DateTime, Utc};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey as EcdsaSigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::RngCore;
use rand::rngs::OsRng;
use rcgen::{PublicKeyData, SignatureAlgorithm, SigningKey as RcgenSigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ids::{NodeId, WorkspaceId};

pub use certs::{
    extract_cert_metadata, generate_agent_csr, generate_ca_cert, sign_agent_leaf_cert,
    verify_agent_csr, verify_cert_matches_key,
};
pub use verify::{
    validate_ca_bundle, verify_agent_node_cert_against_ca, verify_agent_node_cert_der_against_ca,
    verify_leaf_cert_against_ca, verify_leaf_cert_der_against_ca,
};

/// Bootstrap agent enrollment bearer token prefix (`k8se_<workspace_uuid>_<64hex>`).
pub const ENROLL_TOKEN_PREFIX: &str = "k8se_";
const ENROLL_TOKEN_HEX_LEN: usize = 64;
const SPIFFE_TRUST_DOMAIN: &str = "k8sagents";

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

pub(crate) fn truncated_sha256_spki(spki_der: &[u8]) -> Vec<u8> {
    Sha256::digest(spki_der)[..20].to_vec()
}
