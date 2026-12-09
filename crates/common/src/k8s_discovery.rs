//! Zero-secret Kubernetes cluster auto-discovery wire DTOs and fail-closed secret-rejection validation.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DomainError;
use crate::pki::inspect_pem_certificates;
use crate::redactor::InStreamRedactor;

pub const MAX_K8S_DISCOVERY_CA_CERT_BYTES: usize = 64 * 1024;
pub const MAX_K8S_DISCOVERY_NOTES: usize = 32;
pub const MAX_K8S_DISCOVERY_JSON_BYTES: usize = 128 * 1024;

/// Request dispatched over the agent tunnel to auto-discover local Kubernetes cluster connection metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectK8sClusterDiscoveryRequest {}

impl InspectK8sClusterDiscoveryRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Zero-secret Kubernetes cluster discovery snapshot (API endpoint + public CA cert only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sClusterDiscoverySnapshot {
    pub checked_at: DateTime<Utc>,
    #[serde(default)]
    pub kubeconfig_found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_server_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_pem: Option<String>,
    #[serde(default)]
    pub apiserver_port_listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_lan_ip: Option<String>,
    #[serde(default)]
    pub suggested_cluster_name: String,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl K8sClusterDiscoverySnapshot {
    /// Fail-closed validation rejecting any private key, `client-key-data`, or `token:` material
    /// across every field, and verifying `ca_cert_pem` contains strictly valid X.509 `CERTIFICATE` blocks.
    pub fn validate(&self) -> Result<(), DomainError> {
        for field in [
            self.source_path.as_deref(),
            self.api_server_url.as_deref(),
            self.ca_cert_pem.as_deref(),
            self.detected_lan_ip.as_deref(),
            Some(self.suggested_cluster_name.as_str()),
        ]
        .into_iter()
        .flatten()
        {
            reject_forbidden_secret_material(field)?;
        }
        if self.notes.len() > MAX_K8S_DISCOVERY_NOTES {
            return Err(DomainError::InvalidInput(format!(
                "discovery notes count {} exceeds maximum {MAX_K8S_DISCOVERY_NOTES}",
                self.notes.len()
            )));
        }
        for note in &self.notes {
            reject_forbidden_secret_material(note)?;
            if note.len() > 512 || note.chars().any(char::is_control) {
                return Err(DomainError::InvalidInput(
                    "discovery note must be <= 512 printable single-line bytes".to_owned(),
                ));
            }
        }
        if self.suggested_cluster_name.len() > 128
            || self.suggested_cluster_name.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "suggested_cluster_name must be <= 128 printable bytes".to_owned(),
            ));
        }
        if let Some(ref path) = self.source_path
            && (path.is_empty() || path.len() > 512 || path.chars().any(char::is_control))
        {
            return Err(DomainError::InvalidInput(
                "source_path must be 1..=512 printable bytes".to_owned(),
            ));
        }
        if let Some(ref url_str) = self.api_server_url {
            if url_str.len() > 512 || url_str.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(DomainError::InvalidInput(
                    "api_server_url must be <= 512 printable non-whitespace bytes".to_owned(),
                ));
            }
            let parsed = Url::parse(url_str).map_err(|err| {
                DomainError::InvalidInput(format!("invalid api_server_url: {err}"))
            })?;
            if !matches!(parsed.scheme(), "https" | "http")
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
            {
                return Err(DomainError::InvalidInput(
                    "api_server_url must be http(s)://host[:port] without embedded credentials"
                        .to_owned(),
                ));
            }
        }
        if let Some(ref pem) = self.ca_cert_pem {
            validate_public_ca_pem_only(pem)?;
        }

        let size = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if size > MAX_K8S_DISCOVERY_JSON_BYTES {
            return Err(DomainError::FrameTooLarge {
                size,
                max: MAX_K8S_DISCOVERY_JSON_BYTES,
            });
        }
        Ok(())
    }

    /// Idempotently scrubs free-form diagnostic notes and cluster name suggestions.
    pub fn redact_in_place(&mut self) {
        self.suggested_cluster_name = InStreamRedactor::redact_str(&self.suggested_cluster_name);
        for note in &mut self.notes {
            *note = InStreamRedactor::redact_str(note);
        }
    }
}

/// Returns `true` if text contains any private key header, kubeconfig `client-key-data`, or `token:` marker.
pub fn contains_forbidden_discovery_secret(raw: &str) -> bool {
    let upper = raw.to_ascii_uppercase();
    if upper.contains("PRIVATE KEY") {
        return true;
    }
    let lower = raw.to_ascii_lowercase();
    lower.contains("client-key-data") || lower.contains("client-key:") || lower.contains("token:")
}

fn reject_forbidden_secret_material(raw: &str) -> Result<(), DomainError> {
    if contains_forbidden_discovery_secret(raw) {
        return Err(DomainError::Forbidden(
            "k8s cluster discovery payload must not contain private keys or bearer tokens"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Validates that a PEM bundle fits within `64 KiB`, contains zero secret markers, and has strictly `CERTIFICATE` blocks.
pub fn validate_public_ca_pem_only(pem: &str) -> Result<(), DomainError> {
    reject_forbidden_secret_material(pem)?;
    if pem.is_empty() || pem.len() > MAX_K8S_DISCOVERY_CA_CERT_BYTES {
        return Err(DomainError::InvalidInput(format!(
            "ca_cert_pem must be 1..={MAX_K8S_DISCOVERY_CA_CERT_BYTES} bytes"
        )));
    }
    let mut cert_count = 0_usize;
    for block in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let block = block.map_err(|err| {
            DomainError::InvalidInput(format!("invalid ca_cert_pem block: {err}"))
        })?;
        if block.label != "CERTIFICATE" {
            return Err(DomainError::Forbidden(format!(
                "ca_cert_pem may only contain CERTIFICATE blocks (found {})",
                block.label
            )));
        }
        cert_count += 1;
    }
    if cert_count == 0 {
        return Err(DomainError::InvalidInput(
            "ca_cert_pem contains no X.509 CERTIFICATE blocks".to_owned(),
        ));
    }
    inspect_pem_certificates(pem.as_bytes())
        .map_err(|err| DomainError::InvalidInput(format!("invalid X.509 ca_cert_pem: {err}")))?;
    Ok(())
}
