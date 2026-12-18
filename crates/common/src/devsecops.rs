//! Stage 3 M5 DevSecOps shared wire contracts (`CaptureHostBaseline`, `RotateAgentToken`, canonical snapshot hashing).

#![deny(unsafe_code)]

use core::fmt;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::DomainError;

pub const MAX_HOST_BASELINE_SYSCTL_KEYS: usize = 64;
pub const MAX_HOST_BASELINE_SYSTEMD_UNITS: usize = 64;
pub const MAX_HOST_BASELINE_FIM_FILES: usize = 32;
pub const MAX_HOST_BASELINE_WILDCARD_LISTENERS: usize = 128;
pub const MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS: usize = 128;
pub const MIN_TOKEN_GRACE_SECS: u64 = 60;
pub const MAX_TOKEN_GRACE_SECS: u64 = 86_400;

const MAX_SHORT_STR_LEN: usize = 128;
const MAX_KERNEL_LEN: usize = 256;
const MAX_SYSCTL_VAL_LEN: usize = 512;
const MAX_TOKEN_LEN: usize = 512;
const MAX_PATH_OR_MSG_LEN: usize = 512;

fn serialize_redacted<S: serde::Serializer>(_: &SecretString, ser: S) -> Result<S::Ok, S::Error> {
    ser.serialize_str("[REDACTED]")
}

fn validate_bounded_str(
    field: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), DomainError> {
    if value.len() < min_len || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be {min_len}..={max_len} printable bytes"
        )));
    }
    Ok(())
}

/// Host baseline collection request dispatched from control-plane to agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureHostBaselineRequest {
    #[serde(default)]
    pub include_docker: bool,
}

impl CaptureHostBaselineRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Zero-content File Integrity Monitoring (FIM) digest and POSIX ownership metadata for a watched file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FimFileDigest {
    pub present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_octal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
}

impl FimFileDigest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref digest) = self.sha256
            && (digest.len() != 64
                || !digest
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        {
            return Err(DomainError::InvalidInput(
                "fim_files.sha256 must be 64 lowercase hexadecimal characters".to_owned(),
            ));
        }
        if let Some(ref mode) = self.mode_octal
            && (!(3..=6).contains(&mode.len()) || !mode.bytes().all(|b| matches!(b, b'0'..=b'7')))
        {
            return Err(DomainError::InvalidInput(
                "fim_files.mode_octal must be 3..=6 octal digits".to_owned(),
            ));
        }
        if !self.present && self.sha256.is_some() {
            return Err(DomainError::InvalidInput(
                "fim_files entry with present=false must not carry a sha256 digest".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Canonical point-in-time host configuration snapshot returned by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostBaselineSnapshot {
    pub kernel_release: String,
    pub os_arch: String,
    #[serde(default)]
    pub sysctl: BTreeMap<String, String>,
    #[serde(default)]
    pub systemd_units: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_storage_driver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub docker_cgroup_driver: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fim_files: BTreeMap<String, FimFileDigest>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wildcard_listeners: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privileged_containers: Vec<String>,
    pub captured_at: DateTime<Utc>,
}

impl HostBaselineSnapshot {
    /// Validates bounded map sizes and field character safety.
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_bounded_str(
            "kernel_release",
            self.kernel_release.trim(),
            1,
            MAX_KERNEL_LEN,
        )?;
        validate_bounded_str("os_arch", self.os_arch.trim(), 1, 64)?;

        if self.sysctl.len() > MAX_HOST_BASELINE_SYSCTL_KEYS {
            return Err(DomainError::InvalidInput(format!(
                "sysctl count {} exceeds maximum {MAX_HOST_BASELINE_SYSCTL_KEYS}",
                self.sysctl.len()
            )));
        }
        for (k, v) in &self.sysctl {
            validate_bounded_str("sysctl key", k.trim(), 1, MAX_SHORT_STR_LEN)?;
            validate_bounded_str("sysctl value", v, 0, MAX_SYSCTL_VAL_LEN)?;
        }

        if self.systemd_units.len() > MAX_HOST_BASELINE_SYSTEMD_UNITS {
            return Err(DomainError::InvalidInput(format!(
                "systemd_units count {} exceeds maximum {MAX_HOST_BASELINE_SYSTEMD_UNITS}",
                self.systemd_units.len()
            )));
        }
        for (unit, state) in &self.systemd_units {
            validate_bounded_str("systemd unit", unit.trim(), 1, MAX_SHORT_STR_LEN)?;
            validate_bounded_str("systemd state", state, 0, 64)?;
        }

        if let Some(ref v) = self.docker_server_version {
            validate_bounded_str("docker_server_version", v, 0, MAX_SHORT_STR_LEN)?;
        }
        if let Some(ref v) = self.docker_storage_driver {
            validate_bounded_str("docker_storage_driver", v, 0, MAX_SHORT_STR_LEN)?;
        }
        if let Some(ref v) = self.docker_cgroup_driver {
            validate_bounded_str("docker_cgroup_driver", v, 0, MAX_SHORT_STR_LEN)?;
        }

        if self.fim_files.len() > MAX_HOST_BASELINE_FIM_FILES {
            return Err(DomainError::InvalidInput(format!(
                "fim_files count {} exceeds maximum {MAX_HOST_BASELINE_FIM_FILES}",
                self.fim_files.len()
            )));
        }
        for (path, digest) in &self.fim_files {
            validate_bounded_str("fim_files path", path, 2, MAX_KERNEL_LEN)?;
            if !path.starts_with('/') || path.split('/').any(|seg| seg == "..") {
                return Err(DomainError::InvalidInput(format!(
                    "fim_files path '{path}' must be an absolute path without '..'"
                )));
            }
            digest.validate()?;
        }

        if self.wildcard_listeners.len() > MAX_HOST_BASELINE_WILDCARD_LISTENERS {
            return Err(DomainError::InvalidInput(format!(
                "wildcard_listeners count {} exceeds maximum {MAX_HOST_BASELINE_WILDCARD_LISTENERS}",
                self.wildcard_listeners.len()
            )));
        }
        for entry in &self.wildcard_listeners {
            validate_bounded_str(
                "wildcard_listeners entry",
                entry.trim(),
                1,
                MAX_SHORT_STR_LEN,
            )?;
        }

        if self.privileged_containers.len() > MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS {
            return Err(DomainError::InvalidInput(format!(
                "privileged_containers count {} exceeds maximum {MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS}",
                self.privileged_containers.len()
            )));
        }
        for entry in &self.privileged_containers {
            validate_bounded_str(
                "privileged_containers entry",
                entry.trim(),
                1,
                MAX_KERNEL_LEN,
            )?;
        }
        Ok(())
    }

    /// Deterministic configuration JSON projection EXCLUDING `captured_at` so repeated identical scans hash identically.
    pub fn canonical_json_value(&self) -> Result<serde_json::Value, DomainError> {
        self.validate()?;
        let mut root = serde_json::Map::new();
        root.insert(
            "docker_cgroup_driver".to_owned(),
            serde_json::Value::from(self.docker_cgroup_driver.clone()),
        );
        root.insert(
            "docker_server_version".to_owned(),
            serde_json::Value::from(self.docker_server_version.clone()),
        );
        root.insert(
            "docker_storage_driver".to_owned(),
            serde_json::Value::from(self.docker_storage_driver.clone()),
        );
        if !self.fim_files.is_empty() {
            let mut fim_obj = serde_json::Map::new();
            for (path, digest) in &self.fim_files {
                let val = serde_json::to_value(digest).map_err(|err| {
                    DomainError::Internal(format!("canonical fim_files encode failed: {err}"))
                })?;
                fim_obj.insert(path.clone(), val);
            }
            root.insert("fim_files".to_owned(), serde_json::Value::Object(fim_obj));
        }
        root.insert(
            "kernel_release".to_owned(),
            serde_json::Value::String(self.kernel_release.clone()),
        );
        root.insert(
            "os_arch".to_owned(),
            serde_json::Value::String(self.os_arch.clone()),
        );
        if !self.privileged_containers.is_empty() {
            let mut sorted = self.privileged_containers.clone();
            sorted.sort();
            sorted.dedup();
            root.insert(
                "privileged_containers".to_owned(),
                serde_json::Value::Array(
                    sorted.into_iter().map(serde_json::Value::String).collect(),
                ),
            );
        }
        let sysctl_obj: serde_json::Map<String, serde_json::Value> = self
            .sysctl
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        root.insert("sysctl".to_owned(), serde_json::Value::Object(sysctl_obj));
        let units_obj: serde_json::Map<String, serde_json::Value> = self
            .systemd_units
            .iter()
            .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
            .collect();
        root.insert(
            "systemd_units".to_owned(),
            serde_json::Value::Object(units_obj),
        );
        if !self.wildcard_listeners.is_empty() {
            let mut sorted = self.wildcard_listeners.clone();
            sorted.sort();
            sorted.dedup();
            root.insert(
                "wildcard_listeners".to_owned(),
                serde_json::Value::Array(
                    sorted.into_iter().map(serde_json::Value::String).collect(),
                ),
            );
        }
        Ok(serde_json::Value::Object(root))
    }

    /// Deterministic lowercase hex SHA-256 digest over [`Self::canonical_json_value`].
    pub fn canonical_sha256_hex(&self) -> Result<String, DomainError> {
        let canonical = self.canonical_json_value()?;
        let bytes = serde_json::to_vec(&canonical).map_err(|err| {
            DomainError::Internal(format!("canonical baseline encode failed: {err}"))
        })?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

/// Zero-downtime agent bearer token rotation request sent over encrypted WSS/mTLS tunnel.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateAgentTokenRequest {
    #[serde(serialize_with = "serialize_redacted")]
    pub new_token: SecretString,
    pub grace_secs: u64,
}

impl fmt::Debug for RotateAgentTokenRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotateAgentTokenRequest")
            .field("new_token", &"[REDACTED]")
            .field("grace_secs", &self.grace_secs)
            .finish()
    }
}

impl RotateAgentTokenRequest {
    /// Validates token non-emptiness/non-redaction and grace period bounds (`60..=86400s`).
    pub fn validate(&self) -> Result<(), DomainError> {
        let raw = self.new_token.expose_secret();
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed == "[REDACTED]"
            || raw.len() > MAX_TOKEN_LEN
            || raw.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "new_token must be a non-empty printable secret".to_owned(),
            ));
        }
        if !(MIN_TOKEN_GRACE_SECS..=MAX_TOKEN_GRACE_SECS).contains(&self.grace_secs) {
            return Err(DomainError::InvalidInput(format!(
                "grace_secs must be between {MIN_TOKEN_GRACE_SECS} and {MAX_TOKEN_GRACE_SECS}"
            )));
        }
        Ok(())
    }
}

/// Agent acknowledgement for [`RotateAgentTokenRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentTokenRotatedAck {
    pub applied: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persisted_path: Option<String>,
    pub message: String,
}

impl AgentTokenRotatedAck {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref p) = self.persisted_path {
            validate_bounded_str("persisted_path", p, 1, MAX_PATH_OR_MSG_LEN)?;
        }
        validate_bounded_str("message", &self.message, 0, MAX_PATH_OR_MSG_LEN)?;
        Ok(())
    }
}
