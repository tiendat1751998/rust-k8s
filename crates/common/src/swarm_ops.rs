//! Stage 9 Docker Swarm operations and Docker volume mount resolution wire contracts.

#![forbid(unsafe_code)]

use core::fmt;
use core::str::FromStr;
use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::docker_ops_contracts::{ContainerEnvSecret, serialize_redacted_registry_opt};
use crate::docker_stacks::{
    EphemeralRegistryAuth, is_valid_docker_name, validate_ephemeral_registry_auth,
};
use crate::error::DomainError;
use crate::git_deploy::is_blocked_proxy_env_key;
use crate::tunnel::is_valid_docker_ident;

pub const MAX_SWARM_TASKS_RETURNED: usize = 256;
pub const MAX_SWARM_SERVICE_REPLICAS: u16 = 500;
pub const MAX_SWARM_UPDATE_ENV_VARS: usize = 64;
pub const MAX_SWARM_UPDATE_LABELS: usize = 64;
pub const MAX_SWARM_SERVICE_LOG_TAIL_LINES: u32 = 5_000;
pub const DEFAULT_SWARM_SERVICE_LOG_TAIL_LINES: u32 = 200;
pub const MAX_SWARM_WARNINGS: usize = 32;
pub const MAX_SWARM_WARNING_LEN: usize = 512;
pub const MAX_DOCKER_MOUNTPOINT_LEN: usize = 1_024;
pub const MAX_SWARM_OPS_RESPONSE_FRAME_BYTES: usize = 256 * 1024;

/// Desired Docker Swarm node scheduling availability state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwarmNodeAvailability {
    Active,
    Pause,
    Drain,
}

impl SwarmNodeAvailability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Pause => "pause",
            Self::Drain => "drain",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "active" => Ok(Self::Active),
            "pause" => Ok(Self::Pause),
            "drain" => Ok(Self::Drain),
            other => Err(DomainError::InvalidInput(format!(
                "invalid swarm node availability '{other}': expected active, pause, or drain"
            ))),
        }
    }
}

impl fmt::Display for SwarmNodeAvailability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SwarmNodeAvailability {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Summary of an individual Docker Swarm service task returned by `ListSwarmTasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmTaskSummary {
    pub id: String,
    pub service_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slot: Option<i64>,
    pub desired_state: String,
    pub current_state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    pub image: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

/// Validates a bounded slice of [`SwarmTaskSummary`] items inside `AgentResponse::SwarmTasks`.
pub fn validate_swarm_tasks(tasks: &[SwarmTaskSummary]) -> Result<(), DomainError> {
    if tasks.len() > MAX_SWARM_TASKS_RETURNED {
        return Err(DomainError::InvalidInput(format!(
            "swarm tasks count {} exceeds maximum {MAX_SWARM_TASKS_RETURNED}",
            tasks.len()
        )));
    }
    let encoded_len = serde_json::to_vec(tasks)
        .map_err(|err| DomainError::InvalidInput(format!("failed serializing swarm tasks: {err}")))?
        .len();
    if encoded_len > MAX_SWARM_OPS_RESPONSE_FRAME_BYTES {
        return Err(DomainError::InvalidInput(format!(
            "swarm tasks frame ({encoded_len} bytes) exceeds maximum {MAX_SWARM_OPS_RESPONSE_FRAME_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Rolling update / force-update / rollback request for a Docker Swarm service.
///
/// `env` values and `registry.secret` are zeroized on drop and redacted by both `Debug` and
/// plain `Serialize`; live values are emitted strictly inside encrypted WSS `TunnelFrame` encoding.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateSwarmServiceRequest {
    pub service_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replicas: Option<u16>,
    #[serde(default)]
    pub force_update: bool,
    #[serde(default)]
    pub rollback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env: Option<Vec<ContainerEnvSecret>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub labels: Option<BTreeMap<String, String>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_redacted_registry_opt"
    )]
    pub registry: Option<EphemeralRegistryAuth>,
}

impl fmt::Debug for UpdateSwarmServiceRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateSwarmServiceRequest")
            .field("service_id", &self.service_id)
            .field("image", &self.image)
            .field("replicas", &self.replicas)
            .field("force_update", &self.force_update)
            .field("rollback", &self.rollback)
            .field("env_count", &self.env.as_ref().map(Vec::len))
            .field("labels_count", &self.labels.as_ref().map(BTreeMap::len))
            .field("registry", &self.registry.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl UpdateSwarmServiceRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_docker_ident(&self.service_id) {
            return Err(DomainError::InvalidInput(
                "invalid swarm service_id".to_owned(),
            ));
        }
        let has_mutation = self.image.is_some()
            || self.replicas.is_some()
            || self.force_update
            || self.rollback
            || self.env.is_some()
            || self.labels.is_some();
        if !has_mutation {
            return Err(DomainError::InvalidInput(
                "swarm service update requires at least one mutation (image, replicas, force_update, rollback, env, or labels)".to_owned(),
            ));
        }
        if self.rollback
            && (self.image.is_some()
                || self.replicas.is_some()
                || self.force_update
                || self.env.is_some()
                || self.labels.is_some())
        {
            return Err(DomainError::InvalidInput(
                "swarm service rollback cannot be combined with image, replicas, force_update, env, or labels updates"
                    .to_owned(),
            ));
        }
        if let Some(ref img) = self.image
            && (img.is_empty()
                || img.len() > 512
                || img.starts_with('-')
                || img.contains("://")
                || img.chars().any(|c| c.is_control() || c.is_whitespace()))
        {
            return Err(DomainError::InvalidInput(
                "invalid swarm service image reference".to_owned(),
            ));
        }
        if let Some(replicas) = self.replicas
            && replicas > MAX_SWARM_SERVICE_REPLICAS
        {
            return Err(DomainError::InvalidInput(format!(
                "swarm service replicas must be <= {MAX_SWARM_SERVICE_REPLICAS}"
            )));
        }
        if let Some(ref reg) = self.registry {
            validate_ephemeral_registry_auth(reg)?;
        }
        if let Some(ref env_vars) = self.env {
            if env_vars.len() > MAX_SWARM_UPDATE_ENV_VARS {
                return Err(DomainError::InvalidInput(format!(
                    "swarm service env count {} exceeds maximum {MAX_SWARM_UPDATE_ENV_VARS}",
                    env_vars.len()
                )));
            }
            let mut seen_keys = BTreeSet::new();
            for item in env_vars {
                item.validate()?;
                if is_blocked_proxy_env_key(&item.key) {
                    return Err(DomainError::InvalidInput(format!(
                        "swarm service env key '{}' is blocked by security policy",
                        item.key
                    )));
                }
                if !seen_keys.insert(item.key.as_str()) {
                    return Err(DomainError::InvalidInput(format!(
                        "duplicate swarm service env key '{}'",
                        item.key
                    )));
                }
            }
        }
        if let Some(ref labels) = self.labels {
            if labels.len() > MAX_SWARM_UPDATE_LABELS {
                return Err(DomainError::InvalidInput(format!(
                    "swarm service labels count {} exceeds maximum {MAX_SWARM_UPDATE_LABELS}",
                    labels.len()
                )));
            }
            for (k, v) in labels {
                if k.is_empty()
                    || k != k.trim()
                    || k.len() > 128
                    || v.len() > 512
                    || k.contains('\0')
                    || v.contains('\0')
                    || k.chars().any(char::is_control)
                    || v.chars().any(char::is_control)
                {
                    return Err(DomainError::InvalidInput(
                        "invalid swarm service label key or value".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Host filesystem mountpoint resolved for a named Docker volume (`ResolveDockerVolumeMount`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedDockerVolumeMount {
    pub volume_name: String,
    pub mountpoint: String,
    pub driver: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

impl ResolvedDockerVolumeMount {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !is_valid_docker_name(&self.volume_name) {
            return Err(DomainError::InvalidInput(
                "invalid resolved docker volume_name".to_owned(),
            ));
        }
        if !self.mountpoint.starts_with('/')
            || self.mountpoint.len() > MAX_DOCKER_MOUNTPOINT_LEN
            || self.mountpoint != self.mountpoint.trim()
            || self.mountpoint.contains('\0')
            || self.mountpoint.contains('\\')
            || self.mountpoint.chars().any(char::is_control)
            || self.mountpoint.split('/').any(|seg| seg == "..")
        {
            return Err(DomainError::InvalidInput(
                "invalid resolved docker volume mountpoint".to_owned(),
            ));
        }
        if self.driver.is_empty()
            || self.driver.len() > 64
            || self.driver != self.driver.trim()
            || self.driver.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "invalid resolved docker volume driver".to_owned(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use secrecy::SecretString;
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn swarm_node_availability_update_validation_and_redaction() {
        assert_eq!(
            SwarmNodeAvailability::parse("drain").unwrap(),
            SwarmNodeAvailability::Drain
        );
        assert!(SwarmNodeAvailability::parse("unknown").is_err());

        let secret_env_val = format!("{}{}", concat!("sw_", "env_"), "secret_9911");
        let secret_reg_val = format!("{}{}", concat!("sw_", "reg_"), "secret_8822");
        let valid = UpdateSwarmServiceRequest {
            service_id: "web_api".to_owned(),
            image: Some("nginx:1.27-alpine".to_owned()),
            replicas: Some(3),
            force_update: false,
            rollback: false,
            env: Some(vec![ContainerEnvSecret {
                key: "APP_ENV".to_owned(),
                value: SecretString::from(secret_env_val.clone()),
            }]),
            labels: None,
            registry: Some(EphemeralRegistryAuth {
                server_address: "ghcr.io".to_owned(),
                username: Some("deployer".to_owned()),
                secret: Zeroizing::new(secret_reg_val.clone()),
                tls_verify: true,
            }),
        };
        assert!(valid.validate().is_ok());

        // Both Debug and plain Serialize MUST redact env and registry secrets.
        let dbg = format!("{valid:?}");
        assert!(!dbg.contains(&secret_env_val));
        assert!(!dbg.contains(&secret_reg_val));
        let plain_json = serde_json::to_string(&valid).unwrap();
        assert!(!plain_json.contains(&secret_env_val));
        assert!(!plain_json.contains(&secret_reg_val));
        assert!(plain_json.contains("[REDACTED]"));

        // Rollback cannot be combined with replicas, force_update, image, env, or labels.
        let rollback_replicas = UpdateSwarmServiceRequest {
            service_id: "web_api".to_owned(),
            image: None,
            replicas: Some(2),
            force_update: false,
            rollback: true,
            env: None,
            labels: None,
            registry: None,
        };
        assert!(rollback_replicas.validate().is_err());

        let rollback_force = UpdateSwarmServiceRequest {
            service_id: "web_api".to_owned(),
            image: None,
            replicas: None,
            force_update: true,
            rollback: true,
            env: None,
            labels: None,
            registry: None,
        };
        assert!(rollback_force.validate().is_err());

        // Blocked proxy env keys MUST be rejected fail-closed.
        let proxy_env = UpdateSwarmServiceRequest {
            service_id: "web_api".to_owned(),
            image: None,
            replicas: None,
            force_update: false,
            rollback: false,
            env: Some(vec![ContainerEnvSecret {
                key: "HTTP_PROXY".to_owned(),
                value: SecretString::from("http://127.0.0.1:8080".to_owned()),
            }]),
            labels: None,
            registry: None,
        };
        assert!(proxy_env.validate().is_err());

        // Leading/trailing whitespace in image MUST be rejected without .trim() bypass.
        let padded_img = UpdateSwarmServiceRequest {
            service_id: "web_api".to_owned(),
            image: Some(" nginx:1.27-alpine".to_owned()),
            replicas: None,
            force_update: false,
            rollback: false,
            env: None,
            labels: None,
            registry: None,
        };
        assert!(padded_img.validate().is_err());
    }

    #[test]
    fn resolved_volume_mount_rejects_traversal_and_whitespace_padding() {
        let ok = ResolvedDockerVolumeMount {
            volume_name: "pg_data_vol".to_owned(),
            mountpoint: "/var/lib/docker/volumes/pg_data_vol/_data".to_owned(),
            driver: "local".to_owned(),
            scope: Some("local".to_owned()),
        };
        assert!(ok.validate().is_ok());

        let bad_traversal = ResolvedDockerVolumeMount {
            mountpoint: "/var/lib/docker/../etc".to_owned(),
            ..ok.clone()
        };
        assert!(bad_traversal.validate().is_err());

        let bad_padding = ResolvedDockerVolumeMount {
            mountpoint: " /var/lib/docker/volumes/pg_data_vol/_data ".to_owned(),
            ..ok
        };
        assert!(bad_padding.validate().is_err());
    }
}
