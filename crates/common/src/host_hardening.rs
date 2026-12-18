//! Stage 10 Zero-SSH host security hardening RPC contracts (`ApplyHostSecurityHardening`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::redactor::InStreamRedactor;

/// Maximum preserved port summary entries returned inside [`HostSecurityHardeningReport`].
pub const MAX_HARDENING_PRESERVED_PORTS: usize = 64;
/// Maximum step outcome entries returned inside [`HostSecurityHardeningReport`].
pub const MAX_HARDENING_STEPS: usize = 32;

const MAX_STEP_NAME_LEN: usize = 128;
const MAX_STEP_STATUS_LEN: usize = 64;
const MAX_STEP_DETAIL_LEN: usize = 1024;
const MAX_PORT_SPEC_LEN: usize = 64;

/// Request dispatched via `AgentCommand::ApplyHostSecurityHardening` to close unauthenticated ports and harden host firewall.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSecurityHardeningRequest {
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub close_docker_tcp_2375: bool,
    #[serde(default)]
    pub restrict_redis_6379_to_local_and_lan: bool,
    #[serde(default)]
    pub ensure_lan_safe_host_firewall: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lock_down_exposed_internal_services: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restrict_k8s_control_ports_to_lan: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub throttle_ssh_port_22_bruteforce: bool,
}

impl HostSecurityHardeningRequest {
    /// Ensures at least one host security hardening action is requested.
    pub fn validate(&self) -> Result<(), DomainError> {
        if !self.close_docker_tcp_2375
            && !self.restrict_redis_6379_to_local_and_lan
            && !self.ensure_lan_safe_host_firewall
            && !self.lock_down_exposed_internal_services
            && !self.restrict_k8s_control_ports_to_lan
            && !self.throttle_ssh_port_22_bruteforce
        {
            return Err(DomainError::InvalidInput(
                "at least one host security hardening action must be enabled".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Per-step execution audit summary returned inside [`HostSecurityHardeningReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardeningStepOutcome {
    pub step: String,
    pub status: String,
    pub detail: String,
}

impl HardeningStepOutcome {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("hardening.step", &self.step, 1, MAX_STEP_NAME_LEN)?;
        validate_single_line("hardening.status", &self.status, 1, MAX_STEP_STATUS_LEN)?;
        validate_detail("hardening.detail", &self.detail, MAX_STEP_DETAIL_LEN)?;
        Ok(())
    }

    pub fn redact_in_place(&mut self) {
        self.detail = InStreamRedactor::redact_str(&self.detail);
    }
}

/// Bounded report returned by `AgentResponse::HostSecurityHardeningResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSecurityHardeningReport {
    pub dry_run: bool,
    pub docker_tcp_2375_closed: bool,
    pub redis_6379_restricted: bool,
    pub firewall_safe_active: bool,
    #[serde(default)]
    pub internal_services_locked_down: bool,
    #[serde(default)]
    pub k8s_control_ports_restricted: bool,
    #[serde(default)]
    pub ssh_port_22_throttled: bool,
    #[serde(default)]
    pub policy_persisted: bool,
    #[serde(default)]
    pub preserved_ports: Vec<String>,
    #[serde(default)]
    pub steps: Vec<HardeningStepOutcome>,
}

impl HostSecurityHardeningReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.preserved_ports.len() > MAX_HARDENING_PRESERVED_PORTS {
            return Err(DomainError::InvalidInput(format!(
                "preserved_ports count {} exceeds maximum {MAX_HARDENING_PRESERVED_PORTS}",
                self.preserved_ports.len()
            )));
        }
        for port in &self.preserved_ports {
            validate_single_line("hardening.preserved_port", port, 1, MAX_PORT_SPEC_LEN)?;
        }
        if self.steps.len() > MAX_HARDENING_STEPS {
            return Err(DomainError::InvalidInput(format!(
                "steps count {} exceeds maximum {MAX_HARDENING_STEPS}",
                self.steps.len()
            )));
        }
        for step in &self.steps {
            step.validate()?;
        }
        Ok(())
    }

    /// Scrubs step detail fields idempotently via [`InStreamRedactor`].
    pub fn redact_in_place(&mut self) {
        for step in &mut self.steps {
            step.redact_in_place();
        }
    }
}

fn validate_single_line(
    field: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), DomainError> {
    let trimmed = value.trim();
    if trimmed.len() < min_len || value.len() > max_len || value.chars().any(char::is_control) {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be {min_len}..={max_len} printable single-line bytes"
        )));
    }
    Ok(())
}

fn validate_detail(field: &str, value: &str, max_len: usize) -> Result<(), DomainError> {
    if value.len() > max_len
        || value
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be <= {max_len} valid text bytes"
        )));
    }
    Ok(())
}
