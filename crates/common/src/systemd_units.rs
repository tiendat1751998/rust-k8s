//! Linux systemd service unit discovery wire DTOs, validation bounds, and redaction.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::redactor::InStreamRedactor;

pub const DEFAULT_SYSTEMD_UNITS_LIMIT: u16 = 200;
pub const MAX_SYSTEMD_UNITS_LIMIT: u16 = 300;
pub const MAX_SYSTEMD_SEARCH_LEN: usize = 128;
pub const MAX_SYSTEMD_UNITS_JSON_BYTES: usize = 256 * 1024;

const fn default_units_limit() -> u16 {
    DEFAULT_SYSTEMD_UNITS_LIMIT
}

/// Request dispatched over the agent tunnel to list discovered Linux systemd service units.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListSystemdUnitsRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    #[serde(default = "default_units_limit")]
    pub limit: u16,
}

impl Default for ListSystemdUnitsRequest {
    fn default() -> Self {
        Self {
            search: None,
            limit: DEFAULT_SYSTEMD_UNITS_LIMIT,
        }
    }
}

impl ListSystemdUnitsRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=MAX_SYSTEMD_UNITS_LIMIT).contains(&self.limit) {
            return Err(DomainError::InvalidInput(format!(
                "limit must be between 1 and {MAX_SYSTEMD_UNITS_LIMIT}"
            )));
        }
        if let Some(ref search) = self.search
            && (search.len() > MAX_SYSTEMD_SEARCH_LEN || search.chars().any(char::is_control))
        {
            return Err(DomainError::InvalidInput(format!(
                "search must be <= {MAX_SYSTEMD_SEARCH_LEN} printable bytes"
            )));
        }
        Ok(())
    }
}

/// Single systemd service unit entry annotated with permanent denylist & allowlist mutation flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdUnitSummaryDto {
    pub unit: String,
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub denied: bool,
    #[serde(default)]
    pub mutation_allowed: bool,
}

impl SystemdUnitSummaryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_field("unit", &self.unit, 1, 256)?;
        validate_field("load_state", &self.load_state, 1, 64)?;
        validate_field("active_state", &self.active_state, 1, 64)?;
        validate_field("sub_state", &self.sub_state, 1, 64)?;
        validate_field("description", &self.description, 0, 1024)?;
        Ok(())
    }
}

/// Bounded snapshot returned by `AgentCommand::ListSystemdUnits` (`<= 300` units, `<= 256 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemdUnitsSnapshot {
    pub checked_at: DateTime<Utc>,
    #[serde(default)]
    pub total_matched: u32,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub units: Vec<SystemdUnitSummaryDto>,
}

impl SystemdUnitsSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.units.len() > usize::from(MAX_SYSTEMD_UNITS_LIMIT) {
            return Err(DomainError::InvalidInput(format!(
                "units count {} exceeds maximum {MAX_SYSTEMD_UNITS_LIMIT}",
                self.units.len()
            )));
        }
        for unit in &self.units {
            unit.validate()?;
        }
        let size = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if size > MAX_SYSTEMD_UNITS_JSON_BYTES {
            return Err(DomainError::FrameTooLarge {
                size,
                max: MAX_SYSTEMD_UNITS_JSON_BYTES,
            });
        }
        Ok(())
    }

    pub fn redact_in_place(&mut self) {
        for unit in &mut self.units {
            unit.description = InStreamRedactor::redact_str(&unit.description);
        }
    }
}

fn validate_field(
    name: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), DomainError> {
    if value.trim().len() < min_len || value.len() > max_len || value.chars().any(char::is_control)
    {
        return Err(DomainError::InvalidInput(format!(
            "systemd unit {name} must be {min_len}..={max_len} printable bytes"
        )));
    }
    Ok(())
}
