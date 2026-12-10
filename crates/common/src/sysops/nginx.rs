//! Host Nginx reverse proxy inspection, vhost read/apply/delete, SSL cert health, and atomic rollback contracts.

use core::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::host_files::validate_sha256_hex;

use super::{
    MAX_NGINX_VHOST_BYTES, MAX_NGINX_VHOSTS, check_sysops_json_frame_bound, validate_output_block,
    validate_single_line_field,
};

const fn default_true() -> bool {
    true
}

/// Directory layout used to manage Nginx virtual hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NginxVhostLayout {
    SitesAvailable,
    ConfD,
}

impl NginxVhostLayout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SitesAvailable => "sites_available",
            Self::ConfD => "conf_d",
        }
    }
}

impl fmt::Display for NginxVhostLayout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NginxVhostLayout {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sites_available" => Ok(Self::SitesAvailable),
            "conf_d" => Ok(Self::ConfD),
            other => Err(DomainError::InvalidInput(format!(
                "invalid nginx vhost layout '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for NginxVhostLayout {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Classification of an Nginx vhost revision event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NginxRevisionChangeKind {
    Create,
    Update,
    Enable,
    Disable,
    Delete,
    Rollback,
}

impl NginxRevisionChangeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Delete => "delete",
            Self::Rollback => "rollback",
        }
    }
}

impl fmt::Display for NginxRevisionChangeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NginxRevisionChangeKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "create" => Ok(Self::Create),
            "update" => Ok(Self::Update),
            "enable" => Ok(Self::Enable),
            "disable" => Ok(Self::Disable),
            "delete" => Ok(Self::Delete),
            "rollback" => Ok(Self::Rollback),
            other => Err(DomainError::InvalidInput(format!(
                "invalid nginx revision change kind '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for NginxRevisionChangeKind {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Expiry health classification of a public X.509 PEM certificate referenced by `ssl_certificate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NginxCertHealthStatus {
    Ok,
    ExpiringSoon,
    Critical,
    Expired,
    Invalid,
    Missing,
}

impl NginxCertHealthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::ExpiringSoon => "expiring_soon",
            Self::Critical => "critical",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
            Self::Missing => "missing",
        }
    }
}

impl fmt::Display for NginxCertHealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NginxCertHealthStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ok" => Ok(Self::Ok),
            "expiring_soon" => Ok(Self::ExpiringSoon),
            "critical" => Ok(Self::Critical),
            "expired" => Ok(Self::Expired),
            "invalid" => Ok(Self::Invalid),
            "missing" => Ok(Self::Missing),
            other => Err(DomainError::InvalidInput(format!(
                "invalid nginx cert health status '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for NginxCertHealthStatus {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Validates an Nginx vhost filename strictly matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` (forbidding `/`, `\`, `..`, and leading `.`).
pub fn validate_nginx_vhost_name(raw: &str) -> Result<(), DomainError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 128
        || raw.starts_with('.')
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DomainError::InvalidInput(format!(
            "invalid nginx vhost name `{raw}`"
        )));
    }
    Ok(())
}

/// Validates an Nginx vhost name together with its layout (`conf.d` files must end with `.conf`).
pub fn validate_nginx_vhost_for_layout(
    name: &str,
    layout: Option<NginxVhostLayout>,
) -> Result<(), DomainError> {
    validate_nginx_vhost_name(name)?;
    if layout == Some(NginxVhostLayout::ConfD) && !name.ends_with(".conf") {
        return Err(DomainError::InvalidInput(format!(
            "nginx conf.d vhost `{name}` must end with `.conf`"
        )));
    }
    Ok(())
}

/// Public PEM X.509 certificate health metadata extracted from `ssl_certificate` directives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxCertStatusDto {
    pub cert_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    pub status: NginxCertHealthStatus,
}

impl NginxCertStatusDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("cert_path", &self.cert_path, 1, 512)?;
        if let Some(ref subj) = self.subject {
            validate_single_line_field("subject", subj, 0, 512)?;
        }
        Ok(())
    }
}

/// Summary metadata for a single Nginx virtual host file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxVhostSummaryDto {
    pub name: String,
    pub layout: NginxVhostLayout,
    pub path: String,
    pub enabled: bool,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub listens: Vec<String>,
    #[serde(default)]
    pub proxy_passes: Vec<String>,
    #[serde(default)]
    pub ssl_certs: Vec<NginxCertStatusDto>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modified_at: Option<DateTime<Utc>>,
}

impl NginxVhostSummaryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, Some(self.layout))?;
        validate_single_line_field("path", &self.path, 1, 512)?;
        validate_sha256_hex(&self.sha256)?;
        if self.size_bytes > MAX_NGINX_VHOST_BYTES as u64 {
            return Err(DomainError::InvalidInput(format!(
                "vhost size {} exceeds maximum {MAX_NGINX_VHOST_BYTES}",
                self.size_bytes
            )));
        }
        for cert in &self.ssl_certs {
            cert.validate()?;
        }
        Ok(())
    }
}

/// Request to inspect Nginx installation status, version, layout, and vhost summaries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectHostNginxRequest {}

impl InspectHostNginxRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Snapshot returned by `InspectHostNginx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxSnapshot {
    pub checked_at: DateTime<Utc>,
    pub installed: bool,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub layout: NginxVhostLayout,
    #[serde(default)]
    pub vhosts: Vec<NginxVhostSummaryDto>,
    #[serde(default)]
    pub truncated: bool,
}

impl HostNginxSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref v) = self.version {
            validate_single_line_field("version", v, 1, 256)?;
        }
        if self.vhosts.len() > MAX_NGINX_VHOSTS {
            return Err(DomainError::InvalidInput(format!(
                "nginx vhost count {} exceeds maximum {MAX_NGINX_VHOSTS}",
                self.vhosts.len()
            )));
        }
        for vhost in &self.vhosts {
            vhost.validate()?;
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Request to read a single Nginx virtual host config file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadHostNginxVhostRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<NginxVhostLayout>,
}

impl ReadHostNginxVhostRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, self.layout)
    }
}

/// Full Nginx vhost file content + parsed directive metadata returned by `ReadHostNginxVhost`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxVhostContent {
    pub name: String,
    pub layout: NginxVhostLayout,
    pub path: String,
    pub enabled: bool,
    pub content: String,
    pub sha256: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub server_names: Vec<String>,
    #[serde(default)]
    pub listens: Vec<String>,
    #[serde(default)]
    pub proxy_passes: Vec<String>,
    #[serde(default)]
    pub ssl_certs: Vec<NginxCertStatusDto>,
}

impl HostNginxVhostContent {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, Some(self.layout))?;
        validate_single_line_field("path", &self.path, 1, 512)?;
        validate_sha256_hex(&self.sha256)?;
        if self.content.len() > MAX_NGINX_VHOST_BYTES || self.content.contains('\0') {
            return Err(DomainError::InvalidInput(format!(
                "vhost content exceeds {MAX_NGINX_VHOST_BYTES} bytes or contains NUL"
            )));
        }
        for cert in &self.ssl_certs {
            cert.validate()?;
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Request to atomically apply an Nginx vhost with `nginx -t` pre-flight validation and rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyHostNginxVhostRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<NginxVhostLayout>,
    pub content: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

impl ApplyHostNginxVhostRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, self.layout)?;
        if self.content.is_empty()
            || self.content.len() > MAX_NGINX_VHOST_BYTES
            || self.content.contains('\0')
        {
            return Err(DomainError::InvalidInput(format!(
                "nginx vhost content must be 1..={MAX_NGINX_VHOST_BYTES} non-NUL bytes"
            )));
        }
        super::nginx_validate::validate_nginx_vhost_content(&self.content)?;
        if let Some(ref sha) = self.expected_sha256 {
            validate_sha256_hex(sha)?;
        }
        Ok(())
    }
}

/// Request to delete an Nginx vhost with CAS verification, `nginx -t`, and automatic rollback on failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteHostNginxVhostRequest {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layout: Option<NginxVhostLayout>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
}

impl DeleteHostNginxVhostRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, self.layout)?;
        if let Some(ref sha) = self.expected_sha256 {
            validate_sha256_hex(sha)?;
        }
        Ok(())
    }
}

/// Confirmation returned when `ApplyHostNginxVhost` passes `nginx -t` and reloads Nginx.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxVhostApplied {
    pub name: String,
    pub layout: NginxVhostLayout,
    pub path: String,
    pub enabled: bool,
    pub change_kind: NginxRevisionChangeKind,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_sha256: Option<String>,
    pub bytes_written: u64,
    pub test_output: String,
    pub reloaded: bool,
    pub applied_at: DateTime<Utc>,
}

impl HostNginxVhostApplied {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, Some(self.layout))?;
        validate_single_line_field("path", &self.path, 1, 512)?;
        validate_sha256_hex(&self.sha256)?;
        if let Some(ref prev) = self.previous_sha256 {
            validate_sha256_hex(prev)?;
        }
        validate_output_block("test_output", &self.test_output)?;
        check_sysops_json_frame_bound(self)
    }
}

/// Confirmation returned when `DeleteHostNginxVhost` removes a vhost, passes `nginx -t`, and reloads Nginx.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostNginxVhostDeleted {
    pub name: String,
    pub layout: NginxVhostLayout,
    pub path: String,
    pub previous_sha256: String,
    pub test_output: String,
    pub reloaded: bool,
    pub deleted_at: DateTime<Utc>,
}

impl HostNginxVhostDeleted {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, Some(self.layout))?;
        validate_single_line_field("path", &self.path, 1, 512)?;
        validate_sha256_hex(&self.previous_sha256)?;
        validate_output_block("test_output", &self.test_output)?;
        check_sysops_json_frame_bound(self)
    }
}

/// Structured failure returned when `nginx -t` rejects a vhost change and triggers automatic rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NginxConfigTestFailed {
    pub name: String,
    pub layout: NginxVhostLayout,
    pub path: String,
    pub exit_code: i32,
    pub stderr: String,
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_error: Option<String>,
}

impl NginxConfigTestFailed {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_nginx_vhost_for_layout(&self.name, Some(self.layout))?;
        validate_single_line_field("path", &self.path, 1, 512)?;
        validate_output_block("stderr", &self.stderr)?;
        if let Some(ref err) = self.restore_error {
            validate_output_block("restore_error", err)?;
        }
        check_sysops_json_frame_bound(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn nginx_vhost_name_validator_enforces_strict_pattern() {
        for ok in ["default", "api.example.com.conf", "Site_01-prod.conf"] {
            assert!(validate_nginx_vhost_name(ok).is_ok(), "ok={ok}");
        }
        let too_long = "a".repeat(129);
        for bad in [
            "",
            ".hidden",
            "-dash",
            "a..b.conf",
            "../nginx.conf",
            "sub/app.conf",
            "sub\\app.conf",
            "app name.conf",
            "app;rm.conf",
            too_long.as_str(),
        ] {
            assert!(validate_nginx_vhost_name(bad).is_err(), "bad={bad}");
        }

        let oversize = ApplyHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: None,
            content: "a".repeat(MAX_NGINX_VHOST_BYTES + 1),
            enabled: true,
            expected_sha256: None,
        };
        assert!(oversize.validate().is_err());
    }
}
