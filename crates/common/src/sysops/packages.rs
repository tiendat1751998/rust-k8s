//! Debian/Ubuntu APT package inspection, index refresh, and bounded upgrade contracts.

use core::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;

use super::{
    MAX_APT_LIST_PACKAGES, MAX_APT_UPGRADE_PACKAGES, check_sysops_json_frame_bound,
    validate_output_block, validate_single_line_field,
};

/// Upgrade selection mode for `UpgradeHostPackages`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AptUpgradeMode {
    SecurityOnly,
    SelectedPackages,
}

impl AptUpgradeMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecurityOnly => "security_only",
            Self::SelectedPackages => "selected_packages",
        }
    }
}

impl fmt::Display for AptUpgradeMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AptUpgradeMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "security_only" => Ok(Self::SecurityOnly),
            "selected_packages" => Ok(Self::SelectedPackages),
            other => Err(DomainError::InvalidInput(format!(
                "invalid apt upgrade mode '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for AptUpgradeMode {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Validates a Debian package identifier strictly matching `^[a-z0-9][a-z0-9+.-]+(:[a-z0-9-]+)?$` (`2..=128` bytes, no leading `-`).
pub fn validate_debian_package_name(raw: &str) -> Result<(), DomainError> {
    if !(2..=128).contains(&raw.len()) || raw.starts_with('-') {
        return Err(DomainError::InvalidInput(format!(
            "invalid Debian package name `{raw}`"
        )));
    }
    let (pkg, arch_opt) = match raw.split_once(':') {
        Some((p, a)) => (p, Some(a)),
        None => (raw, None),
    };
    let pkg_bytes = pkg.as_bytes();
    if pkg_bytes.len() < 2
        || !matches!(pkg_bytes[0], b'a'..=b'z' | b'0'..=b'9')
        || !pkg_bytes[1..]
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'+' | b'.' | b'-'))
    {
        return Err(DomainError::InvalidInput(format!(
            "invalid Debian package name `{raw}`"
        )));
    }
    if let Some(arch) = arch_opt
        && (arch.is_empty()
            || !arch
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-')))
    {
        return Err(DomainError::InvalidInput(format!(
            "invalid Debian package architecture suffix in `{raw}`"
        )));
    }
    Ok(())
}

/// Single upgradable APT package entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPackageUpdateDto {
    pub name: String,
    pub current_version: String,
    pub candidate_version: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub suite: String,
    #[serde(default)]
    pub is_security: bool,
}

impl HostPackageUpdateDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line_field("name", &self.name, 1, 128)?;
        validate_single_line_field("current_version", &self.current_version, 1, 128)?;
        validate_single_line_field("candidate_version", &self.candidate_version, 1, 128)?;
        validate_single_line_field("arch", &self.arch, 0, 32)?;
        validate_single_line_field("suite", &self.suite, 0, 128)
    }
}

/// Request to inspect upgradable APT packages and `/var/run/reboot-required`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListHostPackagesRequest {}

impl ListHostPackagesRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Request to execute `apt-get update` non-interactively.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefreshAptIndexRequest {}

impl RefreshAptIndexRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Request to execute bounded `apt-get install --only-upgrade -y`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeHostPackagesRequest {
    pub mode: AptUpgradeMode,
    #[serde(default)]
    pub packages: Vec<String>,
}

impl UpgradeHostPackagesRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self.mode {
            AptUpgradeMode::SelectedPackages => {
                if self.packages.is_empty() || self.packages.len() > MAX_APT_UPGRADE_PACKAGES {
                    return Err(DomainError::InvalidInput(format!(
                        "selected_packages upgrade requires 1..={MAX_APT_UPGRADE_PACKAGES} packages"
                    )));
                }
                for pkg in &self.packages {
                    validate_debian_package_name(pkg)?;
                }
            }
            AptUpgradeMode::SecurityOnly => {
                if !self.packages.is_empty() {
                    return Err(DomainError::InvalidInput(
                        "packages list must be empty when mode is security_only".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Point-in-time snapshot of upgradable APT packages and reboot-required status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPackagesSnapshot {
    pub checked_at: DateTime<Utc>,
    pub apt_available: bool,
    #[serde(default)]
    pub upgradable: Vec<HostPackageUpdateDto>,
    pub total_upgradable: u32,
    pub security_upgradable: u32,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub reboot_required: bool,
    #[serde(default)]
    pub reboot_required_pkgs: Vec<String>,
}

impl HostPackagesSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.upgradable.len() > MAX_APT_LIST_PACKAGES {
            return Err(DomainError::InvalidInput(format!(
                "upgradable count {} exceeds maximum {MAX_APT_LIST_PACKAGES}",
                self.upgradable.len()
            )));
        }
        for pkg in &self.upgradable {
            pkg.validate()?;
        }
        if self.reboot_required_pkgs.len() > MAX_APT_LIST_PACKAGES {
            return Err(DomainError::InvalidInput(format!(
                "reboot_required_pkgs count {} exceeds maximum {MAX_APT_LIST_PACKAGES}",
                self.reboot_required_pkgs.len()
            )));
        }
        for pkg in &self.reboot_required_pkgs {
            validate_single_line_field("reboot_required_pkgs", pkg, 1, 128)?;
        }
        check_sysops_json_frame_bound(self)
    }
}

/// Result returned by `RefreshAptIndex` or `UpgradeHostPackages`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPackagesOpResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AptUpgradeMode>,
    #[serde(default)]
    pub upgraded_packages: Vec<String>,
    pub exit_code: i32,
    pub duration_ms: u64,
    pub output: String,
    #[serde(default)]
    pub output_truncated: bool,
    #[serde(default)]
    pub reboot_required: bool,
    pub snapshot: HostPackagesSnapshot,
}

impl HostPackagesOpResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.upgraded_packages.len() > MAX_APT_UPGRADE_PACKAGES {
            return Err(DomainError::InvalidInput(format!(
                "upgraded_packages count {} exceeds maximum {MAX_APT_UPGRADE_PACKAGES}",
                self.upgraded_packages.len()
            )));
        }
        for pkg in &self.upgraded_packages {
            validate_debian_package_name(pkg)?;
        }
        validate_output_block("output", &self.output)?;
        self.snapshot.validate()?;
        check_sysops_json_frame_bound(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn debian_package_validator_rejects_flag_and_shell_injection() {
        for ok in [
            "openssl",
            "g++",
            "python3.12-minimal",
            "libssl3t64:amd64",
            "0ad",
        ] {
            assert!(validate_debian_package_name(ok).is_ok(), "ok={ok}");
        }
        let too_long = "a".repeat(129);
        for bad in [
            "",
            "a",
            "-y",
            "--force-yes",
            "pkg;rm",
            "pkg$(id)",
            "pkg/stable",
            "Pkg",
            "pkg:",
            "pkg:amd64:extra",
            ".hidden",
            "+plus",
            too_long.as_str(),
        ] {
            assert!(validate_debian_package_name(bad).is_err(), "bad={bad}");
        }

        let too_many = UpgradeHostPackagesRequest {
            mode: AptUpgradeMode::SelectedPackages,
            packages: (0..=MAX_APT_UPGRADE_PACKAGES)
                .map(|i| format!("pkg-{i}"))
                .collect(),
        };
        assert!(too_many.validate().is_err());

        let sec_with_pkgs = UpgradeHostPackagesRequest {
            mode: AptUpgradeMode::SecurityOnly,
            packages: vec!["openssl".into()],
        };
        assert!(sec_with_pkgs.validate().is_err());
    }
}
