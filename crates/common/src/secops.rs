//! Stage 12 DevSecOps host posture scanning, SSH/PAM intrusion radar, and reboot-persistent IP banlist contracts.

#![forbid(unsafe_code)]

use core::fmt;
use std::net::{IpAddr, Ipv6Addr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::devsecops::MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS;
use crate::error::DomainError;
use crate::redactor::InStreamRedactor;

/// Dedicated atomic iptables/ip6tables chain enforcing active IP bans (`lo RETURN` -> `-s <ip> DROP` -> `RETURN`).
pub const HARDENING_CHAIN_IP_BANLIST: &str = "K8SAGENTS_IP_BANLIST";
/// Filename inside `$AGENT_STATE_DIR` storing reboot-persistent IP banlist entries (`0600`).
pub const IP_BANLIST_FILENAME: &str = "ip_banlist.json";
/// Maximum active IP banlist entries stored and synced to netfilter per node.
pub const MAX_IP_BANLIST_ENTRIES: usize = 256;
/// Maximum tail bytes scanned from `/var/log/auth.log` or `/var/log/secure` (`2 MiB`).
pub const MAX_AUTH_LOG_SCAN_BYTES: usize = 2 * 1024 * 1024;
/// Minimum optional TTL (seconds) for an IP ban entry (`60s`).
pub const MIN_IP_BAN_TTL_SECS: u32 = 60;
/// Maximum optional TTL (seconds) for an IP ban entry (`30 days`).
pub const MAX_IP_BAN_TTL_SECS: u32 = 2_592_000;
/// Maximum UTF-8 byte length of an operator-supplied ban reason.
pub const MAX_IP_BAN_REASON_LEN: usize = 256;
/// Minimum lookback window (seconds) for SSH/PAM intrusion radar (`5m`).
pub const MIN_INTRUSION_WINDOW_SECS: u32 = 300;
/// Maximum lookback window (seconds) for SSH/PAM intrusion radar (`7d`).
pub const MAX_INTRUSION_WINDOW_SECS: u32 = 604_800;
/// Maximum top offending source IPs returned by `InspectAuthIntrusionRadar`.
pub const MAX_INTRUSION_OFFENDERS: u16 = 100;
/// Default lookback window (seconds) for SSH/PAM intrusion radar (`24h`).
pub const DEFAULT_INTRUSION_WINDOW_SECS: u32 = 86_400;
/// Default max offending source IPs returned by `InspectAuthIntrusionRadar`.
pub const DEFAULT_INTRUSION_MAX_OFFENDERS: u16 = 25;

const MAX_SECOPS_CIS_CHECKS: usize = 128;
const MAX_SECOPS_SOURCES_SCANNED: usize = 16;
const MAX_OFFENDER_USERS: usize = 16;
const MAX_SECOPS_RESPONSE_FRAME_BYTES: usize = 512 * 1024;

const fn default_intrusion_window_secs() -> u32 {
    DEFAULT_INTRUSION_WINDOW_SECS
}

const fn default_intrusion_max_offenders() -> u16 {
    DEFAULT_INTRUSION_MAX_OFFENDERS
}

/// Severity level assigned to an individual CIS / runtime SecOps finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecOpsSeverity {
    Pass,
    Info,
    Warning,
    Critical,
}

impl SecOpsSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for SecOpsSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Closed domain category for CIS / runtime SecOps compliance checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecOpsCategory {
    LinuxSsh,
    LinuxSysctl,
    FileIntegrity,
    FirewallPersistence,
    OsPatching,
    DockerRuntime,
    KubernetesPss,
    KubernetesRbac,
}

impl SecOpsCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxSsh => "linux_ssh",
            Self::LinuxSysctl => "linux_sysctl",
            Self::FileIntegrity => "file_integrity",
            Self::FirewallPersistence => "firewall_persistence",
            Self::OsPatching => "os_patching",
            Self::DockerRuntime => "docker_runtime",
            Self::KubernetesPss => "kubernetes_pss",
            Self::KubernetesRbac => "kubernetes_rbac",
        }
    }
}

impl fmt::Display for SecOpsCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Mutation verb for host netfilter IP quarantine (`K8SAGENTS_IP_BANLIST`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpBanAction {
    Ban,
    Unban,
}

impl IpBanAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ban => "ban",
            Self::Unban => "unban",
        }
    }
}

impl fmt::Display for IpBanAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) into their canonical IPv4 form.
pub fn normalize_ip_addr(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Returns `true` for special-use addresses that MUST NEVER be banned (loopback, unspecified,
/// multicast, broadcast, and IPv4/IPv6 link-local including cloud IMDS `169.254.169.254`).
pub fn is_non_bannable_special_ip(ip: IpAddr) -> bool {
    match normalize_ip_addr(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
        }
        IpAddr::V6(v6) => is_non_bannable_v6(v6),
    }
}

fn is_non_bannable_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
    v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_link_local
}

/// Maps a deterministic `0..=100` SecOps posture score into a letter grade (`A..F`).
pub const fn secops_grade_for_score(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

/// Individual CIS benchmark or container/host runtime security finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecOpsCheckFindingDto {
    pub check_id: String,
    pub category: SecOpsCategory,
    pub severity: SecOpsSeverity,
    pub title: String,
    pub detail: String,
    pub remediation_hint: String,
}

impl SecOpsCheckFindingDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("secops.check_id", &self.check_id, 1, 96)?;
        validate_single_line("secops.title", &self.title, 1, 200)?;
        validate_text("secops.detail", &self.detail, 1_024)?;
        validate_text("secops.remediation_hint", &self.remediation_hint, 512)?;
        Ok(())
    }

    pub fn redact_in_place(&mut self) {
        self.detail = InStreamRedactor::redact_str(&self.detail);
        self.remediation_hint = InStreamRedactor::redact_str(&self.remediation_hint);
    }
}

/// Request payload for `AgentCommand::ScanHostSecOpsPosture`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanHostSecOpsPostureRequest {}

impl ScanHostSecOpsPostureRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Bounded CIS & runtime security posture snapshot returned by `AgentCommand::ScanHostSecOpsPosture`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSecOpsPostureSnapshot {
    pub score: u8,
    pub grade: String,
    #[serde(default)]
    pub cis_checks: Vec<SecOpsCheckFindingDto>,
    pub fim_files_checked: u32,
    pub wildcard_listeners_count: u32,
    #[serde(default)]
    pub privileged_containers: Vec<String>,
    pub security_upgradable: u32,
    pub reboot_required: bool,
    pub hardening_persisted: bool,
    pub active_ip_bans: u32,
    pub scanned_at: DateTime<Utc>,
}

impl HostSecOpsPostureSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.score > 100 {
            return Err(DomainError::InvalidInput(format!(
                "secops posture score {} exceeds 100",
                self.score
            )));
        }
        if !matches!(self.grade.as_str(), "A" | "B" | "C" | "D" | "F") {
            return Err(DomainError::InvalidInput(format!(
                "secops posture grade '{}' must be one of A, B, C, D, F",
                self.grade
            )));
        }
        if self.cis_checks.len() > MAX_SECOPS_CIS_CHECKS {
            return Err(DomainError::InvalidInput(format!(
                "cis_checks count {} exceeds maximum {MAX_SECOPS_CIS_CHECKS}",
                self.cis_checks.len()
            )));
        }
        for check in &self.cis_checks {
            check.validate()?;
        }
        if self.privileged_containers.len() > MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS {
            return Err(DomainError::InvalidInput(format!(
                "privileged_containers count {} exceeds maximum {MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS}",
                self.privileged_containers.len()
            )));
        }
        for name in &self.privileged_containers {
            validate_single_line("secops.privileged_container", name, 1, 128)?;
        }
        check_frame_bound(self)
    }

    pub fn redact_in_place(&mut self) {
        for check in &mut self.cis_checks {
            check.redact_in_place();
        }
    }
}

/// Request payload for `AgentCommand::InspectAuthIntrusionRadar`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectAuthIntrusionRadarRequest {
    #[serde(default = "default_intrusion_window_secs")]
    pub window_secs: u32,
    #[serde(default = "default_intrusion_max_offenders")]
    pub max_offenders: u16,
}

impl Default for InspectAuthIntrusionRadarRequest {
    fn default() -> Self {
        Self {
            window_secs: DEFAULT_INTRUSION_WINDOW_SECS,
            max_offenders: DEFAULT_INTRUSION_MAX_OFFENDERS,
        }
    }
}

impl InspectAuthIntrusionRadarRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(MIN_INTRUSION_WINDOW_SECS..=MAX_INTRUSION_WINDOW_SECS).contains(&self.window_secs) {
            return Err(DomainError::InvalidInput(format!(
                "intrusion window_secs {} must be within {MIN_INTRUSION_WINDOW_SECS}..={MAX_INTRUSION_WINDOW_SECS}",
                self.window_secs
            )));
        }
        if !(1..=MAX_INTRUSION_OFFENDERS).contains(&self.max_offenders) {
            return Err(DomainError::InvalidInput(format!(
                "intrusion max_offenders {} must be within 1..={MAX_INTRUSION_OFFENDERS}",
                self.max_offenders
            )));
        }
        Ok(())
    }
}

/// Aggregated SSH/PAM brute-force offender summary returned inside [`AuthIntrusionRadarSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthIntrusionOffenderDto {
    pub source_ip: IpAddr,
    pub failed_count: u32,
    #[serde(default)]
    pub targeted_users_redacted: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub currently_banned: bool,
}

impl AuthIntrusionOffenderDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.targeted_users_redacted.len() > MAX_OFFENDER_USERS {
            return Err(DomainError::InvalidInput(format!(
                "targeted_users_redacted count {} exceeds maximum {MAX_OFFENDER_USERS}",
                self.targeted_users_redacted.len()
            )));
        }
        for user in &self.targeted_users_redacted {
            validate_single_line("intrusion.targeted_user", user, 1, 96)?;
        }
        Ok(())
    }
}

/// Active host IP ban entry persisted in `$AGENT_STATE_DIR/ip_banlist.json` and synced to `K8SAGENTS_IP_BANLIST`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostIpBanEntryDto {
    pub ip: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl HostIpBanEntryDto {
    pub fn validate(&self) -> Result<(), DomainError> {
        if is_non_bannable_special_ip(self.ip) {
            return Err(DomainError::Forbidden(format!(
                "protected special-use IP {} is forbidden in host banlist",
                self.ip
            )));
        }
        if let Some(ref reason) = self.reason {
            validate_single_line("ban.reason", reason, 1, MAX_IP_BAN_REASON_LEN)?;
        }
        if let Some(exp) = self.expires_at
            && exp < self.created_at
        {
            return Err(DomainError::InvalidInput(
                "ban entry expires_at must be >= created_at".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Bounded SSH/PAM intrusion radar response returned by `AgentCommand::InspectAuthIntrusionRadar`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthIntrusionRadarSnapshot {
    pub failed_attempts_total: u32,
    pub accepted_logins_total: u32,
    #[serde(default)]
    pub offenders: Vec<AuthIntrusionOffenderDto>,
    #[serde(default)]
    pub active_bans: Vec<HostIpBanEntryDto>,
    #[serde(default)]
    pub sources_scanned: Vec<String>,
    #[serde(default)]
    pub truncated: bool,
}

impl AuthIntrusionRadarSnapshot {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.offenders.len() > usize::from(MAX_INTRUSION_OFFENDERS) {
            return Err(DomainError::InvalidInput(format!(
                "offenders count {} exceeds maximum {MAX_INTRUSION_OFFENDERS}",
                self.offenders.len()
            )));
        }
        for offender in &self.offenders {
            offender.validate()?;
        }
        if self.active_bans.len() > MAX_IP_BANLIST_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "active_bans count {} exceeds maximum {MAX_IP_BANLIST_ENTRIES}",
                self.active_bans.len()
            )));
        }
        for ban in &self.active_bans {
            ban.validate()?;
        }
        if self.sources_scanned.len() > MAX_SECOPS_SOURCES_SCANNED {
            return Err(DomainError::InvalidInput(format!(
                "sources_scanned count {} exceeds maximum {MAX_SECOPS_SOURCES_SCANNED}",
                self.sources_scanned.len()
            )));
        }
        for src in &self.sources_scanned {
            validate_single_line("intrusion.source", src, 1, 256)?;
        }
        check_frame_bound(self)
    }
}

/// Request payload for `AgentCommand::MutateHostIpBanlist`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutateHostIpBanlistRequest {
    pub action: IpBanAction,
    pub ip: IpAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_ip: Option<IpAddr>,
}

impl MutateHostIpBanlistRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        let normalized_ip = normalize_ip_addr(self.ip);
        if self.action == IpBanAction::Ban {
            if is_non_bannable_special_ip(normalized_ip) {
                return Err(DomainError::Forbidden(format!(
                    "anti-lockout policy forbids banning special-use IP {normalized_ip}"
                )));
            }
            if let Some(caller) = self.caller_ip
                && normalize_ip_addr(caller) == normalized_ip
            {
                return Err(DomainError::Forbidden(format!(
                    "anti-lockout policy forbids banning caller IP {normalized_ip}"
                )));
            }
        } else if normalized_ip.is_unspecified() {
            return Err(DomainError::InvalidInput(
                "unban IP must not be unspecified".to_owned(),
            ));
        }
        if let Some(ttl) = self.ttl_secs
            && !(MIN_IP_BAN_TTL_SECS..=MAX_IP_BAN_TTL_SECS).contains(&ttl)
        {
            return Err(DomainError::InvalidInput(format!(
                "ban ttl_secs {ttl} must be within {MIN_IP_BAN_TTL_SECS}..={MAX_IP_BAN_TTL_SECS}"
            )));
        }
        if let Some(ref reason) = self.reason {
            validate_single_line("ban.reason", reason, 1, MAX_IP_BAN_REASON_LEN)?;
        }
        Ok(())
    }
}

/// Result payload returned by `AgentCommand::MutateHostIpBanlist`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutateHostIpBanlistResult {
    pub action: IpBanAction,
    pub ip: IpAddr,
    pub chain_synced: bool,
    pub persisted: bool,
    #[serde(default)]
    pub active_bans: Vec<HostIpBanEntryDto>,
}

impl MutateHostIpBanlistResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.active_bans.len() > MAX_IP_BANLIST_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "active_bans count {} exceeds maximum {MAX_IP_BANLIST_ENTRIES}",
                self.active_bans.len()
            )));
        }
        for ban in &self.active_bans {
            ban.validate()?;
        }
        check_frame_bound(self)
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

fn validate_text(field: &str, value: &str, max_len: usize) -> Result<(), DomainError> {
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

fn check_frame_bound<T: Serialize>(value: &T) -> Result<(), DomainError> {
    let size = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
        .len();
    if size > MAX_SECOPS_RESPONSE_FRAME_BYTES {
        return Err(DomainError::FrameTooLarge {
            size,
            max: MAX_SECOPS_RESPONSE_FRAME_BYTES,
        });
    }
    Ok(())
}
