//! Stage 9 bounded Host Diagnostics & Linux SysOps wire contracts.
//!
//! Covers node-side network probes (`DNS`/`TCP`/`HTTP`/`TLS`), `/proc/net/tcp*` socket summaries,
//! kernel & priority journal queries, read/write `sysctl` drop-in management, SSH/user posture
//! audits (metadata-only, zero private keys), and bounded single-filesystem disk usage trees.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::DomainError;
use crate::tunnel::ValidatedUnitName;

pub const MIN_NET_PROBE_TIMEOUT_MS: u32 = 200;
pub const DEFAULT_NET_PROBE_TIMEOUT_MS: u32 = 3_000;
pub const MAX_NET_PROBE_TIMEOUT_MS: u32 = 10_000;
pub const NET_PROBE_CONCURRENCY: usize = 2;
pub const MAX_NET_PROBE_TARGET_LEN: usize = 512;
pub const MAX_NET_PROBE_BODY_SNIPPET_BYTES: usize = 4_096;
pub const MAX_NET_PROBE_RESOLVED_IPS: usize = 32;

pub const MAX_TCP_REMOTE_PEERS: usize = 32;

pub const DEFAULT_KERNEL_JOURNAL_LINES: u16 = 200;
pub const MAX_KERNEL_JOURNAL_LINES: u16 = 500;
pub const MIN_KERNEL_JOURNAL_SINCE_SECS: u32 = 60;
pub const MAX_KERNEL_JOURNAL_SINCE_SECS: u32 = 604_800;

pub const MAX_SYSCTL_ENTRIES: usize = 256;
pub const MAX_SYSCTL_MUTATION_ENTRIES: usize = 32;
pub const MAX_SYSCTL_KEY_LEN: usize = 128;
pub const MAX_SYSCTL_VALUE_LEN: usize = 256;
pub const MANAGED_SYSCTL_FILENAME: &str = "99-k8sagents-managed.conf";

pub const MAX_SSH_LOGIN_USERS: usize = 256;
pub const MAX_SSH_AUTHORIZED_KEYS: usize = 512;
pub const MAX_SSH_SUDO_NOPASSWD: usize = 128;
pub const MAX_SSH_POSTURE_WARNINGS: usize = 64;

pub const DEFAULT_DU_DEPTH: u8 = 2;
pub const MAX_DU_DEPTH: u8 = 4;
pub const DEFAULT_DU_TOP_N: u16 = 30;
pub const MAX_DU_TOP_N: u16 = 100;
pub const MAX_DU_VISITED_ENTRIES: usize = 25_000;
pub const MAX_DU_DEADLINE_MS: u64 = 15_000;
pub const MAX_DU_TREE_NODES: usize = 512;
pub const MAX_DU_ROOT_PATH_LEN: usize = 1_024;

/// Maximum bounded rolling samples persisted in `http_uptime_probes.recent_samples_json`.
pub const MAX_UPTIME_RECENT_SAMPLES: usize = 30;
/// Maximum serialized JSON frame size for host diagnostics RPC responses.
pub const MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES: usize = 384 * 1024;

const fn default_net_probe_timeout_ms() -> u32 {
    DEFAULT_NET_PROBE_TIMEOUT_MS
}

const fn default_kernel_journal_lines() -> u16 {
    DEFAULT_KERNEL_JOURNAL_LINES
}

const fn default_du_depth() -> u8 {
    DEFAULT_DU_DEPTH
}

const fn default_du_top_n() -> u16 {
    DEFAULT_DU_TOP_N
}

const fn default_true() -> bool {
    true
}

fn check_frame_size<T: Serialize>(value: &T, label: &str) -> Result<(), DomainError> {
    let encoded_len = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidInput(format!("failed serializing {label}: {err}")))?
        .len();
    if encoded_len > MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES {
        return Err(DomainError::InvalidInput(format!(
            "{label} frame ({encoded_len} bytes) exceeds maximum {MAX_DIAGNOSTICS_RESPONSE_FRAME_BYTES} bytes"
        )));
    }
    Ok(())
}

/// Validates a Linux `sysctl` key directly at the wire boundary (zero `.trim()` bypass):
/// `1..=128` lowercase ASCII/digits/`.`, `_`, `-`; must contain `.`; no leading/trailing `.`, `-`, or `..`.
pub fn validate_sysctl_key(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > MAX_SYSCTL_KEY_LEN
        || !raw.contains('.')
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || !raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(DomainError::InvalidInput(format!(
            "invalid sysctl key '{raw}': must be 1..={MAX_SYSCTL_KEY_LEN} lowercase dot-separated ASCII chars"
        )));
    }
    Ok(())
}

/// Validates a read-only Linux `sysctl` key returned from `/proc/sys` (`[A-Za-z0-9._-]`),
/// permitting real uppercase interface names (e.g. `net.ipv4.conf.VLAN10.rp_filter`, `vethA1B2`).
pub fn validate_sysctl_response_key(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > MAX_SYSCTL_KEY_LEN
        || !raw.contains('.')
        || raw.starts_with('.')
        || raw.ends_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DomainError::InvalidInput(format!(
            "invalid sysctl response key '{raw}'"
        )));
    }
    Ok(())
}

/// Validates a Linux `sysctl` prefix filter directly at the wire boundary (no `.trim()` bypass).
pub fn validate_sysctl_prefix(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.len() > MAX_SYSCTL_KEY_LEN
        || raw.starts_with('.')
        || raw.starts_with('-')
        || raw.contains("..")
        || !raw.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(DomainError::InvalidInput(format!(
            "invalid sysctl prefix '{raw}'"
        )));
    }
    Ok(())
}

/// Validates a single-line Linux `sysctl` value directly without `.trim()` control-char bypasses.
pub fn validate_sysctl_value(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty()
        || raw.trim().is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_SYSCTL_VALUE_LEN
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
        || raw
            .bytes()
            .any(|b| matches!(b, b';' | b'|' | b'&' | b'`' | b'$' | b'<' | b'>' | b'\\'))
    {
        return Err(DomainError::InvalidInput(format!(
            "sysctl value must be 1..={MAX_SYSCTL_VALUE_LEN} printable single-line characters without leading/trailing whitespace or shell metacharacters"
        )));
    }
    Ok(())
}

/// Probe protocol executed from an enrolled node agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProbeKind {
    Dns,
    Tcp,
    Http,
    Tls,
}

/// Read-only HTTP method allowed for node-side HTTP probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum NetProbeHttpMethod {
    #[default]
    Get,
    Head,
}

/// Bounded network diagnostic probe executed on a target host agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProbeRequest {
    pub probe_kind: NetProbeKind,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_method: Option<NetProbeHttpMethod>,
    #[serde(default = "default_net_probe_timeout_ms")]
    pub timeout_ms: u32,
    #[serde(default)]
    pub allow_private_targets: bool,
}

impl NetProbeRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        let target = self.target.as_str();
        if target.is_empty()
            || target.len() > MAX_NET_PROBE_TARGET_LEN
            || target.contains('\0')
            || target.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(DomainError::InvalidInput(format!(
                "net probe target must be 1..={MAX_NET_PROBE_TARGET_LEN} non-whitespace printable chars"
            )));
        }
        if !(MIN_NET_PROBE_TIMEOUT_MS..=MAX_NET_PROBE_TIMEOUT_MS).contains(&self.timeout_ms) {
            return Err(DomainError::InvalidInput(format!(
                "net probe timeout_ms must be between {MIN_NET_PROBE_TIMEOUT_MS} and {MAX_NET_PROBE_TIMEOUT_MS}"
            )));
        }
        if self.port == Some(0) {
            return Err(DomainError::InvalidInput(
                "net probe port must be between 1 and 65535".to_owned(),
            ));
        }
        match self.probe_kind {
            NetProbeKind::Http => {
                if let Some((_, rest)) = target.split_once("://") {
                    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
                    if authority.contains('@') {
                        return Err(DomainError::InvalidInput(
                            "http net probe target must not contain userinfo credentials"
                                .to_owned(),
                        ));
                    }
                }
                let parsed = Url::parse(target).map_err(|err| {
                    DomainError::InvalidInput(format!("invalid http net probe target URL: {err}"))
                })?;
                if !matches!(parsed.scheme(), "http" | "https") || !parsed.has_host() {
                    return Err(DomainError::InvalidInput(
                        "http net probe target must use http:// or https:// with a valid host"
                            .to_owned(),
                    ));
                }
                if !parsed.username().is_empty() || parsed.password().is_some() {
                    return Err(DomainError::InvalidInput(
                        "http net probe target must not contain userinfo credentials".to_owned(),
                    ));
                }
            }
            NetProbeKind::Tcp => {
                if self.port.is_none() {
                    return Err(DomainError::InvalidInput(
                        "tcp net probe requires an explicit port (1..=65535)".to_owned(),
                    ));
                }
                if target.contains("://")
                    || target.starts_with('-')
                    || target
                        .bytes()
                        .any(|b| matches!(b, b'/' | b'@' | b'?' | b'#'))
                {
                    return Err(DomainError::InvalidInput(
                        "tcp net probe target must be a clean hostname or IP".to_owned(),
                    ));
                }
            }
            NetProbeKind::Dns | NetProbeKind::Tls => {
                if target.contains("://")
                    || target.starts_with('-')
                    || target
                        .bytes()
                        .any(|b| matches!(b, b'/' | b'@' | b'?' | b'#'))
                {
                    return Err(DomainError::InvalidInput(
                        "dns/tls net probe target must be a clean hostname or IP".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Bounded result returned by [`crate::AgentCommand::RunNodeNetProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProbeResult {
    pub probe_kind: NetProbeKind,
    pub target: String,
    pub ok: bool,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_not_after: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_days_remaining: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl NetProbeResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.target.is_empty()
            || self.target != self.target.trim()
            || self.target.len() > MAX_NET_PROBE_TARGET_LEN
            || self.target.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "net probe result target is invalid".to_owned(),
            ));
        }
        if self.resolved_ips.len() > MAX_NET_PROBE_RESOLVED_IPS {
            return Err(DomainError::InvalidInput(format!(
                "net probe resolved_ips exceeds maximum {MAX_NET_PROBE_RESOLVED_IPS}"
            )));
        }
        if self
            .body_snippet
            .as_deref()
            .is_some_and(|s| s.len() > MAX_NET_PROBE_BODY_SNIPPET_BYTES)
        {
            return Err(DomainError::InvalidInput(format!(
                "net probe body_snippet exceeds maximum {MAX_NET_PROBE_BODY_SNIPPET_BYTES} bytes"
            )));
        }
        check_frame_size(self, "NetProbeResult")
    }
}

/// Linux `/proc/net/tcp{,6}` socket state enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpSocketState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown,
}

/// Top remote peer socket tally aggregated from `/proc/net/tcp{,6}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePeerCount {
    pub remote_ip: String,
    pub connection_count: u32,
    pub established_count: u32,
    pub time_wait_count: u32,
}

/// Aggregated host TCP socket state distribution and top remote peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpSocketSummary {
    pub total_sockets: u32,
    pub states: BTreeMap<TcpSocketState, u32>,
    #[serde(default)]
    pub top_remote_peers: Vec<RemotePeerCount>,
    #[serde(default)]
    pub truncated: bool,
    pub collected_at: DateTime<Utc>,
}

impl TcpSocketSummary {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.top_remote_peers.len() > MAX_TCP_REMOTE_PEERS {
            return Err(DomainError::InvalidInput(format!(
                "top_remote_peers count {} exceeds maximum {MAX_TCP_REMOTE_PEERS}",
                self.top_remote_peers.len()
            )));
        }
        for peer in &self.top_remote_peers {
            if peer.remote_ip.is_empty()
                || peer.remote_ip != peer.remote_ip.trim()
                || peer.remote_ip.len() > 64
                || peer.remote_ip.chars().any(char::is_control)
            {
                return Err(DomainError::InvalidInput(
                    "invalid remote_ip in TcpSocketSummary".to_owned(),
                ));
            }
        }
        check_frame_size(self, "TcpSocketSummary")
    }
}

/// Kernel (`-k`) and syslog priority (`0..=7`) bounded `journalctl` query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelPriorityJournalRequest {
    #[serde(default)]
    pub kernel_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_priority: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<ValidatedUnitName>,
    #[serde(default = "default_kernel_journal_lines")]
    pub lines: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_secs: Option<u32>,
}

impl KernelPriorityJournalRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=MAX_KERNEL_JOURNAL_LINES).contains(&self.lines) {
            return Err(DomainError::InvalidInput(format!(
                "journal lines must be between 1 and {MAX_KERNEL_JOURNAL_LINES}"
            )));
        }
        if let Some(prio) = self.max_priority
            && prio > 7
        {
            return Err(DomainError::InvalidInput(
                "max_priority must be between 0 (emerg) and 7 (debug)".to_owned(),
            ));
        }
        if let Some(secs) = self.since_secs
            && !(MIN_KERNEL_JOURNAL_SINCE_SECS..=MAX_KERNEL_JOURNAL_SINCE_SECS).contains(&secs)
        {
            return Err(DomainError::InvalidInput(format!(
                "since_secs must be between {MIN_KERNEL_JOURNAL_SINCE_SECS} and {MAX_KERNEL_JOURNAL_SINCE_SECS}"
            )));
        }
        Ok(())
    }
}

/// Read-only `sysctl` inspection query filtered by optional prefix or explicit key list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectSysctlRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

impl InspectSysctlRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(ref prefix) = self.prefix {
            validate_sysctl_prefix(prefix)?;
        }
        if self.keys.len() > MAX_SYSCTL_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "sysctl keys count {} exceeds maximum {MAX_SYSCTL_ENTRIES}",
                self.keys.len()
            )));
        }
        for key in &self.keys {
            validate_sysctl_key(key)?;
        }
        Ok(())
    }
}

/// Single read-only kernel `sysctl` parameter snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysctlEntry {
    pub key: String,
    pub value: String,
    #[serde(default)]
    pub managed: bool,
    #[serde(default)]
    pub writable: bool,
}

/// Bounded response returned by [`crate::AgentCommand::InspectSysctl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectSysctlResponse {
    pub entries: Vec<SysctlEntry>,
    pub managed_file: String,
    #[serde(default)]
    pub truncated: bool,
    pub collected_at: DateTime<Utc>,
}

impl InspectSysctlResponse {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.entries.len() > MAX_SYSCTL_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "sysctl entries count {} exceeds maximum {MAX_SYSCTL_ENTRIES}",
                self.entries.len()
            )));
        }
        for entry in &self.entries {
            validate_sysctl_response_key(&entry.key)?;
            if entry.value.len() > MAX_SYSCTL_VALUE_LEN || entry.value.contains('\0') {
                return Err(DomainError::InvalidInput(format!(
                    "sysctl value for '{}' exceeds {MAX_SYSCTL_VALUE_LEN} bytes or contains NUL",
                    entry.key
                )));
            }
        }
        check_frame_size(self, "InspectSysctlResponse")
    }
}

/// Single `key = value` mutation applied to `/etc/sysctl.d/99-k8sagents-managed.conf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SysctlKeyValue {
    pub key: String,
    pub value: String,
}

impl SysctlKeyValue {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_sysctl_key(&self.key)?;
        validate_sysctl_value(&self.value)?;
        Ok(())
    }
}

/// Privileged 4-Eyes-gated `sysctl` drop-in mutation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplySysctlDropInRequest {
    pub entries: Vec<SysctlKeyValue>,
    #[serde(default = "default_true")]
    pub persist: bool,
}

impl ApplySysctlDropInRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.entries.is_empty() || self.entries.len() > MAX_SYSCTL_MUTATION_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "sysctl entries must contain 1..={MAX_SYSCTL_MUTATION_ENTRIES} items"
            )));
        }
        let mut seen = BTreeSet::new();
        for kv in &self.entries {
            kv.validate()?;
            if !seen.insert(kv.key.as_str()) {
                return Err(DomainError::InvalidInput(format!(
                    "duplicate sysctl key '{}'",
                    kv.key
                )));
            }
        }
        Ok(())
    }
}

/// Confirmation returned by [`crate::AgentCommand::ApplySysctlDropIn`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplySysctlDropInResponse {
    pub applied: Vec<SysctlKeyValue>,
    pub drop_in_path: String,
    pub persisted: bool,
    pub applied_at: DateTime<Utc>,
}

impl ApplySysctlDropInResponse {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.applied.len() > MAX_SYSCTL_MUTATION_ENTRIES {
            return Err(DomainError::InvalidInput(format!(
                "applied sysctl count {} exceeds maximum {MAX_SYSCTL_MUTATION_ENTRIES}",
                self.applied.len()
            )));
        }
        for kv in &self.applied {
            kv.validate()?;
        }
        check_frame_size(self, "ApplySysctlDropInResponse")
    }
}

/// Non-secret summary of a local Linux login account from `/etc/passwd` + `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginUserSummary {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub home_dir: String,
    pub shell: String,
    pub is_locked: bool,
    pub has_sudo_group: bool,
    pub authorized_keys_count: u32,
}

/// Metadata-only SSH `authorized_keys` fingerprint entry (never raw key blobs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedKeySummary {
    pub username: String,
    pub key_type: String,
    pub fingerprint_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default)]
    pub has_options: bool,
}

/// Summary of a `NOPASSWD` rule discovered in `/etc/sudoers` or `/etc/sudoers.d/*`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SudoNopasswdSummary {
    pub source_file: String,
    pub principal: String,
    pub rule_summary: String,
}

/// Read-only SSH daemon & local login user posture report (zero private keys or password hashes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSshPostureReport {
    pub sshd_installed: bool,
    pub sshd_active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permit_root_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_authentication: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pubkey_authentication: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub login_users: Vec<LoginUserSummary>,
    #[serde(default)]
    pub authorized_keys: Vec<AuthorizedKeySummary>,
    #[serde(default)]
    pub sudo_nopasswd: Vec<SudoNopasswdSummary>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub collected_at: DateTime<Utc>,
}

impl HostSshPostureReport {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.login_users.len() > MAX_SSH_LOGIN_USERS {
            return Err(DomainError::InvalidInput(format!(
                "login_users count {} exceeds maximum {MAX_SSH_LOGIN_USERS}",
                self.login_users.len()
            )));
        }
        if self.authorized_keys.len() > MAX_SSH_AUTHORIZED_KEYS {
            return Err(DomainError::InvalidInput(format!(
                "authorized_keys count {} exceeds maximum {MAX_SSH_AUTHORIZED_KEYS}",
                self.authorized_keys.len()
            )));
        }
        if self.sudo_nopasswd.len() > MAX_SSH_SUDO_NOPASSWD {
            return Err(DomainError::InvalidInput(format!(
                "sudo_nopasswd count {} exceeds maximum {MAX_SSH_SUDO_NOPASSWD}",
                self.sudo_nopasswd.len()
            )));
        }
        if self.warnings.len() > MAX_SSH_POSTURE_WARNINGS {
            return Err(DomainError::InvalidInput(format!(
                "warnings count {} exceeds maximum {MAX_SSH_POSTURE_WARNINGS}",
                self.warnings.len()
            )));
        }
        check_frame_size(self, "HostSshPostureReport")
    }
}

/// Bounded single-filesystem disk usage tree request (`AnalyzeDiskUsage`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskUsageRequest {
    pub root_path: String,
    #[serde(default = "default_du_depth")]
    pub max_depth: u8,
    #[serde(default = "default_du_top_n")]
    pub top_n: u16,
    #[serde(default = "default_true")]
    pub one_file_system: bool,
}

impl DiskUsageRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        let path = self.root_path.as_str();
        if !path.starts_with('/')
            || path.len() > MAX_DU_ROOT_PATH_LEN
            || path != path.trim()
            || path.contains('\0')
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || path.split('/').any(|seg| seg == "..")
        {
            return Err(DomainError::InvalidInput(format!(
                "disk usage root_path must be an absolute POSIX path <= {MAX_DU_ROOT_PATH_LEN} bytes without '..' or surrounding whitespace"
            )));
        }
        if !(1..=MAX_DU_DEPTH).contains(&self.max_depth) {
            return Err(DomainError::InvalidInput(format!(
                "disk usage max_depth must be between 1 and {MAX_DU_DEPTH}"
            )));
        }
        if !(1..=MAX_DU_TOP_N).contains(&self.top_n) {
            return Err(DomainError::InvalidInput(format!(
                "disk usage top_n must be between 1 and {MAX_DU_TOP_N}"
            )));
        }
        Ok(())
    }
}

/// Recursive directory/file size node returned inside [`DiskUsageResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskUsageNode {
    pub path: String,
    pub size_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub is_dir: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<DiskUsageNode>,
}

impl DiskUsageNode {
    fn validate_bounded(&self, depth: u8, total_nodes: &mut usize) -> Result<(), DomainError> {
        *total_nodes = total_nodes.saturating_add(1);
        if *total_nodes > MAX_DU_TREE_NODES {
            return Err(DomainError::InvalidInput(format!(
                "disk usage tree node count exceeds maximum {MAX_DU_TREE_NODES}"
            )));
        }
        if depth > MAX_DU_DEPTH + 1 {
            return Err(DomainError::InvalidInput(format!(
                "disk usage tree depth exceeds maximum {}",
                MAX_DU_DEPTH + 1
            )));
        }
        if self.path.is_empty()
            || self.path != self.path.trim()
            || self.path.len() > MAX_DU_ROOT_PATH_LEN
            || self.path.contains('\0')
            || self.path.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "disk usage node contains invalid path".to_owned(),
            ));
        }
        for child in &self.children {
            child.validate_bounded(depth + 1, total_nodes)?;
        }
        Ok(())
    }
}

/// Bounded tree response returned by [`crate::AgentCommand::AnalyzeDiskUsage`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiskUsageResponse {
    pub root_path: String,
    pub total_bytes: u64,
    pub visited_entries: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_reason: Option<String>,
    pub root: DiskUsageNode,
    pub elapsed_ms: u64,
    pub collected_at: DateTime<Utc>,
}

impl DiskUsageResponse {
    pub fn validate(&self) -> Result<(), DomainError> {
        if !self.root_path.starts_with('/')
            || self.root_path != self.root_path.trim()
            || self.root_path.len() > MAX_DU_ROOT_PATH_LEN
            || self.root_path.chars().any(char::is_control)
        {
            return Err(DomainError::InvalidInput(
                "disk usage response root_path is invalid".to_owned(),
            ));
        }
        let mut count = 0usize;
        self.root.validate_bounded(0, &mut count)?;
        check_frame_size(self, "DiskUsageResponse")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn net_probe_and_sysctl_validation_enforces_strict_wire_bounds() {
        let valid_http = NetProbeRequest {
            probe_kind: NetProbeKind::Http,
            target: "https://example.com/healthz".to_owned(),
            port: None,
            http_method: Some(NetProbeHttpMethod::Head),
            timeout_ms: 2_500,
            allow_private_targets: false,
        };
        assert!(valid_http.validate().is_ok());

        // Reject timeout out-of-range, bad scheme, userinfo, and whitespace padding.
        assert!(
            NetProbeRequest {
                timeout_ms: MAX_NET_PROBE_TIMEOUT_MS + 1,
                ..valid_http.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            NetProbeRequest {
                target: "ftp://example.com".to_owned(),
                ..valid_http.clone()
            }
            .validate()
            .is_err()
        );
        let http_userinfo = format!("https://{}:{}@example.com/h", "probe", "synthetic_pw");
        assert!(
            NetProbeRequest {
                target: http_userinfo,
                ..valid_http.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            NetProbeRequest {
                target: " https://example.com/healthz".to_owned(),
                ..valid_http
            }
            .validate()
            .is_err()
        );

        // TCP requires explicit port; DNS/TCP/TLS reject leading '-' and '@', '?', '#'.
        assert!(
            NetProbeRequest {
                probe_kind: NetProbeKind::Tcp,
                target: "db.internal".to_owned(),
                port: None,
                http_method: None,
                timeout_ms: 1_000,
                allow_private_targets: true,
            }
            .validate()
            .is_err()
        );
        for bad_target in ["-flag.local", "user@host", "host?x=1", "host#frag"] {
            assert!(
                NetProbeRequest {
                    probe_kind: NetProbeKind::Dns,
                    target: bad_target.to_owned(),
                    port: None,
                    http_method: None,
                    timeout_ms: 1_000,
                    allow_private_targets: false,
                }
                .validate()
                .is_err(),
                "target '{bad_target}' must be rejected"
            );
        }

        // Sysctl write validation rejects whitespace padding, blank values, duplicates, and shell metachars.
        let apply_ok = ApplySysctlDropInRequest {
            entries: vec![SysctlKeyValue {
                key: "net.core.somaxconn".to_owned(),
                value: "4096".to_owned(),
            }],
            persist: true,
        };
        assert!(apply_ok.validate().is_ok());
        assert!(validate_sysctl_key(" net.core.somaxconn").is_err());
        assert!(validate_sysctl_prefix("net.core ").is_err());
        assert!(validate_sysctl_value("   ").is_err());
        assert!(validate_sysctl_value(" 4096 ").is_err());
        assert!(validate_sysctl_value("10; rm -rf /").is_err());

        // Read-only sysctl responses permit uppercase interface names (VLAN10 / vethA1B2).
        let resp = InspectSysctlResponse {
            entries: vec![SysctlEntry {
                key: "net.ipv4.conf.VLAN10.rp_filter".to_owned(),
                value: "1".to_owned(),
                managed: false,
                writable: true,
            }],
            managed_file: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
            truncated: false,
            collected_at: Utc::now(),
        };
        assert!(resp.validate().is_ok());
    }

    #[test]
    fn disk_usage_and_journal_validation_reject_traversal_padding_and_bounds() {
        let du_ok = DiskUsageRequest {
            root_path: "/var/lib/docker".to_owned(),
            max_depth: 3,
            top_n: 25,
            one_file_system: true,
        };
        assert!(du_ok.validate().is_ok());

        for bad_path in ["/var/../etc", " /var/lib", "/var/lib ", "/var/lib\n"] {
            assert!(
                DiskUsageRequest {
                    root_path: bad_path.to_owned(),
                    ..du_ok.clone()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            DiskUsageRequest {
                max_depth: MAX_DU_DEPTH + 1,
                ..du_ok
            }
            .validate()
            .is_err()
        );

        let j_ok = KernelPriorityJournalRequest {
            kernel_only: true,
            max_priority: Some(3),
            unit: None,
            lines: 200,
            since_secs: Some(3_600),
        };
        assert!(j_ok.validate().is_ok());
        assert!(
            KernelPriorityJournalRequest {
                max_priority: Some(8),
                ..j_ok
            }
            .validate()
            .is_err()
        );
    }
}
