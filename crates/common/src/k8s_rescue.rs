//! Stage 3 M7 Kubernetes Node Rescue shared wire contracts, validation bounds, and systemd denylist.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::redactor::InStreamRedactor;
use crate::tunnel::ValidatedUnitName;

pub const DEFAULT_K8S_RESCUE_JOURNAL_LINES: u16 = 50;
pub const MAX_K8S_RESCUE_JOURNAL_LINES: u16 = 50;
pub const MAX_K8S_RESCUE_SERVICES: usize = 32;
pub const MAX_K8S_RESCUE_PORTS: usize = 32;
pub const MAX_K8S_RESCUE_SWAP_ENTRIES: usize = 32;
pub const MAX_K8S_RESCUE_DISK_CHECKS: usize = 32;
pub const MAX_K8S_RESCUE_STATIC_PODS: usize = 128;
pub const MAX_K8S_RESCUE_PKI_CERTS: usize = 32;
pub const MAX_K8S_RESCUE_JOURNAL_TAILS: usize = 16;
pub const MAX_K8S_RESCUE_TAIL_BYTES: usize = 32 * 1024;
pub const MAX_K8S_RESCUE_TOTAL_TAIL_BYTES: usize = 256 * 1024;
pub const MAX_K8S_RESCUE_FINDINGS: usize = 32;
pub const MAX_K8S_RESCUE_OUTPUT_BYTES: usize = 64 * 1024;

const MAX_SHORT_LEN: usize = 128;
const MAX_NAME_LEN: usize = 256;
const MAX_DETAIL_LEN: usize = 1024;
const MAX_PATH_LEN: usize = 512;

const SYSTEMD_UNIT_SUFFIXES: &[&str] = &[
    ".service",
    ".socket",
    ".timer",
    ".mount",
    ".automount",
    ".path",
    ".target",
    ".slice",
    ".scope",
    ".swap",
    ".device",
];

const PERMANENT_SYSTEMD_EXACT_DENYLIST: &[&str] =
    &["ssh", "reboot", "poweroff", "shutdown", "halt"];

const PERMANENT_SYSTEMD_PREFIX_DENYLIST: &[&str] = &[
    "k8s-agent",
    "k8s-control-plane",
    "sshd",
    "openssh",
    "systemd-",
    "dbus",
    "ufw",
    "firewalld",
    "nftables",
    "fail2ban",
    "auditd",
    "apparmor",
];

const fn default_journal_lines() -> u16 {
    DEFAULT_K8S_RESCUE_JOURNAL_LINES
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

fn validate_text_block(
    field: &str,
    value: &str,
    min_len: usize,
    max_len: usize,
) -> Result<(), DomainError> {
    if value.len() < min_len
        || value.len() > max_len
        || value
            .chars()
            .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(DomainError::InvalidInput(format!(
            "{field} must be {min_len}..={max_len} valid text bytes"
        )));
    }
    Ok(())
}

fn strip_systemd_type(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains('/') || lower.contains('\\') || lower.contains("..") {
        return None;
    }
    let without_type = SYSTEMD_UNIT_SUFFIXES
        .iter()
        .find_map(|suffix| lower.strip_suffix(suffix))
        .unwrap_or(lower.as_str())
        .trim();
    (!without_type.is_empty()).then(|| without_type.to_owned())
}

fn normalize_unit_stem(raw: &str) -> Option<String> {
    let without_type = strip_systemd_type(raw)?;
    let stem = without_type
        .split('@')
        .next()
        .unwrap_or(&without_type)
        .trim();
    (!stem.is_empty()).then(|| stem.to_owned())
}

/// Enforces the permanent systemd unit denylist (`k8s-agent*`, `k8s-control-plane*`, `sshd*`,
/// `ssh`, `openssh*`, `systemd-*`, `dbus*`, `ufw*`, `firewalld*`, `nftables*`, `fail2ban*`,
/// `auditd*`, `apparmor*`, and power units) across all unit suffixes and template instances.
pub fn is_permanently_denied_systemd_unit(unit: &ValidatedUnitName) -> bool {
    let Some(stem) = normalize_unit_stem(unit.as_str()) else {
        return true;
    };
    PERMANENT_SYSTEMD_EXACT_DENYLIST.contains(&stem.as_str())
        || PERMANENT_SYSTEMD_PREFIX_DENYLIST
            .iter()
            .any(|prefix| stem.starts_with(prefix))
}

/// Strictly closed allowlist of Kubernetes node rescue remediation actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "snake_case",
    try_from = "RawK8sRemediationAction"
)]
pub enum K8sRemediationAction {
    RestartKubelet,
    RestartContainerd,
    RestartEtcd,
    DisableSwap,
    PruneDeadContainers {
        #[serde(default)]
        include_unused_images: bool,
    },
    RenewKubeadmCerts {
        #[serde(default)]
        dry_run: bool,
    },
    RepairEtcdDataDir {
        #[serde(default)]
        allow_clean_rebootstrap_on_unrecoverable: bool,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawK8sRemediationAction {
    kind: String,
    #[serde(default)]
    include_unused_images: Option<bool>,
    #[serde(default)]
    dry_run: Option<bool>,
    #[serde(default)]
    allow_clean_rebootstrap_on_unrecoverable: Option<bool>,
}

impl TryFrom<RawK8sRemediationAction> for K8sRemediationAction {
    type Error = &'static str;

    fn try_from(raw: RawK8sRemediationAction) -> Result<Self, Self::Error> {
        match raw.kind.as_str() {
            "restart_kubelet" | "restart_containerd" | "restart_etcd" | "disable_swap" => {
                if raw.include_unused_images.is_some()
                    || raw.dry_run.is_some()
                    || raw.allow_clean_rebootstrap_on_unrecoverable.is_some()
                {
                    return Err("unexpected parameter for unit remediation action");
                }
                match raw.kind.as_str() {
                    "restart_kubelet" => Ok(Self::RestartKubelet),
                    "restart_containerd" => Ok(Self::RestartContainerd),
                    "restart_etcd" => Ok(Self::RestartEtcd),
                    "disable_swap" => Ok(Self::DisableSwap),
                    _ => Err("unknown remediation action kind"),
                }
            }
            "prune_dead_containers" => {
                if raw.dry_run.is_some() || raw.allow_clean_rebootstrap_on_unrecoverable.is_some() {
                    return Err("unexpected parameter for prune_dead_containers");
                }
                Ok(Self::PruneDeadContainers {
                    include_unused_images: raw.include_unused_images.unwrap_or(false),
                })
            }
            "renew_kubeadm_certs" => {
                if raw.include_unused_images.is_some()
                    || raw.allow_clean_rebootstrap_on_unrecoverable.is_some()
                {
                    return Err("unexpected parameter for renew_kubeadm_certs");
                }
                Ok(Self::RenewKubeadmCerts {
                    dry_run: raw.dry_run.unwrap_or(false),
                })
            }
            "repair_etcd_data_dir" => {
                if raw.include_unused_images.is_some() || raw.dry_run.is_some() {
                    return Err("unexpected parameter for repair_etcd_data_dir");
                }
                Ok(Self::RepairEtcdDataDir {
                    allow_clean_rebootstrap_on_unrecoverable: raw
                        .allow_clean_rebootstrap_on_unrecoverable
                        .unwrap_or(false),
                })
            }
            _ => Err("unknown remediation action kind"),
        }
    }
}

impl K8sRemediationAction {
    /// Canonical snake_case identifier matched against `AGENT_ALLOWED_K8S_REMEDIATIONS`.
    pub const fn as_allowlist_name(&self) -> &'static str {
        match self {
            Self::RestartKubelet => "restart_kubelet",
            Self::RestartContainerd => "restart_containerd",
            Self::RestartEtcd => "restart_etcd",
            Self::DisableSwap => "disable_swap",
            Self::PruneDeadContainers { .. } => "prune_dead_containers",
            Self::RenewKubeadmCerts { .. } => "renew_kubeadm_certs",
            Self::RepairEtcdDataDir { .. } => "repair_etcd_data_dir",
        }
    }

    /// Canonical snake_case action identifier alias for [`Self::as_allowlist_name`].
    pub const fn as_str(&self) -> &'static str {
        self.as_allowlist_name()
    }

    /// Returns `true` for high-impact node mutations requiring mandatory 4-Eyes peer approval.
    pub const fn requires_four_eyes(&self) -> bool {
        match self {
            Self::RestartEtcd
            | Self::PruneDeadContainers { .. }
            | Self::RepairEtcdDataDir { .. } => true,
            Self::RenewKubeadmCerts { dry_run } => !*dry_run,
            Self::RestartKubelet | Self::RestartContainerd | Self::DisableSwap => false,
        }
    }
}

/// Request dispatched over the encrypted tunnel to inspect Kubernetes node rescue health.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectK8sNodeHealthRequest {
    #[serde(default = "default_journal_lines")]
    pub journal_lines: u16,
}

impl Default for InspectK8sNodeHealthRequest {
    fn default() -> Self {
        Self {
            journal_lines: DEFAULT_K8S_RESCUE_JOURNAL_LINES,
        }
    }
}

impl InspectK8sNodeHealthRequest {
    /// Clamps requested tail lines into `1..=50`.
    pub fn clamped_journal_lines(lines: u16) -> u16 {
        lines.clamp(1, MAX_K8S_RESCUE_JOURNAL_LINES)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if !(1..=MAX_K8S_RESCUE_JOURNAL_LINES).contains(&self.journal_lines) {
            return Err(DomainError::InvalidInput(format!(
                "journal_lines must be between 1 and {MAX_K8S_RESCUE_JOURNAL_LINES}"
            )));
        }
        Ok(())
    }
}

/// Systemd unit state observed on a Kubernetes node (`kubelet`, `containerd`, `etcd`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sServiceStatus {
    pub unit: String,
    pub active_state: String,
    pub sub_state: String,
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl K8sServiceStatus {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("service.unit", &self.unit, 1, MAX_SHORT_LEN)?;
        validate_single_line("service.active_state", &self.active_state, 1, 64)?;
        validate_single_line("service.sub_state", &self.sub_state, 1, 64)?;
        if let Some(ref detail) = self.detail {
            validate_text_block("service.detail", detail, 0, MAX_DETAIL_LEN)?;
        }
        Ok(())
    }
}

/// Loopback TCP socket readiness probe for Kubernetes node ports (`10250`, `6443`, `2379`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sPortProbe {
    pub port: u16,
    pub label: String,
    pub listening: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl K8sPortProbe {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.port == 0 {
            return Err(DomainError::InvalidInput(
                "port probe port must be >= 1".to_owned(),
            ));
        }
        validate_single_line("port.label", &self.label, 1, MAX_SHORT_LEN)?;
        if let Some(ref err) = self.error {
            validate_text_block("port.error", err, 0, MAX_DETAIL_LEN)?;
        }
        Ok(())
    }
}

/// Active Linux `/proc/swaps` entry violating Kubernetes kubelet swap invariants.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sSwapEntry {
    pub filename: String,
    pub swap_type: String,
    pub size_bytes: u64,
    pub used_bytes: u64,
    pub priority: i32,
}

impl K8sSwapEntry {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("swap.filename", &self.filename, 1, MAX_PATH_LEN)?;
        validate_single_line("swap.swap_type", &self.swap_type, 1, 64)?;
        Ok(())
    }
}

/// Filesystem capacity and disk-pressure indicator for Kubernetes node paths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sDiskCheck {
    pub path: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_pct: f32,
    pub pressure: bool,
}

impl K8sDiskCheck {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("disk.path", &self.path, 1, MAX_PATH_LEN)?;
        if !self.used_pct.is_finite() || !(0.0..=100.0).contains(&self.used_pct) {
            return Err(DomainError::InvalidInput(
                "disk.used_pct must be finite between 0.0 and 100.0".to_owned(),
            ));
        }
        Ok(())
    }
}

/// CRI container summary returned from `crictl` inspection on a Kubernetes node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sCriContainerSummary {
    pub id: String,
    pub name: String,
    pub namespace: String,
    pub state: String,
    pub is_control_plane: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
}

impl K8sCriContainerSummary {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("container.id", &self.id, 1, MAX_SHORT_LEN)?;
        validate_single_line("container.name", &self.name, 1, MAX_NAME_LEN)?;
        validate_single_line("container.namespace", &self.namespace, 0, MAX_NAME_LEN)?;
        validate_single_line("container.state", &self.state, 1, 64)?;
        if let Some(ref ts) = self.created_at {
            validate_single_line("container.created_at", ts, 1, MAX_SHORT_LEN)?;
        }
        Ok(())
    }
}

/// Health classification of a Kubernetes node PKI X.509 certificate under `AGENT_K8S_PKI_DIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sCertHealthStatus {
    Ok,
    ExpiringSoon,
    Critical,
    Expired,
    Invalid,
}

/// Parsed metadata and expiry status of a single Kubernetes PKI certificate file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sPkiCertStatus {
    pub file_name: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_remaining: Option<i64>,
    pub status: K8sCertHealthStatus,
}

impl K8sPkiCertStatus {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("pki.file_name", &self.file_name, 1, MAX_NAME_LEN)?;
        validate_single_line("pki.subject", &self.subject, 0, MAX_PATH_LEN)?;
        Ok(())
    }
}

/// Bounded redacted journal tail for a single Kubernetes node systemd unit (`<= 50` lines, `<= 32 KiB`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sJournalTail {
    pub unit: String,
    #[serde(default)]
    pub lines: Vec<String>,
}

impl K8sJournalTail {
    pub fn validate(&self) -> Result<usize, DomainError> {
        validate_single_line("journal_tail.unit", &self.unit, 1, MAX_SHORT_LEN)?;
        if self.lines.len() > MAX_K8S_RESCUE_JOURNAL_LINES as usize {
            return Err(DomainError::InvalidInput(format!(
                "journal_tail lines {} exceeds maximum {MAX_K8S_RESCUE_JOURNAL_LINES}",
                self.lines.len()
            )));
        }
        let mut bytes = 0_usize;
        for line in &self.lines {
            validate_text_block("journal_tail.line", line, 0, MAX_K8S_RESCUE_TAIL_BYTES)?;
            bytes = bytes.saturating_add(line.len());
            if bytes > MAX_K8S_RESCUE_TAIL_BYTES {
                return Err(DomainError::InvalidInput(format!(
                    "journal_tail total bytes exceed maximum {MAX_K8S_RESCUE_TAIL_BYTES}"
                )));
            }
        }
        Ok(bytes)
    }
}

/// Typed diagnostic rule identifiers emitted by Kubernetes node rescue inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sFindingCode {
    KubeletInactive,
    ContainerdInactive,
    EtcdInactive,
    ServiceMissing,
    PortNotListening,
    SwapActive,
    DiskPressure,
    CrictlUnavailable,
    ControlPlanePodUnhealthy,
    EtcdBboltCorruption,
    PkiDirMissing,
    PkiCertExpiringSoon,
    PkiCertCritical,
    PkiCertExpired,
    PkiCertInvalid,
    JournalReadFailed,
    NodeHealthy,
}

/// Severity of a Kubernetes node diagnostic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum K8sFindingSeverity {
    Info,
    Warning,
    Critical,
}

/// Actionable diagnostic finding derived from [`K8sNodeHealthSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sDiagnosticFinding {
    pub code: K8sFindingCode,
    pub severity: K8sFindingSeverity,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_action: Option<K8sRemediationAction>,
}

impl K8sDiagnosticFinding {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("finding.summary", &self.summary, 1, MAX_PATH_LEN)?;
        if let Some(ref detail) = self.detail {
            validate_text_block("finding.detail", detail, 0, MAX_DETAIL_LEN)?;
        }
        Ok(())
    }
}

/// Control-plane static pod manifest and runtime health diagnostic entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticPodDiagnostic {
    pub name: String,
    pub manifest_present: bool,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

impl StaticPodDiagnostic {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("static_pod_diag.name", &self.name, 1, MAX_NAME_LEN)?;
        validate_single_line("static_pod_diag.status", &self.status, 1, 64)?;
        if let Some(ref err) = self.last_error {
            validate_text_block("static_pod_diag.last_error", err, 0, MAX_DETAIL_LEN)?;
        }
        Ok(())
    }

    pub fn redact_in_place(&mut self) {
        if let Some(ref mut err) = self.last_error {
            *err = InStreamRedactor::redact_str(err);
        }
    }
}

/// Complete bounded snapshot returned by `AgentCommand::InspectK8sNodeHealth`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sNodeHealthSnapshot {
    pub checked_at: DateTime<Utc>,
    #[serde(default)]
    pub services: Vec<K8sServiceStatus>,
    #[serde(default)]
    pub ports: Vec<K8sPortProbe>,
    pub swap_active: bool,
    #[serde(default)]
    pub swap_entries: Vec<K8sSwapEntry>,
    #[serde(default)]
    pub disk_checks: Vec<K8sDiskCheck>,
    #[serde(default)]
    pub static_pods: Vec<K8sCriContainerSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_pod_diagnostics: Vec<StaticPodDiagnostic>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etcd_corruption_detail: Option<String>,
    pub crictl_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crictl_error: Option<String>,
    #[serde(default)]
    pub pki_certs: Vec<K8sPkiCertStatus>,
    pub pki_dir_present: bool,
    #[serde(default)]
    pub journal_tails: Vec<K8sJournalTail>,
    #[serde(default)]
    pub findings: Vec<K8sDiagnosticFinding>,
}

impl K8sNodeHealthSnapshot {
    /// Validates all collection caps, string safety, and total wire payload bounds (`<< 1 MiB`).
    pub fn validate(&self) -> Result<(), DomainError> {
        check_len("services", self.services.len(), MAX_K8S_RESCUE_SERVICES)?;
        for s in &self.services {
            s.validate()?;
        }
        check_len("ports", self.ports.len(), MAX_K8S_RESCUE_PORTS)?;
        for p in &self.ports {
            p.validate()?;
        }
        check_len(
            "swap_entries",
            self.swap_entries.len(),
            MAX_K8S_RESCUE_SWAP_ENTRIES,
        )?;
        for e in &self.swap_entries {
            e.validate()?;
        }
        check_len(
            "disk_checks",
            self.disk_checks.len(),
            MAX_K8S_RESCUE_DISK_CHECKS,
        )?;
        for d in &self.disk_checks {
            d.validate()?;
        }
        check_len(
            "static_pods",
            self.static_pods.len(),
            MAX_K8S_RESCUE_STATIC_PODS,
        )?;
        for c in &self.static_pods {
            c.validate()?;
        }
        check_len(
            "static_pod_diagnostics",
            self.static_pod_diagnostics.len(),
            MAX_K8S_RESCUE_STATIC_PODS,
        )?;
        for diag in &self.static_pod_diagnostics {
            diag.validate()?;
        }
        if let Some(ref detail) = self.etcd_corruption_detail {
            validate_text_block("etcd_corruption_detail", detail, 0, MAX_DETAIL_LEN)?;
        }
        if let Some(ref err) = self.crictl_error {
            validate_text_block("crictl_error", err, 0, MAX_DETAIL_LEN)?;
        }
        check_len("pki_certs", self.pki_certs.len(), MAX_K8S_RESCUE_PKI_CERTS)?;
        for cert in &self.pki_certs {
            cert.validate()?;
        }
        check_len(
            "journal_tails",
            self.journal_tails.len(),
            MAX_K8S_RESCUE_JOURNAL_TAILS,
        )?;
        let mut total_tail_bytes = 0_usize;
        for tail in &self.journal_tails {
            total_tail_bytes = total_tail_bytes.saturating_add(tail.validate()?);
            if total_tail_bytes > MAX_K8S_RESCUE_TOTAL_TAIL_BYTES {
                return Err(DomainError::InvalidInput(format!(
                    "total journal_tails bytes exceed maximum {MAX_K8S_RESCUE_TOTAL_TAIL_BYTES}"
                )));
            }
        }
        check_len("findings", self.findings.len(), MAX_K8S_RESCUE_FINDINGS)?;
        for f in &self.findings {
            f.validate()?;
        }
        Ok(())
    }

    /// Scrubs all free-form text and journal fields idempotently via [`InStreamRedactor`].
    pub fn redact_in_place(&mut self) {
        for svc in &mut self.services {
            if let Some(ref mut d) = svc.detail {
                *d = InStreamRedactor::redact_str(d);
            }
        }
        for port in &mut self.ports {
            if let Some(ref mut e) = port.error {
                *e = InStreamRedactor::redact_str(e);
            }
        }
        for diag in &mut self.static_pod_diagnostics {
            diag.redact_in_place();
        }
        if let Some(ref mut detail) = self.etcd_corruption_detail {
            *detail = InStreamRedactor::redact_str(detail);
        }
        if let Some(ref mut err) = self.crictl_error {
            *err = InStreamRedactor::redact_str(err);
        }
        for tail in &mut self.journal_tails {
            for line in &mut tail.lines {
                *line = InStreamRedactor::redact_str(line);
            }
        }
        for finding in &mut self.findings {
            finding.summary = InStreamRedactor::redact_str(&finding.summary);
            if let Some(ref mut detail) = finding.detail {
                *detail = InStreamRedactor::redact_str(detail);
            }
        }
    }
}

/// Request dispatched to execute an allowlisted Kubernetes node rescue remediation action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemediateK8sNodeRequest {
    pub action: K8sRemediationAction,
}

impl RemediateK8sNodeRequest {
    pub const fn validate(&self) -> Result<(), DomainError> {
        Ok(())
    }
}

/// Result returned by `AgentCommand::RemediateK8sNode`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sNodeRemediationResult {
    pub action: K8sRemediationAction,
    pub succeeded: bool,
    pub dry_run: bool,
    pub summary: String,
    pub output: String,
    pub duration_ms: u64,
    pub executed_at: DateTime<Utc>,
}

impl K8sNodeRemediationResult {
    pub fn validate(&self) -> Result<(), DomainError> {
        validate_single_line("remediation.summary", &self.summary, 1, MAX_PATH_LEN)?;
        validate_text_block(
            "remediation.output",
            &self.output,
            0,
            MAX_K8S_RESCUE_OUTPUT_BYTES,
        )
    }

    /// Scrubs summary and command output idempotently via [`InStreamRedactor`].
    pub fn redact_in_place(&mut self) {
        self.summary = InStreamRedactor::redact_str(&self.summary);
        self.output = InStreamRedactor::redact_str(&self.output);
    }
}

fn check_len(field: &str, len: usize, max: usize) -> Result<(), DomainError> {
    if len > max {
        return Err(DomainError::InvalidInput(format!(
            "{field} count {len} exceeds maximum {max}"
        )));
    }
    Ok(())
}
