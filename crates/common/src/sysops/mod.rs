//! Stage 5 M2 Linux System Ops shared wire contracts, bounded limits, and strict validators.

#![forbid(unsafe_code)]

pub mod firewall;
pub mod nginx;
pub mod nginx_traffic;
pub mod nginx_validate;
pub mod nginx_wizard;
pub mod packages;
pub mod process;
pub mod schedules;

use serde::Serialize;

use crate::error::DomainError;
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

/// Maximum captured stdout/stderr bytes per SysOps command (`256 KiB`).
pub const MAX_SYSOPS_OUTPUT_BYTES: usize = 256 * 1024;
/// Maximum Nginx vhost config payload bytes (`256 KiB`).
pub const MAX_NGINX_VHOST_BYTES: usize = 256 * 1024;
/// Maximum APT packages allowed in a single upgrade request.
pub const MAX_APT_UPGRADE_PACKAGES: usize = 50;
/// Maximum upgradable APT packages returned in one snapshot.
pub const MAX_APT_LIST_PACKAGES: usize = 500;
/// Maximum firewall rules returned in one snapshot.
pub const MAX_FIREWALL_RULES: usize = 256;
/// Maximum systemd timers returned in one snapshot.
pub const MAX_SYSTEMD_TIMERS: usize = 256;
/// Maximum cron jobs returned in one snapshot.
pub const MAX_CRON_JOBS: usize = 128;
/// Maximum Nginx vhosts returned in one snapshot.
pub const MAX_NGINX_VHOSTS: usize = 128;
/// Baseline TCP ports protected unconditionally against firewall lockout.
pub const PROTECTED_FIREWALL_TCP_PORTS: &[u16] = &[22, 443, 8080, 8443];
/// Linux `/proc/<pid>/stat` field-9 flag identifying kernel threads (`PF_KTHREAD`).
pub const LINUX_PF_KTHREAD: u64 = 0x0020_0000;
/// Maximum serialized JSON byte budget for any SysOps RPC response (`MAX_TUNNEL_FRAME_BYTES - 2048`).
pub const MAX_SYSOPS_RESPONSE_FRAME_BYTES: usize = MAX_TUNNEL_FRAME_BYTES - 2048;

pub use firewall::{
    AddFirewallRuleRequest, DeleteFirewallRuleRequest, FirewallBackend, FirewallDirection,
    FirewallProtocol, FirewallRuleAction, FirewallRuleDto, FirewallRuleMutated,
    HostFirewallSnapshot, InspectHostFirewallRequest, port_range_overlaps_protected,
    validate_firewall_comment, validate_firewall_port_spec, validate_firewall_rule_fingerprint,
    validate_firewall_source_cidr,
};
pub use nginx::{
    ApplyHostNginxVhostRequest, DeleteHostNginxVhostRequest, HostNginxSnapshot,
    HostNginxVhostApplied, HostNginxVhostContent, HostNginxVhostDeleted, InspectHostNginxRequest,
    NginxCertHealthStatus, NginxCertStatusDto, NginxConfigTestFailed, NginxRevisionChangeKind,
    NginxVhostLayout, NginxVhostSummaryDto, ReadHostNginxVhostRequest,
    validate_nginx_vhost_for_layout, validate_nginx_vhost_name,
};
pub use nginx_traffic::{
    DEFAULT_NGINX_LOGS_LIMIT, DEFAULT_NGINX_TRAFFIC_WINDOW_SECS, HostNginxLogsResult,
    HostNginxTrafficSnapshot, HostNginxTrafficSummaryDto, InspectHostNginxTrafficRequest,
    MAX_NGINX_LATENCY_SAMPLES_PER_VHOST, MAX_NGINX_LOG_LINE_BYTES, MAX_NGINX_LOGS_LIMIT,
    MAX_NGINX_TOP_PATHS, MAX_NGINX_TRAFFIC_LOG_FILES, MAX_NGINX_TRAFFIC_SCAN_BYTES,
    MAX_NGINX_TRAFFIC_SCAN_LINES, MAX_NGINX_TRAFFIC_SEARCH_LEN, MAX_NGINX_TRAFFIC_WINDOW_SECS,
    MAX_NGINX_UPSTREAM_PROBES, MIN_NGINX_TRAFFIC_WINDOW_SECS, NginxLogEntryDto, NginxLogKind,
    NginxStatusClass, NginxTopPathDto, NginxUpstreamProbeDto, NginxVhostTrafficDto,
    QueryHostNginxLogsRequest, recompute_nginx_traffic_summary, round_2dp,
};
pub use nginx_validate::{
    ALLOWED_NGINX_CERT_CANONICAL_ROOTS, ALLOWED_NGINX_CERT_INSPECT_ROOTS,
    ALLOWED_NGINX_KEY_CANONICAL_ROOTS, ALLOWED_NGINX_KEY_ROOTS, ALLOWED_NGINX_LOG_ROOT,
    MAX_NGINX_AST_DEPTH, MAX_NGINX_LIMIT_REQ_ZONES, is_confined_nginx_posix_path,
    validate_nginx_vhost_content, validate_proxy_host_and_port, validate_proxy_ip_and_port,
};
pub use nginx_wizard::{
    DEFAULT_NGINX_CLIENT_MAX_BODY_SIZE_MB, IssueNginxTlsCertRequest, IssueNginxTlsCertResult,
    MAX_NGINX_CLIENT_MAX_BODY_SIZE_MB, MAX_NGINX_RATE_LIMIT_RPS, MAX_NGINX_SERVER_NAMES,
    MIN_NGINX_CLIENT_MAX_BODY_SIZE_MB, MIN_NGINX_RATE_LIMIT_RPS, NginxReverseProxySpec,
    validate_certbot_email, validate_nginx_server_name, validate_rfc_fqdn,
};
pub use packages::{
    AptUpgradeMode, HostPackageUpdateDto, HostPackagesOpResult, HostPackagesSnapshot,
    ListHostPackagesRequest, RefreshAptIndexRequest, UpgradeHostPackagesRequest,
    validate_debian_package_name,
};
pub use process::{HostProcessSignal, HostProcessSignaled, SignalHostProcessRequest};
pub use schedules::{
    CronJobDto, DeleteManagedCronJobRequest, HostSchedulesSnapshot, ListHostSchedulesRequest,
    MANAGED_CRON_FILE_PREFIX, ManagedCronJobDto, SystemdTimerDto, UpsertManagedCronJobRequest,
    validate_cron_command, validate_cron_schedule, validate_cron_username,
    validate_managed_cron_slug,
};

pub(crate) fn check_sysops_json_frame_bound<T: Serialize>(value: &T) -> Result<(), DomainError> {
    let size = serde_json::to_vec(value)
        .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
        .len();
    if size > MAX_SYSOPS_RESPONSE_FRAME_BYTES {
        return Err(DomainError::FrameTooLarge {
            size,
            max: MAX_SYSOPS_RESPONSE_FRAME_BYTES,
        });
    }
    Ok(())
}

pub(crate) fn validate_single_line_field(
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

pub(crate) fn validate_output_block(field: &str, value: &str) -> Result<(), DomainError> {
    if value.len() > MAX_SYSOPS_OUTPUT_BYTES || value.contains('\0') {
        return Err(DomainError::InvalidInput(format!(
            "{field} exceeds {MAX_SYSOPS_OUTPUT_BYTES} bytes or contains NUL"
        )));
    }
    Ok(())
}
