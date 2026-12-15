//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 3 M7 Kubernetes node rescue.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, ensure};

/// Default total deadline for `InspectK8sNodeHealth`.
pub const DEFAULT_K8S_RESCUE_INSPECT_TIMEOUT: Duration = Duration::from_secs(25);
/// Default deadline for standard `RemediateK8sNode` actions (`systemctl restart`, `swapoff`, `crictl`).
pub const DEFAULT_K8S_RESCUE_REMEDIATE_STD_TIMEOUT: Duration = Duration::from_secs(30);
/// Default deadline for `kubeadm certs check-expiration` and `kubeadm certs renew all`.
pub const DEFAULT_K8S_RESCUE_KUBEADM_TIMEOUT: Duration = Duration::from_secs(120);
/// Default per-port loopback TCP connect timeout during node diagnostics.
pub const DEFAULT_K8S_RESCUE_PROBE_TCP_TIMEOUT: Duration = Duration::from_millis(800);
/// Maximum stdout/stderr pipe bytes captured from any single K8s rescue subprocess.
pub const DEFAULT_K8S_RESCUE_CMD_MAX_BYTES: usize = 512 * 1024;

/// Default Kubernetes control-plane/node PKI directory scanned for `*.crt` files.
pub const DEFAULT_K8S_PKI_DIR: &str = "/etc/kubernetes/pki";
/// Default Kubernetes kubelet state directory checked for disk utilization.
pub const DEFAULT_K8S_VAR_LIB_DIR: &str = "/var/lib/kubelet";

/// Loopback IPv4 target used for local Kubernetes port readiness probes.
pub const K8S_RESCUE_PROBE_HOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
/// Canonical local Kubernetes node ports probed during `InspectK8sNodeHealth`.
pub const K8S_RESCUE_PORTS: &[(u16, &str)] =
    &[(6443, "kube-apiserver"), (2379, "etcd"), (10250, "kubelet")];
/// Core systemd units inspected on Kubernetes nodes.
pub const K8S_RESCUE_SYSTEMD_UNITS: &[&str] = &[
    "kubelet.service",
    "containerd.service",
    "etcd.service",
    "docker.service",
];
/// Core systemd units whose bounded journal tails are captured during node rescue inspection.
pub const K8S_RESCUE_JOURNAL_UNITS: &[&str] = &["kubelet.service", "containerd.service"];

/// Maximum `*.crt` files scanned inside `AGENT_K8S_PKI_DIR`.
pub const PKI_SCAN_MAX_FILES: usize = common::MAX_K8S_RESCUE_PKI_CERTS;
/// Maximum file size in bytes read from a single `*.crt` file.
pub const PKI_SCAN_MAX_BYTES: u64 = 64 * 1024;
/// Warning threshold in remaining days for Kubernetes PKI certificates.
pub const PKI_CERT_WARN_DAYS: i64 = 30;
/// Critical threshold in remaining days for Kubernetes PKI certificates.
pub const PKI_CERT_CRITICAL_DAYS: i64 = 7;

/// Maximum CRI containers inspected from `crictl ps -a -o json`.
pub const CRICTL_MAX_CONTAINERS: usize = common::MAX_K8S_RESCUE_STATIC_PODS;
/// Maximum exited CRI containers removed in a single `PruneDeadContainers` remediation call.
pub const PRUNE_MAX_CONTAINERS: usize = 64;

/// Disk utilization percentage (`>= 85.0%`) flagging Kubernetes `DiskPressure` warning.
pub const DISK_PRESSURE_THRESHOLD_PCT: f32 = 85.0;
/// Disk utilization percentage (`>= 92.0%`) escalating `DiskPressure` severity to `Critical`.
pub const DISK_PRESSURE_CRITICAL_PCT: f32 = 92.0;

/// Maximum characters included in sanitized subprocess error details.
pub const MAX_CMD_ERROR_DETAIL_CHARS: usize = 1024;

/// Strictly closed allowlist of Kubernetes node rescue remediation action names.
pub const ALLOWED_K8S_REMEDIATION_NAMES: [&str; 7] = [
    "restart_kubelet",
    "restart_containerd",
    "restart_etcd",
    "disable_swap",
    "prune_dead_containers",
    "renew_kubeadm_certs",
    "repair_etcd_data_dir",
];

/// Validated agent-local Kubernetes node rescue configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sRescueAgentConfig {
    pub allowed_remediations: BTreeSet<String>,
    pub pki_dir: PathBuf,
    pub var_lib_dir: PathBuf,
    pub crictl_endpoint: Option<String>,
}

/// Parses Stage 3 M7 Kubernetes node rescue environment variables from `map`.
pub(crate) fn parse_k8s_rescue_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<K8sRescueAgentConfig> {
    let allowed_remediations =
        parse_allowed_k8s_remediations(map.remove("AGENT_ALLOWED_K8S_REMEDIATIONS"))?;
    let pki_dir = parse_k8s_rescue_abs_dir(
        map.remove("AGENT_K8S_PKI_DIR"),
        DEFAULT_K8S_PKI_DIR,
        "AGENT_K8S_PKI_DIR",
    )?;
    let var_lib_dir = parse_k8s_rescue_abs_dir(
        map.remove("AGENT_K8S_VAR_LIB_DIR"),
        DEFAULT_K8S_VAR_LIB_DIR,
        "AGENT_K8S_VAR_LIB_DIR",
    )?;
    let crictl_endpoint = parse_crictl_endpoint(map.remove("AGENT_CRICTL_ENDPOINT"))?;
    Ok(K8sRescueAgentConfig {
        allowed_remediations,
        pki_dir,
        var_lib_dir,
        crictl_endpoint,
    })
}

/// Parses `AGENT_ALLOWED_K8S_REMEDIATIONS` (empty default = fail-closed; rejects unknown actions).
pub fn parse_allowed_k8s_remediations(raw: Option<String>) -> anyhow::Result<BTreeSet<String>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(BTreeSet::new());
    };
    let mut allowed = BTreeSet::new();
    for entry in val.split(',') {
        let trimmed = entry.trim();
        ensure!(
            !trimmed.is_empty(),
            "AGENT_ALLOWED_K8S_REMEDIATIONS contains empty list entry"
        );
        ensure!(
            ALLOWED_K8S_REMEDIATION_NAMES.contains(&trimmed),
            "unknown remediation action `{trimmed}` in AGENT_ALLOWED_K8S_REMEDIATIONS"
        );
        allowed.insert(trimmed.to_owned());
    }
    Ok(allowed)
}

/// Parses and validates an absolute directory path (`AGENT_K8S_PKI_DIR` or `AGENT_K8S_VAR_LIB_DIR`).
pub fn parse_k8s_rescue_abs_dir(
    raw: Option<String>,
    default_path: &str,
    var_name: &str,
) -> anyhow::Result<PathBuf> {
    let Some(val) = raw else {
        return Ok(PathBuf::from(default_path));
    };
    let trimmed = val.trim();
    ensure!(
        !trimmed.is_empty(),
        "{var_name} must be a non-empty absolute path when set"
    );
    ensure!(
        !trimmed.contains('\0') && !trimmed.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    let path = Path::new(trimmed);
    ensure!(
        !trimmed.split(['/', '\\']).any(|seg| seg == "..")
            && !path.components().any(|c| matches!(c, Component::ParentDir)),
        "{var_name} must not contain '..' path traversal"
    );
    #[cfg(unix)]
    ensure!(path.is_absolute(), "{var_name} must be an absolute path");
    #[cfg(not(unix))]
    ensure!(
        trimmed.starts_with('/') || path.is_absolute(),
        "{var_name} must be an absolute path"
    );
    Ok(PathBuf::from(trimmed))
}

/// Parses optional `AGENT_CRICTL_ENDPOINT` requiring `unix:///...` without `..`, whitespace, or control chars.
pub fn parse_crictl_endpoint(raw: Option<String>) -> anyhow::Result<Option<String>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    ensure!(
        !trimmed.chars().any(char::is_whitespace),
        "AGENT_CRICTL_ENDPOINT must not contain whitespace"
    );
    ensure!(
        !trimmed.chars().any(char::is_control),
        "AGENT_CRICTL_ENDPOINT must not contain control characters"
    );
    ensure!(
        !trimmed.contains('\\'),
        "AGENT_CRICTL_ENDPOINT must use POSIX forward slashes"
    );
    let socket_path = trimmed
        .strip_prefix("unix://")
        .context("AGENT_CRICTL_ENDPOINT must start with unix:///")?;
    ensure!(
        socket_path.starts_with('/') && socket_path.len() > 1,
        "AGENT_CRICTL_ENDPOINT must specify a non-empty unix:/// absolute socket path"
    );
    ensure!(
        !socket_path.split('/').any(|seg| seg == ".."),
        "AGENT_CRICTL_ENDPOINT must not contain '..' path traversal"
    );
    Ok(Some(trimmed.to_owned()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_rescue_defaults_and_strict_validation() {
        let mut empty = HashMap::new();
        let def = parse_k8s_rescue_config(&mut empty).unwrap();
        assert!(def.allowed_remediations.is_empty());
        assert_eq!(def.pki_dir, PathBuf::from("/etc/kubernetes/pki"));
        assert_eq!(def.var_lib_dir, PathBuf::from("/var/lib/kubelet"));
        assert_eq!(def.crictl_endpoint, None);

        let mut valid = HashMap::from([
            (
                "AGENT_ALLOWED_K8S_REMEDIATIONS".to_owned(),
                "restart_kubelet, disable_swap, renew_kubeadm_certs".to_owned(),
            ),
            ("AGENT_K8S_PKI_DIR".to_owned(), "/custom/pki".to_owned()),
            (
                "AGENT_K8S_VAR_LIB_DIR".to_owned(),
                "/custom/kubelet".to_owned(),
            ),
            (
                "AGENT_CRICTL_ENDPOINT".to_owned(),
                "unix:///run/containerd/containerd.sock".to_owned(),
            ),
        ]);
        let cfg = parse_k8s_rescue_config(&mut valid).unwrap();
        assert_eq!(cfg.allowed_remediations.len(), 3);
        assert!(cfg.allowed_remediations.contains("restart_kubelet"));
        assert!(cfg.allowed_remediations.contains("disable_swap"));
        assert!(cfg.allowed_remediations.contains("renew_kubeadm_certs"));
        assert_eq!(cfg.pki_dir, PathBuf::from("/custom/pki"));
        assert_eq!(cfg.var_lib_dir, PathBuf::from("/custom/kubelet"));
        assert_eq!(
            cfg.crictl_endpoint.as_deref(),
            Some("unix:///run/containerd/containerd.sock")
        );

        assert!(
            parse_allowed_k8s_remediations(Some("restart_kubelet, unknown_op".to_owned())).is_err()
        );
        assert!(parse_allowed_k8s_remediations(Some("restart_kubelet, ".to_owned())).is_err());

        for bad_dir in [
            "",
            "   ",
            "relative/pki",
            "/etc/../pki",
            "/etc/pki\0evil",
            "/etc/pki\nevil",
        ] {
            assert!(
                parse_k8s_rescue_abs_dir(
                    Some(bad_dir.to_owned()),
                    DEFAULT_K8S_PKI_DIR,
                    "AGENT_K8S_PKI_DIR",
                )
                .is_err(),
                "expected error for `{bad_dir}`"
            );
        }

        assert_eq!(parse_crictl_endpoint(Some("  ".to_owned())).unwrap(), None);
        for bad_ep in [
            "unix://",
            "unix:///",
            "unix://relative.sock",
            "unix:///run/../containerd.sock",
            "unix:///run/cont ainerd.sock",
            "unix:///run/containerd\n.sock",
            "tcp://127.0.0.1:2375",
        ] {
            assert!(
                parse_crictl_endpoint(Some(bad_ep.to_owned())).is_err(),
                "expected error for `{bad_ep}`"
            );
        }
    }
}
