//! Pure deterministic Kubernetes node diagnostic parsers and finding classification rules.

use std::collections::BTreeMap;

use common::{
    K8sCertHealthStatus, K8sCriContainerSummary, K8sDiagnosticFinding, K8sDiskCheck,
    K8sFindingCode, K8sFindingSeverity, K8sPkiCertStatus, K8sPortProbe, K8sRemediationAction,
    K8sServiceStatus, K8sSwapEntry, MAX_K8S_RESCUE_FINDINGS, MAX_K8S_RESCUE_SWAP_ENTRIES,
    StaticPodDiagnostic,
};
use serde::Deserialize;
use serde_json::Value;

use crate::config::k8s_rescue::{
    CRICTL_MAX_CONTAINERS, DISK_PRESSURE_CRITICAL_PCT, DISK_PRESSURE_THRESHOLD_PCT,
};

use super::{
    CriStateKind, MAX_CTR_BYTES, MAX_DETAIL_BYTES, MAX_NAME_BYTES, MAX_PATH_BYTES, MAX_STATE_BYTES,
    MAX_SUMMARY_BYTES, UnitActiveKind, non_empty_or, sanitize_single_line_bytes,
    sanitize_text_block_bytes, truncate_utf8_bytes,
};

const STATIC_CONTROL_PLANE_PODS: [&str; 4] = [
    "kube-apiserver",
    "etcd",
    "kube-controller-manager",
    "kube-scheduler",
];

/// Parses `systemctl show --property=LoadState,ActiveState,SubState --value` (or `Key=Value`) output.
pub fn parse_systemctl_show_output(
    unit: &str,
    stdout: &str,
    detail: Option<&str>,
) -> K8sServiceStatus {
    let (mut load_state, mut active_state, mut sub_state, mut plain) =
        (None, None, None, Vec::new());
    for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match line.split_once('=') {
            Some(("LoadState", v)) => load_state = Some(v.trim()),
            Some(("ActiveState", v)) => active_state = Some(v.trim()),
            Some(("SubState", v)) => sub_state = Some(v.trim()),
            Some(_) => {}
            None => plain.push(line),
        }
    }
    let load = load_state.or_else(|| plain.first().copied()).unwrap_or("");
    let active = active_state
        .or_else(|| plain.get(1).copied())
        .unwrap_or("unknown");
    let sub = sub_state
        .or_else(|| plain.get(2).copied())
        .unwrap_or("unknown");
    let installed = !load.is_empty()
        && !load.eq_ignore_ascii_case("not-found")
        && !load.eq_ignore_ascii_case("error");

    K8sServiceStatus {
        unit: sanitize_single_line_bytes(unit, MAX_NAME_BYTES),
        active_state: non_empty_or(
            sanitize_single_line_bytes(active, MAX_STATE_BYTES),
            "unknown",
        ),
        sub_state: non_empty_or(sanitize_single_line_bytes(sub, MAX_STATE_BYTES), "unknown"),
        installed,
        detail: detail
            .map(|d| sanitize_text_block_bytes(d, MAX_DETAIL_BYTES))
            .filter(|d| !d.is_empty()),
    }
}

#[derive(Deserialize)]
struct RawCrictlPs {
    #[serde(default)]
    containers: Option<Vec<RawCriContainer>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCriContainer {
    #[serde(default)]
    id: String,
    #[serde(default)]
    metadata: RawCriMetadata,
    #[serde(default)]
    state: String,
    #[serde(default)]
    created_at: Option<Value>,
    #[serde(default)]
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Default, Deserialize)]
struct RawCriMetadata {
    #[serde(default)]
    name: String,
}

/// Parses `crictl ps -a -o json` output, flagging control-plane static pods and capping at `CRICTL_MAX_CONTAINERS`.
pub fn parse_crictl_ps_output(raw: &str) -> Result<Vec<K8sCriContainerSummary>, String> {
    let parsed: RawCrictlPs =
        serde_json::from_str(raw).map_err(|e| format!("invalid crictl ps JSON: {e}"))?;
    let mut items: Vec<_> = parsed
        .containers
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| {
            let id = sanitize_single_line_bytes(&c.id, MAX_NAME_BYTES);
            if id.is_empty() {
                return None;
            }
            let labels = c.labels.unwrap_or_default();
            let pod = labels
                .get("io.kubernetes.pod.name")
                .map(String::as_str)
                .unwrap_or("");
            let ctr = labels
                .get("io.kubernetes.container.name")
                .map(String::as_str)
                .unwrap_or("");
            let namespace = labels
                .get("io.kubernetes.pod.namespace")
                .map(|s| sanitize_single_line_bytes(s, MAX_CTR_BYTES))
                .unwrap_or_default();
            let raw_name = if !pod.trim().is_empty() {
                pod
            } else if !c.metadata.name.trim().is_empty() {
                &c.metadata.name
            } else {
                &id
            };
            let is_control_plane = (namespace.is_empty() || namespace == "kube-system")
                && STATIC_CONTROL_PLANE_PODS.iter().any(|cp| {
                    [pod, &c.metadata.name, ctr]
                        .iter()
                        .any(|s| s.trim() == *cp || s.trim().starts_with(&format!("{cp}-")))
                });
            let created_at = c.created_at.and_then(|v| match v {
                Value::String(s) => {
                    Some(sanitize_single_line_bytes(&s, MAX_NAME_BYTES)).filter(|s| !s.is_empty())
                }
                Value::Number(n) => Some(truncate_utf8_bytes(&n.to_string(), MAX_NAME_BYTES)),
                _ => None,
            });
            Some(K8sCriContainerSummary {
                name: non_empty_or(sanitize_single_line_bytes(raw_name, MAX_CTR_BYTES), &id),
                id,
                namespace,
                state: non_empty_or(
                    sanitize_single_line_bytes(&c.state, MAX_STATE_BYTES),
                    "CONTAINER_UNKNOWN",
                ),
                is_control_plane,
                created_at,
            })
        })
        .collect();
    items.sort_by(|a, b| {
        b.is_control_plane
            .cmp(&a.is_control_plane)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.id.cmp(&b.id))
    });
    items.truncate(CRICTL_MAX_CONTAINERS);
    Ok(items)
}

/// Parses Linux `/proc/swaps` rows (`Size`/`Used` KiB -> bytes) capped at `MAX_K8S_RESCUE_SWAP_ENTRIES`.
pub fn parse_proc_swaps(raw: &str) -> Vec<K8sSwapEntry> {
    raw.lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 5 || cols[0] == "Filename" {
                return None;
            }
            let (sz, used, priority) = (
                cols[2].parse::<u64>().ok()?,
                cols[3].parse::<u64>().ok()?,
                cols[4].parse::<i32>().ok()?,
            );
            let filename = sanitize_single_line_bytes(cols[0], MAX_PATH_BYTES);
            let swap_type = sanitize_single_line_bytes(cols[1], MAX_STATE_BYTES);
            (!filename.is_empty() && !swap_type.is_empty()).then_some(K8sSwapEntry {
                filename,
                swap_type,
                size_bytes: sz.saturating_mul(1024),
                used_bytes: used.saturating_mul(1024),
                priority,
            })
        })
        .take(MAX_K8S_RESCUE_SWAP_ENTRIES)
        .collect()
}

/// Evaluates filesystem capacity into a bounded [`K8sDiskCheck`] flagging pressure at `>= 85.0%`.
pub fn evaluate_disk_check(path: &str, total_bytes: u64, available_bytes: u64) -> K8sDiskCheck {
    let pct = if total_bytes == 0 {
        0.0
    } else {
        let used = total_bytes.saturating_sub(available_bytes.min(total_bytes));
        (((used as f64) / (total_bytes as f64)) * 100.0) as f32
    };
    let used_pct = if pct.is_finite() {
        pct.clamp(0.0, 100.0)
    } else {
        0.0
    };
    K8sDiskCheck {
        path: sanitize_single_line_bytes(path, MAX_PATH_BYTES),
        total_bytes,
        available_bytes,
        used_pct,
        pressure: used_pct >= DISK_PRESSURE_THRESHOLD_PCT,
    }
}

/// Input components evaluated by [`build_diagnostic_findings`].
pub struct FindingsInput<'a> {
    pub services: &'a [K8sServiceStatus],
    pub ports: &'a [K8sPortProbe],
    pub swaps: &'a [K8sSwapEntry],
    pub disk_checks: &'a [K8sDiskCheck],
    pub crictl_available: bool,
    pub crictl_error: Option<&'a str>,
    pub static_pods: &'a [K8sCriContainerSummary],
    pub pki_dir_present: bool,
    pub pki_dir_err: Option<&'a str>,
    pub pki_certs: &'a [K8sPkiCertStatus],
    pub journal_errors: &'a [(String, String)],
}

fn push_finding(
    out: &mut Vec<K8sDiagnosticFinding>,
    code: K8sFindingCode,
    severity: K8sFindingSeverity,
    summary: &str,
    detail: Option<&str>,
    suggested_action: Option<K8sRemediationAction>,
) {
    let det = detail
        .map(|d| sanitize_text_block_bytes(d, MAX_DETAIL_BYTES))
        .filter(|d| !d.is_empty());
    out.push(K8sDiagnosticFinding {
        code,
        severity,
        summary: sanitize_single_line_bytes(summary, MAX_SUMMARY_BYTES),
        detail: det,
        suggested_action,
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StaticPodHealthKind {
    CrashloopCorrupt,
    Unhealthy,
    HealthyOrOther,
}

impl StaticPodHealthKind {
    fn from_raw(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("crashloop_corrupt") {
            Self::CrashloopCorrupt
        } else if raw.trim().eq_ignore_ascii_case("unhealthy") {
            Self::Unhealthy
        } else {
            Self::HealthyOrOther
        }
    }
}

/// Produces deterministic, capped (`<= 32`) [`K8sDiagnosticFinding`] records from inspection signals.
pub fn build_diagnostic_findings(input: FindingsInput<'_>) -> Vec<K8sDiagnosticFinding> {
    build_diagnostic_findings_with_static_pods(input, &[], None)
}

/// Produces deterministic, capped (`<= 32`) [`K8sDiagnosticFinding`] records including pure-Rust
/// static-pod manifest/log diagnostics and `ETCD_BBOLT_CORRUPTION` findings (zero `crictl` dependency).
pub fn build_diagnostic_findings_with_static_pods(
    input: FindingsInput<'_>,
    static_pod_diagnostics: &[StaticPodDiagnostic],
    etcd_corruption_detail: Option<&str>,
) -> Vec<K8sDiagnosticFinding> {
    use K8sFindingCode as C;
    use K8sFindingSeverity as S;
    use K8sRemediationAction as A;

    let mut out = Vec::new();
    let svc = |name: &str| input.services.iter().find(|s| s.unit == name);
    let (k_svc, c_svc, e_svc, d_svc) = (
        svc("kubelet.service"),
        svc("containerd.service"),
        svc("etcd.service"),
        svc("docker.service"),
    );

    if let Some(k) = k_svc {
        if !k.installed {
            let m = "kubelet.service is not installed";
            push_finding(
                &mut out,
                C::ServiceMissing,
                S::Critical,
                m,
                k.detail.as_deref(),
                None,
            );
        } else if UnitActiveKind::from_raw(&k.active_state) != UnitActiveKind::Active {
            let m = format!("kubelet.service is {}", k.active_state);
            push_finding(
                &mut out,
                C::KubeletInactive,
                S::Critical,
                &m,
                k.detail.as_deref(),
                Some(A::RestartKubelet),
            );
        }
    }
    for (opt, code, act) in [
        (c_svc, C::ContainerdInactive, A::RestartContainerd),
        (e_svc, C::EtcdInactive, A::RestartEtcd),
    ] {
        if let Some(s) = opt.filter(|s| {
            s.installed && UnitActiveKind::from_raw(&s.active_state) != UnitActiveKind::Active
        }) {
            let m = format!("{} is {}", s.unit, s.active_state);
            push_finding(
                &mut out,
                code,
                S::Critical,
                &m,
                s.detail.as_deref(),
                Some(act),
            );
        }
    }
    if c_svc.is_some_and(|c| !c.installed) && d_svc.is_some_and(|d| !d.installed) {
        let m = "Neither containerd.service nor docker.service is installed";
        push_finding(&mut out, C::ServiceMissing, S::Warning, m, None, None);
    }

    let has_etcd = e_svc.is_some_and(|e| e.installed)
        || input
            .static_pods
            .iter()
            .any(|p| p.is_control_plane && p.name.contains("etcd"))
        || static_pod_diagnostics
            .iter()
            .any(|d| d.manifest_present && d.name == "etcd");
    let has_api = has_etcd
        || input
            .static_pods
            .iter()
            .any(|p| p.is_control_plane && p.name.contains("kube-apiserver"))
        || static_pod_diagnostics
            .iter()
            .any(|d| d.manifest_present && d.name == "kube-apiserver")
        || input
            .pki_certs
            .iter()
            .any(|c| c.file_name.ends_with("apiserver.crt"));

    if let Some(detail) = etcd_corruption_detail.filter(|d| !d.trim().is_empty()) {
        push_finding(
            &mut out,
            C::EtcdBboltCorruption,
            S::Critical,
            "ETCD_BBOLT_CORRUPTION: etcd bbolt freepages/database corruption detected in pod crash logs",
            Some(detail),
            Some(A::RepairEtcdDataDir {
                allow_clean_rebootstrap_on_unrecoverable: false,
            }),
        );
    }

    for p in input.ports.iter().filter(|p| !p.listening) {
        let (expected, action) = match p.port {
            10250 => (true, Some(A::RestartKubelet)),
            6443 => (has_api, None),
            2379 => (has_etcd, Some(A::RestartEtcd)),
            _ => (true, None),
        };
        if expected {
            let m = format!("Loopback port {} ({}) is not listening", p.port, p.label);
            push_finding(
                &mut out,
                C::PortNotListening,
                S::Critical,
                &m,
                p.error.as_deref(),
                action,
            );
        }
    }
    if !input.swaps.is_empty() {
        let det = format!(
            "{} active swap target(s) detected in /proc/swaps",
            input.swaps.len()
        );
        let m = "Linux swap is active (kubelet requires swap disabled)";
        push_finding(
            &mut out,
            C::SwapActive,
            S::Warning,
            m,
            Some(&det),
            Some(A::DisableSwap),
        );
    }
    for d in input.disk_checks.iter().filter(|d| d.pressure) {
        let sev = if d.used_pct >= DISK_PRESSURE_CRITICAL_PCT {
            S::Critical
        } else {
            S::Warning
        };
        let m = format!("Disk pressure detected on {}", d.path);
        let det = format!(
            "{:.1}% used ({} B available)",
            d.used_pct, d.available_bytes
        );
        let act = Some(A::PruneDeadContainers {
            include_unused_images: true,
        });
        push_finding(&mut out, C::DiskPressure, sev, &m, Some(&det), act);
    }
    if !input.crictl_available {
        push_finding(
            &mut out,
            C::CrictlUnavailable,
            S::Warning,
            "crictl CRI inspection unavailable",
            input.crictl_error,
            None,
        );
        for diag in static_pod_diagnostics {
            if !diag.manifest_present {
                continue;
            }
            match StaticPodHealthKind::from_raw(&diag.status) {
                StaticPodHealthKind::CrashloopCorrupt => {
                    if etcd_corruption_detail.is_none() {
                        let m = format!("Static pod {} is crashlooping with corruption", diag.name);
                        push_finding(
                            &mut out,
                            C::ControlPlanePodUnhealthy,
                            S::Critical,
                            &m,
                            diag.last_error.as_deref(),
                            Some(A::RepairEtcdDataDir {
                                allow_clean_rebootstrap_on_unrecoverable: false,
                            }),
                        );
                    }
                }
                StaticPodHealthKind::Unhealthy => {
                    let m = format!(
                        "Static pod {} reported errors in /var/log/pods (pure-Rust probe)",
                        diag.name
                    );
                    push_finding(
                        &mut out,
                        C::ControlPlanePodUnhealthy,
                        S::Warning,
                        &m,
                        diag.last_error.as_deref(),
                        Some(A::RestartKubelet),
                    );
                }
                StaticPodHealthKind::HealthyOrOther => {}
            }
        }
    } else {
        for p in input.static_pods.iter().filter(|p| {
            p.is_control_plane && CriStateKind::from_raw(&p.state) != CriStateKind::Running
        }) {
            let act = if CriStateKind::from_raw(&p.state) == CriStateKind::Exited {
                A::PruneDeadContainers {
                    include_unused_images: false,
                }
            } else {
                A::RestartKubelet
            };
            let m = format!("Control-plane container {} is {}", p.name, p.state);
            push_finding(
                &mut out,
                C::ControlPlanePodUnhealthy,
                S::Critical,
                &m,
                Some(&p.id),
                Some(act),
            );
        }
    }
    if !input.pki_dir_present {
        let m = "Kubernetes PKI directory is missing or inaccessible";
        push_finding(
            &mut out,
            C::PkiDirMissing,
            S::Warning,
            m,
            input.pki_dir_err,
            None,
        );
    } else {
        for c in input.pki_certs {
            let days = c.days_remaining.unwrap_or(0);
            let renew = Some(A::RenewKubeadmCerts { dry_run: false });
            let (code, sev, msg, subj, act) = match c.status {
                K8sCertHealthStatus::Ok => continue,
                K8sCertHealthStatus::ExpiringSoon => (
                    C::PkiCertExpiringSoon,
                    S::Warning,
                    format!("PKI certificate {} expires in {days}d", c.file_name),
                    Some(c.subject.as_str()),
                    renew,
                ),
                K8sCertHealthStatus::Critical => (
                    C::PkiCertCritical,
                    S::Critical,
                    format!(
                        "PKI certificate {} critically near expiry ({days}d)",
                        c.file_name
                    ),
                    Some(c.subject.as_str()),
                    renew,
                ),
                K8sCertHealthStatus::Expired => (
                    C::PkiCertExpired,
                    S::Critical,
                    format!(
                        "PKI certificate {} is expired ({}d)",
                        c.file_name,
                        c.days_remaining.unwrap_or(-1)
                    ),
                    Some(c.subject.as_str()),
                    renew,
                ),
                K8sCertHealthStatus::Invalid => (
                    C::PkiCertInvalid,
                    S::Warning,
                    format!(
                        "PKI certificate {} failed X.509 parsing or safety check",
                        c.file_name
                    ),
                    None,
                    None,
                ),
            };
            push_finding(&mut out, code, sev, &msg, subj, act);
        }
    }
    for (unit, err) in input.journal_errors {
        let m = format!("Failed reading journal for {unit}");
        push_finding(
            &mut out,
            C::JournalReadFailed,
            S::Warning,
            &m,
            Some(err),
            None,
        );
    }
    if out.is_empty() {
        let m =
            "All inspected Kubernetes node services, ports, swap, disk, CRI, and PKI checks passed";
        push_finding(&mut out, C::NodeHealthy, S::Info, m, None, None);
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.severity));
    out.truncate(MAX_K8S_RESCUE_FINDINGS);
    out
}
