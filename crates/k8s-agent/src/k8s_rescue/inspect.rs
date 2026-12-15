//! Local `:6443`-independent Kubernetes node and kubelet health inspection engine.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, InspectK8sNodeHealthRequest, K8sCriContainerSummary, K8sDiskCheck,
    K8sJournalTail, K8sNodeHealthSnapshot, K8sPortProbe, K8sServiceStatus,
    MAX_K8S_RESCUE_DISK_CHECKS, MAX_K8S_RESCUE_JOURNAL_TAILS, MAX_K8S_RESCUE_TAIL_BYTES,
    MAX_K8S_RESCUE_TOTAL_TAIL_BYTES,
};
use futures_util::future::join_all;
use tokio::net::TcpStream;

use crate::config::K8sRescueAgentConfig;
use crate::config::k8s_rescue::{
    DEFAULT_K8S_RESCUE_INSPECT_TIMEOUT, DEFAULT_K8S_RESCUE_PROBE_TCP_TIMEOUT,
    K8S_RESCUE_JOURNAL_UNITS, K8S_RESCUE_PORTS, K8S_RESCUE_PROBE_HOST, K8S_RESCUE_SYSTEMD_UNITS,
};
use crate::config::zero_ssh::{DEFAULT_K8S_MANIFESTS_DIR, DEFAULT_K8S_POD_LOGS_DIR};

#[cfg(any(test, feature = "test-support"))]
use super::K8sRescueOverrides;
pub use super::findings::{
    FindingsInput, build_diagnostic_findings, build_diagnostic_findings_with_static_pods,
    evaluate_disk_check, parse_crictl_ps_output, parse_proc_swaps, parse_systemctl_show_output,
};
pub use super::pki::classify_cert_status;
use super::pki::scan_pki_dir;
use super::static_pods::inspect_static_pods_and_logs;
use super::{
    CommandExecError, MAX_DETAIL_BYTES, MAX_PATH_BYTES, crictl_prefix_args, err_resp,
    remaining_budget, run_bounded_command, sanitize_single_line_bytes, sanitize_text_block_bytes,
    truncate_utf8_bytes,
};

const INSPECT_LABEL: &str = "k8s node health inspection";

/// Inspects local Kubernetes node health without `K8sClient` (works even when `:6443` is down).
pub async fn inspect_k8s_node_health(
    req: InspectK8sNodeHealthRequest,
    proc_root: &Path,
    root_mount: &Path,
    cfg: &K8sRescueAgentConfig,
) -> AgentResponse {
    inspect_inner(
        req,
        proc_root,
        root_mount,
        cfg,
        #[cfg(any(test, feature = "test-support"))]
        None,
    )
    .await
}

/// Test-only entrypoint permitting CLI/port/timeout/clock overrides without mutating global env.
#[cfg(any(test, feature = "test-support"))]
pub async fn inspect_k8s_node_health_with_overrides(
    req: InspectK8sNodeHealthRequest,
    proc_root: &Path,
    root_mount: &Path,
    cfg: &K8sRescueAgentConfig,
    overrides: Option<&K8sRescueOverrides>,
) -> AgentResponse {
    inspect_inner(req, proc_root, root_mount, cfg, overrides).await
}

async fn inspect_inner(
    req: InspectK8sNodeHealthRequest,
    proc_root: &Path,
    root_mount: &Path,
    cfg: &K8sRescueAgentConfig,
    #[cfg(any(test, feature = "test-support"))] ovr: Option<&K8sRescueOverrides>,
) -> AgentResponse {
    let res = gather_snapshot(
        req,
        proc_root,
        root_mount,
        cfg,
        #[cfg(any(test, feature = "test-support"))]
        ovr,
    )
    .await;
    let mut snap = match res {
        Ok(s) => s,
        Err((code, msg)) => return err_resp(code, &msg),
    };
    snap.redact_in_place();
    match snap.validate() {
        Ok(()) => AgentResponse::K8sNodeHealth(snap),
        Err(e) => err_resp(
            ErrorCode::InternalError,
            &format!("snapshot validation failed: {e}"),
        ),
    }
}

async fn gather_snapshot(
    req: InspectK8sNodeHealthRequest,
    proc_root: &Path,
    root_mount: &Path,
    cfg: &K8sRescueAgentConfig,
    #[cfg(any(test, feature = "test-support"))] ovr: Option<&K8sRescueOverrides>,
) -> Result<K8sNodeHealthSnapshot, (ErrorCode, String)> {
    req.validate()
        .map_err(|e| (ErrorCode::InvalidInput, e.to_string()))?;
    let lines = InspectK8sNodeHealthRequest::clamped_journal_lines(req.journal_lines);
    #[cfg(any(test, feature = "test-support"))]
    let (
        total_t,
        probe_t,
        now,
        sys_bin,
        jrn_bin,
        cri_bin,
        custom_ports,
        manifests_dir,
        pod_logs_dir,
    ) = (
        ovr.and_then(|o| o.inspect_timeout)
            .unwrap_or(DEFAULT_K8S_RESCUE_INSPECT_TIMEOUT),
        ovr.and_then(|o| o.probe_timeout)
            .unwrap_or(DEFAULT_K8S_RESCUE_PROBE_TCP_TIMEOUT),
        ovr.and_then(|o| o.now_override).unwrap_or_else(Utc::now),
        ovr.and_then(|o| o.systemctl_bin.as_deref())
            .unwrap_or("systemctl"),
        ovr.and_then(|o| o.journalctl_bin.as_deref())
            .unwrap_or("journalctl"),
        ovr.and_then(|o| o.crictl_bin.as_deref())
            .unwrap_or("crictl"),
        ovr.and_then(|o| o.probe_ports.as_deref()),
        ovr.and_then(|o| o.manifests_dir.clone())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_K8S_MANIFESTS_DIR)),
        ovr.and_then(|o| o.pod_logs_dir.clone())
            .unwrap_or_else(|| PathBuf::from(DEFAULT_K8S_POD_LOGS_DIR)),
    );
    #[cfg(not(any(test, feature = "test-support")))]
    let custom_ports: Option<&[(u16, String)]> = None;
    #[cfg(not(any(test, feature = "test-support")))]
    let (total_t, probe_t, now, sys_bin, jrn_bin, cri_bin, manifests_dir, pod_logs_dir) = (
        DEFAULT_K8S_RESCUE_INSPECT_TIMEOUT,
        DEFAULT_K8S_RESCUE_PROBE_TCP_TIMEOUT,
        Utc::now(),
        "systemctl",
        "journalctl",
        "crictl",
        PathBuf::from(DEFAULT_K8S_MANIFESTS_DIR),
        PathBuf::from(DEFAULT_K8S_POD_LOGS_DIR),
    );

    let deadline = tokio::time::Instant::now() + total_t;
    let (proc_owned, pki_owned) = (proc_root.to_path_buf(), cfg.pki_dir.clone());
    let mut disk_paths = vec![root_mount.to_path_buf()];
    if cfg.var_lib_dir != root_mount {
        disk_paths.push(cfg.var_lib_dir.clone());
    }
    let blocking = tokio::task::spawn_blocking(move || {
        (
            read_proc_swaps(&proc_owned),
            collect_disks(&disk_paths),
            scan_pki_dir(&pki_owned, now),
        )
    });
    let (swap_entries, disk_checks, (pki_dir_present, pki_certs, pki_err)) =
        blocking.await.map_err(|e| {
            (
                ErrorCode::InternalError,
                format!("local rescue task failed: {e}"),
            )
        })?;

    let services = collect_services(sys_bin, deadline, total_t).await?;
    let rem_ports = remaining_budget(deadline, total_t, INSPECT_LABEL)?;
    let port_specs: Vec<(u16, String)> = match custom_ports {
        Some(custom) => custom.to_vec(),
        None => K8S_RESCUE_PORTS
            .iter()
            .map(|(p, l)| (*p, (*l).to_owned()))
            .collect(),
    };
    let ports = probe_loopback_ports(&port_specs, probe_t.min(rem_ports)).await;
    let ports_for_static = ports.clone();
    let (static_pod_diagnostics, etcd_corruption_detail) = tokio::task::spawn_blocking(move || {
        inspect_static_pods_and_logs(&manifests_dir, &pod_logs_dir, &ports_for_static)
    })
    .await
    .map_err(|e| {
        (
            ErrorCode::InternalError,
            format!("static pod inspection task failed: {e}"),
        )
    })?;
    let (crictl_available, crictl_error, static_pods) =
        collect_cri(cri_bin, cfg.crictl_endpoint.as_deref(), deadline, total_t).await?;
    let (journal_tails, journal_errors) =
        collect_journals(jrn_bin, lines, deadline, total_t).await?;

    let findings = build_diagnostic_findings_with_static_pods(
        FindingsInput {
            services: &services,
            ports: &ports,
            swaps: &swap_entries,
            disk_checks: &disk_checks,
            crictl_available,
            crictl_error: crictl_error.as_deref(),
            static_pods: &static_pods,
            pki_dir_present,
            pki_dir_err: pki_err.as_deref(),
            pki_certs: &pki_certs,
            journal_errors: &journal_errors,
        },
        &static_pod_diagnostics,
        etcd_corruption_detail.as_deref(),
    );
    Ok(K8sNodeHealthSnapshot {
        checked_at: now,
        services,
        ports,
        swap_active: !swap_entries.is_empty(),
        swap_entries,
        disk_checks,
        static_pods,
        static_pod_diagnostics,
        etcd_corruption_detail,
        crictl_available,
        crictl_error,
        pki_certs,
        pki_dir_present,
        journal_tails,
        findings,
    })
}

async fn collect_services(
    systemctl_bin: &str,
    deadline: tokio::time::Instant,
    total_timeout: Duration,
) -> Result<Vec<K8sServiceStatus>, (ErrorCode, String)> {
    let mut out = Vec::with_capacity(K8S_RESCUE_SYSTEMD_UNITS.len());
    for &unit in K8S_RESCUE_SYSTEMD_UNITS {
        let rem = remaining_budget(deadline, total_timeout, INSPECT_LABEL)?;
        let args = [
            "show",
            "--property=LoadState,ActiveState,SubState",
            "--value",
            "--",
            unit,
        ]
        .map(str::to_owned);
        match run_bounded_command(systemctl_bin, &args, rem).await {
            Ok(cmd) => out.push(parse_systemctl_show_output(unit, &cmd.stdout, None)),
            Err(CommandExecError::Timeout(d)) => {
                return Err(CommandExecError::Timeout(d).into_agent_err(systemctl_bin));
            }
            Err(err) => {
                let d = sanitize_text_block_bytes(
                    &err.into_agent_err(systemctl_bin).1,
                    MAX_DETAIL_BYTES,
                );
                out.push(K8sServiceStatus {
                    unit: unit.to_owned(),
                    active_state: "unknown".into(),
                    sub_state: "unknown".into(),
                    installed: false,
                    detail: Some(d),
                });
            }
        }
    }
    Ok(out)
}

async fn probe_loopback_ports(ports: &[(u16, String)], timeout: Duration) -> Vec<K8sPortProbe> {
    join_all(ports.iter().map(|&(port, ref lbl)| {
        let label = lbl.clone();
        async move {
            let addr = SocketAddr::new(K8S_RESCUE_PROBE_HOST, port);
            let error = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_)) => {
                    return K8sPortProbe {
                        port,
                        label,
                        listening: true,
                        error: None,
                    };
                }
                Ok(Err(e)) => sanitize_text_block_bytes(&e.to_string(), MAX_DETAIL_BYTES),
                Err(_) => format!("connect timed out after {}ms", timeout.as_millis()),
            };
            K8sPortProbe {
                port,
                label,
                listening: false,
                error: Some(error),
            }
        }
    }))
    .await
}

async fn collect_cri(
    crictl_bin: &str,
    endpoint: Option<&str>,
    deadline: tokio::time::Instant,
    total_timeout: Duration,
) -> Result<(bool, Option<String>, Vec<K8sCriContainerSummary>), (ErrorCode, String)> {
    let rem = remaining_budget(deadline, total_timeout, INSPECT_LABEL)?;
    let mut args = crictl_prefix_args(endpoint);
    args.extend(["ps", "-a", "-o", "json"].map(str::to_owned));
    match run_bounded_command(crictl_bin, &args, rem).await {
        Ok(out) if out.stdout_overflowed => Ok((
            false,
            Some("crictl ps exceeded 512 KiB limit".into()),
            Vec::new(),
        )),
        Ok(out) => Ok(match parse_crictl_ps_output(&out.stdout) {
            Ok(pods) => (true, None, pods),
            Err(err) => (
                false,
                Some(sanitize_text_block_bytes(&err, MAX_DETAIL_BYTES)),
                Vec::new(),
            ),
        }),
        Err(CommandExecError::Timeout(d)) => {
            Err(CommandExecError::Timeout(d).into_agent_err(crictl_bin))
        }
        Err(err) => Ok((
            false,
            Some(sanitize_text_block_bytes(
                &err.into_agent_err(crictl_bin).1,
                MAX_DETAIL_BYTES,
            )),
            Vec::new(),
        )),
    }
}

async fn collect_journals(
    journalctl_bin: &str,
    lines: u16,
    deadline: tokio::time::Instant,
    total_timeout: Duration,
) -> Result<(Vec<K8sJournalTail>, Vec<(String, String)>), (ErrorCode, String)> {
    let (mut tails, mut errors, mut total_bytes) = (
        Vec::with_capacity(K8S_RESCUE_JOURNAL_UNITS.len()),
        Vec::new(),
        0_usize,
    );
    let n_str = lines.to_string();
    for &unit in K8S_RESCUE_JOURNAL_UNITS {
        if tails.len() >= MAX_K8S_RESCUE_JOURNAL_TAILS {
            break;
        }
        let prio = [
            "-u",
            unit,
            "-n",
            &n_str,
            "-p",
            "warning..emerg",
            "--no-pager",
        ]
        .map(str::to_owned);
        let fb = ["-u", unit, "-n", &n_str, "--no-pager"].map(str::to_owned);
        let mut raw_out = None;
        for (idx, args) in [prio.as_slice(), fb.as_slice()].into_iter().enumerate() {
            let rem = remaining_budget(deadline, total_timeout, INSPECT_LABEL)?;
            match run_bounded_command(journalctl_bin, args, rem).await {
                Ok(out) if !out.stdout.trim().is_empty() || idx == 1 => {
                    raw_out = Some(out.stdout);
                    break;
                }
                Ok(_) => continue,
                Err(CommandExecError::ExitFailed { .. }) if idx == 0 => continue,
                Err(CommandExecError::Timeout(d)) => {
                    return Err(CommandExecError::Timeout(d).into_agent_err(journalctl_bin));
                }
                Err(err) => {
                    errors.push((unit.to_owned(), err.into_agent_err(journalctl_bin).1));
                    break;
                }
            }
        }
        if let Some(raw) = raw_out {
            let (mut bounded, mut tail_bytes) = (Vec::new(), 0_usize);
            for line in raw.lines().take(usize::from(lines)) {
                let clean = sanitize_text_block_bytes(line, MAX_K8S_RESCUE_TAIL_BYTES);
                let rem_t = MAX_K8S_RESCUE_TAIL_BYTES.saturating_sub(tail_bytes);
                let allow = rem_t.min(MAX_K8S_RESCUE_TOTAL_TAIL_BYTES.saturating_sub(total_bytes));
                if allow == 0 && !clean.is_empty() {
                    break;
                }
                let clipped = truncate_utf8_bytes(&clean, allow);
                tail_bytes = tail_bytes.saturating_add(clipped.len());
                total_bytes = total_bytes.saturating_add(clipped.len());
                bounded.push(clipped);
            }
            tails.push(K8sJournalTail {
                unit: unit.to_owned(),
                lines: bounded,
            });
        }
    }
    Ok((tails, errors))
}

fn read_proc_swaps(proc_root: &Path) -> Vec<common::K8sSwapEntry> {
    let path = proc_root.join("swaps");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Vec::new();
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Vec::new();
    }
    fs::read_to_string(&path)
        .map(|raw| parse_proc_swaps(&raw))
        .unwrap_or_default()
}

fn collect_disks(paths: &[PathBuf]) -> Vec<K8sDiskCheck> {
    let mut out = Vec::new();
    for path in paths.iter().take(MAX_K8S_RESCUE_DISK_CHECKS) {
        if fs::symlink_metadata(path).is_err() {
            continue;
        }
        let display = sanitize_single_line_bytes(&path.to_string_lossy(), MAX_PATH_BYTES);
        if display.is_empty() {
            continue;
        }
        #[cfg(unix)]
        if let Ok(vfs) = rustix::fs::statvfs(path) {
            let bs = if vfs.f_frsize > 0 {
                vfs.f_frsize
            } else {
                vfs.f_bsize
            };
            let used = vfs.f_blocks.saturating_sub(vfs.f_bfree).saturating_mul(bs);
            let avail = vfs.f_bavail.saturating_mul(bs);
            out.push(evaluate_disk_check(
                &display,
                used.saturating_add(avail),
                avail,
            ));
        }
        #[cfg(not(unix))]
        // Non-Unix targets lack POSIX `statvfs` (`#![forbid(unsafe_code)]` forbids Win32 FFI).
        out.push(evaluate_disk_check(&display, 0, 0));
    }
    out
}
