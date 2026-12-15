//! Fail-closed, shell-free Kubernetes node rescue remediation executor (`RemediateK8sNode`).

use std::path::Path;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, K8sNodeRemediationResult, K8sRemediationAction,
    MAX_K8S_RESCUE_OUTPUT_BYTES, RemediateK8sNodeRequest, SystemdAction, ValidatedUnitName,
};
use serde::Deserialize;

use crate::config::K8sRescueAgentConfig;
use crate::config::k8s_rescue::{
    DEFAULT_K8S_RESCUE_KUBEADM_TIMEOUT, DEFAULT_K8S_RESCUE_REMEDIATE_STD_TIMEOUT,
    PRUNE_MAX_CONTAINERS,
};
use crate::config::zero_ssh::{DEFAULT_ADMIN_KUBECONFIG_PATH, DEFAULT_AGENT_STATE_DIR};
use crate::host_ops::{
    build_systemctl_args, validate_systemd_unit_denylist_only, validate_systemd_unit_policy,
};

#[cfg(any(test, feature = "test-support"))]
use super::K8sRescueOverrides;
use super::etcd_repair::{EtcdRepairPaths, execute_repair_etcd_data_dir};
use super::{
    CriStateKind, MAX_SUMMARY_BYTES, crictl_prefix_args, err_resp, remaining_budget,
    run_cmd_mapped, sanitize_single_line_bytes, sanitize_text_block_bytes,
};

const MAX_CONTAINER_ID_LEN: usize = 128;
const REMEDIATE_LABEL: &str = "remediation";
const CLOSED_K8S_RESTART_UNITS: [&str; 3] =
    ["kubelet.service", "containerd.service", "etcd.service"];

#[derive(Default)]
struct RemediateOpts<'a> {
    systemctl_bin: Option<&'a str>,
    crictl_bin: Option<&'a str>,
    kubeadm_bin: Option<&'a str>,
    swapoff_bin: Option<&'a str>,
    remediate_timeout: Option<Duration>,
    lease_granted: bool,
    state_dir: Option<&'a Path>,
    admin_kubeconfig_path: Option<&'a Path>,
    etcd_repair_paths: Option<&'a EtcdRepairPaths>,
}

/// Executes a fail-closed, allowlisted Kubernetes node remediation action without shell invocation.
pub async fn remediate_k8s_node(
    req: RemediateK8sNodeRequest,
    cfg: &K8sRescueAgentConfig,
    allowed_systemd_units: &[String],
) -> AgentResponse {
    remediate_k8s_node_inner(req, cfg, allowed_systemd_units, RemediateOpts::default()).await
}

/// Executes a Kubernetes node remediation honoring an optional signed `K8sControlPlaneRescue` lease.
pub async fn remediate_k8s_node_with_lease(
    req: RemediateK8sNodeRequest,
    cfg: &K8sRescueAgentConfig,
    allowed_systemd_units: &[String],
    lease_granted: bool,
    state_dir: &Path,
    admin_kubeconfig_path: &Path,
) -> AgentResponse {
    let opts = RemediateOpts {
        lease_granted,
        state_dir: Some(state_dir),
        admin_kubeconfig_path: Some(admin_kubeconfig_path),
        ..RemediateOpts::default()
    };
    remediate_k8s_node_inner(req, cfg, allowed_systemd_units, opts).await
}

/// Test-only entrypoint permitting CLI binary and timeout overrides without mutating global env.
#[cfg(any(test, feature = "test-support"))]
pub async fn remediate_k8s_node_with_overrides(
    req: RemediateK8sNodeRequest,
    cfg: &K8sRescueAgentConfig,
    allowed_systemd_units: &[String],
    overrides: Option<&K8sRescueOverrides>,
) -> AgentResponse {
    remediate_k8s_node_with_overrides_and_lease(
        req,
        cfg,
        allowed_systemd_units,
        overrides,
        false,
        None,
        None,
    )
    .await
}

/// Test-only entrypoint permitting CLI/path overrides plus explicit signed capability lease flag.
#[cfg(any(test, feature = "test-support"))]
pub async fn remediate_k8s_node_with_overrides_and_lease(
    req: RemediateK8sNodeRequest,
    cfg: &K8sRescueAgentConfig,
    allowed_systemd_units: &[String],
    overrides: Option<&K8sRescueOverrides>,
    lease_granted: bool,
    state_dir: Option<&Path>,
    admin_kubeconfig_path: Option<&Path>,
) -> AgentResponse {
    let opts = overrides
        .map(|o| RemediateOpts {
            systemctl_bin: o.systemctl_bin.as_deref(),
            crictl_bin: o.crictl_bin.as_deref(),
            kubeadm_bin: o.kubeadm_bin.as_deref(),
            swapoff_bin: o.swapoff_bin.as_deref(),
            remediate_timeout: o.remediate_timeout,
            lease_granted,
            state_dir,
            admin_kubeconfig_path,
            etcd_repair_paths: o.etcd_repair_paths.as_ref(),
        })
        .unwrap_or(RemediateOpts {
            lease_granted,
            state_dir,
            admin_kubeconfig_path,
            ..RemediateOpts::default()
        });
    remediate_k8s_node_inner(req, cfg, allowed_systemd_units, opts).await
}

async fn remediate_k8s_node_inner(
    req: RemediateK8sNodeRequest,
    cfg: &K8sRescueAgentConfig,
    allowed_systemd_units: &[String],
    opts: RemediateOpts<'_>,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return err_resp(ErrorCode::InvalidInput, &err.to_string());
    }
    let action_name = req.action.as_allowlist_name();
    if !opts.lease_granted && !cfg.allowed_remediations.contains(action_name) {
        return err_resp(
            ErrorCode::Forbidden,
            &format!(
                "remediation '{action_name}' requires a signed K8sControlPlaneRescue lease or AGENT_ALLOWED_K8S_REMEDIATIONS"
            ),
        );
    }

    let started = Instant::now();
    let std_timeout = opts
        .remediate_timeout
        .unwrap_or(DEFAULT_K8S_RESCUE_REMEDIATE_STD_TIMEOUT);
    let outcome = match req.action {
        K8sRemediationAction::RestartKubelet
        | K8sRemediationAction::RestartContainerd
        | K8sRemediationAction::RestartEtcd => match restart_unit_for_action(req.action) {
            Some(unit) => {
                exec_restart_unit(
                    opts.systemctl_bin.unwrap_or("systemctl"),
                    unit,
                    allowed_systemd_units,
                    opts.lease_granted,
                    std_timeout,
                )
                .await
            }
            None => Err((
                ErrorCode::InvalidInput,
                "unsupported unit restart action".to_owned(),
            )),
        },
        K8sRemediationAction::DisableSwap => {
            exec_disable_swap(opts.swapoff_bin.unwrap_or("swapoff"), std_timeout).await
        }
        K8sRemediationAction::PruneDeadContainers {
            include_unused_images,
        } => {
            exec_prune_dead_containers(
                opts.crictl_bin.unwrap_or("crictl"),
                cfg.crictl_endpoint.as_deref(),
                include_unused_images,
                std_timeout,
            )
            .await
        }
        K8sRemediationAction::RenewKubeadmCerts { dry_run } => {
            let timeout = opts
                .remediate_timeout
                .unwrap_or(DEFAULT_K8S_RESCUE_KUBEADM_TIMEOUT);
            exec_renew_kubeadm_certs(opts.kubeadm_bin.unwrap_or("kubeadm"), dry_run, timeout).await
        }
        K8sRemediationAction::RepairEtcdDataDir {
            allow_clean_rebootstrap_on_unrecoverable,
        } => {
            let owned_paths;
            let repair_paths = if let Some(custom) = opts.etcd_repair_paths {
                custom
            } else {
                let state_dir = opts
                    .state_dir
                    .unwrap_or_else(|| Path::new(DEFAULT_AGENT_STATE_DIR));
                let admin_kc = opts
                    .admin_kubeconfig_path
                    .unwrap_or_else(|| Path::new(DEFAULT_ADMIN_KUBECONFIG_PATH));
                owned_paths = EtcdRepairPaths::from_agent_paths(cfg, state_dir, admin_kc);
                &owned_paths
            };
            execute_repair_etcd_data_dir(repair_paths, allow_clean_rebootstrap_on_unrecoverable)
                .await
        }
    };

    let (dry_run, summary, output) = match outcome {
        Ok(res) => res,
        Err((code, msg)) => return err_resp(code, &msg),
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut result = K8sNodeRemediationResult {
        action: req.action,
        succeeded: true,
        dry_run,
        summary: sanitize_single_line_bytes(&summary, MAX_SUMMARY_BYTES),
        output: sanitize_text_block_bytes(&output, MAX_K8S_RESCUE_OUTPUT_BYTES),
        duration_ms,
        executed_at: Utc::now(),
    };
    result.redact_in_place();
    if let Err(err) = result.validate() {
        return err_resp(
            ErrorCode::InternalError,
            &format!("k8s node remediation result validation failed: {err}"),
        );
    }
    AgentResponse::K8sNodeRemediation(result)
}

async fn exec_restart_unit(
    systemctl_bin: &str,
    unit_name: &str,
    allowed_systemd_units: &[String],
    lease_granted: bool,
    timeout: Duration,
) -> Result<(bool, String, String), (ErrorCode, String)> {
    if !CLOSED_K8S_RESTART_UNITS.contains(&unit_name) {
        return Err((
            ErrorCode::Forbidden,
            format!("unit '{unit_name}' is outside the closed K8s rescue restart allowlist"),
        ));
    }
    let unit = ValidatedUnitName::parse(unit_name)
        .map_err(|e| (ErrorCode::InvalidInput, e.to_string()))?;
    // Always enforce immutable permanent denylist (ssh/sshd/openssh/k8s-agent).
    validate_systemd_unit_denylist_only(&unit)?;
    // Fix double-gate bug: when a K8sControlPlaneRescue lease is active OR AGENT_ALLOWED_SYSTEMD_UNITS
    // is empty, do NOT reject the closed 3-unit K8s rescue restart allowlist. When no lease is active
    // and an explicit non-empty AGENT_ALLOWED_SYSTEMD_UNITS restriction is configured, still respect it.
    if !lease_granted && !allowed_systemd_units.is_empty() {
        validate_systemd_unit_policy(&unit, allowed_systemd_units)?;
    }
    let arg_refs = build_systemctl_args(&unit, SystemdAction::Restart);
    let args = [arg_refs[0].to_owned(), arg_refs[1].to_owned()];
    let out = run_cmd_mapped(systemctl_bin, &args, timeout).await?;
    let text = combine_streams(&out.stdout, &out.stderr);
    Ok((
        false,
        format!("Restarted systemd unit {unit_name}"),
        if text.is_empty() {
            format!("systemctl restart {unit_name} completed")
        } else {
            text
        },
    ))
}

async fn exec_disable_swap(
    swapoff_bin: &str,
    timeout: Duration,
) -> Result<(bool, String, String), (ErrorCode, String)> {
    let args = vec!["-a".to_owned()];
    let out = run_cmd_mapped(swapoff_bin, &args, timeout).await?;
    let text = combine_streams(&out.stdout, &out.stderr);
    Ok((
        false,
        "Disabled active swap devices (swapoff -a)".to_owned(),
        if text.is_empty() {
            "swapoff -a completed".to_owned()
        } else {
            text
        },
    ))
}

#[derive(Deserialize)]
struct RawCrictlList {
    #[serde(default)]
    containers: Option<Vec<RawCrictlListEntry>>,
}

#[derive(Deserialize)]
struct RawCrictlListEntry {
    #[serde(default)]
    id: String,
    #[serde(default)]
    state: String,
}

fn is_valid_cri_container_id(id: &str) -> bool {
    (1..=MAX_CONTAINER_ID_LEN).contains(&id.len())
        && !id.starts_with('-')
        && !id.contains("..")
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

async fn exec_prune_dead_containers(
    crictl_bin: &str,
    crictl_endpoint: Option<&str>,
    include_unused_images: bool,
    total_timeout: Duration,
) -> Result<(bool, String, String), (ErrorCode, String)> {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut ps_args = crictl_prefix_args(crictl_endpoint);
    ps_args.extend(["ps", "-a", "-o", "json"].map(str::to_owned));
    let ps_out = run_cmd_mapped(
        crictl_bin,
        &ps_args,
        remaining_budget(deadline, total_timeout, REMEDIATE_LABEL)?,
    )
    .await?;
    if ps_out.stdout_overflowed {
        return Err((
            ErrorCode::InternalError,
            "crictl ps output exceeded 512 KiB capture limit".to_owned(),
        ));
    }

    let parsed: RawCrictlList = serde_json::from_str(&ps_out.stdout).map_err(|e| {
        (
            ErrorCode::InternalError,
            format!("invalid crictl ps JSON output: {e}"),
        )
    })?;
    let dead_ids: Vec<String> = parsed
        .containers
        .unwrap_or_default()
        .into_iter()
        .filter(|c| CriStateKind::from_raw(&c.state) == CriStateKind::Exited)
        .map(|c| c.id.trim().to_owned())
        .filter(|id| is_valid_cri_container_id(id))
        .take(PRUNE_MAX_CONTAINERS)
        .collect();

    let mut sections = Vec::new();
    let removed_count = dead_ids.len();
    if !dead_ids.is_empty() {
        let mut rm_args = crictl_prefix_args(crictl_endpoint);
        rm_args.push("rm".to_owned());
        rm_args.extend(dead_ids);
        let rm_out = run_cmd_mapped(
            crictl_bin,
            &rm_args,
            remaining_budget(deadline, total_timeout, REMEDIATE_LABEL)?,
        )
        .await?;
        let text = combine_streams(&rm_out.stdout, &rm_out.stderr);
        sections.push(if text.is_empty() {
            format!("Removed {removed_count} exited container(s)")
        } else {
            text
        });
    } else {
        sections.push("No exited CRI containers found to remove".to_owned());
    }

    if include_unused_images {
        let mut rmi_args = crictl_prefix_args(crictl_endpoint);
        rmi_args.extend(["rmi", "--prune"].map(str::to_owned));
        let rmi_out = run_cmd_mapped(
            crictl_bin,
            &rmi_args,
            remaining_budget(deadline, total_timeout, REMEDIATE_LABEL)?,
        )
        .await?;
        let text = combine_streams(&rmi_out.stdout, &rmi_out.stderr);
        sections.push(if text.is_empty() {
            "Pruned unused CRI images".to_owned()
        } else {
            text
        });
    }

    let summary = if include_unused_images {
        format!("Pruned {removed_count} exited container(s) and unused images")
    } else {
        format!("Pruned {removed_count} exited container(s)")
    };
    Ok((false, summary, sections.join("\n")))
}

async fn exec_renew_kubeadm_certs(
    kubeadm_bin: &str,
    dry_run: bool,
    total_timeout: Duration,
) -> Result<(bool, String, String), (ErrorCode, String)> {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let check_args = ["certs", "check-expiration"].map(str::to_owned);
    let check_out = run_cmd_mapped(
        kubeadm_bin,
        &check_args,
        remaining_budget(deadline, total_timeout, REMEDIATE_LABEL)?,
    )
    .await?;
    let check_text = combine_streams(&check_out.stdout, &check_out.stderr);

    if dry_run {
        return Ok((
            true,
            "Checked kubeadm certificate expiration (dry-run)".to_owned(),
            if check_text.is_empty() {
                "kubeadm certs check-expiration completed".to_owned()
            } else {
                check_text
            },
        ));
    }

    let renew_args = ["certs", "renew", "all"].map(str::to_owned);
    let renew_out = run_cmd_mapped(
        kubeadm_bin,
        &renew_args,
        remaining_budget(deadline, total_timeout, REMEDIATE_LABEL)?,
    )
    .await?;
    let renew_text = combine_streams(&renew_out.stdout, &renew_out.stderr);
    Ok((
        false,
        "Renewed kubeadm control-plane certificates".to_owned(),
        format!("[check-expiration]\n{check_text}\n[renew all]\n{renew_text}"),
    ))
}

fn combine_streams(stdout: &str, stderr: &str) -> String {
    match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.trim().to_owned(),
        (true, false) => stderr.trim().to_owned(),
        (false, false) => format!("{}\n{}", stdout.trim(), stderr.trim()),
    }
}

fn restart_unit_for_action(action: K8sRemediationAction) -> Option<&'static str> {
    match action {
        K8sRemediationAction::RestartKubelet => Some("kubelet.service"),
        K8sRemediationAction::RestartContainerd => Some("containerd.service"),
        K8sRemediationAction::RestartEtcd => Some("etcd.service"),
        K8sRemediationAction::DisableSwap
        | K8sRemediationAction::PruneDeadContainers { .. }
        | K8sRemediationAction::RenewKubeadmCerts { .. }
        | K8sRemediationAction::RepairEtcdDataDir { .. } => None,
    }
}
