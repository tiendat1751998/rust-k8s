//! Stage 3 M7 local Kubernetes node diagnostics (`InspectK8sNodeHealth`) and fail-closed remediations (`RemediateK8sNode`).

pub mod control_plane_reconcile;
pub mod etcd_repair;
pub mod findings;
pub mod inspect;
pub mod pki;
pub mod remediate;
pub mod static_pods;

use std::io::ErrorKind;
#[cfg(any(test, feature = "test-support"))]
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use chrono::{DateTime, Utc};
use common::{AgentResponse, ErrorCode, InStreamRedactor};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::task::JoinHandle;

use crate::config::k8s_rescue::{DEFAULT_K8S_RESCUE_CMD_MAX_BYTES, MAX_CMD_ERROR_DETAIL_CHARS};

pub use etcd_repair::{
    EtcdRepairPaths, execute_repair_etcd_data_dir, recover_orphaned_etcd_manifest,
};
pub use findings::{
    FindingsInput, build_diagnostic_findings, build_diagnostic_findings_with_static_pods,
    evaluate_disk_check, parse_crictl_ps_output, parse_proc_swaps, parse_systemctl_show_output,
};
pub use inspect::inspect_k8s_node_health;
#[cfg(any(test, feature = "test-support"))]
pub use inspect::inspect_k8s_node_health_with_overrides;
pub use pki::classify_cert_status;
pub use remediate::{remediate_k8s_node, remediate_k8s_node_with_lease};
#[cfg(any(test, feature = "test-support"))]
pub use remediate::{
    remediate_k8s_node_with_overrides, remediate_k8s_node_with_overrides_and_lease,
};
pub use static_pods::{
    detect_etcd_bbolt_corruption_in_logs, inspect_static_pods_and_logs,
    is_etcd_bbolt_corruption_line,
};

pub(crate) const MAX_DETAIL_BYTES: usize = 1024;
pub(crate) const MAX_SUMMARY_BYTES: usize = 512;
pub(crate) const MAX_NAME_BYTES: usize = 128;
pub(crate) const MAX_STATE_BYTES: usize = 64;
pub(crate) const MAX_PATH_BYTES: usize = 512;
pub(crate) const MAX_CTR_BYTES: usize = 256;

/// Test-only overrides for CLI binary paths, probe ports, timeouts, and clock during integration tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Default)]
pub struct K8sRescueOverrides {
    pub systemctl_bin: Option<String>,
    pub journalctl_bin: Option<String>,
    pub crictl_bin: Option<String>,
    pub kubeadm_bin: Option<String>,
    pub swapoff_bin: Option<String>,
    pub probe_ports: Option<Vec<(u16, String)>>,
    pub inspect_timeout: Option<Duration>,
    pub remediate_timeout: Option<Duration>,
    pub probe_timeout: Option<Duration>,
    pub now_override: Option<DateTime<Utc>>,
    pub manifests_dir: Option<PathBuf>,
    pub pod_logs_dir: Option<PathBuf>,
    pub etcd_repair_paths: Option<EtcdRepairPaths>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnitActiveKind {
    Active,
    Other,
}

impl UnitActiveKind {
    pub(crate) fn from_raw(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("active") {
            Self::Active
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CriStateKind {
    Running,
    Exited,
    Other,
}

impl CriStateKind {
    pub(crate) fn from_raw(raw: &str) -> Self {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("CONTAINER_RUNNING") || s.eq_ignore_ascii_case("RUNNING") {
            Self::Running
        } else if s.eq_ignore_ascii_case("CONTAINER_EXITED") || s.eq_ignore_ascii_case("EXITED") {
            Self::Exited
        } else {
            Self::Other
        }
    }
}

pub(crate) struct BoundedCmdOutput {
    pub stdout: String,
    pub stderr: String,
    pub stdout_overflowed: bool,
}

pub(crate) enum CommandExecError {
    NotFound(String),
    Timeout(Duration),
    ExitFailed { code: i32, detail: String },
    Spawn(String),
}

impl CommandExecError {
    pub(crate) fn into_agent_err(self, program: &str) -> (ErrorCode, String) {
        match self {
            Self::NotFound(m) => (ErrorCode::AgentUnreachable, m),
            Self::Timeout(d) => (
                ErrorCode::UpstreamTimeout,
                format!("{program} timed out after {}ms", d.as_millis()),
            ),
            Self::ExitFailed { code, detail } => (
                ErrorCode::InternalError,
                format!("{program} exited with code {code}: {detail}"),
            ),
            Self::Spawn(m) => (ErrorCode::InternalError, m),
        }
    }
}

struct ChildTaskAbortGuard<T>(Option<JoinHandle<T>>);

impl<T> ChildTaskAbortGuard<T> {
    async fn join(&mut self) -> Option<T> {
        match self.0.take() {
            Some(h) => h.await.ok(),
            None => None,
        }
    }
}

impl<T> Drop for ChildTaskAbortGuard<T> {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

pub(crate) fn remaining_budget(
    deadline: tokio::time::Instant,
    total_timeout: Duration,
    label: &str,
) -> Result<Duration, (ErrorCode, String)> {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
        Err((
            ErrorCode::UpstreamTimeout,
            format!("{label} timed out after {}ms", total_timeout.as_millis()),
        ))
    } else {
        Ok(rem)
    }
}

pub(crate) fn err_resp(code: ErrorCode, message: &str) -> AgentResponse {
    AgentResponse::Error {
        code,
        message: sanitize_single_line_bytes(message, MAX_DETAIL_BYTES),
    }
}

/// Runs a shell-free subprocess with `kill_on_drop(true)`, bounded stdout/stderr, and child reaping on timeout.
pub(crate) async fn run_bounded_command(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<BoundedCmdOutput, CommandExecError> {
    run_bounded_command_with_env(program, args, &[], timeout).await
}

/// Runs a shell-free subprocess with explicit environment overrides, `kill_on_drop(true)`,
/// bounded stdout/stderr, and child reaping on timeout.
pub(crate) async fn run_bounded_command_with_env(
    program: &str,
    args: &[String],
    envs: &[(&str, &str)],
    timeout: Duration,
) -> Result<BoundedCmdOutput, CommandExecError> {
    if timeout.is_zero() {
        return Err(CommandExecError::Timeout(timeout));
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(CommandExecError::NotFound(format!(
                "RUNTIME_UNAVAILABLE: {program} is not installed"
            )));
        }
        Err(e) => {
            return Err(CommandExecError::Spawn(InStreamRedactor::redact_str(
                &format!("failed to spawn {program}: {e}"),
            )));
        }
    };

    let mut out_task = ChildTaskAbortGuard(Some(tokio::spawn(read_pipe(child.stdout.take()))));
    let mut err_task = ChildTaskAbortGuard(Some(tokio::spawn(read_pipe(child.stderr.take()))));
    let wait_res = tokio::time::timeout(timeout, async {
        let status = child.wait().await?;
        let (out_b, overflow) = out_task.join().await.transpose()?.unwrap_or_default();
        let (err_b, _) = err_task.join().await.transpose()?.unwrap_or_default();
        Ok::<_, std::io::Error>((status, out_b, overflow, err_b))
    })
    .await;

    let (status, out_b, stdout_overflowed, err_b) = match wait_res {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            return Err(CommandExecError::Spawn(InStreamRedactor::redact_str(
                &format!("{program} wait error: {e}"),
            )));
        }
        Err(_) => {
            drop((out_task, err_task));
            if let Err(e) = child.kill().await {
                tracing::debug!(program, error = %e, "kill timed-out k8s-rescue child failed");
            }
            if let Err(e) = child.wait().await {
                tracing::debug!(program, error = %e, "reap timed-out k8s-rescue child failed");
            }
            return Err(CommandExecError::Timeout(timeout));
        }
    };

    let stdout = InStreamRedactor::redact_str(&String::from_utf8_lossy(&out_b));
    let stderr = InStreamRedactor::redact_str(&String::from_utf8_lossy(&err_b));
    if !status.success() {
        let raw = if stderr.trim().is_empty() {
            &stdout
        } else {
            &stderr
        };
        return Err(CommandExecError::ExitFailed {
            code: status.code().unwrap_or(-1),
            detail: raw
                .trim()
                .chars()
                .take(MAX_CMD_ERROR_DETAIL_CHARS)
                .collect(),
        });
    }
    Ok(BoundedCmdOutput {
        stdout,
        stderr,
        stdout_overflowed,
    })
}

async fn read_pipe<R: AsyncRead + Unpin>(
    pipe: Option<R>,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let Some(mut reader) = pipe else {
        return Ok((Vec::new(), false));
    };
    let (mut buf, mut scratch, mut overflow) = (Vec::new(), [0u8; 8192], false);
    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            return Ok((buf, overflow));
        }
        let take = n.min(DEFAULT_K8S_RESCUE_CMD_MAX_BYTES.saturating_sub(buf.len()));
        buf.extend_from_slice(&scratch[..take]);
        if take < n {
            overflow = true;
        }
    }
}

pub(crate) async fn run_cmd_mapped(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<BoundedCmdOutput, (ErrorCode, String)> {
    run_bounded_command(program, args, timeout)
        .await
        .map_err(|e| e.into_agent_err(program))
}

pub(crate) fn crictl_prefix_args(endpoint: Option<&str>) -> Vec<String> {
    endpoint
        .map(|ep| vec!["--runtime-endpoint".into(), ep.into()])
        .unwrap_or_default()
}

/// Truncates `s` cleanly on a UTF-8 character boundary within `max_bytes`.
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Redacts, strips control chars, trims, and caps a single-line DTO string field.
pub(crate) fn sanitize_single_line_bytes(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = InStreamRedactor::redact_str(raw)
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8_bytes(cleaned.trim(), max_bytes)
}

/// Redacts, normalizes disallowed control chars (preserving `\n`, `\r`, `\t`), and caps a text block.
pub(crate) fn sanitize_text_block_bytes(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = InStreamRedactor::redact_str(raw)
        .chars()
        .map(|c| {
            if c.is_control() && !matches!(c, '\n' | '\r' | '\t') {
                ' '
            } else {
                c
            }
        })
        .collect();
    truncate_utf8_bytes(&cleaned, max_bytes)
}

pub(crate) fn non_empty_or(value: String, fallback: &str) -> String {
    if value.trim().is_empty() {
        fallback.to_owned()
    } else {
        value
    }
}
