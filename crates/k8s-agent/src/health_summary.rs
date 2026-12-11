//! Best-effort periodic sampler for actionable [`common::NodeHealthSummary`] heartbeat alerts.
//!
//! Samples stopped containers, OOM-killed containers, and failed systemd units with bounded `2s`
//! per-probe timeouts so heartbeat framing NEVER blocks or stalls.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::{
    InStreamRedactor, MAX_HEALTH_SUMMARY_ITEM_BYTES, MAX_HEALTH_SUMMARY_ITEMS, NodeHealthSummary,
};
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::child_env::collect_minimal_systemd_env;
use crate::config::host_telemetry::HEALTH_SUMMARY_PROBE_TIMEOUT;
use crate::docker_ops::{DockerOps, truncate_utf8_bytes};
use crate::health::AgentTelemetryState;
use crate::process_guard::{ChildPgidDropGuard, child_pgid, reap_child_process_group};

/// Spawns the lightweight background health-summary sampler updating `telemetry` every `interval`.
pub fn spawn_health_summary_sampler(
    docker: DockerOps,
    telemetry: Arc<AgentTelemetryState>,
    interval: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval.max(Duration::from_secs(1)));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let summary = sample_node_health_summary(&docker, None).await;
                    telemetry.set_health_summary(Some(summary));
                }
            }
        }
    })
}

/// Samples stopped/OOM-killed Docker containers and failed systemd units concurrently with strict `2s` timeouts.
pub async fn sample_node_health_summary(
    docker: &DockerOps,
    systemctl_override: Option<&str>,
) -> NodeHealthSummary {
    let ((stopped_containers, oom_killed_containers), failed_systemd_units) = tokio::join!(
        docker.sample_unhealthy_containers(HEALTH_SUMMARY_PROBE_TIMEOUT),
        sample_failed_systemd_units(systemctl_override, HEALTH_SUMMARY_PROBE_TIMEOUT),
    );
    NodeHealthSummary {
        stopped_containers,
        oom_killed_containers,
        failed_systemd_units,
    }
}

async fn sample_failed_systemd_units(
    systemctl_override: Option<&str>,
    timeout: Duration,
) -> Vec<String> {
    #[cfg(not(unix))]
    let Some(program) = systemctl_override else {
        let _ = timeout;
        return Vec::new();
    };
    #[cfg(unix)]
    let program = systemctl_override.unwrap_or("systemctl");

    let mut cmd = Command::new(program);
    cmd.args([
        "list-units",
        "--state=failed",
        "--no-legend",
        "--no-pager",
        "--plain",
    ])
    .env_clear()
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .kill_on_drop(true);

    for (k, v) in collect_minimal_systemd_env() {
        cmd.env(k, v);
    }
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let Ok(mut child) = cmd.spawn() else {
        return Vec::new();
    };
    let pgid = child_pgid(&child);
    let mut pgid_guard = ChildPgidDropGuard::new(pgid);
    let Some(mut stdout) = child.stdout.take() else {
        reap_child_process_group(&mut child, pgid).await;
        pgid_guard.disarm();
        return Vec::new();
    };

    let read_fut = async {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::with_capacity(4096);
        let _ = (&mut stdout).take(64 * 1024).read_to_end(&mut buf).await;
        let _ = child.wait().await;
        buf
    };

    match tokio::time::timeout(timeout, read_fut).await {
        Ok(buf) => {
            pgid_guard.disarm();
            parse_failed_units(&String::from_utf8_lossy(&buf))
        }
        Err(_) => {
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            Vec::new()
        }
    }
}

/// Parses `systemctl list-units --state=failed --no-legend --no-pager --plain` output into bounded unit names.
pub fn parse_failed_units(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line
            .trim_start_matches(|c: char| c.is_whitespace() || matches!(c, '●' | '*' | '×'))
            .trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(unit) = trimmed.split_whitespace().next() else {
            continue;
        };
        let clean = truncate_utf8_bytes(
            &InStreamRedactor::redact_str(unit).replace('\0', ""),
            MAX_HEALTH_SUMMARY_ITEM_BYTES,
        );
        if clean.is_empty() || clean.chars().any(char::is_control) {
            continue;
        }
        if !out.contains(&clean) {
            out.push(clean);
            if out.len() >= MAX_HEALTH_SUMMARY_ITEMS {
                break;
            }
        }
    }
    out
}
