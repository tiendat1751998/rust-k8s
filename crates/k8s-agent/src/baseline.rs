//! Read-only host baseline collection (`kernel_release`, fixed `/proc/sys` allowlist, allowlisted `systemctl`, Docker metadata).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentResponse, CaptureHostBaselineRequest, ErrorCode, HostBaselineSnapshot, InStreamRedactor,
    MAX_HOST_BASELINE_SYSCTL_KEYS, MAX_HOST_BASELINE_SYSTEMD_UNITS, ValidatedUnitName,
};
use futures_util::future::join_all;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::docker_ops::DockerOps;

const MAX_SYSCTL_READ_BYTES: u64 = 256;
const MAX_KERNEL_RELEASE_CHARS: usize = 128;
const MAX_SYSTEMCTL_STDOUT_BYTES: u64 = 256;
const SYSTEMCTL_TIMEOUT: Duration = Duration::from_secs(3);
const SYSTEMCTL_CONCURRENCY: usize = 4;

/// Compiled read-only `/proc/sys/...` allowlist captured by [`capture_host_baseline`].
pub const BASELINE_SYSCTL_ALLOWLIST: &[(&str, &str)] = &[
    ("kernel.randomize_va_space", "sys/kernel/randomize_va_space"),
    ("kernel.kptr_restrict", "sys/kernel/kptr_restrict"),
    ("kernel.dmesg_restrict", "sys/kernel/dmesg_restrict"),
    (
        "kernel.perf_event_paranoid",
        "sys/kernel/perf_event_paranoid",
    ),
    (
        "kernel.unprivileged_bpf_disabled",
        "sys/kernel/unprivileged_bpf_disabled",
    ),
    ("net.ipv4.ip_forward", "sys/net/ipv4/ip_forward"),
    (
        "net.ipv4.conf.all.rp_filter",
        "sys/net/ipv4/conf/all/rp_filter",
    ),
    ("net.ipv4.tcp_syncookies", "sys/net/ipv4/tcp_syncookies"),
    ("vm.swappiness", "sys/vm/swappiness"),
    ("vm.overcommit_memory", "sys/vm/overcommit_memory"),
    ("fs.file-max", "sys/fs/file-max"),
    ("fs.suid_dumpable", "sys/fs/suid_dumpable"),
];

/// Captures a bounded, deterministic, read-only [`HostBaselineSnapshot`] with zero shell invocation.
pub async fn capture_host_baseline(
    req: CaptureHostBaselineRequest,
    proc_root: PathBuf,
    allowed_systemd_units: &[String],
    docker: &DockerOps,
) -> AgentResponse {
    capture_host_baseline_internal(req, proc_root, allowed_systemd_units, docker, None).await
}

/// Test-only entrypoint permitting an explicit `systemctl` binary path without mutating process `PATH`.
#[cfg(any(test, feature = "test-support"))]
pub async fn capture_host_baseline_with_systemctl_override(
    req: CaptureHostBaselineRequest,
    proc_root: PathBuf,
    allowed_systemd_units: &[String],
    docker: &DockerOps,
    systemctl_override: Option<&str>,
) -> AgentResponse {
    capture_host_baseline_internal(
        req,
        proc_root,
        allowed_systemd_units,
        docker,
        systemctl_override,
    )
    .await
}

async fn capture_host_baseline_internal(
    req: CaptureHostBaselineRequest,
    proc_root: PathBuf,
    allowed_systemd_units: &[String],
    docker: &DockerOps,
    systemctl_override: Option<&str>,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: InStreamRedactor::redact_str(&err.to_string()),
        };
    }

    let proc_res = tokio::task::spawn_blocking(move || collect_proc_baseline(&proc_root)).await;
    let (kernel_release, sysctl) = match proc_res {
        Ok(res) => res,
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: InStreamRedactor::redact_str(&format!(
                    "host baseline procfs scan failed: {err}"
                )),
            };
        }
    };

    let systemd_units = collect_systemd_units(allowed_systemd_units, systemctl_override).await;

    let (docker_server_version, docker_storage_driver, docker_cgroup_driver) = if req.include_docker
    {
        docker.baseline_metadata().await
    } else {
        (None, None, None)
    };

    let snapshot = HostBaselineSnapshot {
        kernel_release,
        os_arch: std::env::consts::ARCH.to_owned(),
        sysctl,
        systemd_units,
        docker_server_version,
        docker_storage_driver,
        docker_cgroup_driver,
        captured_at: Utc::now(),
    };

    if let Err(err) = snapshot.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: InStreamRedactor::redact_str(&format!(
                "host baseline snapshot validation failed: {err}"
            )),
        };
    }

    AgentResponse::HostBaseline(snapshot)
}

fn collect_proc_baseline(proc_root: &Path) -> (String, BTreeMap<String, String>) {
    let kernel_release = read_bounded_proc_entry(&proc_root.join("sys/kernel/osrelease"))
        .map(|val| {
            val.chars()
                .take(MAX_KERNEL_RELEASE_CHARS)
                .collect::<String>()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| std::env::consts::OS.to_owned());

    let mut sysctl = BTreeMap::new();
    for &(key, rel_path) in BASELINE_SYSCTL_ALLOWLIST
        .iter()
        .take(MAX_HOST_BASELINE_SYSCTL_KEYS)
    {
        if let Some(val) = read_bounded_proc_entry(&proc_root.join(rel_path)) {
            sysctl.insert(key.to_owned(), val);
        }
    }

    (kernel_release, sysctl)
}

fn read_bounded_proc_entry(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }

    let file = File::open(path).ok()?;
    let fd_meta = file.metadata().ok()?;
    let post_meta = fs::symlink_metadata(path).ok()?;
    if post_meta.file_type().is_symlink() || !fd_meta.is_file() {
        return None;
    }

    let mut buf = Vec::new();
    file.take(MAX_SYSCTL_READ_BYTES)
        .read_to_end(&mut buf)
        .ok()?;
    let lossy = String::from_utf8_lossy(&buf);
    let redacted = InStreamRedactor::redact_str(lossy.trim());
    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    Some(trimmed.chars().take(256).collect())
}

async fn collect_systemd_units(
    allowed_systemd_units: &[String],
    systemctl_override: Option<&str>,
) -> BTreeMap<String, String> {
    if allowed_systemd_units.is_empty() {
        return BTreeMap::new();
    }

    let mut seen = HashSet::new();
    let mut validated_units = Vec::new();
    for raw in allowed_systemd_units {
        if validated_units.len() >= MAX_HOST_BASELINE_SYSTEMD_UNITS {
            break;
        }
        let Ok(unit) = ValidatedUnitName::parse(raw.trim()) else {
            continue;
        };
        if seen.insert(unit.as_str().to_owned()) {
            validated_units.push(unit);
        }
    }

    if validated_units.is_empty() {
        return BTreeMap::new();
    }

    #[cfg(target_os = "linux")]
    let systemctl_program: Option<&str> = systemctl_override.or(Some("systemctl"));
    #[cfg(not(target_os = "linux"))]
    let systemctl_program: Option<&str> = systemctl_override;

    let Some(program) = systemctl_program else {
        return validated_units
            .into_iter()
            .map(|u| (u.as_str().to_owned(), "unknown".to_owned()))
            .collect();
    };

    let sem = Arc::new(Semaphore::new(SYSTEMCTL_CONCURRENCY));
    let futures = validated_units.into_iter().map(|unit| {
        let sem = Arc::clone(&sem);
        async move {
            let Ok(_permit) = sem.acquire().await else {
                return (unit.as_str().to_owned(), "unknown".to_owned());
            };
            let state = query_systemctl_is_active(program, &unit).await;
            (unit.as_str().to_owned(), state)
        }
    });

    join_all(futures).await.into_iter().collect()
}

async fn query_systemctl_is_active(program: &str, unit: &ValidatedUnitName) -> String {
    let mut cmd = Command::new(program);
    cmd.args(["is-active", "--", unit.as_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            tracing::debug!(unit = %unit, error = %err, "systemctl is-active spawn skipped/failed");
            return "unknown".to_owned();
        }
    };

    let stdout_pipe = child.stdout.take();
    let exec_fut = async {
        let mut out_buf = Vec::new();
        if let Some(pipe) = stdout_pipe
            && let Err(err) = pipe
                .take(MAX_SYSTEMCTL_STDOUT_BYTES)
                .read_to_end(&mut out_buf)
                .await
        {
            tracing::debug!(unit = %unit, error = %err, "systemctl stdout read error");
        }
        let _status = child.wait().await?;
        Ok::<Vec<u8>, std::io::Error>(out_buf)
    };

    match tokio::time::timeout(SYSTEMCTL_TIMEOUT, exec_fut).await {
        Ok(Ok(bytes)) => {
            let raw = String::from_utf8_lossy(&bytes);
            match raw.trim().to_ascii_lowercase().as_str() {
                "active" => "active".to_owned(),
                "inactive" => "inactive".to_owned(),
                "failed" => "failed".to_owned(),
                _ => "unknown".to_owned(),
            }
        }
        Ok(Err(err)) => {
            tracing::debug!(unit = %unit, error = %err, "systemctl wait error");
            "unknown".to_owned()
        }
        Err(_) => {
            if let Err(err) = child.kill().await {
                tracing::debug!(unit = %unit, error = %err, "failed killing timed-out systemctl");
            }
            if let Err(err) = child.wait().await {
                tracing::debug!(unit = %unit, error = %err, "failed reaping timed-out systemctl");
            }
            "unknown".to_owned()
        }
    }
}
