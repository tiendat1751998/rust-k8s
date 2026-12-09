//! Safe POSIX process signaling with permanent critical-PID denylist and `/proc/<pid>/stat` PID-reuse defense.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use chrono::Utc;
#[cfg(unix)]
use common::HostProcessSignaled;
use common::{
    AgentResponse, ErrorCode, HostProcessSignal, LINUX_PF_KTHREAD, SignalHostProcessRequest,
};

use crate::host_telemetry::{ParsedPidStat, parse_proc_pid_stat};

use super::sanitize_single_line;

const CRITICAL_PROCESS_NAMES: &[&str] = &[
    "init",
    "systemd",
    "sshd",
    "dbus-daemon",
    "dbus-broker",
    "k8s-agent",
    "kthreadd",
];

/// Returns `true` when `comm` matches a permanently protected critical host daemon.
pub fn is_protected_process_comm(comm: &str) -> bool {
    let lower = comm.trim().to_ascii_lowercase();
    CRITICAL_PROCESS_NAMES.contains(&lower.as_str())
        || lower.starts_with("systemd-")
        || lower.starts_with("openssh")
        || lower.starts_with("dbus-")
        || lower.starts_with("sshd")
}

/// Sanitizes `/proc/<pid>/stat` process `comm` into a safe single-line label with `"unknown"` fallback.
pub fn sanitize_process_name(raw: &str) -> String {
    let cleaned = sanitize_single_line(raw, 256);
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

/// Validates critical PID denylist + `/proc/<pid>/stat` `start_time_ticks` CAS, then delivers POSIX signal via `rustix`.
pub async fn signal_host_process(proc_root: &Path, req: SignalHostProcessRequest) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    if req.pid <= 1 || req.pid == std::process::id() {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!(
                "signaling critical or self PID {} is permanently forbidden",
                req.pid
            ),
        };
    }
    if req.pid == 2 {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "signaling kernel thread PID 2 (kthreadd) is permanently forbidden".to_owned(),
        };
    }

    let proc_dir = proc_root.to_path_buf();
    let res = tokio::task::spawn_blocking(move || verify_and_signal_blocking(&proc_dir, req)).await;
    match res {
        Ok(resp) => resp,
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("process signal worker join failed: {err}"),
        },
    }
}

fn read_pid_stat(proc_root: &Path, pid: u32) -> Result<ParsedPidStat, (ErrorCode, String)> {
    let stat_path: PathBuf = proc_root.join(pid.to_string()).join("stat");
    let raw = match std::fs::read_to_string(&stat_path) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err((
                ErrorCode::NotFound,
                format!("process PID {pid} does not exist"),
            ));
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err((
                ErrorCode::Forbidden,
                format!("permission denied inspecting PID {pid}"),
            ));
        }
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                format!("failed reading /proc/{pid}/stat: {err}"),
            ));
        }
    };
    parse_proc_pid_stat(&raw).ok_or_else(|| {
        (
            ErrorCode::InternalError,
            format!("unable to parse /proc/{pid}/stat"),
        )
    })
}

fn verify_target_process(
    proc_root: &Path,
    req: SignalHostProcessRequest,
) -> Result<(ParsedPidStat, u64), (ErrorCode, String)> {
    let parsed = read_pid_stat(proc_root, req.pid)?;
    let safe_name = sanitize_process_name(&parsed.name);
    if parsed.pid <= 1
        || parsed.pid == std::process::id()
        || parsed.pid == 2
        || parsed.ppid == 2
        || (parsed.flags & LINUX_PF_KTHREAD) != 0
    {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "signaling kernel thread or protected PID {} (`{safe_name}`) is permanently forbidden",
                parsed.pid
            ),
        ));
    }
    if is_protected_process_comm(&parsed.name) {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "signaling critical daemon `{safe_name}` (PID {}) is permanently forbidden",
                parsed.pid
            ),
        ));
    }
    let Some(actual_ticks) = parsed.start_time_ticks else {
        return Err((
            ErrorCode::InternalError,
            format!("missing start_time_ticks in /proc/{}/stat", req.pid),
        ));
    };
    if actual_ticks != req.expected_start_time_ticks {
        return Err((
            ErrorCode::Conflict,
            format!(
                "PID {} was recycled (expected start_time_ticks {}, observed {})",
                req.pid, req.expected_start_time_ticks, actual_ticks
            ),
        ));
    }
    Ok((parsed, actual_ticks))
}

fn verify_and_signal_blocking(proc_root: &Path, req: SignalHostProcessRequest) -> AgentResponse {
    let (parsed, actual_ticks) = match verify_target_process(proc_root, req) {
        Ok(ok) => ok,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };

    #[cfg(unix)]
    {
        use rustix::io::Errno;
        use rustix::process::{Pid, Signal, kill_process};

        let Ok(raw_pid) = i32::try_from(req.pid) else {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "pid exceeds POSIX signed 32-bit range".to_owned(),
            };
        };
        let Some(rustix_pid) = Pid::from_raw(raw_pid) else {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "pid must be non-zero".to_owned(),
            };
        };
        let rustix_sig = match req.signal {
            HostProcessSignal::Sigterm => Signal::TERM,
            HostProcessSignal::Sigkill => Signal::KILL,
            HostProcessSignal::Sighup => Signal::HUP,
            HostProcessSignal::Sigint => Signal::INT,
            HostProcessSignal::Sigusr1 => Signal::USR1,
            HostProcessSignal::Sigusr2 => Signal::USR2,
        };

        // Re-verify start_time_ticks immediately before syscall to narrow TOCTOU window.
        if let Err((code, message)) = verify_target_process(proc_root, req) {
            return AgentResponse::Error { code, message };
        }

        match kill_process(rustix_pid, rustix_sig) {
            Ok(()) => AgentResponse::HostProcessSignaled(HostProcessSignaled {
                pid: req.pid,
                name: sanitize_process_name(&parsed.name),
                signal: req.signal,
                start_time_ticks: actual_ticks,
                signaled_at: Utc::now(),
            }),
            Err(Errno::SRCH) => AgentResponse::Error {
                code: ErrorCode::NotFound,
                message: format!("process PID {} exited before signal delivery", req.pid),
            },
            Err(Errno::PERM) => AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: format!("permission denied signaling PID {}", req.pid),
            },
            Err(err) => AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("failed signaling PID {}: {err}", req.pid),
            },
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (parsed, actual_ticks, HostProcessSignal::Sigterm);
        AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: POSIX process signaling requires Unix/Linux".to_owned(),
        }
    }
}
