//! Stage 5 M1 Multi-Host Script Runner wire DTOs, status enums, constants, and validators.

#![forbid(unsafe_code)]

use core::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;
use crate::host_files::validate_host_file_path;
use crate::redactor::InStreamRedactor;
use crate::tunnel::MAX_TUNNEL_FRAME_BYTES;

/// Maximum script body size accepted over wire (`64 KiB`).
pub const MAX_SCRIPT_BODY_BYTES: usize = 64 * 1024;
/// Maximum redacted bytes captured per stream (`stdout` or `stderr`, `256 KiB` each).
pub const MAX_SCRIPT_STREAM_BYTES: usize = 256 * 1024;
/// Maximum combined captured `stdout + stderr` bytes (`512 KiB`).
pub const MAX_SCRIPT_OUTPUT_BYTES: usize = 512 * 1024;
/// Minimum allowed per-run script timeout (`1s`).
pub const MIN_SCRIPT_TIMEOUT_SECS: u16 = 1;
/// Default per-run script timeout (`60s`).
pub const DEFAULT_SCRIPT_TIMEOUT_SECS: u16 = 60;
/// Maximum allowed per-run script timeout (`300s`).
pub const MAX_SCRIPT_TIMEOUT_SECS: u16 = 300;
/// Grace period in seconds between `SIGTERM` and `SIGKILL` sent to the child process group.
pub const SCRIPT_KILL_GRACE_SECS: u64 = 3;
/// Maximum target hosts allowed in a single fleet script run.
pub const MAX_SCRIPT_TARGETS: usize = 200;
/// Grace buffer in seconds before control-plane marks an unresponsive script target stale.
pub const SCRIPT_STALE_GRACE_SECS: u64 = 45;

const fn default_script_timeout_secs() -> u16 {
    DEFAULT_SCRIPT_TIMEOUT_SECS
}

/// Shell interpreter selected for executing a host script.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptShellKind {
    #[default]
    Sh,
    Bash,
}

impl ScriptShellKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sh => "sh",
            Self::Bash => "bash",
        }
    }

    pub const fn unix_binary_path(self) -> &'static str {
        match self {
            Self::Sh => "/bin/sh",
            Self::Bash => "/bin/bash",
        }
    }
}

impl fmt::Display for ScriptShellKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScriptShellKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "sh" => Ok(Self::Sh),
            "bash" => Ok(Self::Bash),
            other => Err(DomainError::InvalidInput(format!(
                "invalid script shell '{other}' (expected sh or bash)"
            ))),
        }
    }
}

impl TryFrom<&str> for ScriptShellKind {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Aggregate fleet execution status for a multi-host script run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptRunStatus {
    Running,
    Succeeded,
    PartialFailure,
    Failed,
    Cancelled,
}

impl ScriptRunStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::PartialFailure => "partial_failure",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

impl fmt::Display for ScriptRunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScriptRunStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "partial_failure" => Ok(Self::PartialFailure),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(DomainError::InvalidInput(format!(
                "invalid script run status '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for ScriptRunStatus {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Per-host execution status inside a multi-host script run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptTargetStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
    Unreachable,
}

impl ScriptTargetStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::Unreachable => "unreachable",
        }
    }

    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Pending | Self::Running)
    }
}

impl fmt::Display for ScriptTargetStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScriptTargetStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "pending" => Ok(Self::Pending),
            "running" => Ok(Self::Running),
            "succeeded" => Ok(Self::Succeeded),
            "failed" => Ok(Self::Failed),
            "timed_out" => Ok(Self::TimedOut),
            "cancelled" => Ok(Self::Cancelled),
            "unreachable" => Ok(Self::Unreachable),
            other => Err(DomainError::InvalidInput(format!(
                "invalid script target status '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for ScriptTargetStatus {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Wire request dispatched to an edge agent to run a bounded script under `AgentCommand::RunHostScript`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunHostScriptRequest {
    pub run_id: Uuid,
    #[serde(default)]
    pub shell: ScriptShellKind,
    pub script: String,
    #[serde(default = "default_script_timeout_secs")]
    pub timeout_secs: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
}

impl RunHostScriptRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.script.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "script body must not be empty".to_owned(),
            ));
        }
        if self.script.len() > MAX_SCRIPT_BODY_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "script body length {} exceeds maximum {MAX_SCRIPT_BODY_BYTES} bytes",
                self.script.len()
            )));
        }
        if self.script.contains('\0') {
            return Err(DomainError::InvalidInput(
                "script body must not contain NUL bytes".to_owned(),
            ));
        }
        if !(MIN_SCRIPT_TIMEOUT_SECS..=MAX_SCRIPT_TIMEOUT_SECS).contains(&self.timeout_secs) {
            return Err(DomainError::InvalidInput(format!(
                "timeout_secs must be between {MIN_SCRIPT_TIMEOUT_SECS} and {MAX_SCRIPT_TIMEOUT_SECS}"
            )));
        }
        if let Some(ref dir) = self.working_dir {
            validate_host_file_path(dir)?;
        }
        Ok(())
    }
}

/// Bounded, redacted outcome returned by an edge agent for `AgentCommand::RunHostScript`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostScriptOutcome {
    pub run_id: Uuid,
    pub status: ScriptTargetStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub stdout: String,
    #[serde(default)]
    pub stderr: String,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    pub duration_ms: u64,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub cancelled: bool,
}

impl HostScriptOutcome {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.stdout.len() > MAX_SCRIPT_STREAM_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "stdout length {} exceeds maximum {MAX_SCRIPT_STREAM_BYTES} bytes",
                self.stdout.len()
            )));
        }
        if self.stderr.len() > MAX_SCRIPT_STREAM_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "stderr length {} exceeds maximum {MAX_SCRIPT_STREAM_BYTES} bytes",
                self.stderr.len()
            )));
        }
        if self.stdout.len().saturating_add(self.stderr.len()) > MAX_SCRIPT_OUTPUT_BYTES {
            return Err(DomainError::InvalidInput(format!(
                "combined script output exceeds maximum {MAX_SCRIPT_OUTPUT_BYTES} bytes"
            )));
        }
        let size = serde_json::to_vec(self)
            .map_err(|err| DomainError::InvalidFrame(err.to_string()))?
            .len();
        if size > MAX_TUNNEL_FRAME_BYTES {
            return Err(DomainError::FrameTooLarge {
                size,
                max: MAX_TUNNEL_FRAME_BYTES,
            });
        }
        Ok(())
    }

    /// Idempotently scrubs stdout and stderr in place via [`InStreamRedactor`].
    pub fn redact_in_place(&mut self) {
        self.stdout = InStreamRedactor::redact_str(&self.stdout);
        self.stderr = InStreamRedactor::redact_str(&self.stderr);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn script_runner_enums_and_constants_match_spec() {
        assert_eq!(MAX_SCRIPT_BODY_BYTES, 64 * 1024);
        assert_eq!(MAX_SCRIPT_STREAM_BYTES, 256 * 1024);
        assert_eq!(MAX_SCRIPT_OUTPUT_BYTES, 512 * 1024);
        assert_eq!(MIN_SCRIPT_TIMEOUT_SECS, 1);
        assert_eq!(DEFAULT_SCRIPT_TIMEOUT_SECS, 60);
        assert_eq!(MAX_SCRIPT_TIMEOUT_SECS, 300);
        assert_eq!(SCRIPT_KILL_GRACE_SECS, 3);
        assert_eq!(MAX_SCRIPT_TARGETS, 200);
        assert_eq!(SCRIPT_STALE_GRACE_SECS, 45);

        assert_eq!(ScriptShellKind::default(), ScriptShellKind::Sh);
        assert_eq!(ScriptShellKind::Sh.unix_binary_path(), "/bin/sh");
        assert_eq!(ScriptShellKind::Bash.unix_binary_path(), "/bin/bash");
        for (shell, wire) in [(ScriptShellKind::Sh, "sh"), (ScriptShellKind::Bash, "bash")] {
            assert_eq!(shell.as_str(), wire);
            assert_eq!(wire.parse::<ScriptShellKind>().unwrap(), shell);
            assert_eq!(
                serde_json::to_string(&shell).unwrap(),
                format!("\"{wire}\"")
            );
        }
        assert!("zsh".parse::<ScriptShellKind>().is_err());

        for (st, wire, terminal) in [
            (ScriptRunStatus::Running, "running", false),
            (ScriptRunStatus::Succeeded, "succeeded", true),
            (ScriptRunStatus::PartialFailure, "partial_failure", true),
            (ScriptRunStatus::Failed, "failed", true),
            (ScriptRunStatus::Cancelled, "cancelled", true),
        ] {
            assert_eq!(st.as_str(), wire);
            assert_eq!(st.is_terminal(), terminal);
            assert_eq!(wire.parse::<ScriptRunStatus>().unwrap(), st);
        }

        for (st, wire, terminal) in [
            (ScriptTargetStatus::Pending, "pending", false),
            (ScriptTargetStatus::Running, "running", false),
            (ScriptTargetStatus::Succeeded, "succeeded", true),
            (ScriptTargetStatus::Failed, "failed", true),
            (ScriptTargetStatus::TimedOut, "timed_out", true),
            (ScriptTargetStatus::Cancelled, "cancelled", true),
            (ScriptTargetStatus::Unreachable, "unreachable", true),
        ] {
            assert_eq!(st.as_str(), wire);
            assert_eq!(st.is_terminal(), terminal);
            assert_eq!(wire.parse::<ScriptTargetStatus>().unwrap(), st);
        }
    }

    #[test]
    fn run_host_script_request_and_outcome_enforce_bounds() {
        let valid = RunHostScriptRequest {
            run_id: Uuid::new_v4(),
            shell: ScriptShellKind::Bash,
            script: "echo ok".into(),
            timeout_secs: DEFAULT_SCRIPT_TIMEOUT_SECS,
            working_dir: Some("/tmp".into()),
        };
        assert!(valid.validate().is_ok());

        for bad in [
            RunHostScriptRequest {
                script: "   \n ".into(),
                ..valid.clone()
            },
            RunHostScriptRequest {
                script: "a".repeat(MAX_SCRIPT_BODY_BYTES + 1),
                ..valid.clone()
            },
            RunHostScriptRequest {
                script: "echo \0 hi".into(),
                ..valid.clone()
            },
            RunHostScriptRequest {
                timeout_secs: 0,
                ..valid.clone()
            },
            RunHostScriptRequest {
                timeout_secs: MAX_SCRIPT_TIMEOUT_SECS + 1,
                ..valid.clone()
            },
        ] {
            assert_eq!(
                bad.validate().unwrap_err().error_code(),
                ErrorCode::InvalidInput
            );
        }

        let traversal = RunHostScriptRequest {
            working_dir: Some("../../etc".into()),
            ..valid
        };
        assert_eq!(
            traversal.validate().unwrap_err().error_code(),
            ErrorCode::Forbidden
        );

        let oversize_out = HostScriptOutcome {
            run_id: Uuid::new_v4(),
            status: ScriptTargetStatus::Succeeded,
            exit_code: Some(0),
            stdout: "x".repeat(MAX_SCRIPT_STREAM_BYTES + 1),
            stderr: String::new(),
            stdout_truncated: true,
            stderr_truncated: false,
            duration_ms: 10,
            timed_out: false,
            cancelled: false,
        };
        assert!(oversize_out.validate().is_err());
    }
}
