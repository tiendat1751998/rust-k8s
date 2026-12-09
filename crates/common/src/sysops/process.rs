//! Host process signaling DTOs and PID-reuse-safe contracts (`SignalHostProcess`).

use core::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::DomainError;

use super::{check_sysops_json_frame_bound, validate_single_line_field};

/// Closed set of POSIX signals permitted for `SignalHostProcess`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HostProcessSignal {
    Sigterm,
    Sigkill,
    Sighup,
    Sigint,
    Sigusr1,
    Sigusr2,
}

impl HostProcessSignal {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sigterm => "SIGTERM",
            Self::Sigkill => "SIGKILL",
            Self::Sighup => "SIGHUP",
            Self::Sigint => "SIGINT",
            Self::Sigusr1 => "SIGUSR1",
            Self::Sigusr2 => "SIGUSR2",
        }
    }

    pub const fn signal_number(self) -> i32 {
        match self {
            Self::Sighup => 1,
            Self::Sigint => 2,
            Self::Sigkill => 9,
            Self::Sigusr1 => 10,
            Self::Sigusr2 => 12,
            Self::Sigterm => 15,
        }
    }
}

impl fmt::Display for HostProcessSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for HostProcessSignal {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SIGTERM" | "TERM" => Ok(Self::Sigterm),
            "SIGKILL" | "KILL" => Ok(Self::Sigkill),
            "SIGHUP" | "HUP" => Ok(Self::Sighup),
            "SIGINT" | "INT" => Ok(Self::Sigint),
            "SIGUSR1" | "USR1" => Ok(Self::Sigusr1),
            "SIGUSR2" | "USR2" => Ok(Self::Sigusr2),
            other => Err(DomainError::InvalidInput(format!(
                "unsupported host process signal '{other}'"
            ))),
        }
    }
}

impl TryFrom<&str> for HostProcessSignal {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Request to signal a non-critical host process after verifying its `/proc/<pid>/stat` start time ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalHostProcessRequest {
    pub pid: u32,
    pub expected_start_time_ticks: u64,
    pub signal: HostProcessSignal,
}

impl SignalHostProcessRequest {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.pid == 0 {
            return Err(DomainError::InvalidInput(
                "pid must be greater than 0".to_owned(),
            ));
        }
        if self.pid == 1 {
            return Err(DomainError::Forbidden(
                "signaling PID 1 (init/systemd) is permanently forbidden".to_owned(),
            ));
        }
        if i32::try_from(self.pid).is_err() {
            return Err(DomainError::InvalidInput(
                "pid exceeds POSIX signed 32-bit range".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Confirmation envelope returned when `SignalHostProcess` delivers a POSIX signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostProcessSignaled {
    pub pid: u32,
    pub name: String,
    pub signal: HostProcessSignal,
    pub start_time_ticks: u64,
    pub signaled_at: DateTime<Utc>,
}

impl HostProcessSignaled {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.pid <= 1 {
            return Err(DomainError::InvalidInput(
                "signaled pid must be > 1".to_owned(),
            ));
        }
        validate_single_line_field("name", &self.name, 1, 256)?;
        check_sysops_json_frame_bound(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn signal_enum_roundtrips_and_rejects_pid_zero_and_one() {
        for (sig, wire, num) in [
            (HostProcessSignal::Sigterm, "SIGTERM", 15),
            (HostProcessSignal::Sigkill, "SIGKILL", 9),
            (HostProcessSignal::Sighup, "SIGHUP", 1),
            (HostProcessSignal::Sigint, "SIGINT", 2),
            (HostProcessSignal::Sigusr1, "SIGUSR1", 10),
            (HostProcessSignal::Sigusr2, "SIGUSR2", 12),
        ] {
            assert_eq!(sig.as_str(), wire);
            assert_eq!(sig.signal_number(), num);
            assert_eq!(wire.parse::<HostProcessSignal>().unwrap(), sig);
            assert_eq!(serde_json::to_string(&sig).unwrap(), format!("\"{wire}\""));
        }
        assert!("SIGSTOP".parse::<HostProcessSignal>().is_err());

        assert_eq!(
            SignalHostProcessRequest {
                pid: 0,
                expected_start_time_ticks: 100,
                signal: HostProcessSignal::Sigterm,
            }
            .validate()
            .unwrap_err()
            .error_code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            SignalHostProcessRequest {
                pid: 1,
                expected_start_time_ticks: 100,
                signal: HostProcessSignal::Sigkill,
            }
            .validate()
            .unwrap_err()
            .error_code(),
            ErrorCode::Forbidden
        );
    }
}
