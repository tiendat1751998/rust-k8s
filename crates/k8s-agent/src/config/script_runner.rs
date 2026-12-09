//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 5 M1 Multi-Host Script Runner.

use std::collections::HashMap;
#[cfg(windows)]
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail, ensure};

/// Script runner is strictly fail-closed unless explicitly opted in.
pub const DEFAULT_ENABLE_SCRIPT_RUNNER: bool = false;
/// Default max simultaneous host scripts per agent.
pub const DEFAULT_SCRIPT_MAX_CONCURRENT: usize = 4;
/// Minimum permitted `AGENT_SCRIPT_MAX_CONCURRENT`.
pub const MIN_SCRIPT_MAX_CONCURRENT: usize = 1;
/// Maximum permitted `AGENT_SCRIPT_MAX_CONCURRENT`.
pub const MAX_SCRIPT_MAX_CONCURRENT: usize = 16;

/// Grace period between `SIGTERM` and `SIGKILL` sent to the child process group.
pub const SCRIPT_KILL_GRACE: Duration = Duration::from_secs(common::SCRIPT_KILL_GRACE_SECS);
/// Poll interval while waiting for surviving process-group grandchildren to exit after `SIGTERM`.
pub const SCRIPT_PGID_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Bounded drain budget for stdout/stderr pipes after child termination.
pub const SCRIPT_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Minimal safe `PATH` exported to child scripts on Unix after `.env_clear()`.
pub const SAFE_SCRIPT_PATH_UNIX: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Minimal safe `HOME` exported to child scripts on Unix after `.env_clear()`.
pub const SAFE_SCRIPT_HOME_UNIX: &str = "/tmp";
/// Minimal safe `LANG` exported to child scripts on Unix after `.env_clear()`.
pub const SAFE_SCRIPT_LANG: &str = "C.UTF-8";

#[cfg(windows)]
const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = r"C:\Windows";

/// Validated agent-local configuration for the Multi-Host Script Runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptRunnerAgentConfig {
    pub enabled: bool,
    pub max_concurrent: usize,
    #[cfg(windows)]
    pub windows_system_root: PathBuf,
}

/// Parses Stage 5 M1 Script Runner env vars from `map`.
pub(crate) fn parse_script_runner_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<ScriptRunnerAgentConfig> {
    let enabled = parse_bool_default(
        map.remove("AGENT_ENABLE_SCRIPT_RUNNER"),
        DEFAULT_ENABLE_SCRIPT_RUNNER,
        "AGENT_ENABLE_SCRIPT_RUNNER",
    )?;
    let max_concurrent = parse_usize_range(
        map.remove("AGENT_SCRIPT_MAX_CONCURRENT"),
        DEFAULT_SCRIPT_MAX_CONCURRENT,
        MIN_SCRIPT_MAX_CONCURRENT,
        MAX_SCRIPT_MAX_CONCURRENT,
        "AGENT_SCRIPT_MAX_CONCURRENT",
    )?;
    #[cfg(windows)]
    let windows_system_root = map
        .get("SYSTEMROOT")
        .or_else(|| map.get("SystemRoot"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT));

    Ok(ScriptRunnerAgentConfig {
        enabled,
        max_concurrent,
        #[cfg(windows)]
        windows_system_root,
    })
}

fn parse_bool_default(
    raw: Option<String>,
    default_val: bool,
    var_name: &str,
) -> anyhow::Result<bool> {
    let Some(val) = raw else {
        return Ok(default_val);
    };
    match val.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default_val),
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        other => bail!("{var_name} must be true/false/1/0, got '{other}'"),
    }
}

fn parse_usize_range(
    raw: Option<String>,
    default_val: usize,
    min: usize,
    max: usize,
    var_name: &str,
) -> anyhow::Result<usize> {
    let val = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v
            .parse::<usize>()
            .with_context(|| format!("{var_name} must be a positive integer"))?,
        None => default_val,
    };
    ensure!(
        (min..=max).contains(&val),
        "{var_name} must be within {min}..={max}, got {val}"
    );
    Ok(val)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn script_runner_config_defaults_fail_closed_and_enforces_bounds() {
        let mut empty = HashMap::new();
        let def = parse_script_runner_config(&mut empty).unwrap();
        assert!(!def.enabled);
        assert_eq!(def.max_concurrent, DEFAULT_SCRIPT_MAX_CONCURRENT);

        let mut enabled_map = HashMap::from([
            ("AGENT_ENABLE_SCRIPT_RUNNER".to_owned(), "true".to_owned()),
            ("AGENT_SCRIPT_MAX_CONCURRENT".to_owned(), "8".to_owned()),
        ]);
        let cfg = parse_script_runner_config(&mut enabled_map).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.max_concurrent, 8);

        for bad_bool in ["yes", "enabled", "2"] {
            let mut m =
                HashMap::from([("AGENT_ENABLE_SCRIPT_RUNNER".to_owned(), bad_bool.to_owned())]);
            assert!(parse_script_runner_config(&mut m).is_err());
        }
        for bad_max in ["0", "17", "abc", "-1"] {
            let mut m =
                HashMap::from([("AGENT_SCRIPT_MAX_CONCURRENT".to_owned(), bad_max.to_owned())]);
            assert!(parse_script_runner_config(&mut m).is_err());
        }
    }
}
