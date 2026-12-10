//! Tier-1 safe child-process environment allowlist and PGID reap timings (SEC-P1-3).

use std::ffi::OsString;
use std::time::Duration;

/// Allowlisted environment keys copied from the agent process after `Command::env_clear()`.
pub const SAFE_CHILD_ENV_KEYS: &[&str] = &[
    "PATH", "HOME", "TERM", "LANG", "LC_ALL", "USER", "LOGNAME", "SHELL", "COLUMNS", "LINES",
];

/// Fallback POSIX `PATH` used when `PATH` is absent from the agent process environment.
pub const DEFAULT_SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Graceful `SIGTERM` window before escalating to `SIGKILL` when reaping a child process group.
pub const CHILD_PGID_REAP_GRACE: Duration = Duration::from_millis(500);

/// Non-blocking poll interval while checking whether a child process group has exited after `SIGTERM`.
pub const CHILD_PGID_REAP_POLL: Duration = Duration::from_millis(25);

/// Minimal environment keys copied for `systemctl`/`journalctl` subprocesses after `Command::env_clear()`.
pub const MINIMAL_SYSTEMD_ENV_KEYS: &[&str] = &["PATH", "LANG", "LC_ALL"];

/// Collects ONLY allowlisted safe environment variables from the current process, guaranteeing
/// a safe `PATH` fallback (and preserving minimal Windows system paths so child binaries load).
pub fn collect_safe_child_env() -> Vec<(String, OsString)> {
    collect_env_allowlist(SAFE_CHILD_ENV_KEYS)
}

/// Collects minimal safe environment variables (`PATH` with fallback, `LANG`, `LC_ALL`) for systemd/journal CLI calls.
pub fn collect_minimal_systemd_env() -> Vec<(String, OsString)> {
    collect_env_allowlist(MINIMAL_SYSTEMD_ENV_KEYS)
}

fn collect_env_allowlist(keys: &[&str]) -> Vec<(String, OsString)> {
    let mut out = Vec::with_capacity(keys.len() + 3);
    let mut has_path = false;
    for &key in keys {
        if let Some(val) = std::env::var_os(key)
            && !val.is_empty()
        {
            if key == "PATH" {
                has_path = true;
            }
            out.push((key.to_owned(), val));
        }
    }
    if !has_path {
        out.push(("PATH".to_owned(), OsString::from(DEFAULT_SAFE_PATH)));
    }
    #[cfg(windows)]
    {
        for win_key in ["SYSTEMROOT", "TEMP", "TMP"] {
            if let Some(val) = std::env::var_os(win_key)
                && !val.is_empty()
            {
                out.push((win_key.to_owned(), val));
            }
        }
    }
    out
}
