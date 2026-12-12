//! Tier-1 safe child-process environment allowlist and PGID reap timings (SEC-P1-3).

use std::ffi::OsString;
use std::time::Duration;

/// Allowlisted environment keys copied from the agent process after `Command::env_clear()`.
pub const SAFE_CHILD_ENV_KEYS: &[&str] = &[
    "PATH", "HOME", "TERM", "LANG", "LC_ALL", "USER", "LOGNAME", "SHELL", "COLUMNS", "LINES",
];

/// Fallback POSIX `PATH` used when `PATH` is absent from the agent process environment.
pub const DEFAULT_SAFE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Graceful `SIGTERM` window before escalating to `SIGKILL` when reaping an interactive PTY child process group.
pub const CHILD_PGID_REAP_GRACE: Duration = Duration::from_millis(500);

/// Default `SIGTERM -> 3s -> SIGKILL` grace window for streaming/batch subprocess process-group reaping.
pub const DEFAULT_PROCESS_GROUP_KILL_GRACE: Duration = Duration::from_secs(3);

/// Non-blocking poll interval while checking whether a child process group has exited after `SIGTERM`.
pub const CHILD_PGID_REAP_POLL: Duration = Duration::from_millis(25);

/// Coalescing flush interval (`100ms`) for streaming subprocess stdout/stderr chunks.
pub const STREAM_COALESCE_INTERVAL: Duration = Duration::from_millis(100);

/// Coalescing byte threshold (`16 KiB`, strictly `<= 32 KiB` chunk cap) for streaming subprocess output.
pub const STREAM_COALESCE_FLUSH_BYTES: usize = 16_384;

/// Pipe drain grace after normal subprocess exit so trailing buffered output flushes before `Done`.
pub const STREAM_PIPE_DRAIN_NORMAL: Duration = Duration::from_millis(500);

/// Pipe drain grace after forceful cancellation/timeout reap.
pub const STREAM_PIPE_DRAIN_KILLED: Duration = Duration::from_millis(50);

/// Hard wall-time cap (`30m`) for live `follow=true` streaming journal/log tail sessions.
pub const STREAM_FOLLOW_MAX_DURATION: Duration = Duration::from_secs(30 * 60);

/// Hard timeout (`30s`) for one-shot (`follow=false`) streaming journalctl reads.
pub const STREAM_JOURNAL_ONESHOT_TIMEOUT: Duration = Duration::from_secs(30);

/// Hard timeout (`30s`) for one-shot (`follow=false`) streaming Docker container log reads.
pub const STREAM_DOCKER_LOGS_ONESHOT_TIMEOUT: Duration = Duration::from_secs(30);

/// Bounded pipe drain grace (`500ms`) after subprocess exit so leaked-FD grandchildren cannot deadlock semaphores.
pub const PIPE_DRAIN_BOUNDED_GRACE: Duration = Duration::from_millis(500);

/// Maximum concurrent active streaming RPC sessions per agent (`<= 20 MiB` RSS bound).
pub const MAX_ACTIVE_STREAMS: usize = 16;

/// Maximum concurrent active tail streams (`StreamDockerLogs` + `StreamHostJournal`) per agent.
pub const MAX_TAIL_STREAMS: usize = 8;

/// Default agent tunnel heartbeat cadence (`15s`).
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Default server silence disconnect threshold (`45s`).
pub const DEFAULT_SERVER_SILENCE_TIMEOUT: Duration = Duration::from_secs(45);

/// Default outbound tunnel TCP/TLS/WS connect timeout (`10s`).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default maximum reconnect backoff (`30s`).
pub const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Default periodic S3 cold log archive shipper cadence (`60s`).
pub const DEFAULT_LOG_ARCHIVE_INTERVAL: Duration = Duration::from_secs(60);

/// Lower bound (`10ms`) for test-only archive shipper interval overrides.
#[cfg(any(test, feature = "test-support"))]
pub const MIN_TEST_ARCHIVE_INTERVAL: Duration = Duration::from_millis(10);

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
