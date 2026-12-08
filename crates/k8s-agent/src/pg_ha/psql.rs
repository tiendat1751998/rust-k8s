//! Shell-free `psql` subprocess isolation, bounded pipe capture, and `-F '|'` row parsing.

use std::ffi::OsStr;
use std::io::ErrorKind;
use std::process::Stdio;
use std::time::Duration;

use common::{ErrorCode, InStreamRedactor, MAX_PG_REPLICAS, PgReplicaPeerStat};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::pg_ha::DEFAULT_PG_HA_CONNECT_TIMEOUT_SECS;

use super::dsn::{PgHaResult, SecretScrubContext, truncate_utf8_chars};

pub(super) const MAX_SHORT_FIELD_LEN: usize = 128;
pub(super) const MAX_LSN_LEN: usize = 64;
pub(super) const MAX_STATE_LEN: usize = 64;
pub(super) const MAX_MESSAGE_LEN: usize = 512;
const MAX_PSQL_OUTPUT_BYTES: usize = 256 * 1024;

const INHERITED_PG_ENV_TO_CLEAR: &[&str] = &[
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGSSLKEYLOGFILE",
    "PGSSLPASSWORD",
    "PGSSLCRL",
    "PGSSLCRLDIR",
    "PGREQUIREPEER",
    "PGREQUIREAUTH",
    "PGCHANNELBINDING",
    "PGGSSENCMODE",
    "PGGSSLIB",
    "PGKRBSRVNAME",
    "PGREALM",
    "PGTARGETSESSIONATTRS",
    "PGSERVICE",
    "PGSERVICEFILE",
    "PGSYSCONFDIR",
    "PGOPTIONS",
    "PGAPPNAME",
    "PGCONNECT_TIMEOUT",
    "PSQLRC",
    "PSQL_HISTORY",
];

/// Parsed single-row PostgreSQL primary/standby replication overview returned by `psql`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgOverviewRow {
    pub is_in_recovery: bool,
    pub pg_version: String,
    pub current_or_receive_lsn: String,
    pub replay_lsn: Option<String>,
    pub replay_lag_bytes: i64,
    pub wal_receiver_status: Option<String>,
}

struct ChildTaskAbortGuard<T>(Option<JoinHandle<T>>);

impl<T> ChildTaskAbortGuard<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self(Some(handle))
    }

    async fn join(&mut self) -> Result<Option<T>, tokio::task::JoinError> {
        match self.0.take() {
            Some(handle) => handle.await.map(Some),
            None => Ok(None),
        }
    }

    fn abort(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl<T> Drop for ChildTaskAbortGuard<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

fn is_inherited_libpq_env_key(key: &OsStr) -> bool {
    let bytes = key.as_encoded_bytes();
    bytes
        .get(..2)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"PG"))
        || bytes
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"PSQL"))
}

pub(super) async fn run_psql_query(
    psql_bin: &str,
    env_pairs: &[(String, Zeroizing<String>)],
    scrub_ctx: &SecretScrubContext,
    sql: &str,
    timeout: Duration,
) -> PgHaResult<Zeroizing<String>> {
    let mut cmd = Command::new(psql_bin);
    for key in INHERITED_PG_ENV_TO_CLEAR {
        cmd.env_remove(key);
    }
    for (env_key, _) in std::env::vars_os() {
        if is_inherited_libpq_env_key(&env_key) {
            cmd.env_remove(env_key);
        }
    }
    for (k, v) in env_pairs {
        cmd.env(k, v.as_str());
    }
    cmd.env("PGCONNECT_TIMEOUT", DEFAULT_PG_HA_CONNECT_TIMEOUT_SECS);
    cmd.args([
        "-X",
        "-A",
        "-t",
        "-F",
        "|",
        "--no-password",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err((
                ErrorCode::AgentUnreachable,
                format!("RUNTIME_UNAVAILABLE: {psql_bin} is not installed"),
            ));
        }
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                scrub_ctx.scrub_error(&format!("failed to spawn psql: {err}")),
            ));
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let mut stdout_task = ChildTaskAbortGuard::new(tokio::spawn(read_bounded_stream(stdout_pipe)));
    let mut stderr_task = ChildTaskAbortGuard::new(tokio::spawn(read_bounded_stream(stderr_pipe)));

    let wait_res = tokio::time::timeout(timeout, async {
        let status = child.wait().await?;
        let (stdout_bytes, stdout_overflowed) = match stdout_task.join().await {
            Ok(Some(res)) => res?,
            Ok(None) => (Zeroizing::new(Vec::new()), false),
            Err(err) => {
                tracing::debug!(error = %err, "psql stdout task join error");
                (Zeroizing::new(Vec::new()), false)
            }
        };
        let (stderr_bytes, _) = match stderr_task.join().await {
            Ok(Some(res)) => res?,
            Ok(None) => (Zeroizing::new(Vec::new()), false),
            Err(err) => {
                tracing::debug!(error = %err, "psql stderr task join error");
                (Zeroizing::new(Vec::new()), false)
            }
        };
        Ok::<_, std::io::Error>((status, stdout_bytes, stdout_overflowed, stderr_bytes))
    })
    .await;

    let (status, stdout_bytes, stdout_overflowed, stderr_bytes) = match wait_res {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            return Err((
                ErrorCode::InternalError,
                scrub_ctx.scrub_error(&format!("psql wait error: {err}")),
            ));
        }
        Err(_) => {
            stdout_task.abort();
            stderr_task.abort();
            if let Err(err) = child.kill().await {
                tracing::debug!(error = %err, "failed killing timed-out psql child");
            }
            if let Err(err) = child.wait().await {
                tracing::debug!(error = %err, "failed reaping timed-out psql child");
            }
            return Err((
                ErrorCode::UpstreamTimeout,
                format!("psql command timed out after {}ms", timeout.as_millis()),
            ));
        }
    };

    if !status.success() {
        let stderr_lossy = Zeroizing::new(String::from_utf8_lossy(&stderr_bytes).into_owned());
        let stdout_lossy = Zeroizing::new(String::from_utf8_lossy(&stdout_bytes).into_owned());
        let raw_detail = if stderr_lossy.trim().is_empty() {
            stdout_lossy.as_str()
        } else {
            stderr_lossy.as_str()
        };
        let scrubbed = scrub_ctx.scrub_error(raw_detail);
        return Err((
            ErrorCode::InternalError,
            format!(
                "psql exited with code {}: {}",
                status.code().unwrap_or(-1),
                scrubbed
            ),
        ));
    }

    if stdout_overflowed {
        return Err((
            ErrorCode::InternalError,
            format!("psql stdout exceeded {MAX_PSQL_OUTPUT_BYTES} byte cap"),
        ));
    }

    Ok(Zeroizing::new(
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
    ))
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    pipe: Option<R>,
) -> Result<(Zeroizing<Vec<u8>>, bool), std::io::Error> {
    let Some(mut reader) = pipe else {
        return Ok((Zeroizing::new(Vec::new()), false));
    };
    let mut captured = Zeroizing::new(Vec::new());
    let mut scratch = Zeroizing::new([0u8; 8192]);
    let mut overflowed = false;
    loop {
        let n = reader.read(scratch.as_mut_slice()).await?;
        if n == 0 {
            break;
        }
        let remaining = MAX_PSQL_OUTPUT_BYTES.saturating_sub(captured.len());
        if remaining > 0 {
            let take = n.min(remaining);
            captured.extend_from_slice(&scratch[..take]);
            if take < n {
                overflowed = true;
            }
        } else {
            overflowed = true;
        }
    }
    Ok((captured, overflowed))
}

/// Parses the single-row `psql -X -A -t -F '|'` replication overview into [`PgOverviewRow`].
pub fn parse_pg_overview_row(stdout: &str) -> PgHaResult<PgOverviewRow> {
    let first_line = first_non_empty_line(stdout).ok_or_else(|| {
        (
            ErrorCode::InternalError,
            "psql replication overview returned empty output".to_owned(),
        )
    })?;
    let cols: Vec<&str> = first_line.split('|').collect();
    if cols.len() != 6 {
        return Err((
            ErrorCode::InternalError,
            format!(
                "psql replication overview returned malformed row (expected 6 columns, got {})",
                cols.len()
            ),
        ));
    }

    let is_in_recovery = parse_pg_bool(cols[0], "pg_is_in_recovery()")?;
    let pg_version = sanitize_printable(cols[1], MAX_SHORT_FIELD_LEN);
    if pg_version.is_empty() {
        return Err((
            ErrorCode::InternalError,
            "psql replication overview returned empty pg_version".to_owned(),
        ));
    }

    let current_or_receive_lsn = sanitize_printable(cols[2], MAX_LSN_LEN);
    if current_or_receive_lsn.is_empty() {
        return Err((
            ErrorCode::InternalError,
            "psql replication overview returned empty LSN".to_owned(),
        ));
    }

    let replay_lsn = if is_in_recovery {
        let cleaned = sanitize_printable(cols[3], MAX_LSN_LEN);
        (!cleaned.is_empty()).then_some(cleaned)
    } else {
        None
    };

    let raw_lag: i64 = cols[4].trim().parse().map_err(|_| {
        (
            ErrorCode::InternalError,
            "psql replication overview returned invalid replay_lag_bytes".to_owned(),
        )
    })?;
    let replay_lag_bytes = if is_in_recovery { raw_lag.max(0) } else { 0 };

    let wal_receiver_status = if is_in_recovery {
        let cleaned = sanitize_printable(cols[5], MAX_SHORT_FIELD_LEN);
        (!cleaned.is_empty()).then_some(cleaned)
    } else {
        None
    };

    Ok(PgOverviewRow {
        is_in_recovery,
        pg_version,
        current_or_receive_lsn,
        replay_lsn,
        replay_lag_bytes,
        wal_receiver_status,
    })
}

/// Parses `psql -X -A -t -F '|'` rows from `pg_stat_replication` capped at [`MAX_PG_REPLICAS`].
pub fn parse_pg_replica_peers(stdout: &str) -> PgHaResult<Vec<PgReplicaPeerStat>> {
    let mut peers = Vec::new();
    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if peers.len() >= MAX_PG_REPLICAS {
            break;
        }
        let cols: Vec<&str> = line.split('|').collect();
        if cols.len() != 5 {
            return Err((
                ErrorCode::InternalError,
                format!(
                    "pg_stat_replication returned malformed row (expected 5 columns, got {})",
                    cols.len()
                ),
            ));
        }

        let client_addr_clean = sanitize_printable(cols[1], MAX_SHORT_FIELD_LEN);
        let client_addr = (!client_addr_clean.is_empty()).then_some(client_addr_clean);

        let mut application_name = sanitize_printable(cols[0], MAX_SHORT_FIELD_LEN);
        if application_name.is_empty() {
            application_name = client_addr.clone().unwrap_or_else(|| "replica".to_owned());
        }

        let state = sanitize_printable(cols[2], MAX_STATE_LEN);
        if state.is_empty() {
            return Err((
                ErrorCode::InternalError,
                "pg_stat_replication row missing replica state".to_owned(),
            ));
        }

        let sync_state = sanitize_printable(cols[3], MAX_STATE_LEN);
        if sync_state.is_empty() {
            return Err((
                ErrorCode::InternalError,
                "pg_stat_replication row missing sync_state".to_owned(),
            ));
        }

        let replay_lag_bytes = cols[4]
            .trim()
            .parse::<i64>()
            .map_err(|_| {
                (
                    ErrorCode::InternalError,
                    "pg_stat_replication row returned invalid replay_lag_bytes".to_owned(),
                )
            })?
            .max(0);

        peers.push(PgReplicaPeerStat {
            application_name,
            client_addr,
            state,
            sync_state,
            replay_lag_bytes,
        });
    }
    Ok(peers)
}

/// Parses Step 1 `SELECT pg_is_in_recovery()` precheck output.
pub fn parse_pg_promote_precheck(stdout: &str) -> PgHaResult<bool> {
    let line = first_non_empty_line(stdout).ok_or_else(|| {
        (
            ErrorCode::InternalError,
            "pg_is_in_recovery() precheck returned empty output".to_owned(),
        )
    })?;
    parse_pg_bool(line, "pg_is_in_recovery()")
}

/// Parses Step 2 `SELECT pg_promote(true, <wait_secs>)` boolean result.
pub fn parse_pg_promote_exec(stdout: &str) -> PgHaResult<bool> {
    let line = first_non_empty_line(stdout).ok_or_else(|| {
        (
            ErrorCode::InternalError,
            "pg_promote() returned empty output".to_owned(),
        )
    })?;
    parse_pg_bool(line, "pg_promote()")
}

/// Parses Step 3 post-promote `SELECT pg_is_in_recovery(), <lsn>` output.
pub fn parse_pg_promote_postcheck(stdout: &str) -> PgHaResult<(bool, Option<String>)> {
    let line = first_non_empty_line(stdout).ok_or_else(|| {
        (
            ErrorCode::InternalError,
            "post-promote verification returned empty output".to_owned(),
        )
    })?;
    let (recovery_raw, lsn_raw) = line.split_once('|').ok_or_else(|| {
        (
            ErrorCode::InternalError,
            "post-promote verification returned malformed row".to_owned(),
        )
    })?;
    let in_recovery = parse_pg_bool(recovery_raw, "post_promote_in_recovery")?;
    let lsn_clean = sanitize_printable(lsn_raw, MAX_SHORT_FIELD_LEN);
    let lsn = (!lsn_clean.is_empty()).then_some(lsn_clean);
    Ok((in_recovery, lsn))
}

fn first_non_empty_line(stdout: &str) -> Option<&str> {
    stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .find(|l| !l.trim().is_empty())
}

fn parse_pg_bool(raw: &str, label: &str) -> PgHaResult<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "t" | "true" => Ok(true),
        "f" | "false" => Ok(false),
        other => Err((
            ErrorCode::InternalError,
            format!(
                "unexpected boolean value '{other}' for {label}",
                other = truncate_utf8_chars(other, 32)
            ),
        )),
    }
}

fn sanitize_printable(raw: &str, max_bytes: usize) -> String {
    let redacted = InStreamRedactor::redact_str(raw);
    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    truncate_utf8_chars(cleaned.trim(), max_bytes)
}
