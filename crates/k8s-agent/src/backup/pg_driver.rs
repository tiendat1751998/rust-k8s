//! Shell-free `pg_dump`, `pg_restore`, and `psql` standby lag drivers (`Host` + `docker:<container>/<db>`).

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{BackupJobPhase, BackupManifestInfo};
use reqwest::Url;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::crypto_stream::decrypt_stream;
use super::exec_transport::{
    AbortOnDrop, ExecLocation, ExecSpec, ExecTarget, run_captured_exec, spawn_streaming_exec,
};
use super::path_jail::verify_manifest_constant_time;
use super::storage_guard::BackupProgressEmitter;
use super::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, BlockingChannelReader,
    RestoreExecRequest, execute_backup_sink_pipeline, remaining_budget,
    resolve_agent_secret_with_unsealed,
};

const PG_REPLICA_QUERY: &str = "SELECT pg_is_in_recovery(), EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))::bigint";
const PG_REPLICA_QUERY_TIMEOUT: Duration = Duration::from_secs(15);
const PG_RESTORE_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct PgCommandSpec {
    pub program: &'static str,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

impl fmt::Debug for PgCommandSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted_env: Vec<(&str, &str)> = self
            .env
            .iter()
            .map(|(k, _)| (k.as_str(), "[REDACTED]"))
            .collect();
        f.debug_struct("PgCommandSpec")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("env", &redacted_env)
            .finish()
    }
}

pub fn validate_pg_db_name(target: &str) -> Result<&str, BackupExecError> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed == "."
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(BackupExecError::InvalidInput(
            "invalid postgres database identifier".to_owned(),
        ));
    }
    Ok(trimmed)
}

fn parse_pg_target(raw: &str) -> Result<(ExecLocation, String), BackupExecError> {
    match ExecTarget::parse(raw)? {
        ExecTarget::Host { target } => {
            let db = validate_pg_db_name(&target)?.to_owned();
            Ok((ExecLocation::Host, db))
        }
        ExecTarget::Docker { container, target } => {
            let db = validate_pg_db_name(&target)?.to_owned();
            Ok((
                ExecLocation::Docker {
                    container,
                    socket_path: None,
                },
                db,
            ))
        }
    }
}

fn extract_pg_env(target_db: &str, dsn: &str) -> Result<Vec<(String, String)>, BackupExecError> {
    let db_name = validate_pg_db_name(target_db)?;
    let trimmed_dsn = dsn.trim();
    if trimmed_dsn.is_empty() {
        return Err(BackupExecError::InvalidInput(
            "postgres DSN secret is empty".to_owned(),
        ));
    }
    let mut env_pairs = Vec::with_capacity(6);
    if trimmed_dsn.starts_with("postgres://") || trimmed_dsn.starts_with("postgresql://") {
        let parsed = Url::parse(trimmed_dsn)
            .map_err(|_| BackupExecError::InvalidInput("malformed postgres DSN URI".to_owned()))?;
        if let Some(host) = parsed.host_str() {
            env_pairs.push(("PGHOST".to_owned(), host.to_owned()));
        }
        if let Some(port) = parsed.port() {
            env_pairs.push(("PGPORT".to_owned(), port.to_string()));
        }
        if !parsed.username().is_empty() {
            env_pairs.push(("PGUSER".to_owned(), parsed.username().to_owned()));
        }
        if let Some(pass) = parsed.password() {
            env_pairs.push(("PGPASSWORD".to_owned(), pass.to_owned()));
        }
        let path_db = parsed.path().trim_start_matches('/');
        let chosen_db = if db_name.is_empty() { path_db } else { db_name };
        env_pairs.push(("PGDATABASE".to_owned(), chosen_db.to_owned()));
        for (k, v) in parsed.query_pairs() {
            if k == "sslmode" && !v.is_empty() {
                env_pairs.push(("PGSSLMODE".to_owned(), v.into_owned()));
            }
        }
    } else {
        env_pairs.push(("PGDATABASE".to_owned(), trimmed_dsn.to_owned()));
    }
    Ok(env_pairs)
}

/// Builds a shell-free `pg_dump --format=custom` command keeping DSN credentials in child env only.
pub fn build_pg_dump_spec(target_db: &str, dsn: &str) -> Result<PgCommandSpec, BackupExecError> {
    let (_loc, db_name) = parse_pg_target(target_db)?;
    let env = extract_pg_env(&db_name, dsn)?;
    Ok(PgCommandSpec {
        program: "pg_dump",
        args: vec!["--format=custom".to_owned(), "--no-password".to_owned()],
        env,
    })
}

/// Builds a shell-free `pg_restore` command (`--list` for `dry_run`, `--single-transaction --clean --if-exists` live).
pub fn build_pg_restore_spec(
    target_db: &str,
    dsn: &str,
    dry_run: bool,
) -> Result<PgCommandSpec, BackupExecError> {
    let (_loc, db_name) = parse_pg_target(target_db)?;
    let env = extract_pg_env(&db_name, dsn)?;
    let args = if dry_run {
        vec!["--list".to_owned(), "--no-password".to_owned()]
    } else {
        vec![
            "--single-transaction".to_owned(),
            "--clean".to_owned(),
            "--if-exists".to_owned(),
            "--no-owner".to_owned(),
            "--no-password".to_owned(),
            format!("--dbname={db_name}"),
        ]
    };
    Ok(PgCommandSpec {
        program: "pg_restore",
        args,
        env,
    })
}

/// Builds a unified Host or `docker:<container>/<db>` [`ExecSpec`] for `pg_dump`.
pub fn build_pg_dump_exec_spec(
    target_db: &str,
    dsn: &str,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    let (mut location, db_name) = parse_pg_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let spec = build_pg_dump_spec(&db_name, dsn)?;
    Ok(ExecSpec {
        location,
        program: spec.program.to_owned(),
        args: spec.args,
        env: spec.env,
    })
}

/// Builds a unified Host or `docker:<container>/<db>` [`ExecSpec`] for `pg_restore`.
pub fn build_pg_restore_exec_spec(
    target_db: &str,
    dsn: &str,
    dry_run: bool,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    let (mut location, db_name) = parse_pg_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let spec = build_pg_restore_spec(&db_name, dsn, dry_run)?;
    Ok(ExecSpec {
        location,
        program: spec.program.to_owned(),
        args: spec.args,
        env: spec.env,
    })
}

/// Builds a preflight `psql` query spec checking `pg_is_in_recovery()` and replay lag seconds.
pub fn build_pg_replica_check_spec(
    target_db: &str,
    dsn: &str,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    let (mut location, db_name) = parse_pg_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let env = extract_pg_env(&db_name, dsn)?;
    Ok(ExecSpec {
        location,
        program: "psql".to_owned(),
        args: vec![
            "-X".to_owned(),
            "-A".to_owned(),
            "-t".to_owned(),
            "-F".to_owned(),
            "|".to_owned(),
            "--no-password".to_owned(),
            "-v".to_owned(),
            "ON_ERROR_STOP=1".to_owned(),
            "-c".to_owned(),
            PG_REPLICA_QUERY.to_owned(),
        ],
        env,
    })
}

/// Parses `psql -X -A -t -F '|' -c "SELECT pg_is_in_recovery(), ..."` output and enforces `max_replica_lag_secs`.
pub fn parse_pg_replica_status(
    stdout: &str,
    max_replica_lag_secs: Option<u32>,
) -> Result<i64, BackupExecError> {
    let first_line = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| {
            BackupExecError::Process("postgres replica preflight returned empty output".to_owned())
        })?;
    let (recovery_raw, lag_raw) = first_line.split_once('|').ok_or_else(|| {
        BackupExecError::Process("postgres replica preflight returned malformed row".to_owned())
    })?;
    let in_recovery = match recovery_raw.trim().to_ascii_lowercase().as_str() {
        "t" | "true" => true,
        "f" | "false" => false,
        other => {
            return Err(BackupExecError::Process(format!(
                "unexpected pg_is_in_recovery() value '{other}'"
            )));
        }
    };
    if !in_recovery {
        return Err(BackupExecError::InvalidInput(
            "prefer_replica requested but postgres target is not in recovery (pg_is_in_recovery() = false)"
                .to_owned(),
        ));
    }
    let lag_trimmed = lag_raw.trim();
    if lag_trimmed.is_empty() || lag_trimmed.eq_ignore_ascii_case("null") {
        return Err(BackupExecError::Process(
            "postgres replica lag unavailable (pg_last_xact_replay_timestamp() is NULL)".to_owned(),
        ));
    }
    let raw_lag: i64 = lag_trimmed.parse().map_err(|_| {
        BackupExecError::Process(format!(
            "invalid postgres replica lag value '{lag_trimmed}'"
        ))
    })?;
    let lag_secs = raw_lag.max(0);
    if let Some(max_lag) = max_replica_lag_secs
        && lag_secs > i64::from(max_lag)
    {
        return Err(BackupExecError::Process(format!(
            "postgres replica lag {lag_secs}s exceeds max_replica_lag_secs {max_lag}s"
        )));
    }
    Ok(lag_secs)
}

pub(crate) async fn execute_postgres_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    pub_key: [u8; 32],
    emitter: &BackupProgressEmitter,
    deadline: tokio::time::Instant,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<BackupManifestInfo, BackupExecError> {
    let dsn = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    let mut run_metadata = serde_json::Value::Null;
    if opts.driver_options.prefer_replica {
        emitter.set_phase(
            BackupJobPhase::Preflight,
            Some("verifying standby postgres replica lag"),
        );
        let replica_spec = build_pg_replica_check_spec(
            &req.target_path_or_db,
            &dsn,
            opts.docker_sock_path.clone(),
        )?;
        let replica_timeout =
            PG_REPLICA_QUERY_TIMEOUT.min(remaining_budget(deadline, "postgres replica preflight")?);
        let out =
            run_captured_exec(replica_spec, opts.docker.as_ref(), None, replica_timeout).await?;
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let lag_secs =
            parse_pg_replica_status(&stdout_str, opts.driver_options.max_replica_lag_secs)?;
        run_metadata = serde_json::json!({
            "prefer_replica": true,
            "replica_lag_secs": lag_secs,
        });
    }

    let spec =
        build_pg_dump_exec_spec(&req.target_path_or_db, &dsn, opts.docker_sock_path.clone())?;
    let timeout = remaining_budget(deadline, "pg_dump")?;

    emitter.set_phase(BackupJobPhase::Dumping, None);
    let handle = spawn_streaming_exec(spec, opts.docker.as_ref(), None, timeout).await?;
    let wait_task = handle.wait_task;
    let producer_check = async move {
        wait_task
            .await
            .map_err(|e| BackupExecError::Process(format!("pg_dump wait join failed: {e}")))?
    };

    let mut manifest = execute_backup_sink_pipeline(
        cfg,
        req,
        opts,
        pub_key,
        handle.stdout_rx,
        producer_check,
        emitter,
    )
    .await?;
    if !run_metadata.is_null() {
        manifest.run_metadata = run_metadata;
    }
    Ok(manifest)
}

struct StagedPgFileGuard(PathBuf);

impl Drop for StagedPgFileGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.0)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %self.0.display(), error = %err, "cleanup staged postgres dump failed");
        }
    }
}

struct FeedCancelGuard(Arc<AtomicBool>);

impl Drop for FeedCancelGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub(crate) struct PostgresRestoreStream {
    pub(crate) rx_in: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    pub(crate) priv_key: Zeroizing<[u8; 32]>,
    pub(crate) expected_manifest: [u8; 32],
    pub(crate) deadline: tokio::time::Instant,
}

pub(crate) async fn execute_postgres_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: PostgresRestoreStream,
    emitter: &BackupProgressEmitter,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<String, BackupExecError> {
    let PostgresRestoreStream {
        rx_in,
        priv_key,
        expected_manifest,
        deadline,
    } = stream;
    let staging_dir = std::env::temp_dir().join("agent_restore_staging");
    let staged_path = staging_dir.join(format!(
        ".k8s-pg-restore-{}-{}.dump",
        req.run_id,
        Uuid::new_v4()
    ));
    let _staged_guard = StagedPgFileGuard(staged_path.clone());

    let ws_id = cfg.workspace_id;
    let source_run_id = req.source_run_id;
    let stage_write_path = staged_path.clone();
    let dec_res = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        prepare_private_pg_staging_dir(&staging_dir)?;
        let mut open_opts = OpenOptions::new();
        open_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open_opts.mode(0o600);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            open_opts.share_mode(0b111);
        }
        let file = open_opts.open(&stage_write_path)?;
        let mut writer = BufWriter::with_capacity(PG_RESTORE_CHUNK_BYTES, file);
        decrypt_stream(
            BlockingChannelReader::new(rx_in),
            &mut writer,
            ws_id,
            source_run_id,
            &priv_key,
        )
        .map_err(BackupExecError::from)
    }))
    .await
    .map_err(|e| BackupExecError::Process(format!("decrypt task failed: {e}")))??;

    // Enforce verified EOF (`is_final`) + manifest digest BEFORE touching or spawning pg_restore.
    verify_manifest_constant_time(&dec_res.sha256_manifest, &expected_manifest)?;

    let dsn = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    let spec = build_pg_restore_exec_spec(
        &req.target_path_or_db,
        &dsn,
        req.dry_run,
        opts.docker_sock_path.clone(),
    )?;
    let remaining = remaining_budget(deadline, "pg_restore")?;

    emitter.set_phase(BackupJobPhase::Restoring, None);
    let (stdin_tx, stdin_rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let read_path = staged_path.clone();
    let emitter_clone = emitter.clone();
    let feed_cancelled = Arc::new(AtomicBool::new(false));
    let _feed_cancel_guard = FeedCancelGuard(Arc::clone(&feed_cancelled));
    let feed_cancel_flag = Arc::clone(&feed_cancelled);
    let feed_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        if feed_cancel_flag.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut open_opts = OpenOptions::new();
        open_opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            open_opts.share_mode(0b111);
        }
        let file = open_opts.open(&read_path)?;
        let mut reader = BufReader::with_capacity(PG_RESTORE_CHUNK_BYTES, file);
        let mut buf = Zeroizing::new(vec![0u8; PG_RESTORE_CHUNK_BYTES]);
        loop {
            if feed_cancel_flag.load(Ordering::Acquire) {
                break;
            }
            let n = reader.read(&mut buf)?;
            if n == 0 || feed_cancel_flag.load(Ordering::Acquire) {
                break;
            }
            emitter_clone.record_bytes(n as u64);
            if stdin_tx
                .blocking_send(Zeroizing::new(buf[..n].to_vec()))
                .is_err()
            {
                break;
            }
        }
        buf.zeroize();
        Ok::<(), io::Error>(())
    }));

    let exec_res: Result<(), BackupExecError> = match tokio::time::timeout_at(deadline, async {
        let mut handle =
            spawn_streaming_exec(spec, opts.docker.as_ref(), Some(stdin_rx), remaining).await?;
        while handle.stdout_rx.recv().await.is_some() {}
        handle
            .wait_task
            .await
            .map_err(|e| BackupExecError::Process(format!("pg_restore wait join failed: {e}")))?
    })
    .await
    {
        Ok(res) => res,
        Err(_) => Err(BackupExecError::Timeout(
            "pg_restore execution exceeded backup timeout deadline".to_owned(),
        )),
    };

    // Signal `feed_task` and join BEFORE `_staged_guard` drops so zero open handles race cleanup.
    feed_cancelled.store(true, Ordering::Release);
    let feed_res = feed_task
        .await
        .map_err(|e| BackupExecError::Process(format!("pg_restore stdin feed failed: {e}")))?;
    exec_res?;
    feed_res?;

    Ok(format!(
        "postgres pg_restore completed (dry_run={})",
        req.dry_run
    ))
}

fn prepare_private_pg_staging_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => verify_private_staging_dir(dir, &meta),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            let builder = {
                use std::os::unix::fs::DirBuilderExt;
                let mut b = fs::DirBuilder::new();
                b.mode(0o700);
                b
            };
            #[cfg(not(unix))]
            let builder = fs::DirBuilder::new();
            match builder.create(dir) {
                Ok(()) => Ok(()),
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(dir)?;
                    verify_private_staging_dir(dir, &meta)
                }
                Err(create_err) => Err(create_err),
            }
        }
        Err(err) => Err(err),
    }
}

fn verify_private_staging_dir(dir: &Path, meta: &fs::Metadata) -> io::Result<()> {
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "agent_restore_staging must be a regular directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let checked = fs::symlink_metadata(dir)?;
        if (checked.permissions().mode() & 0o077) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "agent_restore_staging permissions must be owner-only (0700)",
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup::remaining_budget;
    use common::ErrorCode;

    #[test]
    fn remaining_budget_fails_closed_when_expired() {
        let expired = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(tokio::time::Instant::now);
        assert!(matches!(
            remaining_budget(expired, "pg_restore"),
            Err(ref err) if err.error_code() == ErrorCode::UpstreamTimeout
        ));
    }

    #[cfg(feature = "test-support")]
    #[tokio::test]
    async fn shared_deadline_propagates_across_pg_preflight_dump_and_restore_cleanup()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::backup::crypto_stream::encrypt_stream;
        use crate::docker_ops::DockerOps;
        use common::{
            BackupDestKind, BackupDriver, BackupDriverOptions, BackupRunId, PolicyId,
            SecretRefName, WorkspaceId,
        };
        use rand::rngs::OsRng;
        use secrecy::SecretString;
        use std::collections::HashMap;
        use std::io::Cursor;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::watch;
        use x25519_dalek::{PublicKey, StaticSecret};

        struct CleanupDir(PathBuf);
        impl Drop for CleanupDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let nfs_guard =
            CleanupDir(std::env::temp_dir().join(format!("pg_deadline_nfs_{}", Uuid::new_v4())));
        fs::create_dir_all(&nfs_guard.0)?;
        let (dropped_tx, mut dropped_rx) = watch::channel(false);
        let exec_counter = Arc::new(AtomicUsize::new(0));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let srv_counter = Arc::clone(&exec_counter);
        let srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let srv_counter = Arc::clone(&srv_counter);
                let srv_dropped_tx = dropped_tx.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let route = parts.next().unwrap_or("").split('?').next().unwrap_or("");

                    if method == "POST" && route.ends_with("/containers/pg-unit/exec") {
                        let id = srv_counter.fetch_add(1, Ordering::SeqCst) + 1;
                        let body = serde_json::json!({"Id": format!("ex-{id}")}).to_string();
                        let resp = format!(
                            "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if method == "POST" && route.ends_with("/exec/ex-1/start") {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        let _ = sock
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                            .await;
                        let payload = b"t|1\n";
                        let mut frame = vec![1u8, 0, 0, 0];
                        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                        frame.extend_from_slice(payload);
                        let _ = sock.write_all(&frame).await;
                        let _ = sock.flush().await;
                    } else if method == "POST" && route.ends_with("/exec/ex-2/start") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                            .await;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        let payload = b"PGDMP_SHOULD_EXPIRE";
                        let mut frame = vec![1u8, 0, 0, 0];
                        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                        frame.extend_from_slice(payload);
                        let _ = sock.write_all(&frame).await;
                        let _ = sock.flush().await;
                    } else if method == "POST" && route.ends_with("/exec/ex-3/start") {
                        let _ = sock
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                            .await;
                        let heartbeat = [1u8, 0, 0, 0, 0, 0, 0, 1, b'\n'];
                        for _ in 0..80 {
                            tokio::time::sleep(Duration::from_millis(40)).await;
                            if sock.write_all(&heartbeat).await.is_err()
                                || sock.flush().await.is_err()
                            {
                                let _ = srv_dropped_tx.send(true);
                                break;
                            }
                        }
                    } else if method == "GET" && route.ends_with("/json") {
                        let body = serde_json::json!({"Running": false, "ExitCode": 0}).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    let _ = sock.shutdown().await;
                });
            }
        });

        let sk = StaticSecret::random_from_rng(OsRng);
        let pk = PublicKey::from(&sk);
        let mut overrides = HashMap::new();
        overrides.insert(
            "PG_DSN".to_owned(),
            SecretString::from("postgres://bk:UnitPass@127.0.0.1:5432/unitdb"),
        );
        let ws_id = WorkspaceId::new_v4();
        let cfg = BackupRuntimeConfig {
            workspace_id: ws_id,
            secrets_env_path: None,
            s3_writer: None,
            aws_creds: None,
            secret_overrides: overrides,
            allowed_volume_roots: Vec::new(),
            allowed_local_nfs_roots: vec![nfs_guard.0.clone()],
        };
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))?;

        // 1. Replica check takes 400ms + pg_dump sleeps 500ms => exceeds shared 650ms deadline.
        let run_id = BackupRunId::new_v4();
        let emitter = BackupProgressEmitter::new(run_id, None);
        let shared_deadline = tokio::time::Instant::now() + Duration::from_millis(650);
        let backup_res = execute_postgres_backup(
            &cfg,
            &BackupRequest {
                run_id,
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::Postgres,
                target_path_or_db: "docker:pg-unit/unitdb".to_owned(),
                secret_ref: SecretRefName::parse("env:PG_DSN")?,
                x25519_public_key: hex::encode(pk.as_bytes()),
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_guard.0.to_string_lossy().into_owned(),
            },
            &BackupExecOptions {
                docker: Some(docker.clone()),
                driver_options: BackupDriverOptions {
                    prefer_replica: true,
                    max_replica_lag_secs: Some(60),
                    ..Default::default()
                },
                ..Default::default()
            },
            *pk.as_bytes(),
            &emitter,
            shared_deadline,
            None,
        )
        .await;
        assert!(matches!(backup_res, Err(BackupExecError::Timeout(_))));

        // 2. Internal `execute_postgres_restore` timeout drops Docker exec stream & cleans staging.
        let source_run_id = BackupRunId::new_v4();
        let mut ciphertext = Vec::new();
        let enc_stats = encrypt_stream(
            Cursor::new(vec![0x33u8; 96 * 1024]),
            &mut ciphertext,
            ws_id,
            source_run_id,
            pk.as_bytes(),
        )?;
        let (tx_in, rx_in) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
        tokio::spawn(async move {
            for chunk in ciphertext.chunks(16 * 1024) {
                if tx_in.send(Zeroizing::new(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
        });

        let restore_run_id = BackupRunId::new_v4();
        let restore_emitter = BackupProgressEmitter::new(restore_run_id, None);
        let restore_res = execute_postgres_restore(
            &cfg,
            &RestoreExecRequest {
                run_id: restore_run_id,
                source_run_id,
                driver: BackupDriver::Postgres,
                target_path_or_db: "docker:pg-unit/unitdb".to_owned(),
                secret_ref: SecretRefName::parse("env:PG_DSN")?,
                x25519_private_key: SecretString::from(hex::encode(sk.to_bytes())),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: nfs_guard.0.to_string_lossy().into_owned(),
                presigned_get_url: None,
                expected_sha256_manifest: Some(enc_stats.sha256_manifest.clone()),
                dry_run: false,
            },
            &BackupExecOptions {
                docker: Some(docker),
                ..Default::default()
            },
            PostgresRestoreStream {
                rx_in,
                priv_key: Zeroizing::new(sk.to_bytes()),
                expected_manifest: crate::backup::path_jail::parse_required_expected_manifest(
                    Some(&enc_stats.sha256_manifest),
                )?,
                deadline: tokio::time::Instant::now() + Duration::from_millis(500),
            },
            &restore_emitter,
            None,
        )
        .await;
        assert!(matches!(restore_res, Err(BackupExecError::Timeout(_))));
        tokio::time::timeout(
            Duration::from_secs(1),
            dropped_rx.wait_for(|&dropped| dropped),
        )
        .await??;

        let pg_staging = std::env::temp_dir().join("agent_restore_staging");
        if let Ok(rd) = fs::read_dir(&pg_staging) {
            let prefix = format!(".k8s-pg-restore-{restore_run_id}-");
            assert!(
                !rd.filter_map(Result::ok)
                    .any(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            );
        }

        srv.abort();
        Ok(())
    }
}
