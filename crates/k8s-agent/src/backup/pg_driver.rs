//! Shell-free `pg_dump`, `pg_restore`, and `psql` standby lag drivers (`Host` + `docker:<container>/<db>`).

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::{BackupJobPhase, BackupManifestInfo, DEFAULT_BACKUP_TIMEOUT_SECS};
use reqwest::Url;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::crypto_stream::decrypt_stream;
use super::exec_transport::{
    ExecLocation, ExecSpec, ExecTarget, run_captured_exec, spawn_streaming_exec,
};
use super::path_jail::verify_manifest_constant_time;
use super::storage_guard::BackupProgressEmitter;
use super::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, BlockingChannelReader,
    RestoreExecRequest, execute_backup_sink_pipeline, resolve_agent_secret,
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
            .map(|(k, v)| {
                let upper = k.to_ascii_uppercase();
                if upper.contains("PASS") || upper.contains("SECRET") || upper.contains("TOKEN") {
                    (k.as_str(), "[REDACTED]")
                } else {
                    (k.as_str(), v.as_str())
                }
            })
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
        vec!["--list".to_owned()]
    } else {
        vec![
            "--single-transaction".to_owned(),
            "--clean".to_owned(),
            "--if-exists".to_owned(),
            "--no-owner".to_owned(),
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
) -> Result<BackupManifestInfo, BackupExecError> {
    let dsn = resolve_agent_secret(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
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
        let out = run_captured_exec(
            replica_spec,
            opts.docker.as_ref(),
            None,
            PG_REPLICA_QUERY_TIMEOUT,
        )
        .await?;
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
    let timeout = Duration::from_secs(u64::from(
        opts.timeout_secs.unwrap_or(DEFAULT_BACKUP_TIMEOUT_SECS),
    ));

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

pub(crate) async fn execute_postgres_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    rx_in: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    priv_key: Zeroizing<[u8; 32]>,
    expected_manifest: [u8; 32],
    emitter: &BackupProgressEmitter,
) -> Result<String, BackupExecError> {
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
    let dec_res = tokio::task::spawn_blocking(move || {
        prepare_private_pg_staging_dir(&staging_dir)?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&stage_write_path)?;
        let mut writer = BufWriter::with_capacity(PG_RESTORE_CHUNK_BYTES, file);
        decrypt_stream(
            BlockingChannelReader::new(rx_in),
            &mut writer,
            ws_id,
            source_run_id,
            &priv_key,
        )
        .map_err(BackupExecError::from)
    })
    .await
    .map_err(|e| BackupExecError::Process(format!("decrypt task failed: {e}")))??;

    // Enforce verified EOF (`is_final`) + manifest digest BEFORE touching or spawning pg_restore.
    verify_manifest_constant_time(&dec_res.sha256_manifest, &expected_manifest)?;

    let dsn = resolve_agent_secret(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
    )?;
    let spec = build_pg_restore_exec_spec(
        &req.target_path_or_db,
        &dsn,
        req.dry_run,
        opts.docker_sock_path.clone(),
    )?;
    let timeout = Duration::from_secs(u64::from(
        opts.timeout_secs.unwrap_or(DEFAULT_BACKUP_TIMEOUT_SECS),
    ));

    emitter.set_phase(BackupJobPhase::Restoring, None);
    let (stdin_tx, stdin_rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let read_path = staged_path.clone();
    let emitter_clone = emitter.clone();
    let feed_task = tokio::task::spawn_blocking(move || {
        let file = File::open(&read_path)?;
        let mut reader = BufReader::with_capacity(PG_RESTORE_CHUNK_BYTES, file);
        let mut buf = Zeroizing::new(vec![0u8; PG_RESTORE_CHUNK_BYTES]);
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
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
    });

    let mut handle =
        spawn_streaming_exec(spec, opts.docker.as_ref(), Some(stdin_rx), timeout).await?;
    while handle.stdout_rx.recv().await.is_some() {}
    let wait_res = handle
        .wait_task
        .await
        .map_err(|e| BackupExecError::Process(format!("pg_restore wait join failed: {e}")))?;
    let feed_res = feed_task
        .await
        .map_err(|e| BackupExecError::Process(format!("pg_restore stdin feed failed: {e}")))?;
    wait_res?;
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
