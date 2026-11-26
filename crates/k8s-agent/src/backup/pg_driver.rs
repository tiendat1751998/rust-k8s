//! Shell-free `pg_dump` and `pg_restore` subprocess streaming drivers with child-env credential isolation.

use core::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use common::{BackupManifestInfo, InStreamRedactor};
use reqwest::Url;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::crypto_stream::decrypt_stream;
use super::path_jail::verify_manifest_constant_time;
use super::{
    BackupExecError, BackupRequest, BackupRuntimeConfig, BlockingChannelReader, RestoreExecRequest,
    execute_backup_sink_pipeline, resolve_agent_secret,
};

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

fn validate_pg_db_name(target: &str) -> Result<&str, BackupExecError> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.starts_with('-')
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
    let env = extract_pg_env(target_db, dsn)?;
    Ok(PgCommandSpec {
        program: "pg_dump",
        args: vec!["--format=custom".to_owned()],
        env,
    })
}

/// Builds a shell-free `pg_restore` command (`--list` for `dry_run`, `--clean --if-exists` live).
pub fn build_pg_restore_spec(
    target_db: &str,
    dsn: &str,
    dry_run: bool,
) -> Result<PgCommandSpec, BackupExecError> {
    let db_name = validate_pg_db_name(target_db)?;
    let env = extract_pg_env(db_name, dsn)?;
    let args = if dry_run {
        vec!["--list".to_owned()]
    } else {
        vec![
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

pub(crate) async fn execute_postgres_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    pub_key: [u8; 32],
) -> Result<BackupManifestInfo, BackupExecError> {
    let dsn = resolve_agent_secret(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
    )?;
    let spec = build_pg_dump_spec(&req.target_path_or_db, &dsn)?;
    let mut cmd = Command::new(spec.program);
    cmd.args(&spec.args)
        .envs(spec.env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| BackupExecError::Process(format!("spawning {}: {e}", spec.program)))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| BackupExecError::Process("pg_dump stdout unavailable".to_owned()))?;

    let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let pump = tokio::spawn(async move {
        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        loop {
            let n = stdout.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if tx.send(Zeroizing::new(buf[..n].to_vec())).await.is_err() {
                break;
            }
        }
        Ok::<(), io::Error>(())
    });

    let producer_check = async move {
        let status_out = child
            .wait_with_output()
            .await
            .map_err(|e| BackupExecError::Process(format!("waiting on pg_dump: {e}")))?;
        let pump_res = pump
            .await
            .map_err(|e| BackupExecError::Process(format!("pg_dump pump join failed: {e}")))?;
        pump_res?;
        if !status_out.status.success() {
            let stderr = InStreamRedactor::redact_str(&String::from_utf8_lossy(&status_out.stderr));
            return Err(BackupExecError::Process(format!(
                "pg_dump exited with {}: {}",
                status_out.status,
                stderr.trim()
            )));
        }
        Ok(())
    };

    execute_backup_sink_pipeline(cfg, req, pub_key, rx, producer_check).await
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
    rx_in: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    priv_key: Zeroizing<[u8; 32]>,
    expected_manifest: [u8; 32],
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
        let mut writer = BufWriter::with_capacity(64 * 1024, file);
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
    let spec = build_pg_restore_spec(&req.target_path_or_db, &dsn, req.dry_run)?;
    let staged_file = File::open(&staged_path)?;

    let mut cmd = Command::new(spec.program);
    cmd.args(&spec.args)
        .envs(spec.env)
        .stdin(Stdio::from(staged_file))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let output = cmd
        .output()
        .await
        .map_err(|e| BackupExecError::Process(format!("running {}: {e}", spec.program)))?;

    if !output.status.success() {
        let stderr = InStreamRedactor::redact_str(&String::from_utf8_lossy(&output.stderr));
        return Err(BackupExecError::Process(format!(
            "pg_restore exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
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
