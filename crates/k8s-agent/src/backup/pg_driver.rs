//! Shell-free `pg_dump` and `pg_restore` subprocess streaming drivers with child-env credential isolation.

use std::io;
use std::process::Stdio;
use std::sync::mpsc::{Receiver, sync_channel};

use common::{BackupManifestInfo, InStreamRedactor};
use reqwest::Url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use zeroize::Zeroizing;

use super::crypto_stream::decrypt_stream;
use super::{
    BackupExecError, BackupRequest, BackupRuntimeConfig, ChannelReader, ChannelWriter,
    RestoreExecRequest, resolve_agent_secret, stream_encrypt_to_dest,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCommandSpec {
    pub program: &'static str,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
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

    let (tx, rx) = sync_channel::<Zeroizing<Vec<u8>>>(4);
    let pump = tokio::spawn(async move {
        let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
        loop {
            let n = stdout.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            if tx.send(Zeroizing::new(buf[..n].to_vec())).is_err() {
                break;
            }
        }
        Ok::<(), io::Error>(())
    });

    let dest_kind = req.dest_kind;
    let dest_uri = req.dest_uri.clone();
    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let policy_id = req.policy_id;
    let s3_cfg = cfg.s3_writer.clone();
    let rt_handle = tokio::runtime::Handle::current();

    let enc_task = tokio::task::spawn_blocking(move || {
        stream_encrypt_to_dest(
            ChannelReader::new(rx),
            dest_kind,
            &dest_uri,
            ws_id,
            policy_id,
            run_id,
            &pub_key,
            s3_cfg,
            rt_handle,
        )
    });

    let status_out = child
        .wait_with_output()
        .await
        .map_err(|e| BackupExecError::Process(format!("waiting on pg_dump: {e}")))?;
    match pump.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::debug!(error = %err, "pg_dump stdout pipe ended"),
        Err(err) => tracing::warn!(error = %err, "pg_dump stdout pump task join failed"),
    }
    let manifest = enc_task
        .await
        .map_err(|e| BackupExecError::Process(format!("encrypt task failed: {e}")))??;

    if !status_out.status.success() {
        let stderr = InStreamRedactor::redact_str(&String::from_utf8_lossy(&status_out.stderr));
        return Err(BackupExecError::Process(format!(
            "pg_dump exited with {}: {}",
            status_out.status,
            stderr.trim()
        )));
    }
    Ok(manifest)
}

pub(crate) async fn execute_postgres_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    rx_in: Receiver<Zeroizing<Vec<u8>>>,
    priv_key: Zeroizing<[u8; 32]>,
) -> Result<String, BackupExecError> {
    let dsn = resolve_agent_secret(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
    )?;
    let spec = build_pg_restore_spec(&req.target_path_or_db, &dsn, req.dry_run)?;
    let mut cmd = Command::new(spec.program);
    cmd.args(&spec.args)
        .envs(spec.env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = cmd
        .spawn()
        .map_err(|e| BackupExecError::Process(format!("spawning {}: {e}", spec.program)))?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| BackupExecError::Process("pg_restore stdin missing".to_owned()))?;

    let (tx_plain, rx_plain) = sync_channel::<Zeroizing<Vec<u8>>>(4);
    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let dec_task = tokio::task::spawn_blocking(move || {
        decrypt_stream(
            ChannelReader::new(rx_in),
            ChannelWriter(tx_plain),
            ws_id,
            run_id,
            &priv_key,
        )
    });
    let write_task = tokio::spawn(async move {
        while let Ok(chunk) = rx_plain.recv() {
            stdin.write_all(&chunk).await?;
        }
        stdin.shutdown().await
    });

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| BackupExecError::Process(format!("waiting on pg_restore: {e}")))?;
    match write_task.await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => tracing::debug!(error = %err, "pg_restore stdin pipe ended"),
        Err(err) => tracing::warn!(error = %err, "pg_restore stdin writer task join failed"),
    }
    dec_task
        .await
        .map_err(|e| BackupExecError::Process(format!("decrypt task failed: {e}")))??;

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
