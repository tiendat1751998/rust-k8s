//! Agent backup/restore execution (`^env:[A-Z0-9_]+$` resolver, `0600` check, `pg_dump`/`pg_restore`, `mysql`, `mongodb`, `valkey`, `volume_dir`).

pub mod aws_creds;
pub mod codec;
pub mod crypto_stream;
pub mod etcd_snapshot;
pub mod exec_transport;
pub mod mongo_driver;
pub mod mysql_driver;
pub mod path_jail;
pub mod pg_driver;
pub mod rdb_verifier;
pub mod s3_writer;
pub mod storage_guard;
pub mod tar_guard;
pub mod valkey_driver;
pub mod volume_tar;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_creds::AwsCredentialProvider;
use common::{
    BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase, BackupManifestInfo,
    BackupRunId, DEFAULT_BACKUP_TIMEOUT_SECS, ErrorCode, PolicyId, SecretRefName, TunnelFrame,
    WorkspaceId, validate_backup_exec_params,
};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::config::EtcdBackupConfig;
use crate::docker_ops::DockerOps;
use crypto_stream::{
    BackupCryptoError, decrypt_stream, encrypt_stream, parse_x25519_private_key,
    parse_x25519_public_key,
};
pub use etcd_snapshot::sweep_orphan_etcd_snapshots;
use etcd_snapshot::{execute_etcd_backup, execute_etcd_restore};
use exec_transport::{AbortOnDrop, ValkeyTarget};
use mongo_driver::{execute_mongo_backup, execute_mongo_restore};
use mysql_driver::{execute_mysql_backup, execute_mysql_restore};
pub use pg_driver::{PgCommandSpec, build_pg_dump_spec, build_pg_restore_spec};
use pg_driver::{PostgresRestoreStream, execute_postgres_backup, execute_postgres_restore};
use s3_writer::{
    LocalNfsFileWriter, ParsedS3Uri, S3WriteOnlyClient, S3WriterConfig, S3WriterError,
    upload_s3_from_receiver, validate_local_nfs_dir,
};
use storage_guard::{BackupProgressEmitter, BwLimitedReader, check_disk_headroom};
use valkey_driver::{execute_valkey_backup, execute_valkey_restore};
use volume_tar::{
    VolumeTarError, atomic_swap_staging_dir, pack_volume_dir, prepare_staging_dir_with_headroom,
    unpack_volume_dir,
};

pub const DEFAULT_SECRETS_ENV_PATH: &str = "/etc/k8s-agent/secrets.env";

#[derive(Debug, Error)]
pub enum BackupExecError {
    #[error("invalid backup input: {0}")]
    InvalidInput(String),
    #[error("forbidden backup path or destination: {0}")]
    Forbidden(String),
    #[error("secrets file permission error: {0}")]
    InsecureSecretsFile(String),
    #[error("secret reference '{0}' not found or empty")]
    SecretMissing(String),
    #[error("crypto error: {0}")]
    Crypto(#[from] BackupCryptoError),
    #[error("volume archive error: {0}")]
    Tar(#[from] VolumeTarError),
    #[error("storage destination error: {0}")]
    Storage(#[from] S3WriterError),
    #[error("insufficient disk headroom: {0}")]
    InsufficientDiskSpace(String),
    #[error("backup execution timed out: {0}")]
    Timeout(String),
    #[error("subprocess error: {0}")]
    Process(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl BackupExecError {
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput(_)
            | Self::InsecureSecretsFile(_)
            | Self::SecretMissing(_)
            | Self::Crypto(_)
            | Self::Tar(_) => ErrorCode::InvalidInput,
            Self::Forbidden(_) => ErrorCode::Forbidden,
            Self::Timeout(_) => ErrorCode::UpstreamTimeout,
            Self::Storage(_) | Self::InsufficientDiskSpace(_) | Self::Process(_) | Self::Io(_) => {
                ErrorCode::InternalError
            }
        }
    }
}

#[derive(Clone)]
pub struct BackupRuntimeConfig {
    pub workspace_id: WorkspaceId,
    pub secrets_env_path: Option<PathBuf>,
    pub s3_writer: Option<S3WriterConfig>,
    pub aws_creds: Option<Arc<AwsCredentialProvider>>,
    pub secret_overrides: HashMap<String, SecretString>,
    pub allowed_volume_roots: Vec<PathBuf>,
    pub allowed_local_nfs_roots: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct BackupRequest {
    pub run_id: BackupRunId,
    pub policy_id: PolicyId,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub x25519_public_key: String,
    pub dest_kind: BackupDestKind,
    pub dest_uri: String,
}

#[derive(Clone)]
pub struct RestoreExecRequest {
    pub run_id: BackupRunId,
    pub source_run_id: BackupRunId,
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub dest_kind: BackupDestKind,
    pub artifact_uri: String,
    pub dry_run: bool,
    pub x25519_private_key: SecretString,
    pub presigned_get_url: Option<SecretString>,
    pub expected_sha256_manifest: Option<String>,
}

/// Stage 3 M1 execution controls wired from `AgentCommand::{RunBackup, RunRestore}` and `AgentDispatcher`.
#[derive(Clone, Default)]
pub struct BackupExecOptions {
    pub bwlimit_kbps: Option<u32>,
    pub timeout_secs: Option<u32>,
    pub driver_options: BackupDriverOptions,
    pub progress_tx: Option<mpsc::Sender<TunnelFrame>>,
    pub docker: Option<DockerOps>,
    pub docker_sock_path: Option<PathBuf>,
    pub min_free_bytes: Option<u64>,
    pub allowed_systemd_units: Vec<String>,
    pub etcd_backup: EtcdBackupConfig,
}

/// Verifies a Unix file mode has zero group/world permissions (`(mode & 0o077) == 0`).
pub fn check_unix_mode(mode: u32) -> Result<(), BackupExecError> {
    if (mode & 0o077) != 0 {
        return Err(BackupExecError::InsecureSecretsFile(format!(
            "secrets.env permissions {:04o} allow group/world access; require 0600",
            mode & 0o777
        )));
    }
    Ok(())
}

/// Checks `/etc/k8s-agent/secrets.env` permissions when present on Unix (`!is_symlink` + `(mode & 0o077) == 0`).
pub fn check_secrets_env_permissions(path: &Path) -> Result<(), BackupExecError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupExecError::InsecureSecretsFile(format!(
                    "{} must not be a symlink",
                    path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                check_unix_mode(meta.permissions().mode())?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(BackupExecError::InsecureSecretsFile(format!(
            "cannot stat {}: {err}",
            path.display()
        ))),
    }
}

/// Resolves an `env:<KEY>` or in-RAM `vault:<uuid>` secret reference strictly inside agent memory.
///
/// - For `vault:<uuid>`: reads ONLY from `unsealed_secrets` with ZERO disk I/O, ZERO `overrides`
///   fallback, and ZERO `std::env::var` fallback, failing closed if absent.
/// - For `env:<KEY>`: verifies `secrets.env` mode `0600`, then resolves from `overrides`, process env, or `secrets.env`.
pub fn resolve_agent_secret_with_unsealed(
    secret_ref: &SecretRefName,
    secrets_env_path: Option<&Path>,
    overrides: Option<&HashMap<String, SecretString>>,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<Zeroizing<String>, BackupExecError> {
    if secret_ref.vault_secret_id().is_some() {
        let key = secret_ref.as_str();
        if let Some(map) = unsealed_secrets
            && let Some(val) = map.get(key)
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(Zeroizing::new(trimmed.to_owned()));
            }
        }
        return Err(BackupExecError::SecretMissing(key.to_owned()));
    }

    if let Some(path) = secrets_env_path {
        check_secrets_env_permissions(path)?;
    }
    let Some(var_name) = secret_ref.env_key() else {
        return Err(BackupExecError::SecretMissing(
            secret_ref.as_str().to_owned(),
        ));
    };
    if let Some(map) = overrides
        && let Some(val) = map.get(var_name)
    {
        let trimmed = val.expose_secret().trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_owned()));
        }
    }
    if let Ok(val) = std::env::var(var_name) {
        let mut raw = Zeroizing::new(val);
        let trimmed = raw.trim().to_owned();
        if !trimmed.is_empty() {
            *raw = trimmed;
            return Ok(raw);
        }
    }
    if let Some(path) = secrets_env_path
        && path.exists()
    {
        let contents = Zeroizing::new(fs::read_to_string(path)?);
        for line in contents.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == var_name
            {
                let unquoted = strip_matching_quotes(v.trim());
                if !unquoted.is_empty() {
                    return Ok(Zeroizing::new(unquoted.to_owned()));
                }
            }
        }
    }
    Err(BackupExecError::SecretMissing(
        secret_ref.as_str().to_owned(),
    ))
}

/// Resolves an `env:VAR` (or ephemeral `vault:<uuid>` override) secret strictly inside agent memory.
pub fn resolve_agent_secret(
    secret_ref: &SecretRefName,
    secrets_env_path: Option<&Path>,
    overrides: Option<&HashMap<String, SecretString>>,
) -> Result<Zeroizing<String>, BackupExecError> {
    resolve_agent_secret_with_unsealed(secret_ref, secrets_env_path, overrides, None)
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Blocking `std::io::Write` adapter strictly for OS `spawn_blocking` threads feeding bounded `tokio::sync::mpsc`.
pub(crate) struct BlockingChannelWriter(pub(crate) mpsc::Sender<Zeroizing<Vec<u8>>>);

impl Write for BlockingChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0
            .blocking_send(Zeroizing::new(buf.to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "backup pipe closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Blocking `std::io::Read` adapter strictly for OS `spawn_blocking` threads consuming bounded `tokio::sync::mpsc`.
pub(crate) struct BlockingChannelReader {
    rx: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    cur: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl BlockingChannelReader {
    pub(crate) fn new(rx: mpsc::Receiver<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            rx,
            cur: Zeroizing::new(Vec::new()),
            pos: 0,
        }
    }
}

impl Read for BlockingChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.blocking_recv() {
                Some(chunk) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                None => return Ok(0),
            }
        }
        let avail = &self.cur[self.pos..];
        let take = avail.len().min(out.len());
        out[..take].copy_from_slice(&avail[..take]);
        self.pos += take;
        Ok(take)
    }
}

pub(crate) struct DriverRestoreStream {
    pub(crate) rx_in: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    pub(crate) priv_key: Zeroizing<[u8; 32]>,
    pub(crate) expected_manifest: [u8; 32],
    pub(crate) deadline: tokio::time::Instant,
}

pub(crate) fn remaining_budget(
    deadline: tokio::time::Instant,
    op: &str,
) -> Result<Duration, BackupExecError> {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err(BackupExecError::Timeout(format!(
            "{op} skipped: backup/restore deadline already expired"
        )));
    }
    Ok(remaining)
}

/// Executes a streaming zero-knowledge backup with default options (`BackupExecOptions::default()`).
pub async fn execute_run_backup(
    cfg: &BackupRuntimeConfig,
    req: BackupRequest,
) -> Result<BackupManifestInfo, BackupExecError> {
    execute_run_backup_with_options(cfg, req, BackupExecOptions::default()).await
}

/// Executes a backup with per-RPC ephemeral unsealed `vault:<uuid>` secrets strictly in agent RAM.
pub async fn execute_run_backup_with_context(
    cfg: &BackupRuntimeConfig,
    req: BackupRequest,
    opts: BackupExecOptions,
    unsealed_secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<BackupManifestInfo, BackupExecError> {
    execute_run_backup_inner(cfg, req, opts, Some(unsealed_secrets)).await
}

/// Executes a streaming zero-knowledge backup with `bwlimit_kbps`, `timeout_secs`, `driver_options`, and `BackupProgress` streaming.
pub async fn execute_run_backup_with_options(
    cfg: &BackupRuntimeConfig,
    req: BackupRequest,
    opts: BackupExecOptions,
) -> Result<BackupManifestInfo, BackupExecError> {
    execute_run_backup_inner(cfg, req, opts, None).await
}

async fn execute_run_backup_inner(
    cfg: &BackupRuntimeConfig,
    req: BackupRequest,
    opts: BackupExecOptions,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<BackupManifestInfo, BackupExecError> {
    if req.secret_ref.vault_secret_id().is_none()
        && let Some(ref p) = cfg.secrets_env_path
    {
        check_secrets_env_permissions(p)?;
    }
    let pub_key = parse_x25519_public_key(&req.x25519_public_key)?;
    validate_backup_exec_params(
        req.driver,
        opts.bwlimit_kbps,
        opts.timeout_secs,
        &opts.driver_options,
    )
    .map_err(|err| BackupExecError::InvalidInput(err.to_string()))?;

    let validated_vol_src = if req.driver == BackupDriver::VolumeDir {
        Some(resolve_volume_dir_path(cfg, &req.target_path_or_db, &opts).await?)
    } else {
        None
    };

    if req.driver == BackupDriver::Etcd && !opts.etcd_backup.allow_etcd_snapshot {
        return Err(BackupExecError::Forbidden(
            "etcd snapshot backups are disabled fail-closed (AGENT_ALLOW_ETCD_SNAPSHOT is false)"
                .to_owned(),
        ));
    }

    let headroom_path = match req.dest_kind {
        BackupDestKind::LocalNfs => {
            let raw_dir = validate_local_nfs_dir(&req.dest_uri)?;
            path_jail::validate_contained_path(
                &raw_dir,
                &cfg.allowed_local_nfs_roots,
                "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
            )?
        }
        BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
            let _ = ParsedS3Uri::parse(&req.dest_uri)?;
            std::env::temp_dir()
        }
    };

    let emitter = BackupProgressEmitter::new(req.run_id, opts.progress_tx.clone());
    emitter.set_phase(BackupJobPhase::Preflight, None);
    if let Err(err) = check_disk_headroom(&headroom_path, opts.min_free_bytes) {
        emitter.set_phase(BackupJobPhase::Preflight, Some(&err.to_string()));
        return Err(err);
    }

    let timeout = Duration::from_secs(u64::from(
        opts.timeout_secs.unwrap_or(DEFAULT_BACKUP_TIMEOUT_SECS),
    ));
    let deadline = tokio::time::Instant::now() + timeout;
    let exec_fut = async {
        match req.driver {
            BackupDriver::VolumeDir => {
                let src_dir = validated_vol_src.ok_or_else(|| {
                    BackupExecError::InvalidInput("missing validated volume_dir source".to_owned())
                })?;
                execute_volume_backup(cfg, &req, &opts, src_dir, pub_key, &emitter).await
            }
            BackupDriver::Postgres => {
                execute_postgres_backup(
                    cfg,
                    &req,
                    &opts,
                    pub_key,
                    &emitter,
                    deadline,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Mysql => {
                execute_mysql_backup(
                    cfg,
                    &req,
                    &opts,
                    pub_key,
                    &emitter,
                    deadline,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Mongodb => {
                execute_mongo_backup(
                    cfg,
                    &req,
                    &opts,
                    pub_key,
                    &emitter,
                    deadline,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Valkey => {
                execute_valkey_backup(
                    cfg,
                    &req,
                    &opts,
                    pub_key,
                    &emitter,
                    deadline,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Etcd => {
                execute_etcd_backup(cfg, &req, &opts, pub_key, &emitter, deadline).await
            }
        }
    };

    match tokio::time::timeout_at(deadline, exec_fut).await {
        Ok(Ok(manifest)) => {
            emitter.set_phase(BackupJobPhase::Completed, None);
            Ok(manifest)
        }
        Ok(Err(err)) => {
            emitter.set_phase(BackupJobPhase::Failed, Some(&err.to_string()));
            Err(err)
        }
        Err(_) => {
            let err = BackupExecError::Timeout(format!(
                "backup execution exceeded timeout of {}s",
                timeout.as_secs()
            ));
            emitter.set_phase(BackupJobPhase::Failed, Some(&err.to_string()));
            Err(err)
        }
    }
}

async fn resolve_volume_dir_path(
    cfg: &BackupRuntimeConfig,
    raw_target: &str,
    opts: &BackupExecOptions,
) -> Result<PathBuf, BackupExecError> {
    if let Some(ref volume_name) = opts.driver_options.docker_volume_name {
        let Some(ref docker) = opts.docker else {
            return Err(BackupExecError::Forbidden(
                "docker_volume_name requires Docker daemon access, which is unavailable".to_owned(),
            ));
        };
        let (_, host_path) = docker
            .resolve_docker_volume_mount_host_path(volume_name, &cfg.allowed_volume_roots)
            .await
            .map_err(|(code, msg)| match code {
                ErrorCode::Forbidden => BackupExecError::Forbidden(msg),
                ErrorCode::InvalidInput => BackupExecError::InvalidInput(msg),
                _ => BackupExecError::Process(msg),
            })?;
        return Ok(host_path);
    }
    path_jail::validate_contained_path(
        Path::new(raw_target),
        &cfg.allowed_volume_roots,
        "AGENT_ALLOWED_VOLUME_ROOTS",
    )
}

async fn execute_volume_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    src_dir: PathBuf,
    pub_key: [u8; 32],
    emitter: &BackupProgressEmitter,
) -> Result<BackupManifestInfo, BackupExecError> {
    emitter.set_phase(BackupJobPhase::Dumping, None);
    let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let tar_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        pack_volume_dir(&src_dir, BlockingChannelWriter(tx)).map_err(BackupExecError::from)
    }));
    let producer_check = async move {
        tar_task
            .await
            .map_err(|e| BackupExecError::Process(format!("volume tar task failed: {e}")))?
    };
    execute_backup_sink_pipeline(cfg, req, opts, pub_key, rx, producer_check, emitter).await
}

/// Encrypts `rx_plain` concurrently with `producer_check`, throttling at `bwlimit_kbps` and committing S3/NFS ONLY if both succeed.
pub(crate) async fn execute_backup_sink_pipeline<F>(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    pub_key: [u8; 32],
    rx_plain: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    producer_check: F,
    emitter: &BackupProgressEmitter,
) -> Result<BackupManifestInfo, BackupExecError>
where
    F: Future<Output = Result<(), BackupExecError>>,
{
    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let policy_id = req.policy_id;
    let bwlimit_kbps = opts.bwlimit_kbps;

    match req.dest_kind {
        BackupDestKind::LocalNfs => {
            let raw_dir = validate_local_nfs_dir(&req.dest_uri)?;
            let dir = path_jail::validate_contained_path(
                &raw_dir,
                &cfg.allowed_local_nfs_roots,
                "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
            )?;
            let enc_emitter = emitter.clone();
            let enc_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
                let mut sink = LocalNfsFileWriter::create(&dir, policy_id, run_id)?;
                let limited_reader =
                    BwLimitedReader::new(BlockingChannelReader::new(rx_plain), bwlimit_kbps)?
                        .with_progress(enc_emitter);
                let enc = encrypt_stream(limited_reader, &mut sink, ws_id, run_id, &pub_key)?;
                Ok::<_, BackupExecError>((enc, sink))
            }));
            let (prod_res, enc_join) = tokio::join!(producer_check, enc_task);
            let (enc, sink) = enc_join
                .map_err(|e| BackupExecError::Process(format!("encrypt join failed: {e}")))??;
            prod_res?;
            emitter.set_phase(BackupJobPhase::Uploading, None);
            let final_path = AbortOnDrop::new(tokio::task::spawn_blocking(move || sink.finish()))
                .await
                .map_err(|e| BackupExecError::Process(format!("nfs finish join failed: {e}")))??;
            Ok(BackupManifestInfo {
                run_id,
                artifact_uri: final_path.to_string_lossy().into_owned(),
                sha256_manifest: enc.sha256_manifest,
                bytes_uncompressed: enc.bytes_uncompressed,
                bytes_compressed: enc.bytes_compressed,
                run_metadata: serde_json::Value::Null,
            })
        }
        BackupDestKind::S3Worm | BackupDestKind::S3Standard => {
            let parsed = ParsedS3Uri::parse(&req.dest_uri)?;
            let key = parsed.build_artifact_key(policy_id, run_id);
            let client = build_s3_client_for_backup(cfg)?;

            let (tx_cipher, rx_cipher) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
            let (commit_tx, commit_rx) = oneshot::channel::<bool>();
            let upload_bucket = parsed.bucket.clone();
            let upload_key = key.clone();
            let upload_task = AbortOnDrop::new(tokio::spawn(async move {
                upload_s3_from_receiver(client, upload_bucket, upload_key, rx_cipher, commit_rx)
                    .await
            }));

            let enc_emitter = emitter.clone();
            let enc_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
                let mut writer = BlockingChannelWriter(tx_cipher);
                let limited_reader =
                    BwLimitedReader::new(BlockingChannelReader::new(rx_plain), bwlimit_kbps)?
                        .with_progress(enc_emitter);
                encrypt_stream(limited_reader, &mut writer, ws_id, run_id, &pub_key)
                    .map_err(BackupExecError::from)
            }));

            let (prod_res, enc_join) = tokio::join!(producer_check, enc_task);
            let enc_res = enc_join
                .map_err(|e| BackupExecError::Process(format!("encrypt join failed: {e}")))?;

            let ok_to_commit = prod_res.is_ok() && enc_res.is_ok();
            if ok_to_commit {
                emitter.set_phase(BackupJobPhase::Uploading, None);
            }
            if commit_tx.send(ok_to_commit).is_err() {
                tracing::debug!(run_id = %run_id, "S3 upload receiver closed before commit signal");
            }
            let upload_res = upload_task
                .await
                .map_err(|e| BackupExecError::Process(format!("S3 upload join failed: {e}")))?;

            prod_res?;
            let enc = enc_res?;
            upload_res?;

            Ok(BackupManifestInfo {
                run_id,
                artifact_uri: ParsedS3Uri::format_uri(&parsed.bucket, &key),
                sha256_manifest: enc.sha256_manifest,
                bytes_uncompressed: enc.bytes_uncompressed,
                bytes_compressed: enc.bytes_compressed,
                run_metadata: serde_json::Value::Null,
            })
        }
    }
}

/// Executes a step-up authorized zero-knowledge restore with default options (`BackupExecOptions::default()`).
pub async fn execute_run_restore(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
) -> Result<String, BackupExecError> {
    execute_run_restore_with_options(cfg, req, BackupExecOptions::default()).await
}

/// Executes a restore with per-RPC ephemeral unsealed `vault:<uuid>` secrets strictly in agent RAM.
pub async fn execute_run_restore_with_context(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
    opts: BackupExecOptions,
    unsealed_secrets: &BTreeMap<String, Zeroizing<String>>,
) -> Result<String, BackupExecError> {
    execute_run_restore_inner(cfg, req, opts, Some(unsealed_secrets)).await
}

/// Executes a step-up authorized zero-knowledge restore with `bwlimit_kbps`, `timeout_secs`, `driver_options`, and `BackupProgress` streaming.
pub async fn execute_run_restore_with_options(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
    opts: BackupExecOptions,
) -> Result<String, BackupExecError> {
    execute_run_restore_inner(cfg, req, opts, None).await
}

async fn execute_run_restore_inner(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
    opts: BackupExecOptions,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<String, BackupExecError> {
    if req.secret_ref.vault_secret_id().is_none()
        && let Some(ref p) = cfg.secrets_env_path
    {
        check_secrets_env_permissions(p)?;
    }
    let expected_manifest =
        path_jail::parse_required_expected_manifest(req.expected_sha256_manifest.as_deref())?;
    validate_backup_exec_params(
        req.driver,
        opts.bwlimit_kbps,
        opts.timeout_secs,
        &opts.driver_options,
    )
    .map_err(|err| BackupExecError::InvalidInput(err.to_string()))?;

    let validated_vol_target = if req.driver == BackupDriver::VolumeDir {
        Some(resolve_volume_dir_path(cfg, &req.target_path_or_db, &opts).await?)
    } else {
        None
    };

    if req.driver == BackupDriver::Etcd && !opts.etcd_backup.allow_etcd_snapshot {
        return Err(BackupExecError::Forbidden(
            "etcd snapshot restore is disabled fail-closed (AGENT_ALLOW_ETCD_SNAPSHOT is false)"
                .to_owned(),
        ));
    }
    let validated_valkey_host_dir = if req.driver == BackupDriver::Valkey {
        match ValkeyTarget::parse(&req.target_path_or_db)? {
            ValkeyTarget::Host { rdb_path, .. } => {
                let checked =
                    path_jail::validate_valkey_host_rdb_path(&rdb_path, &cfg.allowed_volume_roots)?;
                checked.parent().map(Path::to_path_buf)
            }
            ValkeyTarget::Docker { .. } => None,
        }
    } else {
        None
    };
    let priv_key = parse_x25519_private_key(req.x25519_private_key.expose_secret())?;

    let emitter = BackupProgressEmitter::new(req.run_id, opts.progress_tx.clone());
    emitter.set_phase(BackupJobPhase::Preflight, None);

    let headroom_target = match req.driver {
        BackupDriver::VolumeDir if !req.dry_run => validated_vol_target
            .as_ref()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf),
        BackupDriver::Postgres => Some(std::env::temp_dir().join("agent_restore_staging")),
        BackupDriver::Valkey if !req.dry_run => {
            Some(validated_valkey_host_dir.unwrap_or_else(std::env::temp_dir))
        }
        _ => None,
    };
    if let Some(ref check_path) = headroom_target
        && let Err(err) = check_disk_headroom(check_path, opts.min_free_bytes)
    {
        emitter.set_phase(BackupJobPhase::Preflight, Some(&err.to_string()));
        return Err(err);
    }

    let (tx_in, rx_in) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let dest_kind = req.dest_kind;
    let artifact_uri = req.artifact_uri.clone();
    let presigned_get_url = req.presigned_get_url.clone();
    let allowed_nfs_roots = cfg.allowed_local_nfs_roots.clone();
    #[cfg(feature = "test-support")]
    let allow_http_loopback = cfg
        .s3_writer
        .as_ref()
        .is_some_and(|w| w.allow_insecure_http_for_tests);
    #[cfg(not(feature = "test-support"))]
    let allow_http_loopback = false;

    let timeout = Duration::from_secs(u64::from(
        opts.timeout_secs.unwrap_or(DEFAULT_BACKUP_TIMEOUT_SECS),
    ));
    let deadline = tokio::time::Instant::now() + timeout;

    let source_emitter = emitter.clone();
    let source_bw = opts.bwlimit_kbps;

    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let source_run_id = req.source_run_id;
    let dry_run = req.dry_run;
    let min_free_bytes = opts.min_free_bytes;

    let restore_fut = async {
        let source_task = AbortOnDrop::new(tokio::spawn(async move {
            path_jail::stream_source_artifact(
                path_jail::SourceArtifactRequest {
                    dest_kind,
                    artifact_uri: &artifact_uri,
                    presigned_get_url,
                    allowed_nfs_roots: &allowed_nfs_roots,
                    allow_http_loopback_for_test: allow_http_loopback,
                    bwlimit_kbps: source_bw,
                    emitter: source_emitter,
                },
                tx_in,
            )
            .await
        }));

        let restore_res = match req.driver {
            BackupDriver::VolumeDir => {
                let target_dir = validated_vol_target.ok_or_else(|| {
                    BackupExecError::InvalidInput("missing validated volume_dir target".to_owned())
                })?;
                let allowed_vol_roots = cfg.allowed_volume_roots.clone();
                let swap_emitter = emitter.clone();
                emitter.set_phase(BackupJobPhase::Restoring, None);
                let join_res = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
                    let (tx_plain, rx_plain) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
                    let dec_handle = std::thread::spawn(move || {
                        decrypt_stream(
                            BlockingChannelReader::new(rx_in),
                            BlockingChannelWriter(tx_plain),
                            ws_id,
                            source_run_id,
                            &priv_key,
                        )
                    });
                    let (unpack_dir, mut staging_guard) = if dry_run {
                        (target_dir.clone(), None)
                    } else {
                        let (staging, guard) = prepare_staging_dir_with_headroom(
                            &target_dir,
                            &allowed_vol_roots,
                            run_id,
                            min_free_bytes,
                        )
                        .map_err(|err| {
                            if err.kind() == io::ErrorKind::PermissionDenied {
                                BackupExecError::Forbidden(err.to_string())
                            } else {
                                BackupExecError::Io(err)
                            }
                        })?;
                        (staging, Some(guard))
                    };
                    let unpack_res = unpack_volume_dir(
                        BlockingChannelReader::new(rx_plain),
                        &unpack_dir,
                        dry_run,
                    );
                    let dec_res = dec_handle.join().map_err(|_| {
                        BackupExecError::Process("decrypt thread panicked".to_owned())
                    })?;
                    let dec_stats = dec_res?;
                    let count = unpack_res?;
                    path_jail::verify_manifest_constant_time(
                        &dec_stats.sha256_manifest,
                        &expected_manifest,
                    )?;
                    if let Some(ref mut guard) = staging_guard {
                        swap_emitter.set_phase(BackupJobPhase::Swapping, None);
                        if let Err(err) = atomic_swap_staging_dir(guard, &target_dir, run_id) {
                            swap_emitter
                                .set_phase(BackupJobPhase::RolledBack, Some(&err.to_string()));
                            return Err(BackupExecError::Io(err));
                        }
                    }
                    Ok::<u64, BackupExecError>(count)
                }))
                .await;
                match join_res {
                    Ok(Ok(entries)) => Ok(format!(
                        "volume_dir restore validated {entries} entries (dry_run={dry_run})"
                    )),
                    Ok(Err(err)) => Err(err),
                    Err(err) => Err(BackupExecError::Process(format!(
                        "restore task failed: {err}"
                    ))),
                }
            }
            BackupDriver::Postgres => {
                execute_postgres_restore(
                    cfg,
                    &req,
                    &opts,
                    PostgresRestoreStream {
                        rx_in,
                        priv_key,
                        expected_manifest,
                        deadline,
                    },
                    &emitter,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Mysql => {
                execute_mysql_restore(
                    cfg,
                    &req,
                    &opts,
                    DriverRestoreStream {
                        rx_in,
                        priv_key,
                        expected_manifest,
                        deadline,
                    },
                    &emitter,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Mongodb => {
                execute_mongo_restore(
                    cfg,
                    &req,
                    &opts,
                    DriverRestoreStream {
                        rx_in,
                        priv_key,
                        expected_manifest,
                        deadline,
                    },
                    &emitter,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Valkey => {
                execute_valkey_restore(
                    cfg,
                    &req,
                    &opts,
                    DriverRestoreStream {
                        rx_in,
                        priv_key,
                        expected_manifest,
                        deadline,
                    },
                    &emitter,
                    unsealed_secrets,
                )
                .await
            }
            BackupDriver::Etcd => {
                execute_etcd_restore(
                    cfg,
                    &req,
                    &opts,
                    DriverRestoreStream {
                        rx_in,
                        priv_key,
                        expected_manifest,
                        deadline,
                    },
                    &emitter,
                )
                .await
            }
        };

        let source_res = source_task
            .await
            .map_err(|e| BackupExecError::Process(format!("artifact source task failed: {e}")))?;
        source_res?;
        restore_res
    };

    match tokio::time::timeout_at(deadline, restore_fut).await {
        Ok(Ok(msg)) => {
            emitter.set_phase(BackupJobPhase::Completed, None);
            Ok(msg)
        }
        Ok(Err(err)) => {
            if emitter.current_phase() != BackupJobPhase::RolledBack {
                emitter.set_phase(BackupJobPhase::Failed, Some(&err.to_string()));
            }
            Err(err)
        }
        Err(_) => {
            let err = BackupExecError::Timeout(format!(
                "restore execution exceeded timeout of {}s",
                timeout.as_secs()
            ));
            emitter.set_phase(BackupJobPhase::Failed, Some(&err.to_string()));
            Err(err)
        }
    }
}

fn build_s3_client_for_backup(
    cfg: &BackupRuntimeConfig,
) -> Result<S3WriteOnlyClient, BackupExecError> {
    if let Some(s3_cfg) = cfg.s3_writer.clone() {
        if let Some(ref provider) = cfg.aws_creds
            && provider.config().session_token.is_some()
        {
            let client = S3WriteOnlyClient::with_provider(
                s3_cfg.endpoint_url,
                s3_cfg.region,
                s3_cfg.part_size_bytes,
                Arc::clone(provider),
            )
            .map_err(BackupExecError::from)?;
            #[cfg(feature = "test-support")]
            let client = client.with_insecure_http_for_tests(s3_cfg.allow_insecure_http_for_tests);
            return Ok(client);
        }
        return S3WriteOnlyClient::new(s3_cfg).map_err(BackupExecError::from);
    }
    if let Some(ref provider) = cfg.aws_creds
        && provider.config().has_any_source()
    {
        let region = provider.config().region.clone().ok_or_else(|| {
            BackupExecError::InvalidInput(
                "AWS_REGION is required for IAM/IRSA/IMDSv2 S3 backups".into(),
            )
        })?;
        return S3WriteOnlyClient::with_provider(
            provider.config().endpoint_url.clone(),
            region,
            provider.config().s3_part_size_bytes,
            Arc::clone(provider),
        )
        .map_err(BackupExecError::from);
    }
    Err(BackupExecError::InvalidInput(
        "S3 writer credentials not configured on agent".into(),
    ))
}

pub(super) struct ProgressReader<R> {
    pub(super) inner: R,
    pub(super) emitter: BackupProgressEmitter,
}

impl<R: Read> Read for ProgressReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(out)?;
        if n > 0 {
            self.emitter.record_bytes(n as u64);
        }
        Ok(n)
    }
}

pub(super) struct ProgressWriter<W> {
    pub(super) inner: W,
    pub(super) emitter: BackupProgressEmitter,
}

impl<W: Write> Write for ProgressWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.emitter.record_bytes(n as u64);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(super) fn is_missing_binary_error(err: &BackupExecError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("exited with code 127")
        || msg.contains("exit status: 127")
        || msg.contains("executable file not found")
        || msg.contains("not found in $path")
        || msg.contains("no such file or directory")
        || msg.contains("program not found")
        || msg.contains("cannot find the file specified")
}

#[cfg(unix)]
pub(super) fn resolve_bollard_client_shared(
    docker: Option<&DockerOps>,
    explicit_sock: Option<&Path>,
) -> Result<bollard::Docker, BackupExecError> {
    if let Some(existing) = docker.and_then(DockerOps::client) {
        return Ok(existing.clone());
    }
    let sock_path = explicit_sock
        .or_else(|| {
            docker
                .map(DockerOps::sock_path)
                .filter(|p| !p.as_os_str().is_empty())
        })
        .unwrap_or_else(|| Path::new(crate::config::DEFAULT_DOCKER_SOCK_PATH));
    if !sock_path.exists() {
        return Err(BackupExecError::Process(format!(
            "docker socket '{}' not found",
            sock_path.display()
        )));
    }
    let sock_str = sock_path.to_str().ok_or_else(|| {
        BackupExecError::InvalidInput("docker socket path must be valid UTF-8".to_owned())
    })?;
    bollard::Docker::connect_with_unix(sock_str, 30, bollard::API_DEFAULT_VERSION).map_err(|err| {
        BackupExecError::Process(format!(
            "failed connecting docker socket '{}': {err}",
            sock_path.display()
        ))
    })
}

#[cfg(all(not(unix), any(test, feature = "test-support")))]
pub(super) fn resolve_bollard_client_shared(
    docker: Option<&DockerOps>,
    _explicit_sock: Option<&Path>,
) -> Result<bollard::Docker, BackupExecError> {
    if let Some(existing) = docker.and_then(DockerOps::client) {
        return Ok(existing.clone());
    }
    Err(BackupExecError::InvalidInput(
        "docker container operation requires Unix Docker daemon".to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn shared_deadline_fails_closed_for_mysql_mongo_valkey_when_expired()
    -> Result<(), Box<dyn std::error::Error>> {
        let expired = tokio::time::Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(tokio::time::Instant::now);
        let ws_id = WorkspaceId::new_v4();
        let cfg = BackupRuntimeConfig {
            workspace_id: ws_id,
            secrets_env_path: None,
            s3_writer: None,
            aws_creds: None,
            secret_overrides: HashMap::from([
                (
                    "MYSQL_DSN".into(),
                    SecretString::from("mysql://u:p@127.0.0.1:3306/app"),
                ),
                (
                    "MONGO_DSN".into(),
                    SecretString::from("mongodb://u:p@127.0.0.1:27017/app"),
                ),
                (
                    "VALKEY_DSN".into(),
                    SecretString::from("redis://:p@127.0.0.1:6379"),
                ),
            ]),
            allowed_volume_roots: Vec::new(),
            allowed_local_nfs_roots: Vec::new(),
        };
        let mysql_sec = SecretRefName::parse("env:MYSQL_DSN")?;
        let mongo_sec = SecretRefName::parse("env:MONGO_DSN")?;
        let valkey_sec = SecretRefName::parse("env:VALKEY_DSN")?;
        let run_id = BackupRunId::new_v4();
        let emitter = BackupProgressEmitter::new(run_id, None);
        let opts = BackupExecOptions::default();
        let mk_bk = |driver: BackupDriver, target: &str, secret_ref: SecretRefName| BackupRequest {
            run_id,
            policy_id: PolicyId::new_v4(),
            driver,
            target_path_or_db: target.to_owned(),
            secret_ref,
            x25519_public_key: "11".repeat(32),
            dest_kind: BackupDestKind::LocalNfs,
            dest_uri: "/tmp/unused".to_owned(),
        };

        let my_bk = execute_mysql_backup(
            &cfg,
            &mk_bk(BackupDriver::Mysql, "app", mysql_sec.clone()),
            &opts,
            [0x11u8; 32],
            &emitter,
            expired,
            None,
        )
        .await;
        assert!(matches!(my_bk, Err(ref e) if e.error_code() == ErrorCode::UpstreamTimeout));

        let mg_bk = execute_mongo_backup(
            &cfg,
            &mk_bk(BackupDriver::Mongodb, "app", mongo_sec.clone()),
            &opts,
            [0x11u8; 32],
            &emitter,
            expired,
            None,
        )
        .await;
        assert!(matches!(mg_bk, Err(ref e) if e.error_code() == ErrorCode::UpstreamTimeout));

        let vk_bk = execute_valkey_backup(
            &cfg,
            &mk_bk(
                BackupDriver::Valkey,
                "docker:vk-1:/data/dump.rdb",
                valkey_sec.clone(),
            ),
            &opts,
            [0x11u8; 32],
            &emitter,
            expired,
            None,
        )
        .await;
        assert!(matches!(vk_bk, Err(ref e) if e.error_code() == ErrorCode::UpstreamTimeout));

        let mk_rs =
            |driver: BackupDriver, target: &str, secret_ref: SecretRefName, dry_run: bool| {
                let (_tx, rx_in) = mpsc::channel(1);
                (
                    RestoreExecRequest {
                        run_id,
                        source_run_id: BackupRunId::new_v4(),
                        driver,
                        target_path_or_db: target.to_owned(),
                        secret_ref,
                        dest_kind: BackupDestKind::LocalNfs,
                        artifact_uri: "/tmp/unused.enc".to_owned(),
                        dry_run,
                        x25519_private_key: SecretString::from("22".repeat(32)),
                        presigned_get_url: None,
                        expected_sha256_manifest: Some("33".repeat(32)),
                    },
                    DriverRestoreStream {
                        rx_in,
                        priv_key: Zeroizing::new([0x22u8; 32]),
                        expected_manifest: [0x33u8; 32],
                        deadline: expired,
                    },
                )
            };

        let (my_req, my_stream) = mk_rs(BackupDriver::Mysql, "app", mysql_sec, true);
        let my_rs = execute_mysql_restore(&cfg, &my_req, &opts, my_stream, &emitter, None).await;
        assert!(matches!(my_rs, Err(ref e) if e.error_code() == ErrorCode::UpstreamTimeout));

        let (mg_req, mg_stream) = mk_rs(BackupDriver::Mongodb, "app", mongo_sec, false);
        let mg_rs = execute_mongo_restore(&cfg, &mg_req, &opts, mg_stream, &emitter, None).await;
        assert!(matches!(mg_rs, Err(ref e) if e.error_code() == ErrorCode::UpstreamTimeout));

        let (vk_req, vk_stream) = mk_rs(
            BackupDriver::Valkey,
            "docker:vk-1:/data/dump.rdb",
            valkey_sec,
            true,
        );
        let vk_rs = execute_valkey_restore(&cfg, &vk_req, &opts, vk_stream, &emitter, None).await;
        assert!(matches!(vk_rs, Err(ref e) if e.error_code() == ErrorCode::UpstreamTimeout));
        Ok(())
    }

    #[test]
    fn resolve_agent_secret_fails_closed_for_vault_ref_without_env_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let vault_str = format!("vault:{}", uuid::Uuid::new_v4());
        let vault_ref = SecretRefName::parse(&vault_str)?;
        let mut overrides = HashMap::new();
        overrides.insert(
            vault_str,
            SecretString::from(format!("{}val", concat!("syn_", "override_"))),
        );
        let res = resolve_agent_secret(&vault_ref, None, Some(&overrides));
        assert!(matches!(res, Err(BackupExecError::SecretMissing(_))));
        Ok(())
    }
}
