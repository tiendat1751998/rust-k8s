//! Agent backup/restore execution (`^env:[A-Z0-9_]+$` resolver, `0600` check, `pg_dump`/`pg_restore`, `volume_dir`).

pub mod aws_creds;
pub mod codec;
pub mod crypto_stream;
pub mod path_jail;
pub mod pg_driver;
pub mod s3_writer;
pub mod tar_guard;
pub mod volume_tar;

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_creds::AwsCredentialProvider;
use common::{
    BackupDestKind, BackupDriver, BackupManifestInfo, BackupRunId, ErrorCode, PolicyId,
    SecretRefName, WorkspaceId,
};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crypto_stream::{
    BackupCryptoError, decrypt_stream, encrypt_stream, parse_x25519_private_key,
    parse_x25519_public_key,
};
pub use pg_driver::{PgCommandSpec, build_pg_dump_spec, build_pg_restore_spec};
use pg_driver::{execute_postgres_backup, execute_postgres_restore};
use s3_writer::{
    LocalNfsFileWriter, ParsedS3Uri, S3WriteOnlyClient, S3WriterConfig, S3WriterError,
    upload_s3_from_receiver, validate_local_nfs_dir,
};
use volume_tar::{
    VolumeTarError, atomic_swap_staging_dir, pack_volume_dir, prepare_staging_dir,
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
            Self::Storage(_) | Self::Process(_) | Self::Io(_) => ErrorCode::InternalError,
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

/// Resolves an `env:VAR` secret strictly inside agent memory after verifying `secrets.env` mode `0600`.
pub fn resolve_agent_secret(
    secret_ref: &SecretRefName,
    secrets_env_path: Option<&Path>,
    overrides: Option<&HashMap<String, SecretString>>,
) -> Result<Zeroizing<String>, BackupExecError> {
    if let Some(path) = secrets_env_path {
        check_secrets_env_permissions(path)?;
    }
    let var_name = secret_ref.env_var_name();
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

/// Executes a streaming zero-knowledge backup (`postgres` or `volume_dir`) to `s3_worm` or `local_nfs`.
pub async fn execute_run_backup(
    cfg: &BackupRuntimeConfig,
    req: BackupRequest,
) -> Result<BackupManifestInfo, BackupExecError> {
    if let Some(ref p) = cfg.secrets_env_path {
        check_secrets_env_permissions(p)?;
    }
    let pub_key = parse_x25519_public_key(&req.x25519_public_key)?;
    match req.driver {
        BackupDriver::VolumeDir => execute_volume_backup(cfg, &req, pub_key).await,
        BackupDriver::Postgres => execute_postgres_backup(cfg, &req, pub_key).await,
        BackupDriver::Mysql | BackupDriver::Mongodb | BackupDriver::Valkey => Err(
            BackupExecError::InvalidInput("driver implementation pending Wave 6B/6C".to_owned()),
        ),
    }
}

async fn execute_volume_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    pub_key: [u8; 32],
) -> Result<BackupManifestInfo, BackupExecError> {
    let src_dir = path_jail::validate_contained_path(
        Path::new(&req.target_path_or_db),
        &cfg.allowed_volume_roots,
        "AGENT_ALLOWED_VOLUME_ROOTS",
    )?;
    let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let tar_task = tokio::task::spawn_blocking(move || {
        pack_volume_dir(&src_dir, BlockingChannelWriter(tx)).map_err(BackupExecError::from)
    });
    let producer_check = async move {
        tar_task
            .await
            .map_err(|e| BackupExecError::Process(format!("volume tar task failed: {e}")))?
    };
    execute_backup_sink_pipeline(cfg, req, pub_key, rx, producer_check).await
}

/// Encrypts `rx_plain` concurrently with `producer_check`, committing S3/NFS ONLY if both succeed.
pub(crate) async fn execute_backup_sink_pipeline<F>(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    pub_key: [u8; 32],
    rx_plain: mpsc::Receiver<Zeroizing<Vec<u8>>>,
    producer_check: F,
) -> Result<BackupManifestInfo, BackupExecError>
where
    F: Future<Output = Result<(), BackupExecError>>,
{
    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let policy_id = req.policy_id;

    match req.dest_kind {
        BackupDestKind::LocalNfs => {
            let raw_dir = validate_local_nfs_dir(&req.dest_uri)?;
            let dir = path_jail::validate_contained_path(
                &raw_dir,
                &cfg.allowed_local_nfs_roots,
                "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
            )?;
            let enc_task = tokio::task::spawn_blocking(move || {
                let mut sink = LocalNfsFileWriter::create(&dir, policy_id, run_id)?;
                let enc = encrypt_stream(
                    BlockingChannelReader::new(rx_plain),
                    &mut sink,
                    ws_id,
                    run_id,
                    &pub_key,
                )?;
                Ok::<_, BackupExecError>((enc, sink))
            });
            let (prod_res, enc_join) = tokio::join!(producer_check, enc_task);
            let (enc, sink) = enc_join
                .map_err(|e| BackupExecError::Process(format!("encrypt join failed: {e}")))??;
            prod_res?;
            let final_path = tokio::task::spawn_blocking(move || sink.finish())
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
        BackupDestKind::S3Worm => {
            let parsed = ParsedS3Uri::parse(&req.dest_uri)?;
            let key = parsed.build_artifact_key(policy_id, run_id);
            let client = build_s3_client_for_backup(cfg)?;

            let (tx_cipher, rx_cipher) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
            let (commit_tx, commit_rx) = oneshot::channel::<bool>();
            let upload_bucket = parsed.bucket.clone();
            let upload_key = key.clone();
            let upload_task = tokio::spawn(async move {
                upload_s3_from_receiver(client, upload_bucket, upload_key, rx_cipher, commit_rx)
                    .await
            });

            let enc_task = tokio::task::spawn_blocking(move || {
                let mut writer = BlockingChannelWriter(tx_cipher);
                encrypt_stream(
                    BlockingChannelReader::new(rx_plain),
                    &mut writer,
                    ws_id,
                    run_id,
                    &pub_key,
                )
                .map_err(BackupExecError::from)
            });

            let (prod_res, enc_join) = tokio::join!(producer_check, enc_task);
            let enc_res = enc_join
                .map_err(|e| BackupExecError::Process(format!("encrypt join failed: {e}")))?;

            let ok_to_commit = prod_res.is_ok() && enc_res.is_ok();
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

/// Executes a step-up authorized zero-knowledge restore (`dry_run` or live) using `source_run_id` AAD binding.
pub async fn execute_run_restore(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
) -> Result<String, BackupExecError> {
    if let Some(ref p) = cfg.secrets_env_path {
        check_secrets_env_permissions(p)?;
    }
    let expected_manifest =
        path_jail::parse_required_expected_manifest(req.expected_sha256_manifest.as_deref())?;
    let validated_vol_target = if req.driver == BackupDriver::VolumeDir {
        Some(path_jail::validate_contained_path(
            Path::new(&req.target_path_or_db),
            &cfg.allowed_volume_roots,
            "AGENT_ALLOWED_VOLUME_ROOTS",
        )?)
    } else {
        None
    };
    let priv_key = parse_x25519_private_key(req.x25519_private_key.expose_secret())?;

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

    let source_task = tokio::spawn(async move {
        path_jail::stream_source_artifact(
            dest_kind,
            &artifact_uri,
            presigned_get_url,
            &allowed_nfs_roots,
            allow_http_loopback,
            tx_in,
        )
        .await
    });

    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let source_run_id = req.source_run_id;
    let dry_run = req.dry_run;

    let restore_res = match req.driver {
        BackupDriver::VolumeDir => {
            let target_dir = validated_vol_target.ok_or_else(|| {
                BackupExecError::InvalidInput("missing validated volume_dir target".to_owned())
            })?;
            let allowed_vol_roots = cfg.allowed_volume_roots.clone();
            let join_res = tokio::task::spawn_blocking(move || {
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
                    let (staging, guard) =
                        prepare_staging_dir(&target_dir, &allowed_vol_roots, run_id).map_err(
                            |err| {
                                if err.kind() == io::ErrorKind::PermissionDenied {
                                    BackupExecError::Forbidden(err.to_string())
                                } else {
                                    BackupExecError::Io(err)
                                }
                            },
                        )?;
                    (staging, Some(guard))
                };
                let unpack_res =
                    unpack_volume_dir(BlockingChannelReader::new(rx_plain), &unpack_dir, dry_run);
                let dec_res = dec_handle
                    .join()
                    .map_err(|_| BackupExecError::Process("decrypt thread panicked".to_owned()))?;
                let dec_stats = dec_res?;
                let count = unpack_res?;
                path_jail::verify_manifest_constant_time(
                    &dec_stats.sha256_manifest,
                    &expected_manifest,
                )?;
                if let Some(ref mut guard) = staging_guard {
                    atomic_swap_staging_dir(guard, &target_dir, run_id)?;
                }
                Ok::<u64, BackupExecError>(count)
            })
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
            execute_postgres_restore(cfg, &req, rx_in, priv_key, expected_manifest).await
        }
        BackupDriver::Mysql | BackupDriver::Mongodb | BackupDriver::Valkey => Err(
            BackupExecError::InvalidInput("driver implementation pending Wave 6B/6C".to_owned()),
        ),
    };

    let source_res = source_task
        .await
        .map_err(|e| BackupExecError::Process(format!("artifact source task failed: {e}")))?;
    source_res?;
    restore_res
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
