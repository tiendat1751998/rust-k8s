//! Agent backup/restore execution (`^env:[A-Z0-9_]+$` resolver, `0600` check, `pg_dump`/`pg_restore`, `volume_dir`).

pub mod codec;
pub mod crypto_stream;
pub mod pg_driver;
pub mod s3_writer;
pub mod secrets;
pub mod sigv4;
pub mod tar_guard;
pub mod volume_tar;

use std::collections::HashMap;
use std::fs;
use std::future::Future;
use std::io::{self, BufReader, Read, Write};
use std::path::PathBuf;
use std::time::Duration;

use common::{
    BackupDestKind, BackupDriver, BackupManifestInfo, BackupRunId, ErrorCode, PolicyId,
    SecretRefName, WorkspaceId,
};
use reqwest::Client;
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
    upload_s3_from_receiver, validate_local_nfs_artifact_path, validate_local_nfs_dir,
};
pub use secrets::{check_secrets_env_permissions, check_unix_mode, resolve_agent_secret};
use volume_tar::{VolumeTarError, pack_volume_dir, unpack_volume_dir};

pub const DEFAULT_SECRETS_ENV_PATH: &str = "/etc/k8s-agent/secrets.env";
const RESTORE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const RESTORE_READ_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum BackupExecError {
    #[error("invalid backup input: {0}")]
    InvalidInput(String),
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
            Self::Storage(_) | Self::Process(_) | Self::Io(_) => ErrorCode::InternalError,
        }
    }
}

#[derive(Clone, Default)]
pub struct BackupRuntimeConfig {
    pub workspace_id: WorkspaceId,
    pub secrets_env_path: Option<PathBuf>,
    pub s3_writer: Option<S3WriterConfig>,
    pub secret_overrides: HashMap<String, SecretString>,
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
    }
}

async fn execute_volume_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    pub_key: [u8; 32],
) -> Result<BackupManifestInfo, BackupExecError> {
    let src_dir = PathBuf::from(&req.target_path_or_db);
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
            let dir = validate_local_nfs_dir(&req.dest_uri)?;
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
            })
        }
        BackupDestKind::S3Worm => {
            let s3_cfg = cfg.s3_writer.clone().ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "S3 writer credentials not configured on agent".into(),
                )
            })?;
            let parsed = ParsedS3Uri::parse(&req.dest_uri)?;
            let key = parsed.build_artifact_key(policy_id, run_id);
            let client = S3WriteOnlyClient::new(s3_cfg)?;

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
    let priv_key = parse_x25519_private_key(req.x25519_private_key.expose_secret())?;

    let (tx_in, rx_in) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let dest_kind = req.dest_kind;
    let artifact_uri = req.artifact_uri.clone();
    let presigned_get_url = req.presigned_get_url.clone();

    let source_task = tokio::spawn(async move {
        stream_source_artifact(dest_kind, &artifact_uri, presigned_get_url, tx_in).await
    });

    let ws_id = cfg.workspace_id;
    let source_run_id = req.source_run_id;
    let dry_run = req.dry_run;
    let target = req.target_path_or_db.clone();

    let restore_res = match req.driver {
        BackupDriver::VolumeDir => {
            let target_dir = PathBuf::from(&target);
            let entries = tokio::task::spawn_blocking(move || {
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
                let unpack_res =
                    unpack_volume_dir(BlockingChannelReader::new(rx_plain), &target_dir, dry_run);
                let dec_res = dec_handle
                    .join()
                    .map_err(|_| BackupExecError::Process("decrypt thread panicked".to_owned()))?;
                dec_res?;
                Ok::<u64, BackupExecError>(unpack_res?)
            })
            .await
            .map_err(|e| BackupExecError::Process(format!("restore task failed: {e}")))??;
            Ok(format!(
                "volume_dir restore validated {entries} entries (dry_run={dry_run})"
            ))
        }
        BackupDriver::Postgres => execute_postgres_restore(cfg, &req, rx_in, priv_key).await,
    };

    let source_res = source_task
        .await
        .map_err(|e| BackupExecError::Process(format!("artifact source task failed: {e}")))?;
    source_res?;
    restore_res
}

async fn stream_source_artifact(
    dest_kind: BackupDestKind,
    artifact_uri: &str,
    presigned_get_url: Option<SecretString>,
    tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> Result<(), BackupExecError> {
    match dest_kind {
        BackupDestKind::LocalNfs => {
            let path = validate_local_nfs_artifact_path(artifact_uri)?;
            tokio::task::spawn_blocking(move || {
                let file = fs::File::open(&path)?;
                let mut reader = BufReader::with_capacity(64 * 1024, file);
                let mut buf = Zeroizing::new(vec![0u8; 64 * 1024]);
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if tx.blocking_send(Zeroizing::new(buf[..n].to_vec())).is_err() {
                        break;
                    }
                }
                Ok::<(), io::Error>(())
            })
            .await
            .map_err(|e| BackupExecError::Process(format!("local_nfs reader failed: {e}")))??;
            Ok(())
        }
        BackupDestKind::S3Worm => {
            let _ = ParsedS3Uri::parse(artifact_uri)?;
            let signed_url = presigned_get_url.ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "s3_worm restore requires control-plane presigned_get_url".to_owned(),
                )
            })?;
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(RESTORE_CONNECT_TIMEOUT)
                .read_timeout(RESTORE_READ_TIMEOUT)
                .build()
                .map_err(|e| S3WriterError::Client(e.to_string()))?;
            let mut resp = client
                .get(signed_url.expose_secret())
                .send()
                .await
                .map_err(|e| S3WriterError::Client(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(S3WriterError::HttpStatus {
                    status: resp.status().as_u16(),
                    body: "S3 restore presigned GET failed".to_owned(),
                }
                .into());
            }
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| S3WriterError::Client(e.to_string()))?
            {
                if tx.send(Zeroizing::new(chunk.to_vec())).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
    }
}
