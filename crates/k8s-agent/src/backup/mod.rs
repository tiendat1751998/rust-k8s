//! Agent backup/restore execution (`^env:[A-Z0-9_]+$` resolver, `0600` check, `pg_dump`/`pg_restore`, `volume_dir`).

pub mod codec;
pub mod crypto_stream;
pub mod pg_driver;
pub mod s3_writer;
pub mod secrets;
pub mod sigv4;
pub mod volume_tar;

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc::{SyncSender, sync_channel};

use chrono::Utc;
use common::{
    BackupDestKind, BackupDriver, BackupManifestInfo, BackupRunId, ErrorCode, PolicyId,
    SecretRefName, WorkspaceId,
};
use reqwest::{Client, Method};
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;
use zeroize::Zeroizing;

use crypto_stream::{
    BackupCryptoError, decrypt_stream, encrypt_stream, parse_x25519_private_key,
    parse_x25519_public_key,
};
pub use pg_driver::{PgCommandSpec, build_pg_dump_spec, build_pg_restore_spec};
use pg_driver::{execute_postgres_backup, execute_postgres_restore};
use s3_writer::{
    LocalNfsFileWriter, ParsedS3Uri, S3PartWriter, S3WriteOnlyClient, S3WriterConfig,
    S3WriterError, build_s3_object_url, sign_aws_sigv4, validate_local_nfs_artifact_path,
    validate_local_nfs_dir,
};
pub use secrets::{check_secrets_env_permissions, check_unix_mode, resolve_agent_secret};
use volume_tar::{VolumeTarError, pack_volume_dir, unpack_volume_dir};

pub const DEFAULT_SECRETS_ENV_PATH: &str = "/etc/k8s-agent/secrets.env";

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
    pub driver: BackupDriver,
    pub target_path_or_db: String,
    pub secret_ref: SecretRefName,
    pub dest_kind: BackupDestKind,
    pub artifact_uri: String,
    pub dry_run: bool,
    pub x25519_private_key: SecretString,
}

pub(crate) struct ChannelWriter(pub(crate) SyncSender<Zeroizing<Vec<u8>>>);

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.0
            .send(Zeroizing::new(buf.to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "backup pipe closed"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) struct ChannelReader {
    rx: std::sync::mpsc::Receiver<Zeroizing<Vec<u8>>>,
    cur: Zeroizing<Vec<u8>>,
    pos: usize,
}

impl ChannelReader {
    pub(crate) fn new(rx: std::sync::mpsc::Receiver<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            rx,
            cur: Zeroizing::new(Vec::new()),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.cur.len() {
            match self.rx.recv() {
                Ok(chunk) => {
                    self.cur = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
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
    let dest_kind = req.dest_kind;
    let dest_uri = req.dest_uri.clone();
    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let policy_id = req.policy_id;
    let s3_cfg = cfg.s3_writer.clone();
    let rt_handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || {
        let (tx, rx) = sync_channel::<Zeroizing<Vec<u8>>>(4);
        let tar_handle = std::thread::spawn(move || pack_volume_dir(&src_dir, ChannelWriter(tx)));
        let result = stream_encrypt_to_dest(
            ChannelReader::new(rx),
            dest_kind,
            &dest_uri,
            ws_id,
            policy_id,
            run_id,
            &pub_key,
            s3_cfg,
            rt_handle,
        );
        let tar_res = tar_handle
            .join()
            .map_err(|_| BackupExecError::Process("volume tar thread panicked".to_owned()))?;
        tar_res?;
        result
    })
    .await
    .map_err(|e| BackupExecError::Process(format!("backup task failed: {e}")))?
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn stream_encrypt_to_dest<R: Read>(
    reader: R,
    dest_kind: BackupDestKind,
    dest_uri: &str,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    run_id: BackupRunId,
    pub_key: &[u8; 32],
    s3_cfg: Option<S3WriterConfig>,
    rt_handle: tokio::runtime::Handle,
) -> Result<BackupManifestInfo, BackupExecError> {
    match dest_kind {
        BackupDestKind::LocalNfs => {
            let dir = validate_local_nfs_dir(dest_uri)?;
            let mut sink = LocalNfsFileWriter::create(&dir, policy_id, run_id)?;
            let enc = encrypt_stream(reader, &mut sink, workspace_id, run_id, pub_key)?;
            let final_path = sink.finish()?;
            Ok(BackupManifestInfo {
                run_id,
                artifact_uri: final_path.to_string_lossy().into_owned(),
                sha256_manifest: enc.sha256_manifest,
                bytes_uncompressed: enc.bytes_uncompressed,
                bytes_compressed: enc.bytes_compressed,
            })
        }
        BackupDestKind::S3Worm => {
            let cfg = s3_cfg.ok_or_else(|| {
                BackupExecError::InvalidInput(
                    "S3 writer credentials not configured on agent".into(),
                )
            })?;
            let parsed = ParsedS3Uri::parse(dest_uri)?;
            let key = parsed.build_artifact_key(policy_id, run_id);
            let client = S3WriteOnlyClient::new(cfg)?;
            let mut sink = S3PartWriter::new(client, rt_handle, parsed.bucket.clone(), key.clone());
            let enc = match encrypt_stream(reader, &mut sink, workspace_id, run_id, pub_key) {
                Ok(ok) => ok,
                Err(err) => {
                    sink.abort_if_started();
                    return Err(err.into());
                }
            };
            sink.finish()?;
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

/// Executes a step-up authorized zero-knowledge restore (`dry_run` or live).
pub async fn execute_run_restore(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
) -> Result<String, BackupExecError> {
    if let Some(ref p) = cfg.secrets_env_path {
        check_secrets_env_permissions(p)?;
    }
    let priv_key = parse_x25519_private_key(req.x25519_private_key.expose_secret())?;

    let (tx_in, rx_in) = sync_channel::<Zeroizing<Vec<u8>>>(4);
    let dest_kind = req.dest_kind;
    let artifact_uri = req.artifact_uri.clone();
    let s3_cfg = cfg.s3_writer.clone();

    let source_task = tokio::spawn(async move {
        stream_source_artifact(dest_kind, &artifact_uri, s3_cfg, tx_in).await
    });

    let ws_id = cfg.workspace_id;
    let run_id = req.run_id;
    let dry_run = req.dry_run;
    let target = req.target_path_or_db.clone();

    let res = match req.driver {
        BackupDriver::VolumeDir => {
            let target_dir = PathBuf::from(&target);
            let entries = tokio::task::spawn_blocking(move || {
                let (tx_plain, rx_plain) = sync_channel::<Zeroizing<Vec<u8>>>(4);
                let dec_handle = std::thread::spawn(move || {
                    decrypt_stream(
                        ChannelReader::new(rx_in),
                        ChannelWriter(tx_plain),
                        ws_id,
                        run_id,
                        &priv_key,
                    )
                });
                let unpack_res =
                    unpack_volume_dir(ChannelReader::new(rx_plain), &target_dir, dry_run);
                let dec_res = dec_handle
                    .join()
                    .map_err(|_| BackupExecError::Process("decrypt thread panicked".to_owned()))?;
                dec_res?;
                Ok::<u64, BackupExecError>(unpack_res?)
            })
            .await
            .map_err(|e| BackupExecError::Process(format!("restore task failed: {e}")))??;
            format!("volume_dir restore validated {entries} entries (dry_run={dry_run})")
        }
        BackupDriver::Postgres => execute_postgres_restore(cfg, &req, rx_in, priv_key).await?,
    };

    source_task
        .await
        .map_err(|e| BackupExecError::Process(format!("artifact source task failed: {e}")))??;
    Ok(res)
}

async fn stream_source_artifact(
    dest_kind: BackupDestKind,
    artifact_uri: &str,
    s3_cfg: Option<S3WriterConfig>,
    tx: SyncSender<Zeroizing<Vec<u8>>>,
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
                    if tx.send(Zeroizing::new(buf[..n].to_vec())).is_err() {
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
            let cfg = s3_cfg.ok_or_else(|| {
                BackupExecError::InvalidInput("S3 restore credentials not configured".to_owned())
            })?;
            let parsed = ParsedS3Uri::parse(artifact_uri)?;
            let url = build_s3_object_url(
                cfg.endpoint_url.as_deref(),
                &cfg.region,
                &parsed.bucket,
                &parsed.key,
                cfg.allow_insecure_http_for_tests,
            )?;
            let headers = sign_aws_sigv4(
                &Method::GET,
                &url,
                &cfg.region,
                "s3",
                cfg.access_key_id.expose_secret(),
                cfg.secret_access_key.expose_secret(),
                b"",
                &[],
                Utc::now(),
            )?;
            let client = Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| S3WriterError::Client(e.to_string()))?;
            let mut resp = client
                .get(url)
                .headers(headers)
                .send()
                .await
                .map_err(|e| S3WriterError::Client(e.to_string()))?;
            if !resp.status().is_success() {
                return Err(S3WriterError::HttpStatus {
                    status: resp.status().as_u16(),
                    body: "S3 restore GET failed".to_owned(),
                }
                .into());
            }
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| S3WriterError::Client(e.to_string()))?
            {
                if tx.send(Zeroizing::new(chunk.to_vec())).is_err() {
                    break;
                }
            }
            Ok(())
        }
    }
}
