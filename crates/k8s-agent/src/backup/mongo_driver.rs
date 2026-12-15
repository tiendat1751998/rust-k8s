//! Shell-free `mongodump` / `mongorestore --archive` and `mongosh` lag-check drivers with `0600` RAII zeroized config guards.

use core::fmt;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(unix, test, feature = "test-support"))]
use common::InStreamRedactor;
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
#[cfg(any(unix, test, feature = "test-support"))]
use super::resolve_bollard_client_shared;
use super::storage_guard::BackupProgressEmitter;
use super::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, BlockingChannelReader,
    BlockingChannelWriter, DriverRestoreStream, ProgressWriter, RestoreExecRequest,
    execute_backup_sink_pipeline, remaining_budget, resolve_agent_secret_with_unsealed,
};
use crate::docker_ops::DockerOps;

const MONGO_REPLICA_TIMEOUT: Duration = Duration::from_secs(15);
#[cfg(any(unix, test, feature = "test-support"))]
const DOCKER_ARCHIVE_TIMEOUT: Duration = Duration::from_secs(10);

const MONGO_REPLICA_LAG_JS: &str = r#"
const uri = process.env.MONGODB_URI;
if (!uri) { throw new Error("MONGODB_URI missing"); }
const conn = new Mongo(uri);
const admin = conn.getDB("admin");
const st = admin.runCommand({ replSetGetStatus: 1 });
if (!st || st.ok !== 1 || !Array.isArray(st.members)) {
  print(JSON.stringify({ is_replica: false, state_str: "STANDALONE", lag_secs: 0 }));
  quit(0);
}
const toMs = (m) => {
  if (!m) return null;
  if (m.optimeDate && typeof m.optimeDate.getTime === "function") return m.optimeDate.getTime();
  if (m.optime && m.optime.ts && typeof m.optime.ts.getHighBits === "function") return m.optime.ts.getHighBits() * 1000;
  if (m.optime && m.optime.ts && typeof m.optime.ts.t === "number") return m.optime.ts.t * 1000;
  return null;
};
const primary = st.members.find((m) => m.state === 1);
const selfMember = st.members.find((m) => m.self === true);
const pMs = toMs(primary);
const sMs = toMs(selfMember);
const lagSecs = (pMs !== null && sMs !== null) ? Math.max(0, Math.round((pMs - sMs) / 1000)) : 0;
print(JSON.stringify({
  is_replica: true,
  state_str: selfMember && selfMember.stateStr ? selfMember.stateStr : "UNKNOWN",
  lag_secs: lagSecs
}));
"#;

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedMongoDsn {
    pub raw_uri: Zeroizing<String>,
    pub dsn_db: Option<String>,
}

impl fmt::Debug for ParsedMongoDsn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedMongoDsn")
            .field("raw_uri", &"[REDACTED]")
            .field("dsn_db", &self.dsn_db)
            .finish()
    }
}

#[derive(Debug, serde::Deserialize)]
struct MongoReplicaStatusPayload {
    is_replica: bool,
    #[serde(default)]
    state_str: Option<String>,
    lag_secs: i64,
}

/// Validates a MongoDB database identifier (`<= 64` bytes, no `/\."$*<>:|?\0` or whitespace/control).
pub fn validate_mongo_db_name(target: &str) -> Result<&str, BackupExecError> {
    let trimmed = target.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed == "."
        || trimmed.starts_with('-')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
        || trimmed.bytes().any(|b| {
            matches!(
                b,
                b'/' | b'\\' | b'.' | b'"' | b'$' | b'*' | b'<' | b'>' | b':' | b'|' | b'?' | b'\0'
            )
        })
    {
        return Err(BackupExecError::InvalidInput(
            "invalid mongodb database identifier".to_owned(),
        ));
    }
    Ok(trimmed)
}

/// Parses a `mongodb://` or `mongodb+srv://` DSN rejecting control characters and malformed URIs.
pub fn parse_mongo_dsn(dsn: &str) -> Result<ParsedMongoDsn, BackupExecError> {
    let trimmed = dsn.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(BackupExecError::InvalidInput(
            "mongodb DSN secret is empty or contains control characters".to_owned(),
        ));
    }
    if !trimmed.starts_with("mongodb://") && !trimmed.starts_with("mongodb+srv://") {
        return Err(BackupExecError::InvalidInput(
            "mongodb DSN must start with mongodb:// or mongodb+srv://".to_owned(),
        ));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| BackupExecError::InvalidInput("malformed mongodb DSN URI".to_owned()))?;
    if parsed.host_str().filter(|h| !h.is_empty()).is_none() {
        return Err(BackupExecError::InvalidInput(
            "mongodb DSN missing target host".to_owned(),
        ));
    }
    let path_db = parsed.path().trim_start_matches('/');
    let dsn_db = if path_db.is_empty() {
        None
    } else {
        Some(validate_mongo_db_name(path_db)?.to_owned())
    };
    Ok(ParsedMongoDsn {
        raw_uri: Zeroizing::new(trimmed.to_owned()),
        dsn_db,
    })
}

fn parse_mongo_target(raw: &str) -> Result<(ExecLocation, String), BackupExecError> {
    match ExecTarget::parse(raw)? {
        ExecTarget::Host { target } => {
            let db = validate_mongo_db_name(&target)?.to_owned();
            Ok((ExecLocation::Host, db))
        }
        ExecTarget::Docker { container, target } => {
            let db = validate_mongo_db_name(&target)?.to_owned();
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

/// Serializes MongoDB `--config` YAML using JSON string escaping so URIs cannot inject YAML keys.
pub fn build_mongo_config_yaml_bytes(dsn: &str) -> Result<Zeroizing<Vec<u8>>, BackupExecError> {
    let parsed = parse_mongo_dsn(dsn)?;
    let escaped_uri = Zeroizing::new(serde_json::to_string(parsed.raw_uri.as_str()).map_err(
        |err| BackupExecError::InvalidInput(format!("encode mongodb URI failed: {err}")),
    )?);
    let mut yaml = Zeroizing::new(Vec::with_capacity(escaped_uri.len() + 8));
    yaml.extend_from_slice(b"uri: ");
    yaml.extend_from_slice(escaped_uri.as_bytes());
    yaml.push(b'\n');
    Ok(yaml)
}

/// Packs `yaml_bytes` into a deterministic `0600` in-memory tar archive for `upload_to_container`.
pub fn build_mongo_config_tar_bytes(
    filename: &str,
    yaml_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, BackupExecError> {
    if filename.is_empty() || filename.contains('/') || filename.contains('\\') {
        return Err(BackupExecError::InvalidInput(
            "invalid container mongo config filename".to_owned(),
        ));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    {
        let mut builder = tar::Builder::new(&mut *buf);
        let mut hdr = tar::Header::new_ustar();
        hdr.set_entry_type(tar::EntryType::Regular);
        hdr.set_size(yaml_bytes.len() as u64);
        hdr.set_mode(0o600);
        hdr.set_uid(0);
        hdr.set_gid(0);
        hdr.set_mtime(0);
        builder.append_data(&mut hdr, filename, yaml_bytes)?;
        builder.finish()?;
    }
    Ok(buf)
}

/// Ephemeral `0700` temp directory + `0600` YAML config guard whose `Drop` zeroizes bytes and unlinks files.
pub struct MongoHostConfigGuard {
    dir_path: PathBuf,
    file_path: PathBuf,
}

impl MongoHostConfigGuard {
    /// Creates an isolated `0700` temp directory and `0600` YAML `--config` file holding `uri`.
    pub fn create(dsn: &str) -> Result<Self, BackupExecError> {
        let yaml = build_mongo_config_yaml_bytes(dsn)?;
        let dir_path = std::env::temp_dir().join(format!("k8s-mongo-cfg-{}", Uuid::new_v4()));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = DirBuilder::new();
        builder.create(&dir_path)?;

        let file_path = dir_path.join("mongo.yaml");
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = match opts.open(&file_path) {
            Ok(f) => f,
            Err(err) => {
                if let Err(rm_err) = fs::remove_dir_all(&dir_path) {
                    tracing::debug!(error = %rm_err, "cleanup mongo temp dir after create error failed");
                }
                return Err(BackupExecError::Io(err));
            }
        };
        if let Err(err) = file.write_all(&yaml).and_then(|()| file.sync_all()) {
            drop(file);
            zeroize_and_unlink_file(&file_path);
            if let Err(rm_err) = fs::remove_dir_all(&dir_path) {
                tracing::debug!(error = %rm_err, "cleanup mongo temp dir after write error failed");
            }
            return Err(BackupExecError::Io(err));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::symlink_metadata(&file_path)?;
            if meta.file_type().is_symlink() || (meta.permissions().mode() & 0o077) != 0 {
                drop(file);
                zeroize_and_unlink_file(&file_path);
                if let Err(rm_err) = fs::remove_dir_all(&dir_path) {
                    tracing::debug!(error = %rm_err, "cleanup insecure mongo config failed");
                }
                return Err(BackupExecError::InsecureSecretsFile(
                    "ephemeral mongo config permissions must be 0600".to_owned(),
                ));
            }
        }

        Ok(Self {
            dir_path,
            file_path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.file_path
    }

    pub fn dir_path(&self) -> &Path {
        &self.dir_path
    }
}

fn zeroize_and_unlink_file(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_symlink() && meta.is_file() {
        let len = usize::try_from(meta.len()).unwrap_or(4096).min(1024 * 1024);
        if len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = Zeroizing::new(vec![0u8; len]);
            if let Err(err) = f
                .seek(SeekFrom::Start(0))
                .and_then(|_| f.write_all(&zeros))
                .and_then(|()| f.sync_all())
            {
                tracing::debug!(path = %path.display(), error = %err, "zeroize mongo config bytes failed");
            }
        }
    }
    if let Err(err) = fs::remove_file(path)
        && err.kind() != io::ErrorKind::NotFound
    {
        tracing::debug!(path = %path.display(), error = %err, "remove mongo config file failed");
    }
}

impl Drop for MongoHostConfigGuard {
    fn drop(&mut self) {
        zeroize_and_unlink_file(&self.file_path);
        if let Err(err) = fs::remove_dir_all(&self.dir_path)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(
                path = %self.dir_path.display(),
                error = %err,
                "remove mongo config temp dir failed"
            );
        }
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
struct DockerMongoConfigGuard {
    container: String,
    socket_path: Option<PathBuf>,
    docker: Option<DockerOps>,
    container_cfg_path: String,
    active: bool,
}

#[cfg(any(unix, test, feature = "test-support"))]
impl DockerMongoConfigGuard {
    async fn upload(
        container: String,
        socket_path: Option<PathBuf>,
        docker: Option<DockerOps>,
        dsn: &str,
        run_id: common::BackupRunId,
        deadline: tokio::time::Instant,
    ) -> Result<Self, BackupExecError> {
        use bollard::container::UploadToContainerOptions;

        let upload_timeout =
            DOCKER_ARCHIVE_TIMEOUT.min(remaining_budget(deadline, "mongo config upload")?);
        let filename = format!(".k8s-mongo-{run_id}-{}.yaml", Uuid::new_v4().simple());
        let container_cfg_path = format!("/tmp/{filename}");
        let yaml_bytes = build_mongo_config_yaml_bytes(dsn)?;
        let tar_bytes = build_mongo_config_tar_bytes(&filename, &yaml_bytes)?;
        drop(yaml_bytes);

        let client = resolve_bollard_client_shared(docker.as_ref(), socket_path.as_deref())?;
        let upload_res = tokio::time::timeout(
            upload_timeout,
            client.upload_to_container(
                &container,
                Some(UploadToContainerOptions {
                    path: "/tmp",
                    ..Default::default()
                }),
                tar_bytes.to_vec().into(),
            ),
        )
        .await;
        drop(tar_bytes);

        match upload_res {
            Ok(Ok(())) => Ok(Self {
                container,
                socket_path,
                docker,
                container_cfg_path,
                active: true,
            }),
            Ok(Err(err)) => Err(BackupExecError::Process(InStreamRedactor::redact_str(
                &format!("docker upload_to_container mongo config failed: {err}"),
            ))),
            Err(_) => Err(BackupExecError::Timeout(
                "docker upload_to_container mongo config timed out".to_owned(),
            )),
        }
    }

    fn container_path(&self) -> &str {
        &self.container_cfg_path
    }

    async fn cleanup(mut self) {
        self.active = false;
        let spec = ExecSpec {
            location: ExecLocation::Docker {
                container: self.container.clone(),
                socket_path: self.socket_path.clone(),
            },
            program: "rm".to_owned(),
            args: vec!["-f".to_owned(), self.container_cfg_path.clone()],
            env: Vec::new(),
        };
        if let Err(err) =
            run_captured_exec(spec, self.docker.as_ref(), None, DOCKER_ARCHIVE_TIMEOUT).await
        {
            tracing::debug!(
                container = %self.container,
                path = %self.container_cfg_path,
                error = %err,
                "cleanup ephemeral container mongo config failed"
            );
        }
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
impl Drop for DockerMongoConfigGuard {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let container = self.container.clone();
        let socket_path = self.socket_path.clone();
        let docker = self.docker.clone();
        let path = self.container_cfg_path.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let spec = ExecSpec {
                    location: ExecLocation::Docker {
                        container: container.clone(),
                        socket_path,
                    },
                    program: "rm".to_owned(),
                    args: vec!["-f".to_owned(), path.clone()],
                    env: Vec::new(),
                };
                if let Err(err) =
                    run_captured_exec(spec, docker.as_ref(), None, DOCKER_ARCHIVE_TIMEOUT).await
                {
                    tracing::debug!(
                        container = %container,
                        path = %path,
                        error = %err,
                        "async drop cleanup of container mongo config failed"
                    );
                }
            });
        }
    }
}

enum MongoConfigHandle {
    Host(MongoHostConfigGuard),
    #[cfg(any(unix, test, feature = "test-support"))]
    Docker(DockerMongoConfigGuard),
}

impl MongoConfigHandle {
    async fn cleanup(self) {
        match self {
            Self::Host(g) => drop(g),
            #[cfg(any(unix, test, feature = "test-support"))]
            Self::Docker(g) => g.cleanup().await,
        }
    }
}

async fn prepare_mongo_config_handle(
    location: &ExecLocation,
    dsn: &str,
    docker: Option<&DockerOps>,
    run_id: common::BackupRunId,
    deadline: tokio::time::Instant,
) -> Result<(MongoConfigHandle, String), BackupExecError> {
    match location {
        ExecLocation::Host => {
            remaining_budget(deadline, "mongo config prepare")?;
            let guard = AbortOnDrop::new(tokio::task::spawn_blocking({
                let uri = Zeroizing::new(dsn.to_owned());
                move || MongoHostConfigGuard::create(&uri)
            }))
            .await
            .map_err(|e| {
                BackupExecError::Process(format!("mongo config guard join failed: {e}"))
            })??;
            let path = guard.path().to_string_lossy().into_owned();
            Ok((MongoConfigHandle::Host(guard), path))
        }
        ExecLocation::Docker {
            container,
            socket_path,
        } => {
            #[cfg(any(unix, test, feature = "test-support"))]
            {
                let guard = DockerMongoConfigGuard::upload(
                    container.clone(),
                    socket_path.clone(),
                    docker.cloned(),
                    dsn,
                    run_id,
                    deadline,
                )
                .await?;
                let path = guard.container_path().to_owned();
                Ok((MongoConfigHandle::Docker(guard), path))
            }
            #[cfg(not(any(unix, test, feature = "test-support")))]
            {
                remaining_budget(deadline, "mongo docker config")?;
                Err(BackupExecError::InvalidInput(format!(
                    "mongo docker target '{container}' (run={run_id}, custom_sock={}, docker_client={}) requires Unix Docker daemon",
                    socket_path.is_some(),
                    docker.is_some(),
                )))
            }
        }
    }
}

/// Builds a shell-free `mongodump --config=<cfg> --archive` `ExecSpec` with zero CLI credentials.
pub fn build_mongodump_exec_spec(
    target_db: &str,
    cfg_path: &str,
    mongo_oplog: bool,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    if cfg_path.trim().is_empty() || cfg_path.contains('\0') {
        return Err(BackupExecError::InvalidInput(
            "mongo config path must not be empty".to_owned(),
        ));
    }
    let (mut location, db_name) = parse_mongo_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let mut args = Vec::with_capacity(5);
    args.push(format!("--config={cfg_path}"));
    args.push("--archive".to_owned());
    if mongo_oplog {
        // MongoDB `mongodump --oplog` requires full-instance capture (cannot combine with `--db`).
        args.push("--oplog".to_owned());
        args.push("--readPreference=secondaryPreferred".to_owned());
    } else {
        args.push(format!("--db={db_name}"));
    }
    Ok(ExecSpec {
        location,
        program: "mongodump".to_owned(),
        args,
        env: Vec::new(),
    })
}

/// Builds `mongosh --nodb --quiet` with `MONGODB_URI` strictly in `env` and `rs.status()` JS on `stdin`.
pub fn build_mongosh_replica_check_spec(
    target_db: &str,
    dsn: &str,
    docker_sock_path: Option<PathBuf>,
) -> Result<(ExecSpec, &'static str), BackupExecError> {
    let (mut location, _db_name) = parse_mongo_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let parsed = parse_mongo_dsn(dsn)?;
    Ok((
        ExecSpec {
            location,
            program: "mongosh".to_owned(),
            args: vec!["--nodb".to_owned(), "--quiet".to_owned()],
            env: vec![("MONGODB_URI".to_owned(), (*parsed.raw_uri).clone())],
        },
        MONGO_REPLICA_LAG_JS,
    ))
}

/// Parses `mongosh` replica lag JSON output and enforces `max_replica_lag_secs`.
pub fn parse_mongo_replica_status(
    stdout: &str,
    max_replica_lag_secs: Option<u32>,
) -> Result<i64, BackupExecError> {
    let json_line = stdout
        .lines()
        .map(str::trim)
        .rev()
        .find(|line| line.starts_with('{') && line.ends_with('}'))
        .ok_or_else(|| {
            BackupExecError::Process("mongosh replica preflight returned no status JSON".to_owned())
        })?;
    let parsed: MongoReplicaStatusPayload = serde_json::from_str(json_line).map_err(|err| {
        BackupExecError::Process(format!("malformed mongosh replica status JSON: {err}"))
    })?;
    if !parsed.is_replica {
        return Err(BackupExecError::InvalidInput(
            "prefer_replica requested but mongodb target is standalone (not a replica set)"
                .to_owned(),
        ));
    }
    if let Some(ref state) = parsed.state_str
        && matches!(
            state.to_ascii_uppercase().as_str(),
            "STARTUP" | "STARTUP2" | "RECOVERING" | "DOWN" | "UNKNOWN"
        )
    {
        return Err(BackupExecError::Process(format!(
            "mongodb replica member unhealthy in state '{state}'"
        )));
    }
    let lag_secs = parsed.lag_secs.max(0);
    if let Some(max_lag) = max_replica_lag_secs
        && lag_secs > i64::from(max_lag)
    {
        return Err(BackupExecError::Process(format!(
            "mongodb replica lag {lag_secs}s exceeds max_replica_lag_secs {max_lag}s"
        )));
    }
    Ok(lag_secs)
}

/// Builds a shell-free `mongorestore --config=<cfg> --archive` `ExecSpec` with optional `--dryRun`,
/// `--drop --oplogReplay`, and `--nsFrom`/`--nsTo` clone remapping.
pub fn build_mongorestore_exec_spec(
    target_db: &str,
    dsn: &str,
    cfg_path: &str,
    dry_run: bool,
    mongo_oplog: bool,
    docker_sock_path: Option<PathBuf>,
) -> Result<ExecSpec, BackupExecError> {
    if cfg_path.trim().is_empty() || cfg_path.contains('\0') {
        return Err(BackupExecError::InvalidInput(
            "mongo config path must not be empty".to_owned(),
        ));
    }
    let (mut location, dst_db) = parse_mongo_target(target_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = docker_sock_path;
    }
    let parsed = parse_mongo_dsn(dsn)?;
    let mut args = Vec::with_capacity(7);
    args.push(format!("--config={cfg_path}"));
    args.push("--archive".to_owned());
    if dry_run {
        args.push("--dryRun".to_owned());
    } else {
        args.push("--drop".to_owned());
        if mongo_oplog {
            args.push("--oplogReplay".to_owned());
        }
    }
    if let Some(ref src_db) = parsed.dsn_db
        && src_db != &dst_db
    {
        args.push(format!("--nsFrom={src_db}.*"));
        args.push(format!("--nsTo={dst_db}.*"));
    } else {
        args.push(format!("--nsInclude={dst_db}.*"));
    }

    Ok(ExecSpec {
        location,
        program: "mongorestore".to_owned(),
        args,
        env: Vec::new(),
    })
}

/// Executes a streaming `mongodump --archive` backup with `0600` RAII config isolation.
pub(crate) async fn execute_mongo_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    pub_key: [u8; 32],
    emitter: &BackupProgressEmitter,
    deadline: tokio::time::Instant,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<BackupManifestInfo, BackupExecError> {
    let mut dsn = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    parse_mongo_dsn(&dsn)?;
    let (mut location, _) = parse_mongo_target(&req.target_path_or_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = opts.docker_sock_path.clone();
    }

    let mut meta_obj = serde_json::Map::new();
    if opts.driver_options.prefer_replica {
        emitter.set_phase(
            BackupJobPhase::Preflight,
            Some("verifying mongodb replica set lag"),
        );
        let (mongosh_spec, js_stdin) = build_mongosh_replica_check_spec(
            &req.target_path_or_db,
            &dsn,
            opts.docker_sock_path.clone(),
        )?;
        let lag_timeout =
            MONGO_REPLICA_TIMEOUT.min(remaining_budget(deadline, "mongo replica preflight")?);
        let out = run_captured_exec(
            mongosh_spec,
            opts.docker.as_ref(),
            Some(js_stdin.as_bytes()),
            lag_timeout,
        )
        .await?;
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let lag_secs =
            parse_mongo_replica_status(&stdout_str, opts.driver_options.max_replica_lag_secs)?;
        meta_obj.insert("prefer_replica".to_owned(), serde_json::Value::Bool(true));
        meta_obj.insert(
            "replica_lag_secs".to_owned(),
            serde_json::Value::from(lag_secs),
        );
    }
    if opts.driver_options.mongo_oplog {
        meta_obj.insert("mongo_oplog".to_owned(), serde_json::Value::Bool(true));
    }

    let (cfg_handle, cfg_path) =
        prepare_mongo_config_handle(&location, &dsn, opts.docker.as_ref(), req.run_id, deadline)
            .await?;
    dsn.zeroize();

    let run_res = async {
        let spec = build_mongodump_exec_spec(
            &req.target_path_or_db,
            &cfg_path,
            opts.driver_options.mongo_oplog,
            opts.docker_sock_path.clone(),
        )?;

        let timeout = remaining_budget(deadline, "mongodump")?;
        emitter.set_phase(BackupJobPhase::Dumping, None);
        let handle = spawn_streaming_exec(spec, opts.docker.as_ref(), None, timeout).await?;
        let wait_task = handle.wait_task;
        let producer_check = async move {
            wait_task
                .await
                .map_err(|e| BackupExecError::Process(format!("mongodump wait join failed: {e}")))?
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
        if !meta_obj.is_empty() {
            manifest.run_metadata = serde_json::Value::Object(meta_obj);
        }
        Ok(manifest)
    }
    .await;

    cfg_handle.cleanup().await;
    run_res
}

/// Executes a streaming `mongorestore --archive` (`dry_run` or live) with `0600` RAII config isolation.
pub(crate) async fn execute_mongo_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<String, BackupExecError> {
    let DriverRestoreStream {
        rx_in,
        priv_key,
        expected_manifest,
        deadline,
    } = stream;
    let mut dsn = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    parse_mongo_dsn(&dsn)?;
    let (mut location, _) = parse_mongo_target(&req.target_path_or_db)?;
    if let ExecLocation::Docker {
        ref mut socket_path,
        ..
    } = location
    {
        *socket_path = opts.docker_sock_path.clone();
    }

    let (cfg_handle, cfg_path) =
        prepare_mongo_config_handle(&location, &dsn, opts.docker.as_ref(), req.run_id, deadline)
            .await?;
    let spec_res = build_mongorestore_exec_spec(
        &req.target_path_or_db,
        &dsn,
        &cfg_path,
        req.dry_run,
        opts.driver_options.mongo_oplog,
        opts.docker_sock_path.clone(),
    );
    dsn.zeroize();

    let run_res = async {
        let spec = spec_res?;
        let remaining = remaining_budget(deadline, "mongorestore")?;
        if req.dry_run {
            emitter.set_phase(BackupJobPhase::Verifying, None);
        } else {
            emitter.set_phase(BackupJobPhase::Restoring, None);
        }

        let (tx_plain, rx_plain) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
        let ws_id = cfg.workspace_id;
        let source_run_id = req.source_run_id;
        let prog_emitter = emitter.clone();

        let mut dec_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
            let mut writer = ProgressWriter {
                inner: BlockingChannelWriter(tx_plain),
                emitter: prog_emitter,
            };
            decrypt_stream(
                BlockingChannelReader::new(rx_in),
                &mut writer,
                ws_id,
                source_run_id,
                &priv_key,
            )
            .map_err(BackupExecError::from)
        }));

        let exec_res: Result<(), BackupExecError> = match tokio::time::timeout_at(deadline, async {
            let mut handle =
                spawn_streaming_exec(spec, opts.docker.as_ref(), Some(rx_plain), remaining).await?;
            while handle.stdout_rx.recv().await.is_some() {}
            handle.wait_task.await.map_err(|e| {
                BackupExecError::Process(format!("mongorestore wait join failed: {e}"))
            })?
        })
        .await
        {
            Ok(res) => res,
            Err(_) => Err(BackupExecError::Timeout(
                "mongorestore execution exceeded backup timeout deadline".to_owned(),
            )),
        };

        if let Err(err) = exec_res {
            dec_task.abort_now();
            return Err(err);
        }

        let dec_stats = dec_task
            .await
            .map_err(|e| BackupExecError::Process(format!("mongo decrypt join failed: {e}")))??;
        verify_manifest_constant_time(&dec_stats.sha256_manifest, &expected_manifest)?;

        Ok(format!(
            "mongodb mongorestore completed (dry_run={})",
            req.dry_run
        ))
    }
    .await;

    cfg_handle.cleanup().await;
    run_res
}
