//! Valkey/Redis streaming `--rdb -` backup, pure-Rust `CRC-64/Jones` RDB verification, and AOF-aware stop-swap auto-rollback driver.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
#[cfg(any(test, feature = "test-support"))]
use std::sync::Arc;
use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use common::DEFAULT_BACKUP_TIMEOUT_SECS;
#[cfg(any(unix, test, feature = "test-support"))]
use common::InStreamRedactor;
use common::{BackupJobPhase, BackupManifestInfo, ValidatedUnitName};
use reqwest::Url;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::crypto_stream::decrypt_stream;
use super::exec_transport::{
    AbortOnDrop, ExecLocation, ExecSpec, ValkeyTarget, run_captured_exec, spawn_streaming_exec,
};
use super::path_jail::{validate_valkey_host_rdb_path, verify_manifest_constant_time};
pub use super::rdb_verifier::{
    CRC64_JONES_POLY, RdbStreamVerifier, RdbVerifyInfo, crc64_jones, crc64_jones_update,
    verify_rdb_file, verify_rdb_stream,
};
#[cfg(any(unix, test, feature = "test-support"))]
use super::resolve_bollard_client_shared;
use super::storage_guard::{BackupProgressEmitter, check_disk_headroom};
use super::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, BlockingChannelReader,
    BlockingChannelWriter, DriverRestoreStream, ProgressReader, ProgressWriter, RestoreExecRequest,
    execute_backup_sink_pipeline, is_missing_binary_error, remaining_budget,
    resolve_agent_secret_with_unsealed,
};
use crate::docker_ops::DockerOps;
use crate::host_ops::{systemd_op_with_allowlist, validate_systemd_unit_policy};

const VALKEY_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const VALKEY_CLI_TIMEOUT: Duration = Duration::from_secs(10);
const VALKEY_PING_TIMEOUT: Duration = Duration::from_secs(15);
const VALKEY_PING_INTERVAL: Duration = Duration::from_millis(250);
const DOCKER_LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, PartialEq, Eq)]
pub struct ParsedValkeySecret {
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub tls: bool,
}

impl std::fmt::Debug for ParsedValkeySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedValkeySecret")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tls", &self.tls)
            .finish()
    }
}

/// Parses a `redis://`, `rediss://`, `valkey://`, `valkeys://` URI or raw auth token.
pub fn parse_valkey_secret(raw: &str) -> Result<ParsedValkeySecret, BackupExecError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.chars().any(char::is_control) {
        return Err(BackupExecError::InvalidInput(
            "valkey secret is empty or contains control characters".to_owned(),
        ));
    }
    if trimmed.contains("://") {
        let tls = if trimmed.starts_with("rediss://") || trimmed.starts_with("valkeys://") {
            true
        } else if trimmed.starts_with("redis://") || trimmed.starts_with("valkey://") {
            false
        } else {
            return Err(BackupExecError::InvalidInput(
                "valkey URI scheme must be redis://, rediss://, valkey://, or valkeys://"
                    .to_owned(),
            ));
        };
        let parsed = Url::parse(trimmed)
            .map_err(|_| BackupExecError::InvalidInput("malformed valkey URI".to_owned()))?;
        let host = parsed
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                BackupExecError::InvalidInput("valkey URI missing target host".to_owned())
            })?
            .to_owned();
        let username = (!parsed.username().is_empty()).then(|| parsed.username().to_owned());
        let password = parsed
            .password()
            .filter(|p| !p.is_empty())
            .map(|p| Zeroizing::new(p.to_owned()));
        return Ok(ParsedValkeySecret {
            host: Some(host),
            port: parsed.port(),
            username,
            password,
            tls,
        });
    }
    Ok(ParsedValkeySecret {
        host: None,
        port: None,
        username: None,
        password: Some(Zeroizing::new(trimmed.to_owned())),
        tls: false,
    })
}

/// Builds a shell-free `valkey-cli` / `redis-cli` `ExecSpec` keeping auth strictly in `REDISCLI_AUTH`.
pub fn build_valkey_cli_exec_spec(
    location: ExecLocation,
    secret: &str,
    binary: &str,
    extra_args: &[&str],
) -> Result<ExecSpec, BackupExecError> {
    let parsed = parse_valkey_secret(secret)?;
    let mut args = Vec::with_capacity(8 + extra_args.len());
    if let Some(ref host) = parsed.host {
        args.extend(["-h".to_owned(), host.clone()]);
    }
    if let Some(port) = parsed.port {
        args.extend(["-p".to_owned(), port.to_string()]);
    }
    if let Some(ref user) = parsed.username {
        args.extend(["--user".to_owned(), user.clone()]);
    }
    if parsed.tls {
        args.push("--tls".to_owned());
    }
    args.extend(extra_args.iter().map(|s| (*s).to_owned()));
    let env = match parsed.password {
        Some(ref pw) => vec![("REDISCLI_AUTH".to_owned(), (**pw).clone())],
        None => Vec::new(),
    };
    Ok(ExecSpec {
        location,
        program: binary.to_owned(),
        args,
        env,
    })
}

async fn run_valkey_cli_with_fallback(
    location: &ExecLocation,
    secret: &str,
    extra_args: &[&str],
    docker: Option<&DockerOps>,
    timeout: Duration,
) -> Result<super::exec_transport::ExecOutput, BackupExecError> {
    let primary = build_valkey_cli_exec_spec(location.clone(), secret, "valkey-cli", extra_args)?;
    match run_captured_exec(primary, docker, None, timeout).await {
        Ok(out) => Ok(out),
        Err(err) if is_missing_binary_error(&err) => {
            let fallback =
                build_valkey_cli_exec_spec(location.clone(), secret, "redis-cli", extra_args)?;
            run_captured_exec(fallback, docker, None, timeout).await
        }
        Err(err) => Err(err),
    }
}

async fn spawn_valkey_rdb_dump_with_fallback(
    location: &ExecLocation,
    secret: &str,
    docker: Option<&DockerOps>,
    timeout: Duration,
) -> Result<
    (
        Option<Zeroizing<Vec<u8>>>,
        mpsc::Receiver<Zeroizing<Vec<u8>>>,
        AbortOnDrop<Result<(), BackupExecError>>,
    ),
    BackupExecError,
> {
    let primary =
        build_valkey_cli_exec_spec(location.clone(), secret, "valkey-cli", &["--rdb", "-"])?;
    let mut handle = match spawn_streaming_exec(primary, docker, None, timeout).await {
        Ok(h) => h,
        Err(err) if is_missing_binary_error(&err) => {
            let fallback =
                build_valkey_cli_exec_spec(location.clone(), secret, "redis-cli", &["--rdb", "-"])?;
            let mut fh = spawn_streaming_exec(fallback, docker, None, timeout).await?;
            let first = fh.stdout_rx.recv().await;
            return Ok((first, fh.stdout_rx, fh.wait_task));
        }
        Err(err) => return Err(err),
    };

    if let Some(first) = handle.stdout_rx.recv().await {
        return Ok((Some(first), handle.stdout_rx, handle.wait_task));
    }
    let wait_res = handle
        .wait_task
        .await
        .map_err(|e| BackupExecError::Process(format!("valkey-cli wait join failed: {e}")))?;
    match wait_res {
        Err(err) if is_missing_binary_error(&err) => {
            let fallback =
                build_valkey_cli_exec_spec(location.clone(), secret, "redis-cli", &["--rdb", "-"])?;
            let mut fh = spawn_streaming_exec(fallback, docker, None, timeout).await?;
            let first = fh.stdout_rx.recv().await;
            Ok((first, fh.stdout_rx, fh.wait_task))
        }
        Err(err) => Err(err),
        Ok(()) => Err(BackupExecError::Process(
            "valkey-cli --rdb - produced empty output".to_owned(),
        )),
    }
}

fn validate_valkey_target_for_op(
    cfg: &BackupRuntimeConfig,
    raw_target: &str,
    opts: &BackupExecOptions,
) -> Result<ValkeyTarget, BackupExecError> {
    let mut parsed = ValkeyTarget::parse(raw_target)?;
    if let ValkeyTarget::Host {
        ref systemd_unit,
        ref mut rdb_path,
    } = parsed
    {
        *rdb_path = validate_valkey_host_rdb_path(rdb_path, &cfg.allowed_volume_roots)?;
        if let Some(unit) = systemd_unit {
            if opts.allowed_systemd_units.is_empty() {
                return Err(BackupExecError::Forbidden(
                    "AGENT_ALLOWED_SYSTEMD_UNITS is empty; systemd unit access is fail-closed"
                        .to_owned(),
                ));
            }
            validate_systemd_unit_policy(unit, &opts.allowed_systemd_units)
                .map_err(|(_, msg)| BackupExecError::Forbidden(msg))?;
        }
    }
    Ok(parsed)
}

/// Executes a streaming `valkey-cli` / `redis-cli --rdb -` backup with online CRC-64/Jones verification.
pub(crate) async fn execute_valkey_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    pub_key: [u8; 32],
    emitter: &BackupProgressEmitter,
    deadline: tokio::time::Instant,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<BackupManifestInfo, BackupExecError> {
    let target = validate_valkey_target_for_op(cfg, &req.target_path_or_db, opts)?;
    let location = match target {
        ValkeyTarget::Host { .. } => ExecLocation::Host,
        ValkeyTarget::Docker { container, .. } => ExecLocation::Docker {
            container,
            socket_path: opts.docker_sock_path.clone(),
        },
    };
    let secret = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    parse_valkey_secret(&secret)?;

    let timeout = remaining_budget(deadline, "valkey RDB dump")?;
    emitter.set_phase(BackupJobPhase::Dumping, None);

    let (first_chunk, mut stdout_rx, wait_task) =
        spawn_valkey_rdb_dump_with_fallback(&location, &secret, opts.docker.as_ref(), timeout)
            .await?;

    let (tx_rdb, rx_rdb) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let verify_task = AbortOnDrop::new(tokio::spawn(async move {
        let mut verifier = RdbStreamVerifier::new();
        if let Some(first) = first_chunk {
            verifier.feed(&first)?;
            if tx_rdb.send(first).await.is_err() {
                return verifier.finish();
            }
        }
        while let Some(chunk) = stdout_rx.recv().await {
            verifier.feed(&chunk)?;
            if tx_rdb.send(chunk).await.is_err() {
                break;
            }
        }
        verifier.finish()
    }));

    let (meta_tx, meta_rx) = tokio::sync::oneshot::channel();
    let producer_check = async move {
        let (wait_join, verify_join) = tokio::join!(wait_task, verify_task);
        wait_join
            .map_err(|e| BackupExecError::Process(format!("valkey-cli wait join failed: {e}")))??;
        let rdb_info = verify_join.map_err(|e| {
            BackupExecError::Process(format!("valkey RDB verify join failed: {e}"))
        })??;
        if meta_tx.send(rdb_info).is_err() {
            tracing::debug!("valkey RDB metadata receiver dropped");
        }
        Ok(())
    };

    let mut manifest =
        execute_backup_sink_pipeline(cfg, req, opts, pub_key, rx_rdb, producer_check, emitter)
            .await?;
    let rdb_info = meta_rx.await.map_err(|_| {
        BackupExecError::Process("valkey RDB metadata unavailable after backup".to_owned())
    })?;
    manifest.run_metadata = serde_json::json!({
        "rdb_version": format!("{:04}", rdb_info.version),
        "rdb_crc64": format!("{:016x}", rdb_info.crc64),
    });
    Ok(manifest)
}

#[cfg(any(test, feature = "test-support"))]
pub type ValkeyUnitHookFn =
    Arc<dyn Fn(Option<&ValidatedUnitName>) -> Result<(), BackupExecError> + Send + Sync>;

/// Deterministic service lifecycle hooks for real-filesystem AOF stop-swap auto-rollback testing.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone)]
pub struct ValkeyServiceHooks {
    pub stop_service: ValkeyUnitHookFn,
    pub start_service: ValkeyUnitHookFn,
    pub ping: Arc<dyn Fn() -> Result<bool, BackupExecError> + Send + Sync>,
    pub is_aof_active: Arc<dyn Fn() -> Result<bool, BackupExecError> + Send + Sync>,
    pub bgrewriteaof: Arc<dyn Fn() -> Result<(), BackupExecError> + Send + Sync>,
    pub ping_timeout: Duration,
    pub ping_interval: Duration,
}

enum ServiceControl<'a> {
    RealHost {
        unit: Option<&'a ValidatedUnitName>,
        allowed_units: &'a [String],
        secret: &'a str,
    },
    #[cfg(any(unix, test, feature = "test-support"))]
    RealDocker {
        container: &'a str,
        docker: Option<&'a DockerOps>,
        docker_sock_path: Option<&'a Path>,
        secret: &'a str,
    },
    #[cfg(any(test, feature = "test-support"))]
    TestHooks {
        unit: Option<&'a ValidatedUnitName>,
        hooks: &'a ValkeyServiceHooks,
    },
}

impl ServiceControl<'_> {
    fn ping_timeout(&self) -> Duration {
        match self {
            #[cfg(any(test, feature = "test-support"))]
            Self::TestHooks { hooks, .. } => hooks.ping_timeout,
            _ => VALKEY_PING_TIMEOUT,
        }
    }

    fn ping_interval(&self) -> Duration {
        match self {
            #[cfg(any(test, feature = "test-support"))]
            Self::TestHooks { hooks, .. } => hooks.ping_interval,
            _ => VALKEY_PING_INTERVAL,
        }
    }

    async fn cli_exec(
        &self,
        args: &[&str],
        timeout: Duration,
    ) -> Result<super::exec_transport::ExecOutput, BackupExecError> {
        match self {
            Self::RealHost { secret, .. } => {
                run_valkey_cli_with_fallback(&ExecLocation::Host, secret, args, None, timeout).await
            }
            #[cfg(any(unix, test, feature = "test-support"))]
            Self::RealDocker {
                container,
                docker,
                docker_sock_path,
                secret,
            } => {
                let loc = ExecLocation::Docker {
                    container: (*container).to_owned(),
                    socket_path: docker_sock_path.map(Path::to_path_buf),
                };
                run_valkey_cli_with_fallback(&loc, secret, args, *docker, timeout).await
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::TestHooks { .. } => Err(BackupExecError::Process(
                "cli_exec unused on test hooks".to_owned(),
            )),
        }
    }

    async fn stop(&self, timeout: Duration) -> Result<(), BackupExecError> {
        match self {
            Self::RealHost {
                unit: Some(u),
                allowed_units,
                ..
            } => {
                let resp = tokio::time::timeout(
                    timeout,
                    systemd_op_with_allowlist(u, common::SystemdAction::Stop, allowed_units),
                )
                .await
                .map_err(|_| BackupExecError::Timeout("systemctl stop timed out".to_owned()))?;
                map_agent_response_ok(resp, "systemctl stop")
            }
            Self::RealHost { unit: None, .. } => Ok(()),
            #[cfg(any(unix, test, feature = "test-support"))]
            Self::RealDocker {
                container,
                docker,
                docker_sock_path,
                ..
            } => {
                use bollard::container::StopContainerOptions;
                let client = resolve_bollard_client_shared(*docker, *docker_sock_path)?;
                tokio::time::timeout(
                    timeout,
                    client.stop_container(container, Some(StopContainerOptions { t: 10 })),
                )
                .await
                .map_err(|_| {
                    BackupExecError::Timeout("docker stop_container timed out".to_owned())
                })?
                .map_err(|err| {
                    BackupExecError::Process(InStreamRedactor::redact_str(&format!(
                        "docker stop_container '{container}' failed: {err}"
                    )))
                })
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::TestHooks { unit, hooks } => (hooks.stop_service)(*unit),
        }
    }

    async fn start(&self, timeout: Duration) -> Result<(), BackupExecError> {
        match self {
            Self::RealHost {
                unit: Some(u),
                allowed_units,
                ..
            } => {
                let resp = tokio::time::timeout(
                    timeout,
                    systemd_op_with_allowlist(u, common::SystemdAction::Start, allowed_units),
                )
                .await
                .map_err(|_| BackupExecError::Timeout("systemctl start timed out".to_owned()))?;
                map_agent_response_ok(resp, "systemctl start")
            }
            Self::RealHost { unit: None, .. } => Ok(()),
            #[cfg(any(unix, test, feature = "test-support"))]
            Self::RealDocker {
                container,
                docker,
                docker_sock_path,
                ..
            } => {
                use bollard::container::StartContainerOptions;
                let client = resolve_bollard_client_shared(*docker, *docker_sock_path)?;
                tokio::time::timeout(
                    timeout,
                    client.start_container(container, None::<StartContainerOptions<String>>),
                )
                .await
                .map_err(|_| {
                    BackupExecError::Timeout("docker start_container timed out".to_owned())
                })?
                .map_err(|err| {
                    BackupExecError::Process(InStreamRedactor::redact_str(&format!(
                        "docker start_container '{container}' failed: {err}"
                    )))
                })
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::TestHooks { unit, hooks } => (hooks.start_service)(*unit),
        }
    }

    async fn ping_once(&self, timeout: Duration) -> Result<bool, BackupExecError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Self::TestHooks { hooks, .. } = self {
            return (hooks.ping)();
        }
        Ok(self.cli_exec(&["PING"], timeout).await.is_ok_and(|out| {
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .eq_ignore_ascii_case("PONG")
        }))
    }

    async fn is_aof_active(&self, timeout: Duration) -> Result<bool, BackupExecError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Self::TestHooks { hooks, .. } = self {
            return (hooks.is_aof_active)();
        }
        Ok(self
            .cli_exec(&["--raw", "CONFIG", "GET", "appendonly"], timeout)
            .await
            .is_ok_and(|out| {
                String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .any(|l| l.trim().eq_ignore_ascii_case("yes"))
            }))
    }

    async fn bgrewriteaof(&self, timeout: Duration) -> Result<(), BackupExecError> {
        #[cfg(any(test, feature = "test-support"))]
        if let Self::TestHooks { hooks, .. } = self {
            return (hooks.bgrewriteaof)();
        }
        self.cli_exec(&["BGREWRITEAOF"], timeout).await?;
        Ok(())
    }
}

fn map_agent_response_ok(
    resp: common::AgentResponse,
    op_name: &str,
) -> Result<(), BackupExecError> {
    match resp {
        common::AgentResponse::CommandOk { .. } => Ok(()),
        common::AgentResponse::Error {
            code: common::ErrorCode::Forbidden,
            message,
        } => Err(BackupExecError::Forbidden(message)),
        common::AgentResponse::Error { message, .. } => Err(BackupExecError::Process(format!(
            "{op_name} failed: {message}"
        ))),
        other => Err(BackupExecError::Process(format!(
            "{op_name} unexpected response: {other:?}"
        ))),
    }
}

async fn poll_ping_until_pong(
    ctrl: &ServiceControl<'_>,
    op_deadline: tokio::time::Instant,
) -> Result<(), BackupExecError> {
    let remaining = remaining_budget(op_deadline, "valkey PING readiness")?;
    let rollback_reserve = Duration::from_secs(2).min(remaining / 4);
    let effective = ctrl
        .ping_timeout()
        .min(remaining.saturating_sub(rollback_reserve));
    let ping_deadline = tokio::time::Instant::now() + effective;
    let interval = ctrl.ping_interval();
    loop {
        let call_timeout = VALKEY_CLI_TIMEOUT
            .min(ping_deadline.saturating_duration_since(tokio::time::Instant::now()));
        if !call_timeout.is_zero() && ctrl.ping_once(call_timeout).await? {
            return Ok(());
        }
        let now = tokio::time::Instant::now();
        if now >= ping_deadline {
            return Err(BackupExecError::Timeout(format!(
                "valkey PING did not return PONG within {}s",
                effective.as_secs()
            )));
        }
        tokio::time::sleep(interval.min(ping_deadline.saturating_duration_since(now))).await;
    }
}

struct StagedRdbFileGuard(Option<PathBuf>);
impl StagedRdbFileGuard {
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for StagedRdbFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup staged valkey RDB failed");
        }
    }
}

struct QuarantinedHostFiles {
    pre_restore_dir: PathBuf,
    moved_items: Vec<(PathBuf, PathBuf)>,
    rdb_mode: Option<u32>,
    had_aof: bool,
}

fn quarantine_host_valkey_files(
    data_dir: &Path,
    rdb_path: &Path,
    rdb_filename: &str,
    pre_restore_dir: &Path,
) -> Result<QuarantinedHostFiles, BackupExecError> {
    if fs::symlink_metadata(pre_restore_dir).is_ok() {
        fs::remove_dir_all(pre_restore_dir)?;
    }
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = DirBuilder::new();
        b.mode(0o700);
        b
    };
    #[cfg(not(unix))]
    let builder = DirBuilder::new();
    builder.create(pre_restore_dir)?;

    let mut moved_items: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut had_aof = false;
    let mut rdb_mode: Option<u32> = None;

    let try_move = |src: &Path,
                    dst: &Path,
                    moved: &mut Vec<(PathBuf, PathBuf)>|
     -> Result<(), BackupExecError> {
        if let Err(err) = fs::rename(src, dst) {
            for (orig, q) in moved.drain(..).rev() {
                if let Err(rb_err) = fs::rename(&q, &orig) {
                    tracing::error!(error = %rb_err, "partial quarantine rollback rename failed");
                }
            }
            if let Err(rm_err) = fs::remove_dir_all(pre_restore_dir)
                && rm_err.kind() != io::ErrorKind::NotFound
            {
                tracing::debug!(
                    path = %pre_restore_dir.display(),
                    error = %rm_err,
                    "cleanup failed quarantine dir failed"
                );
            }
            return Err(BackupExecError::Io(err));
        }
        moved.push((src.to_path_buf(), dst.to_path_buf()));
        Ok(())
    };

    if let Ok(meta) = fs::symlink_metadata(rdb_path) {
        rdb_mode = read_unix_mode(&meta);
        try_move(
            rdb_path,
            &pre_restore_dir.join(rdb_filename),
            &mut moved_items,
        )?;
    }

    let aof_dir = data_dir.join("appendonlydir");
    if fs::symlink_metadata(&aof_dir).is_ok() {
        had_aof = true;
        try_move(
            &aof_dir,
            &pre_restore_dir.join("appendonlydir"),
            &mut moved_items,
        )?;
    }

    for entry in fs::read_dir(data_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy().starts_with("appendonly.aof") {
            had_aof = true;
            try_move(
                &entry.path(),
                &pre_restore_dir.join(&name),
                &mut moved_items,
            )?;
        }
    }

    Ok(QuarantinedHostFiles {
        pre_restore_dir: pre_restore_dir.to_path_buf(),
        moved_items,
        rdb_mode,
        had_aof,
    })
}

#[cfg(unix)]
fn read_unix_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn read_unix_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

fn remove_path_if_exists(path: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.is_dir() {
            fs::remove_dir_all(path)?;
        } else {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}

fn rollback_host_valkey_files(
    data_dir: &Path,
    rdb_path: &Path,
    quarantine: &QuarantinedHostFiles,
) -> Result<(), BackupExecError> {
    remove_path_if_exists(rdb_path)?;
    for (orig, quarantined) in &quarantine.moved_items {
        remove_path_if_exists(orig)?;
        fs::rename(quarantined, orig)?;
    }
    if let Err(err) = fs::remove_dir_all(&quarantine.pre_restore_dir)
        && err.kind() != io::ErrorKind::NotFound
    {
        tracing::debug!(path = %quarantine.pre_restore_dir.display(), error = %err, "cleanup valkey pre-restore dir failed");
    }
    sync_dir_best_effort(data_dir)?;
    Ok(())
}

#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path) -> io::Result<()> {
    let handle = fs::File::open(dir)?;
    if let Err(err) = handle.sync_all()
        && err.raw_os_error() != Some(22)
    {
        return Err(err);
    }
    Ok(())
}

#[cfg(not(unix))]
fn sync_dir_best_effort(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// Executes a Valkey `dry_run` RDB CRC-64 check or live AOF-aware stop-swap restore.
pub(crate) async fn execute_valkey_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
) -> Result<String, BackupExecError> {
    execute_valkey_restore_core(cfg, req, opts, stream, emitter, unsealed_secrets, None).await
}

/// Test-support entrypoint exercising the full real-filesystem Valkey AOF stop-swap auto-rollback state machine.
#[cfg(any(test, feature = "test-support"))]
pub async fn execute_valkey_restore_with_hooks_for_test(
    cfg: &BackupRuntimeConfig,
    req: RestoreExecRequest,
    opts: BackupExecOptions,
    hooks: ValkeyServiceHooks,
) -> Result<String, BackupExecError> {
    if let Some(ref p) = cfg.secrets_env_path {
        super::check_secrets_env_permissions(p)?;
    }
    let expected_manifest = super::path_jail::parse_required_expected_manifest(
        req.expected_sha256_manifest.as_deref(),
    )?;
    let priv_key = super::crypto_stream::parse_x25519_private_key(
        secrecy::ExposeSecret::expose_secret(&req.x25519_private_key),
    )?;
    let emitter = BackupProgressEmitter::new(req.run_id, opts.progress_tx.clone());
    emitter.set_phase(BackupJobPhase::Preflight, None);

    let (tx_in, rx_in) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let (dest_kind, artifact_uri, presigned_get_url, allowed_nfs_roots, source_emitter, source_bw) = (
        req.dest_kind,
        req.artifact_uri.clone(),
        req.presigned_get_url.clone(),
        cfg.allowed_local_nfs_roots.clone(),
        emitter.clone(),
        opts.bwlimit_kbps,
    );
    let timeout = Duration::from_secs(u64::from(
        opts.timeout_secs.unwrap_or(DEFAULT_BACKUP_TIMEOUT_SECS),
    ));
    let deadline = tokio::time::Instant::now() + timeout;

    let res = tokio::time::timeout_at(deadline, async {
        let source_task = AbortOnDrop::new(tokio::spawn(async move {
            super::path_jail::stream_source_artifact(
                super::path_jail::SourceArtifactRequest {
                    dest_kind,
                    artifact_uri: &artifact_uri,
                    presigned_get_url,
                    allowed_nfs_roots: &allowed_nfs_roots,
                    allow_http_loopback_for_test: true,
                    bwlimit_kbps: source_bw,
                    emitter: source_emitter,
                },
                tx_in,
            )
            .await
        }));
        let restore_stream = DriverRestoreStream {
            rx_in,
            priv_key,
            expected_manifest,
            deadline,
        };
        let restore_res = execute_valkey_restore_core(
            cfg,
            &req,
            &opts,
            restore_stream,
            &emitter,
            None,
            Some(&hooks),
        )
        .await;
        source_task
            .await
            .map_err(|e| BackupExecError::Process(format!("source task failed: {e}")))??;
        restore_res
    })
    .await
    .unwrap_or_else(|_| {
        Err(BackupExecError::Timeout(format!(
            "valkey restore execution exceeded timeout of {}s",
            timeout.as_secs()
        )))
    });
    match &res {
        Ok(_) => emitter.set_phase(BackupJobPhase::Completed, None),
        Err(err) if emitter.current_phase() != BackupJobPhase::RolledBack => {
            emitter.set_phase(BackupJobPhase::Failed, Some(&err.to_string()));
        }
        Err(_) => {}
    }
    res
}

async fn decrypt_and_verify_rdb_file(
    stage_dir: &Path,
    staged_rdb: &Path,
    ws_id: common::WorkspaceId,
    source_run_id: common::BackupRunId,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
) -> Result<RdbVerifyInfo, BackupExecError> {
    let DriverRestoreStream {
        rx_in,
        priv_key,
        expected_manifest,
        deadline,
    } = stream;
    remaining_budget(deadline, "valkey stage decrypt")?;
    let (stage_dir, staged_rdb) = (stage_dir.to_path_buf(), staged_rdb.to_path_buf());
    let verify_path = staged_rdb.clone();
    let prog_emitter = emitter.clone();

    let dec_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        fs::create_dir_all(&stage_dir)?;
        let mut opts_file = OpenOptions::new();
        opts_file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts_file.mode(0o600);
        }
        let mut writer = ProgressWriter {
            inner: BufWriter::with_capacity(
                VALKEY_STREAM_CHUNK_BYTES,
                opts_file.open(&staged_rdb)?,
            ),
            emitter: prog_emitter,
        };
        let res = decrypt_stream(
            BlockingChannelReader::new(rx_in),
            &mut writer,
            ws_id,
            source_run_id,
            &priv_key,
        )
        .map_err(BackupExecError::from)?;
        writer.flush()?;
        writer
            .inner
            .into_inner()
            .map_err(|e| BackupExecError::Io(e.into_error()))?
            .sync_all()?;
        Ok::<_, BackupExecError>(res)
    }));
    let dec_stats = tokio::time::timeout_at(deadline, dec_task)
        .await
        .map_err(|_| BackupExecError::Timeout("valkey stage decrypt timed out".to_owned()))?
        .map_err(|e| BackupExecError::Process(format!("valkey stage decrypt failed: {e}")))??;

    verify_manifest_constant_time(&dec_stats.sha256_manifest, &expected_manifest)?;
    remaining_budget(deadline, "valkey RDB verify")?;
    let val_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        verify_rdb_file(&verify_path)
    }));
    tokio::time::timeout_at(deadline, val_task)
        .await
        .map_err(|_| BackupExecError::Timeout("valkey RDB verify timed out".to_owned()))?
        .map_err(|e| BackupExecError::Process(format!("valkey RDB verify join failed: {e}")))?
}

async fn execute_valkey_restore_core(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
    #[cfg(any(test, feature = "test-support"))] test_hooks: Option<&ValkeyServiceHooks>,
    #[cfg(not(any(test, feature = "test-support")))] _test_hooks: Option<()>,
) -> Result<String, BackupExecError> {
    let target = validate_valkey_target_for_op(cfg, &req.target_path_or_db, opts)?;
    let (ws_id, source_run_id, deadline) = (cfg.workspace_id, req.source_run_id, stream.deadline);

    if req.dry_run {
        remaining_budget(deadline, "valkey dry_run restore")?;
        let DriverRestoreStream {
            rx_in,
            priv_key,
            expected_manifest,
            ..
        } = stream;
        emitter.set_phase(BackupJobPhase::Verifying, None);
        let (tx_plain, rx_plain) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
        let dec_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
            let mut writer = BlockingChannelWriter(tx_plain);
            decrypt_stream(
                BlockingChannelReader::new(rx_in),
                &mut writer,
                ws_id,
                source_run_id,
                &priv_key,
            )
            .map_err(BackupExecError::from)
        }));
        let val_emitter = emitter.clone();
        let val_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
            verify_rdb_stream(ProgressReader {
                inner: BlockingChannelReader::new(rx_plain),
                emitter: val_emitter,
            })
        }));
        let (dec_join, val_join) =
            tokio::time::timeout_at(deadline, async { tokio::join!(dec_task, val_task) })
                .await
                .map_err(|_| {
                    BackupExecError::Timeout("valkey dry_run verification timed out".to_owned())
                })?;
        let dec_stats = dec_join
            .map_err(|e| BackupExecError::Process(format!("valkey decrypt join failed: {e}")))??;
        let rdb_info = val_join.map_err(|e| {
            BackupExecError::Process(format!("valkey CRC-64 verify join failed: {e}"))
        })??;
        verify_manifest_constant_time(&dec_stats.sha256_manifest, &expected_manifest)?;
        return Ok(format!(
            "valkey dry_run CRC-64/Jones verified RDB v{:04} ({} bytes, crc64=0x{:016x})",
            rdb_info.version, rdb_info.bytes_total, rdb_info.crc64
        ));
    }

    let secret = resolve_agent_secret_with_unsealed(
        &req.secret_ref,
        cfg.secrets_env_path.as_deref(),
        Some(&cfg.secret_overrides),
        unsealed_secrets,
    )?;
    parse_valkey_secret(&secret)?;

    match target {
        ValkeyTarget::Host {
            systemd_unit,
            rdb_path,
        } => {
            let data_dir = rdb_path
                .parent()
                .ok_or_else(|| {
                    BackupExecError::InvalidInput("valkey RDB path missing parent dir".to_owned())
                })?
                .to_path_buf();
            let rdb_filename = rdb_path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    BackupExecError::InvalidInput(
                        "valkey RDB filename must be valid UTF-8".to_owned(),
                    )
                })?
                .to_owned();

            check_disk_headroom(&data_dir, opts.min_free_bytes)?;
            emitter.set_phase(BackupJobPhase::Restoring, None);

            // Step 1: Decrypt & stage into <dir>/.restore.tmp.<run_id> while Valkey stays online.
            let staged_path = data_dir.join(format!(".restore.tmp.{}", req.run_id));
            let mut staged_guard = StagedRdbFileGuard(Some(staged_path.clone()));
            let rdb_info = decrypt_and_verify_rdb_file(
                &data_dir,
                &staged_path,
                ws_id,
                source_run_id,
                stream,
                emitter,
            )
            .await?;

            #[cfg(any(test, feature = "test-support"))]
            let ctrl = match test_hooks {
                Some(hooks) => ServiceControl::TestHooks {
                    unit: systemd_unit.as_ref(),
                    hooks,
                },
                None => ServiceControl::RealHost {
                    unit: systemd_unit.as_ref(),
                    allowed_units: &opts.allowed_systemd_units,
                    secret: &secret,
                },
            };
            #[cfg(not(any(test, feature = "test-support")))]
            let ctrl = ServiceControl::RealHost {
                unit: systemd_unit.as_ref(),
                allowed_units: &opts.allowed_systemd_units,
                secret: &secret,
            };

            // Step 2: Stop target service ONLY after online staging + CRC-64/Jones succeeded.
            emitter.set_phase(BackupJobPhase::Swapping, None);
            let stop_timeout =
                DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(deadline, "valkey stop")?);
            ctrl.stop(stop_timeout).await?;

            // Step 3: Quarantine dump.rdb + appendonlydir/ + appendonly.aof* into <dir>/.pre-restore.<run_id>/
            let pre_restore_dir = data_dir.join(format!(".pre-restore.{}", req.run_id));
            let quarantine = match AbortOnDrop::new(tokio::task::spawn_blocking({
                let (d, r, fname, p) = (
                    data_dir.clone(),
                    rdb_path.clone(),
                    rdb_filename.clone(),
                    pre_restore_dir.clone(),
                );
                move || quarantine_host_valkey_files(&d, &r, &fname, &p)
            }))
            .await
            .map_err(|e| BackupExecError::Process(format!("valkey quarantine join failed: {e}")))?
            {
                Ok(q) => q,
                Err(q_err) => {
                    if let Err(st_err) = ctrl.start(DOCKER_LIFECYCLE_TIMEOUT).await {
                        tracing::error!(error = %st_err, "failed restarting valkey after quarantine error");
                    }
                    return Err(q_err);
                }
            };

            // Step 4: Atomically rename staged .rdb into target dump.rdb preserving mode.
            let swap_res = AbortOnDrop::new(tokio::task::spawn_blocking({
                let (s, r, d, _mode) = (
                    staged_path.clone(),
                    rdb_path.clone(),
                    data_dir.clone(),
                    quarantine.rdb_mode.unwrap_or(0o600),
                );
                move || {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        fs::set_permissions(&s, fs::Permissions::from_mode(_mode))?;
                    }
                    fs::rename(&s, &r)?;
                    sync_dir_best_effort(&d)?;
                    Ok::<(), io::Error>(())
                }
            }))
            .await
            .map_err(|e| {
                BackupExecError::Process(format!("valkey atomic swap join failed: {e}"))
            })?;

            if let Err(swap_err) = swap_res {
                if let Err(rb_err) = rollback_host_valkey_files(&data_dir, &rdb_path, &quarantine) {
                    tracing::error!(error = %rb_err, "valkey host rollback after rename failure failed");
                }
                if let Err(st_err) = ctrl.start(DOCKER_LIFECYCLE_TIMEOUT).await {
                    tracing::error!(error = %st_err, "valkey restart after rename rollback failed");
                }
                emitter.set_phase(BackupJobPhase::RolledBack, Some(&swap_err.to_string()));
                return Err(BackupExecError::Process(format!(
                    "valkey restore rolled back after rename failure: {swap_err}"
                )));
            }
            staged_guard.disarm();

            // Step 5 & 6: Start service, poll PING within 15s, trigger BGREWRITEAOF if AOF active; rollback on failure.
            let verify_live_res =
                verify_valkey_live_and_aof(&ctrl, quarantine.had_aof, deadline).await;

            if let Err(live_err) = verify_live_res {
                if let Err(stop_err) = ctrl.stop(DOCKER_LIFECYCLE_TIMEOUT).await {
                    tracing::error!(error = %stop_err, "valkey stop before rollback failed");
                }
                rollback_host_valkey_files(&data_dir, &rdb_path, &quarantine)?;
                ctrl.start(DOCKER_LIFECYCLE_TIMEOUT).await.map_err(|restart_err| {
                    BackupExecError::Process(format!(
                        "valkey restore files rolled back after '{live_err}', but service restart failed: {restart_err}"
                    ))
                })?;
                let msg = format!(
                    "valkey restore rolled back to pre-restore state after readiness failure: {live_err}"
                );
                emitter.set_phase(BackupJobPhase::RolledBack, Some(&msg));
                return Err(BackupExecError::Process(msg));
            }

            if let Err(clean_err) = fs::remove_dir_all(&quarantine.pre_restore_dir)
                && clean_err.kind() != io::ErrorKind::NotFound
            {
                tracing::debug!(path = %quarantine.pre_restore_dir.display(), error = %clean_err, "cleanup .pre-restore dir failed");
            }

            Ok(format!(
                "valkey live restore completed (RDB v{:04}, crc64=0x{:016x}, aof={})",
                rdb_info.version, rdb_info.crc64, quarantine.had_aof
            ))
        }
        ValkeyTarget::Docker {
            container,
            container_rdb_path,
        } => {
            #[cfg(any(unix, test, feature = "test-support"))]
            {
                execute_valkey_docker_restore(
                    cfg,
                    req,
                    opts,
                    stream,
                    emitter,
                    (&container, &container_rdb_path, &secret),
                )
                .await
            }
            #[cfg(not(any(unix, test, feature = "test-support")))]
            {
                drop(stream);
                Err(BackupExecError::InvalidInput(format!(
                    "valkey docker restore for '{container}:{container_rdb_path}' requires Unix Docker daemon"
                )))
            }
        }
    }
}

async fn verify_valkey_live_and_aof(
    ctrl: &ServiceControl<'_>,
    had_aof: bool,
    deadline: tokio::time::Instant,
) -> Result<(), BackupExecError> {
    let start_timeout = DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(deadline, "valkey start")?);
    ctrl.start(start_timeout).await?;
    poll_ping_until_pong(ctrl, deadline).await?;
    let aof_timeout = VALKEY_CLI_TIMEOUT.min(remaining_budget(deadline, "valkey AOF check")?);
    let aof_active = had_aof || ctrl.is_aof_active(aof_timeout).await.unwrap_or(false);
    if aof_active {
        let rw_timeout = VALKEY_CLI_TIMEOUT.min(remaining_budget(deadline, "valkey BGREWRITEAOF")?);
        ctrl.bgrewriteaof(rw_timeout).await?;
    }
    Ok(())
}

#[cfg(any(unix, test, feature = "test-support"))]
fn create_private_dir_0700(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        DirBuilder::new().create(dir)?;
    }
    Ok(())
}

#[cfg(any(unix, test, feature = "test-support"))]
fn open_private_file_0600(path: &Path) -> io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let file = opts.open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        opts.open(path)
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn download_container_archive_0600(
    client: &bollard::Docker,
    container: &str,
    container_path: &str,
    dest_tar: &Path,
    timeout: Duration,
) -> Result<bool, BackupExecError> {
    use bollard::container::DownloadFromContainerOptions;
    use futures_util::StreamExt;

    let mut file = open_private_file_0600(dest_tar)?;
    let mut found = false;
    let res = tokio::time::timeout(timeout, async {
        let mut dl_stream = client.download_from_container(
            container,
            Some(DownloadFromContainerOptions {
                path: container_path,
            }),
        );
        while let Some(item) = dl_stream.next().await {
            match item {
                Ok(bytes) => {
                    found = true;
                    file.write_all(&bytes)?;
                }
                Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404, ..
                }) => {
                    found = false;
                    break;
                }
                Err(err) => {
                    return Err(BackupExecError::Process(InStreamRedactor::redact_str(
                        &format!("docker download '{container_path}' failed: {err}"),
                    )));
                }
            }
        }
        file.flush().map_err(BackupExecError::from)
    })
    .await;
    drop(file);
    match res {
        Ok(Ok(())) => {
            if !found
                && let Err(rm_err) = fs::remove_file(dest_tar)
                && rm_err.kind() != io::ErrorKind::NotFound
            {
                tracing::debug!(
                    path = %dest_tar.display(),
                    error = %rm_err,
                    "cleanup empty 404 archive failed"
                );
            }
            Ok(found)
        }
        Ok(Err(err)) => Err(err),
        Err(_) => Err(BackupExecError::Timeout(format!(
            "docker download '{container_path}' timed out"
        ))),
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
fn append_tar_file_0600<W: Write>(
    builder: &mut tar::Builder<W>,
    archive_name: &str,
    src_path: &Path,
) -> io::Result<()> {
    let meta = fs::metadata(src_path)?;
    let mut f = fs::File::open(src_path)?;
    let mut hdr = tar::Header::new_ustar();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(meta.len());
    hdr.set_mode(0o600);
    hdr.set_uid(0);
    hdr.set_gid(0);
    builder.append_data(&mut hdr, archive_name, &mut f)
}

#[cfg(any(unix, test, feature = "test-support"))]
fn append_tar_bytes_0600<W: Write>(
    builder: &mut tar::Builder<W>,
    archive_name: &str,
    data: &[u8],
) -> io::Result<()> {
    let mut hdr = tar::Header::new_ustar();
    hdr.set_entry_type(tar::EntryType::Regular);
    hdr.set_size(data.len() as u64);
    hdr.set_mode(0o600);
    hdr.set_uid(0);
    hdr.set_gid(0);
    builder.append_data(&mut hdr, archive_name, data)
}

#[cfg(any(unix, test, feature = "test-support"))]
async fn execute_valkey_docker_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
    target: (&str, &str, &str),
) -> Result<String, BackupExecError> {
    use bollard::container::UploadToContainerOptions;

    let (container, container_rdb_path, secret) = target;
    let deadline = stream.deadline;
    let stage_root = std::env::temp_dir().join(format!("k8s-valkey-docker-{}", req.run_id));
    check_disk_headroom(&std::env::temp_dir(), opts.min_free_bytes)?;
    emitter.set_phase(BackupJobPhase::Restoring, None);

    struct DirCleanupGuard(PathBuf);
    impl Drop for DirCleanupGuard {
        fn drop(&mut self) {
            if let Err(err) = fs::remove_dir_all(&self.0)
                && err.kind() != io::ErrorKind::NotFound
            {
                tracing::debug!(path = %self.0.display(), error = %err, "cleanup valkey docker stage dir failed");
            }
        }
    }
    create_private_dir_0700(&stage_root)?;
    let _stage_cleanup = DirCleanupGuard(stage_root.clone());
    let staged_rdb = stage_root.join("dump.rdb.staged");
    let rdb_info = decrypt_and_verify_rdb_file(
        &stage_root,
        &staged_rdb,
        cfg.workspace_id,
        req.source_run_id,
        stream,
        emitter,
    )
    .await?;

    let client =
        resolve_bollard_client_shared(opts.docker.as_ref(), opts.docker_sock_path.as_deref())?;
    let ctrl = ServiceControl::RealDocker {
        container,
        docker: opts.docker.as_ref(),
        docker_sock_path: opts.docker_sock_path.as_deref(),
        secret,
    };
    let container_path = Path::new(container_rdb_path);
    let container_dir = container_path
        .parent()
        .and_then(|p| p.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    let rdb_name = container_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            BackupExecError::InvalidInput("docker valkey RDB path missing filename".to_owned())
        })?;
    let join_container = |name: &str| {
        if container_dir == "/" {
            format!("/{name}")
        } else {
            format!("{container_dir}/{name}")
        }
    };
    let aof_dir_path = join_container("appendonlydir");
    let aof_file_path = join_container("appendonly.aof");

    emitter.set_phase(BackupJobPhase::Swapping, None);
    let stop_timeout =
        DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(deadline, "valkey docker stop")?);
    ctrl.stop(stop_timeout).await?;

    let pre_rdb_tar = stage_root.join("pre_restore.rdb.tar");
    let pre_aof_dir_tar = stage_root.join("pre_restore.appendonlydir.tar");
    let pre_aof_file_tar = stage_root.join("pre_restore.appendonly_aof.tar");

    let dl_res: Result<(bool, bool, bool), BackupExecError> = async {
        let t_rdb =
            DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(deadline, "valkey docker download")?);
        let had_rdb = download_container_archive_0600(
            &client,
            container,
            container_rdb_path,
            &pre_rdb_tar,
            t_rdb,
        )
        .await?;
        let t_dir = DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(
            deadline,
            "valkey docker AOF dir download",
        )?);
        let had_aof_dir = download_container_archive_0600(
            &client,
            container,
            &aof_dir_path,
            &pre_aof_dir_tar,
            t_dir,
        )
        .await?;
        let t_file = DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(
            deadline,
            "valkey docker AOF file download",
        )?);
        let had_aof_file = download_container_archive_0600(
            &client,
            container,
            &aof_file_path,
            &pre_aof_file_tar,
            t_file,
        )
        .await?;
        Ok((had_rdb, had_aof_dir, had_aof_file))
    }
    .await;
    let (had_pre_rdb, had_aof_dir, had_aof_file) = match dl_res {
        Ok(flags) => flags,
        Err(err) => {
            if let Err(st_err) = ctrl.start(DOCKER_LIFECYCLE_TIMEOUT).await {
                tracing::error!(error = %st_err, "valkey docker restart after download failure failed");
            }
            return Err(err);
        }
    };

    let (tx_tar, rx_tar) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let mut tar_task = AbortOnDrop::new(tokio::task::spawn_blocking({
        let (sp, name) = (staged_rdb.clone(), rdb_name.to_owned());
        move || {
            let mut builder = tar::Builder::new(BlockingChannelWriter(tx_tar));
            append_tar_file_0600(&mut builder, &name, &sp)?;
            if had_aof_dir {
                let mut dir_hdr = tar::Header::new_ustar();
                dir_hdr.set_entry_type(tar::EntryType::Directory);
                dir_hdr.set_size(0);
                dir_hdr.set_mode(0o700);
                dir_hdr.set_uid(0);
                dir_hdr.set_gid(0);
                builder.append_data(&mut dir_hdr, "appendonlydir", io::empty())?;
                append_tar_file_0600(&mut builder, "appendonlydir/appendonly.aof.1.base.rdb", &sp)?;
                append_tar_bytes_0600(
                    &mut builder,
                    "appendonlydir/appendonly.aof.manifest",
                    b"file appendonly.aof.1.base.rdb seq 1 type b\n",
                )?;
            }
            if had_aof_file {
                append_tar_file_0600(&mut builder, "appendonly.aof", &sp)?;
            }
            builder.finish()?;
            Ok::<(), io::Error>(())
        }
    }));
    let owned_stream = futures_util::stream::unfold(rx_tar, |mut rx| async move {
        rx.recv().await.map(|chunk| (chunk.to_vec().into(), rx))
    });
    let upload_timeout =
        DOCKER_LIFECYCLE_TIMEOUT.min(remaining_budget(deadline, "valkey docker RDB upload")?);
    let upload_res = tokio::time::timeout(
        upload_timeout,
        client.upload_to_container_streaming(
            container,
            Some(UploadToContainerOptions {
                path: container_dir,
                ..Default::default()
            }),
            owned_stream,
        ),
    )
    .await;
    if !matches!(upload_res, Ok(Ok(()))) {
        tar_task.abort_now();
    }
    upload_res
        .map_err(|_| BackupExecError::Timeout("docker upload RDB timed out".to_owned()))?
        .map_err(|err| {
            BackupExecError::Process(InStreamRedactor::redact_str(&format!(
                "docker upload RDB failed: {err}"
            )))
        })?;
    tar_task
        .await
        .map_err(|e| BackupExecError::Process(format!("tar stream join failed: {e}")))??;

    let had_aof = had_aof_dir || had_aof_file;
    if let Err(live_err) = verify_valkey_live_and_aof(&ctrl, had_aof, deadline).await {
        if let Err(stop_err) = ctrl.stop(DOCKER_LIFECYCLE_TIMEOUT).await {
            tracing::error!(error = %stop_err, "valkey docker stop before rollback failed");
        }
        for (present, archive_path, label) in [
            (had_pre_rdb, &pre_rdb_tar, "RDB"),
            (had_aof_dir, &pre_aof_dir_tar, "appendonlydir"),
            (had_aof_file, &pre_aof_file_tar, "appendonly.aof"),
        ] {
            if present && let Ok(pre_bytes) = fs::read(archive_path) {
                let rb_res = tokio::time::timeout(
                    DOCKER_LIFECYCLE_TIMEOUT,
                    client.upload_to_container(
                        container,
                        Some(UploadToContainerOptions {
                            path: container_dir,
                            ..Default::default()
                        }),
                        pre_bytes.into(),
                    ),
                )
                .await;
                if !matches!(rb_res, Ok(Ok(()))) {
                    tracing::error!(
                        ?rb_res,
                        artifact = label,
                        "valkey docker pre-restore upload rollback failed"
                    );
                }
            }
        }
        if let Err(start_err) = ctrl.start(DOCKER_LIFECYCLE_TIMEOUT).await {
            tracing::error!(error = %start_err, "valkey docker start after rollback failed");
        }
        let msg = format!("valkey docker restore rolled back after readiness failure: {live_err}");
        emitter.set_phase(BackupJobPhase::RolledBack, Some(&msg));
        return Err(BackupExecError::Process(msg));
    }

    Ok(format!(
        "valkey docker live restore completed (RDB v{:04}, crc64=0x{:016x}, aof={had_aof})",
        rdb_info.version, rdb_info.crc64
    ))
}
