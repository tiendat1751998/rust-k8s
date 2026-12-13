//! Stage 9 M9.5 fail-closed `etcd` `K8SBK1` snapshot backup and quarantined restore driver.
//!
//! Security & durability invariants:
//! - Strictly fail-closed unless `AGENT_ALLOW_ETCD_SNAPSHOT=true`.
//! - Enforces a `0700` non-symlink scratch directory and sweeps orphan `snap-*.db` files on startup.
//! - Every temporary snapshot file is created `0600` (`O_CREAT | O_EXCL | O_NOFOLLOW`) and wrapped in
//!   an RAII [`UnlinkOnDropGuard`] so crash/error/cancellation paths never leave unencrypted etcd data behind.
//! - Shell-free `etcdctl` (`env_clear()`, `ETCDCTL_API=3`) runs `snapshot save` + `snapshot status --write-out=json`
//!   asserting `hash > 0 && totalKey > 0`, then streams `64 KiB` chunks directly into `K8SBK1` (`0` full-file RAM buffer).
//! - `RunRestore` decrypts & verifies into quarantined `0600` `<scratch_dir>/restored-<run_id>.db` without touching live `/var/lib/etcd`.

use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::{BackupJobPhase, BackupManifestInfo, InStreamRedactor};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::EtcdBackupConfig;
use crate::config::etcd_backup::{ETCD_STATUS_VERIFY_TIMEOUT, validate_etcd_endpoint};
#[cfg(unix)]
use crate::config::sysops::SYSOPS_SAFE_PATH_UNIX;
use crate::sysops::truncate_utf8_bytes;

use super::crypto_stream::{BACKUP_CHUNK_SIZE, decrypt_stream};
use super::exec_transport::AbortOnDrop;
use super::path_jail::verify_manifest_constant_time;
use super::storage_guard::{BackupProgressEmitter, check_disk_headroom};
use super::{
    BackupExecError, BackupExecOptions, BackupRequest, BackupRuntimeConfig, BlockingChannelReader,
    DriverRestoreStream, RestoreExecRequest, execute_backup_sink_pipeline, remaining_budget,
};

const MAX_ETCDCTL_OUTPUT_BYTES: u64 = 128 * 1024;
const SNAP_FILE_PREFIX: &str = "snap-";
const SNAP_TEMP_PREFIX: &str = ".snap-restore-";

/// RAII cleanup guard unlinking temporary `etcd` snapshot files (including `.db.part`) on drop unless disarmed.
pub(crate) struct UnlinkOnDropGuard {
    paths: Vec<PathBuf>,
}

impl UnlinkOnDropGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self { paths: vec![path] }
    }

    pub(crate) fn also_unlink(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    pub(crate) fn disarm(&mut self) {
        self.paths.clear();
    }
}

impl Drop for UnlinkOnDropGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            if let Err(err) = fs::remove_file(p)
                && err.kind() != io::ErrorKind::NotFound
            {
                tracing::warn!(
                    path = %p.display(),
                    error = %err,
                    "failed to unlink temporary etcd snapshot file"
                );
            }
        }
    }
}

/// Sweeps orphaned `snap-*.db`, `snap-*.db.part`, and `.snap-restore-*.tmp` scratch files on agent startup
/// without following symlinks or deleting completed quarantined `restored-<run_id>.db` files.
pub fn sweep_orphan_etcd_snapshots(scratch_dir: &Path) -> usize {
    let Ok(meta) = fs::symlink_metadata(scratch_dir) else {
        return 0;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return 0;
    }
    let Ok(read_dir) = fs::read_dir(scratch_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let is_orphan = (name.starts_with(SNAP_FILE_PREFIX)
            && (name.ends_with(".db") || name.ends_with(".db.part")))
            || (name.starts_with(SNAP_TEMP_PREFIX) && name.ends_with(".tmp"));
        if !is_orphan {
            continue;
        }
        let path = entry.path();
        let Ok(emeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if emeta.file_type().is_symlink() || !emeta.is_file() {
            continue;
        }
        if fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    if removed > 0 {
        tracing::info!(
            scratch_dir = %scratch_dir.display(),
            removed,
            "swept orphaned temporary etcd snapshot scratch files on startup"
        );
    }
    removed
}

#[derive(Debug, Deserialize)]
struct EtcdSnapshotStatus {
    #[serde(default)]
    hash: u64,
    #[serde(default)]
    revision: i64,
    #[serde(default, rename = "totalKey")]
    total_key: u64,
    #[serde(default, rename = "totalSize")]
    total_size: u64,
}

/// Executes a fail-closed `etcdctl snapshot save` + `snapshot status` verification + streaming `K8SBK1` upload.
pub(crate) async fn execute_etcd_backup(
    cfg: &BackupRuntimeConfig,
    req: &BackupRequest,
    opts: &BackupExecOptions,
    pub_key: [u8; 32],
    emitter: &BackupProgressEmitter,
    deadline: tokio::time::Instant,
) -> Result<BackupManifestInfo, BackupExecError> {
    let etcd_cfg = &opts.etcd_backup;
    if !etcd_cfg.allow_etcd_snapshot {
        return Err(BackupExecError::Forbidden(
            "etcd snapshot backups are disabled fail-closed (AGENT_ALLOW_ETCD_SNAPSHOT is false)"
                .to_owned(),
        ));
    }

    let endpoint = select_validated_etcd_endpoint(&req.target_path_or_db, etcd_cfg)?;
    ensure_etcd_scratch_dir(&etcd_cfg.scratch_dir)?;
    check_disk_headroom(&etcd_cfg.scratch_dir, opts.min_free_bytes)?;

    let snap_filename = format!("{SNAP_FILE_PREFIX}{}-{}.db", req.run_id, Uuid::new_v4());
    let snap_path = etcd_cfg.scratch_dir.join(snap_filename);
    let mut snap_guard = create_0600_guarded_file(&snap_path)?;
    let mut part_os = snap_path.as_os_str().to_os_string();
    part_os.push(".part");
    snap_guard.also_unlink(PathBuf::from(part_os));
    let _snap_guard = snap_guard;

    emitter.set_phase(
        BackupJobPhase::Dumping,
        Some("executing etcdctl snapshot save"),
    );

    let save_args = build_etcd_save_args(etcd_cfg, &endpoint, &snap_path);
    let save_timeout = remaining_budget(deadline, "etcdctl snapshot save")?;
    let save_out = run_etcdctl_cmd(&etcd_cfg.etcdctl_bin, &save_args, save_timeout).await?;
    if !save_out.success {
        return Err(BackupExecError::Process(format!(
            "etcdctl snapshot save failed (exit {}): {}",
            save_out.exit_code,
            pick_output(&save_out.stderr, &save_out.stdout)
        )));
    }
    enforce_0600_regular_nofollow(&snap_path)?;

    emitter.set_phase(
        BackupJobPhase::Verifying,
        Some("verifying etcd snapshot status"),
    );
    let status = verify_etcd_snapshot_status(etcd_cfg, &snap_path, deadline).await?;

    emitter.set_phase(
        BackupJobPhase::Encrypting,
        Some("streaming etcd snapshot into K8SBK1"),
    );
    let (tx, rx) = mpsc::channel::<Zeroizing<Vec<u8>>>(4);
    let read_path = snap_path.clone();
    let reader_task = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        stream_file_chunks_64k(&read_path, tx)
    }));
    let producer_check = async move {
        reader_task.await.map_err(|e| {
            BackupExecError::Process(format!("etcd snapshot reader task failed: {e}"))
        })?
    };

    let mut manifest =
        execute_backup_sink_pipeline(cfg, req, opts, pub_key, rx, producer_check, emitter).await?;
    manifest.run_metadata = serde_json::json!({
        "etcd_hash": status.hash,
        "etcd_revision": status.revision,
        "etcd_total_key": status.total_key,
        "etcd_total_size": status.total_size,
        "endpoint": endpoint,
    });
    Ok(manifest)
}

/// Decrypts & verifies a `K8SBK1` etcd backup into a quarantined `0600` file under `scratch_dir`
/// (`restored-<run_id>.db`) without touching or clobbering live `/var/lib/etcd`.
pub(crate) async fn execute_etcd_restore(
    cfg: &BackupRuntimeConfig,
    req: &RestoreExecRequest,
    opts: &BackupExecOptions,
    stream: DriverRestoreStream,
    emitter: &BackupProgressEmitter,
) -> Result<String, BackupExecError> {
    let etcd_cfg = &opts.etcd_backup;
    if !etcd_cfg.allow_etcd_snapshot {
        return Err(BackupExecError::Forbidden(
            "etcd snapshot restore is disabled fail-closed (AGENT_ALLOW_ETCD_SNAPSHOT is false)"
                .to_owned(),
        ));
    }

    ensure_etcd_scratch_dir(&etcd_cfg.scratch_dir)?;
    check_disk_headroom(&etcd_cfg.scratch_dir, opts.min_free_bytes)?;

    let tmp_name = format!("{SNAP_TEMP_PREFIX}{}-{}.tmp", req.run_id, Uuid::new_v4());
    let tmp_path = etcd_cfg.scratch_dir.join(tmp_name);
    let mut tmp_guard = create_0600_guarded_file(&tmp_path)?;

    emitter.set_phase(
        BackupJobPhase::Restoring,
        Some("decrypting etcd snapshot into quarantined scratch file"),
    );

    let ws_id = cfg.workspace_id;
    let source_run_id = req.source_run_id;
    let write_path = tmp_path.clone();
    let DriverRestoreStream {
        rx_in,
        priv_key,
        expected_manifest,
        deadline,
    } = stream;

    let dec_stats = AbortOnDrop::new(tokio::task::spawn_blocking(move || {
        let file = open_0600_write_nofollow(&write_path)?;
        let mut writer = BufWriter::with_capacity(BACKUP_CHUNK_SIZE, file);
        let stats = decrypt_stream(
            BlockingChannelReader::new(rx_in),
            &mut writer,
            ws_id,
            source_run_id,
            &priv_key,
        )?;
        writer.flush()?;
        let inner = writer
            .into_inner()
            .map_err(|e| BackupExecError::Io(e.into_error()))?;
        inner.sync_all()?;
        Ok::<_, BackupExecError>(stats)
    }))
    .await
    .map_err(|e| BackupExecError::Process(format!("etcd decrypt task failed: {e}")))??;

    verify_manifest_constant_time(&dec_stats.sha256_manifest, &expected_manifest)?;
    enforce_0600_regular_nofollow(&tmp_path)?;

    emitter.set_phase(
        BackupJobPhase::Verifying,
        Some("verifying decrypted etcd snapshot via etcdctl snapshot status"),
    );
    let status = verify_etcd_snapshot_status(etcd_cfg, &tmp_path, deadline).await?;

    if req.dry_run {
        return Ok(format!(
            "etcd dry-run restore verified snapshot (hash={}, revision={}, keys={}, bytes={})",
            status.hash, status.revision, status.total_key, status.total_size
        ));
    }

    let final_path = etcd_cfg
        .scratch_dir
        .join(format!("restored-{}.db", req.run_id));
    fs::rename(&tmp_path, &final_path)?;
    tmp_guard.disarm();
    let sync_dir = etcd_cfg.scratch_dir.clone();
    if let Err(err) = tokio::task::spawn_blocking(move || sync_dir_best_effort(&sync_dir)).await {
        tracing::debug!(error = %err, "etcd scratch dir fsync task join failed");
    }
    enforce_0600_regular_nofollow(&final_path)?;

    Ok(format!(
        "etcd snapshot restored to quarantined path {} (hash={}, revision={}, keys={}, bytes={}); live /var/lib/etcd untouched",
        final_path.display(),
        status.hash,
        status.revision,
        status.total_key,
        status.total_size
    ))
}

fn select_validated_etcd_endpoint(
    raw_target: &str,
    etcd_cfg: &EtcdBackupConfig,
) -> Result<String, BackupExecError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        return etcd_cfg.endpoints.first().cloned().ok_or_else(|| {
            BackupExecError::InvalidInput("AGENT_ETCD_ENDPOINTS is empty".to_owned())
        });
    }
    let validated = validate_etcd_endpoint(trimmed, "target_path_or_db")
        .map_err(|err| BackupExecError::InvalidInput(err.to_string()))?;
    if !etcd_cfg.endpoints.iter().any(|ep| ep == &validated) {
        return Err(BackupExecError::Forbidden(format!(
            "etcd endpoint `{validated}` is not in configured AGENT_ETCD_ENDPOINTS"
        )));
    }
    Ok(validated)
}

fn build_etcd_save_args(
    etcd_cfg: &EtcdBackupConfig,
    endpoint: &str,
    snap_path: &Path,
) -> Vec<String> {
    let mut args = vec![format!("--endpoints={endpoint}")];
    if let Some(ref ca) = etcd_cfg.cacert_path {
        args.push(format!("--cacert={}", ca.display()));
    }
    if let Some(ref cert) = etcd_cfg.cert_path {
        args.push(format!("--cert={}", cert.display()));
    }
    if let Some(ref key) = etcd_cfg.key_path {
        args.push(format!("--key={}", key.display()));
    }
    args.push("snapshot".to_owned());
    args.push("save".to_owned());
    args.push(snap_path.to_string_lossy().into_owned());
    args
}

async fn verify_etcd_snapshot_status(
    etcd_cfg: &EtcdBackupConfig,
    snap_path: &Path,
    deadline: tokio::time::Instant,
) -> Result<EtcdSnapshotStatus, BackupExecError> {
    let status_args = vec![
        "snapshot".to_owned(),
        "status".to_owned(),
        snap_path.to_string_lossy().into_owned(),
        "--write-out=json".to_owned(),
    ];
    let timeout =
        remaining_budget(deadline, "etcdctl snapshot status")?.min(ETCD_STATUS_VERIFY_TIMEOUT);
    let out = run_etcdctl_cmd(&etcd_cfg.etcdctl_bin, &status_args, timeout).await?;
    if !out.success {
        return Err(BackupExecError::Process(format!(
            "etcdctl snapshot status failed (exit {}): {}",
            out.exit_code,
            pick_output(&out.stderr, &out.stdout)
        )));
    }
    let parsed: EtcdSnapshotStatus = serde_json::from_str(out.stdout.trim()).map_err(|err| {
        BackupExecError::Process(format!("invalid JSON from etcdctl snapshot status: {err}"))
    })?;
    if parsed.hash == 0 || parsed.total_key == 0 {
        return Err(BackupExecError::Process(format!(
            "etcd snapshot integrity check failed: expected hash > 0 and totalKey > 0, got hash={} totalKey={}",
            parsed.hash, parsed.total_key
        )));
    }
    Ok(parsed)
}

struct EtcdCmdOutput {
    exit_code: i32,
    success: bool,
    stdout: String,
    stderr: String,
}

async fn run_etcdctl_cmd(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<EtcdCmdOutput, BackupExecError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("ETCDCTL_API", "3")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        cmd.env("PATH", SYSOPS_SAFE_PATH_UNIX);
    }
    #[cfg(windows)]
    {
        cmd.env("SYSTEMROOT", r"C:\Windows");
    }

    let mut child = cmd.spawn().map_err(|err| {
        BackupExecError::Process(format!(
            "failed to spawn etcdctl `{}`: {err}",
            program.display()
        ))
    })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_task = AbortOnDrop::new(tokio::spawn(read_capped_pipe(stdout_pipe)));
    let err_task = AbortOnDrop::new(tokio::spawn(read_capped_pipe(stderr_pipe)));

    let waited = tokio::time::timeout(timeout, async {
        let status = child.wait().await?;
        let out = out_task.await.unwrap_or_default();
        let err = err_task.await.unwrap_or_default();
        Ok::<_, io::Error>((status, out, err))
    })
    .await;

    let (status, out_bytes, err_bytes) = match waited {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => {
            return Err(BackupExecError::Process(format!(
                "etcdctl wait error: {err}"
            )));
        }
        Err(_) => {
            if let Err(err) = child.kill().await {
                tracing::debug!(error = %err, "kill timed-out etcdctl failed");
            }
            if let Err(err) = child.wait().await {
                tracing::debug!(error = %err, "reap timed-out etcdctl failed");
            }
            return Err(BackupExecError::Timeout(format!(
                "etcdctl timed out after {}s",
                timeout.as_secs()
            )));
        }
    };

    Ok(EtcdCmdOutput {
        exit_code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout: InStreamRedactor::redact_str(&String::from_utf8_lossy(&out_bytes)),
        stderr: InStreamRedactor::redact_str(&String::from_utf8_lossy(&err_bytes)),
    })
}

async fn read_capped_pipe<R: tokio::io::AsyncRead + Unpin>(pipe: Option<R>) -> Vec<u8> {
    let Some(reader) = pipe else {
        return Vec::new();
    };
    let mut buf = Vec::with_capacity(4_096);
    if let Err(err) = reader
        .take(MAX_ETCDCTL_OUTPUT_BYTES)
        .read_to_end(&mut buf)
        .await
    {
        tracing::debug!(error = %err, "etcdctl pipe read error");
    }
    buf
}

fn stream_file_chunks_64k(
    path: &Path,
    tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> Result<(), BackupExecError> {
    let mut file = open_regular_readonly_nofollow(path)?;
    let mut buf = Zeroizing::new(vec![0u8; BACKUP_CHUNK_SIZE]);
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        tx.blocking_send(Zeroizing::new(buf[..n].to_vec()))
            .map_err(|_| {
                BackupExecError::Process("etcd backup stream pipe closed unexpectedly".to_owned())
            })?;
    }
    Ok(())
}

fn ensure_etcd_scratch_dir(dir: &Path) -> Result<(), BackupExecError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(BackupExecError::Forbidden(format!(
                    "etcd scratch dir `{}` must not be a symlink",
                    dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(BackupExecError::Forbidden(format!(
                    "etcd scratch path `{}` is not a directory",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)?;
            }
        }
        Err(err) => return Err(BackupExecError::Io(err)),
    }

    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
        let fd = openat(
            CWD,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        let st = fstat(&fd)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
            return Err(BackupExecError::Forbidden(format!(
                "etcd scratch path `{}` is not a directory",
                dir.display()
            )));
        }
        fchmod(&fd, Mode::RUSR | Mode::WUSR | Mode::XUSR)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
    }
    Ok(())
}

fn create_0600_guarded_file(path: &Path) -> Result<UnlinkOnDropGuard, BackupExecError> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        drop(File::from(fd));
    }
    #[cfg(not(unix))]
    {
        let f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?;
        drop(f);
    }
    Ok(UnlinkOnDropGuard::new(path.to_path_buf()))
}

fn enforce_0600_regular_nofollow(path: &Path) -> Result<(), BackupExecError> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        let st = fstat(&fd)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(BackupExecError::Forbidden(format!(
                "etcd snapshot `{}` must be a regular non-symlink file",
                path.display()
            )));
        }
        fchmod(&fd, Mode::RUSR | Mode::WUSR)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(BackupExecError::Forbidden(format!(
                "etcd snapshot `{}` must be a regular non-symlink file",
                path.display()
            )));
        }
        Ok(())
    }
}

fn open_regular_readonly_nofollow(path: &Path) -> Result<File, BackupExecError> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        let st = fstat(&fd)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(BackupExecError::Forbidden(format!(
                "etcd snapshot `{}` is not a regular file",
                path.display()
            )));
        }
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(BackupExecError::Forbidden(format!(
                "etcd snapshot `{}` is not a regular file",
                path.display()
            )));
        }
        Ok(File::open(path)?)
    }
}

fn open_0600_write_nofollow(path: &Path) -> Result<File, BackupExecError> {
    #[cfg(unix)]
    {
        use rustix::fs::{CWD, FileType, Mode, OFlags, fchmod, fstat, openat};
        let fd = openat(
            CWD,
            path,
            OFlags::WRONLY | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        let st = fstat(&fd)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err(BackupExecError::Forbidden(format!(
                "etcd restore target `{}` is not a regular file",
                path.display()
            )));
        }
        fchmod(&fd, Mode::RUSR | Mode::WUSR)
            .map_err(|e| BackupExecError::Io(io::Error::from_raw_os_error(e.raw_os_error())))?;
        Ok(File::from(fd))
    }
    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(BackupExecError::Forbidden(format!(
                "etcd restore target `{}` is not a regular file",
                path.display()
            )));
        }
        Ok(fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)?)
    }
}

#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path) {
    use rustix::fs::{CWD, Mode, OFlags, openat};
    if let Ok(fd) = openat(
        CWD,
        dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) && let Err(err) = File::from(fd).sync_all()
    {
        tracing::debug!(dir = %dir.display(), error = %err, "etcd scratch dir fsync failed");
    }
}

#[cfg(not(unix))]
fn sync_dir_best_effort(_dir: &Path) {}

fn pick_output(stderr: &str, stdout: &str) -> String {
    let raw = if !stderr.trim().is_empty() {
        stderr.trim()
    } else {
        stdout.trim()
    };
    truncate_utf8_bytes(raw, 1_024)
}
