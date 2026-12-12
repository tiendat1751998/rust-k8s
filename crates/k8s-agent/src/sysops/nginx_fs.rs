//! Nginx vhost filesystem operations: Unix `O_NOFOLLOW` path resolution, vhost scanning,
//! atomic staging, rollback snapshot capture/restore, and sites-enabled symlink management.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Utc};
use common::{
    ApplyHostNginxVhostRequest, DeleteHostNginxVhostRequest, ErrorCode, HostNginxVhostContent,
    MAX_NGINX_VHOST_BYTES, MAX_NGINX_VHOSTS, NginxRevisionChangeKind, NginxVhostLayout,
    NginxVhostSummaryDto, ReadHostNginxVhostRequest, sha256_hex, validate_nginx_vhost_name,
};
use uuid::Uuid;

use super::nginx_parse::{inspect_ssl_cert_pem_path, parse_nginx_vhost_directives};
use crate::config::sysops::SYSOPS_DEFAULT_FILE_MODE;

const NGINX_TMP_PREFIX: &str = ".k8sagents-tmp-";

pub(super) struct ReadVhostBytes {
    pub(super) bytes: Vec<u8>,
    pub(super) mode_bits: u32,
    pub(super) modified_at: Option<DateTime<Utc>>,
}

pub(super) struct VhostRollbackSnapshot {
    pub(super) layout: NginxVhostLayout,
    pub(super) target_path: PathBuf,
    pub(super) enabled_path: Option<PathBuf>,
    existed: bool,
    prev_bytes: Vec<u8>,
    prev_mode: u32,
    pub(super) prev_sha256: Option<String>,
    prev_enabled: bool,
    #[cfg(unix)]
    prev_symlink_target: Option<PathBuf>,
}

struct NginxTempGuard(Option<PathBuf>);

impl NginxTempGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for NginxTempGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup temp nginx artifact failed");
        }
    }
}

fn detect_nginx_layout(nginx_dir: &Path) -> NginxVhostLayout {
    if nginx_dir.join("sites-available").is_dir() {
        NginxVhostLayout::SitesAvailable
    } else {
        NginxVhostLayout::ConfD
    }
}

fn resolve_vhost_paths(
    nginx_dir: &Path,
    name: &str,
    layout_opt: Option<NginxVhostLayout>,
) -> (NginxVhostLayout, PathBuf, Option<PathBuf>) {
    let layout = layout_opt.unwrap_or_else(|| detect_nginx_layout(nginx_dir));
    match layout {
        NginxVhostLayout::SitesAvailable => (
            layout,
            nginx_dir.join("sites-available").join(name),
            Some(nginx_dir.join("sites-enabled").join(name)),
        ),
        NginxVhostLayout::ConfD => (layout, nginx_dir.join("conf.d").join(name), None),
    }
}

pub(super) fn scan_nginx_vhosts_blocking(
    nginx_dir: &Path,
) -> (NginxVhostLayout, Vec<NginxVhostSummaryDto>, bool) {
    let primary_layout = detect_nginx_layout(nginx_dir);
    let now = Utc::now();
    let mut vhosts = Vec::new();
    let mut truncated = false;

    let sites_avail = nginx_dir.join("sites-available");
    let sites_enabled = nginx_dir.join("sites-enabled");
    if sites_avail.is_dir() {
        collect_vhosts_from_dir(
            &sites_avail,
            NginxVhostLayout::SitesAvailable,
            Some(&sites_enabled),
            now,
            &mut vhosts,
            &mut truncated,
        );
    }

    let conf_d = nginx_dir.join("conf.d");
    if conf_d.is_dir() {
        collect_vhosts_from_dir(
            &conf_d,
            NginxVhostLayout::ConfD,
            None,
            now,
            &mut vhosts,
            &mut truncated,
        );
    }

    (primary_layout, vhosts, truncated)
}

fn collect_vhosts_from_dir(
    dir: &Path,
    layout: NginxVhostLayout,
    enabled_dir: Option<&Path>,
    now: DateTime<Utc>,
    out: &mut Vec<NginxVhostSummaryDto>,
    truncated: &mut bool,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') || name.starts_with(NGINX_TMP_PREFIX) {
            continue;
        }
        if layout == NginxVhostLayout::ConfD && !name.ends_with(".conf") {
            continue;
        }
        if validate_nginx_vhost_name(&name).is_err() {
            continue;
        }
        names.push((name, entry.path()));
    }
    names.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path) in names {
        if out.len() >= MAX_NGINX_VHOSTS {
            *truncated = true;
            break;
        }
        let Ok(ReadVhostBytes {
            bytes, modified_at, ..
        }) = read_regular_vhost_bytes(&path)
        else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let directives = parse_nginx_vhost_directives(&text);
        let ssl_certs = directives
            .ssl_cert_paths
            .iter()
            .map(|p| inspect_ssl_cert_pem_path(p, now))
            .collect();
        let enabled = match enabled_dir {
            Some(edir) => fs::symlink_metadata(edir.join(&name)).is_ok(),
            None => true,
        };
        out.push(NginxVhostSummaryDto {
            name,
            layout,
            path: path.to_string_lossy().into_owned(),
            enabled,
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            server_names: directives.server_names,
            listens: directives.listens,
            proxy_passes: directives.proxy_passes,
            ssl_certs,
            modified_at,
        });
    }
}

pub(super) fn read_vhost_blocking(
    nginx_dir: &Path,
    req: &ReadHostNginxVhostRequest,
) -> Result<HostNginxVhostContent, (ErrorCode, String)> {
    let (layout, target_path, enabled_path) = resolve_vhost_paths(nginx_dir, &req.name, req.layout);
    if layout == NginxVhostLayout::ConfD && !req.name.ends_with(".conf") {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx conf.d vhost `{}` must end with `.conf`", req.name),
        ));
    }
    let ReadVhostBytes { bytes, .. } = read_regular_vhost_bytes(&target_path)?;
    if bytes.contains(&0) {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "nginx vhost `{}` contains NUL bytes and cannot be edited as UTF-8 text",
                target_path.display()
            ),
        ));
    }
    let content = String::from_utf8(bytes.clone()).map_err(|_| {
        (
            ErrorCode::InvalidInput,
            format!(
                "nginx vhost `{}` is not valid UTF-8 text",
                target_path.display()
            ),
        )
    })?;
    let directives = parse_nginx_vhost_directives(&content);
    let now = Utc::now();
    let ssl_certs = directives
        .ssl_cert_paths
        .iter()
        .map(|p| inspect_ssl_cert_pem_path(p, now))
        .collect();
    let enabled = match enabled_path {
        Some(ep) => fs::symlink_metadata(ep).is_ok(),
        None => true,
    };
    let vhost_content = HostNginxVhostContent {
        name: req.name.clone(),
        layout,
        path: target_path.to_string_lossy().into_owned(),
        enabled,
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        content,
        server_names: directives.server_names,
        listens: directives.listens,
        proxy_passes: directives.proxy_passes,
        ssl_certs,
    };
    vhost_content
        .validate()
        .map_err(|err| (ErrorCode::InvalidInput, err.to_string()))?;
    Ok(vhost_content)
}

pub(super) fn stage_apply_vhost_blocking(
    nginx_dir: &Path,
    req: &ApplyHostNginxVhostRequest,
) -> Result<(VhostRollbackSnapshot, NginxRevisionChangeKind, String), (ErrorCode, String)> {
    let (layout, target_path, enabled_path) = resolve_vhost_paths(nginx_dir, &req.name, req.layout);
    if layout == NginxVhostLayout::ConfD && !req.name.ends_with(".conf") {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx conf.d vhost `{}` must end with `.conf`", req.name),
        ));
    }
    if layout == NginxVhostLayout::ConfD && !req.enabled {
        return Err((
            ErrorCode::InvalidInput,
            "disabling vhosts via enabled=false requires sites_available layout".to_owned(),
        ));
    }

    let snapshot = capture_rollback_snapshot(layout, &target_path, enabled_path.as_deref())?;
    if let Some(ref expected) = req.expected_sha256 {
        match snapshot.prev_sha256.as_deref() {
            Some(actual) if actual.eq_ignore_ascii_case(expected) => {}
            Some(actual) => {
                return Err((
                    ErrorCode::Conflict,
                    format!(
                        "nginx vhost `{}` modified concurrently (expected sha256 {expected}, found {actual})",
                        req.name
                    ),
                ));
            }
            None => {
                return Err((
                    ErrorCode::Conflict,
                    format!(
                        "nginx vhost `{}` does not exist for expected_sha256 precondition",
                        req.name
                    ),
                ));
            }
        }
    }

    let change_kind = if !snapshot.existed {
        NginxRevisionChangeKind::Create
    } else if snapshot.prev_bytes == req.content.as_bytes() && snapshot.prev_enabled != req.enabled
    {
        if req.enabled {
            NginxRevisionChangeKind::Enable
        } else {
            NginxRevisionChangeKind::Disable
        }
    } else {
        NginxRevisionChangeKind::Update
    };

    let write_mode = if snapshot.existed {
        snapshot.prev_mode
    } else {
        SYSOPS_DEFAULT_FILE_MODE
    };
    atomic_write_file_blocking(&target_path, req.content.as_bytes(), write_mode)?;

    if let Some(ref ep) = enabled_path {
        let symlink_res = if req.enabled {
            set_enabled_link_blocking(ep, &req.name, &target_path)
        } else {
            remove_enabled_link_blocking(ep)
        };
        if let Err(err) = symlink_res {
            if let Err(rb_err) = restore_vhost_snapshot_blocking(&snapshot) {
                tracing::error!(error = %rb_err, "failed rolling back staged nginx vhost after symlink error");
            }
            return Err(err);
        }
    }

    let new_sha = sha256_hex(req.content.as_bytes());
    Ok((snapshot, change_kind, new_sha))
}

pub(super) fn stage_delete_vhost_blocking(
    nginx_dir: &Path,
    req: &DeleteHostNginxVhostRequest,
) -> Result<VhostRollbackSnapshot, (ErrorCode, String)> {
    let (layout, target_path, enabled_path) = resolve_vhost_paths(nginx_dir, &req.name, req.layout);
    if layout == NginxVhostLayout::ConfD && !req.name.ends_with(".conf") {
        return Err((
            ErrorCode::InvalidInput,
            format!("nginx conf.d vhost `{}` must end with `.conf`", req.name),
        ));
    }
    let snapshot = capture_rollback_snapshot(layout, &target_path, enabled_path.as_deref())?;
    if !snapshot.existed {
        return Err((
            ErrorCode::NotFound,
            format!("nginx vhost `{}` not found", req.name),
        ));
    }
    if let Some(ref expected) = req.expected_sha256
        && snapshot
            .prev_sha256
            .as_deref()
            .is_none_or(|actual| !actual.eq_ignore_ascii_case(expected))
    {
        return Err((
            ErrorCode::Conflict,
            format!(
                "nginx vhost `{}` modified concurrently (sha256 mismatch)",
                req.name
            ),
        ));
    }

    if let Some(ref ep) = enabled_path {
        remove_enabled_link_blocking(ep)?;
    }
    if let Err(err) = unlink_regular_file_blocking(&target_path) {
        if let Err(rb_err) = restore_vhost_snapshot_blocking(&snapshot) {
            tracing::error!(error = %rb_err, "failed rolling back staged nginx delete");
        }
        return Err(err);
    }
    Ok(snapshot)
}

fn capture_rollback_snapshot(
    layout: NginxVhostLayout,
    target_path: &Path,
    enabled_path: Option<&Path>,
) -> Result<VhostRollbackSnapshot, (ErrorCode, String)> {
    let (existed, prev_bytes, prev_mode, prev_sha256) = match read_regular_vhost_bytes(target_path)
    {
        Ok(ReadVhostBytes {
            bytes, mode_bits, ..
        }) => {
            let sha = sha256_hex(&bytes);
            (true, bytes, mode_bits, Some(sha))
        }
        Err((ErrorCode::NotFound, _)) => (false, Vec::new(), SYSOPS_DEFAULT_FILE_MODE, None),
        Err(err) => return Err(err),
    };

    let (prev_enabled, _prev_symlink_target) = match enabled_path {
        Some(ep) => match fs::symlink_metadata(ep) {
            Ok(meta) => {
                #[cfg(unix)]
                let link_target = if meta.file_type().is_symlink() {
                    fs::read_link(ep).ok()
                } else {
                    return Err((
                        ErrorCode::Forbidden,
                        format!(
                            "sites-enabled entry `{}` is not a symlink; refusing modification",
                            ep.display()
                        ),
                    ));
                };
                #[cfg(not(unix))]
                let link_target: Option<PathBuf> = {
                    let _ = meta;
                    None
                };
                (true, link_target)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => (false, None),
            Err(err) => {
                return Err((
                    ErrorCode::InternalError,
                    format!("failed inspecting sites-enabled `{}`: {err}", ep.display()),
                ));
            }
        },
        None => (existed, None),
    };

    Ok(VhostRollbackSnapshot {
        layout,
        target_path: target_path.to_path_buf(),
        enabled_path: enabled_path.map(Path::to_path_buf),
        existed,
        prev_bytes,
        prev_mode,
        prev_sha256,
        prev_enabled,
        #[cfg(unix)]
        prev_symlink_target: _prev_symlink_target,
    })
}

fn restore_enabled_state_blocking(
    snapshot: &VhostRollbackSnapshot,
    ep: &Path,
) -> Result<(), String> {
    if snapshot.prev_enabled {
        #[cfg(unix)]
        {
            let link_target = snapshot
                .prev_symlink_target
                .as_deref()
                .and_then(|p| p.to_str())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    let name = snapshot
                        .target_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or_default();
                    format!("../sites-available/{name}")
                });
            create_or_replace_symlink_unix(ep, &link_target).map_err(|(_, m)| m)
        }
        #[cfg(not(unix))]
        {
            let name = snapshot
                .target_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            set_enabled_link_blocking(ep, name, &snapshot.target_path).map_err(|(_, m)| m)
        }
    } else if fs::symlink_metadata(ep).is_ok() {
        remove_enabled_link_blocking(ep).map_err(|(_, m)| m)
    } else {
        Ok(())
    }
}

pub(super) fn restore_vhost_snapshot_blocking(
    snapshot: &VhostRollbackSnapshot,
) -> Result<(), String> {
    let mut errs: Vec<String> = Vec::new();

    if snapshot.existed {
        // Restore target file BEFORE symlink so Nginx never observes a dangling link.
        if let Err((_, msg)) = atomic_write_file_blocking(
            &snapshot.target_path,
            &snapshot.prev_bytes,
            snapshot.prev_mode,
        ) {
            errs.push(msg);
        }
        if let Some(ref ep) = snapshot.enabled_path
            && let Err(msg) = restore_enabled_state_blocking(snapshot, ep)
        {
            errs.push(msg);
        }
    } else {
        // New vhost rollback: remove sites-enabled symlink FIRST so Nginx never includes a broken file.
        if let Some(ref ep) = snapshot.enabled_path
            && let Err(msg) = restore_enabled_state_blocking(snapshot, ep)
        {
            errs.push(msg);
        }
        if fs::symlink_metadata(&snapshot.target_path).is_ok()
            && let Err((_, msg)) = unlink_regular_file_blocking(&snapshot.target_path)
        {
            errs.push(msg);
        }
    }

    if errs.is_empty() {
        Ok(())
    } else {
        Err(errs.join("; "))
    }
}

pub(super) fn read_regular_vhost_bytes(path: &Path) -> Result<ReadVhostBytes, (ErrorCode, String)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
        use rustix::io::Errno;

        let Some(parent_dir) = path.parent() else {
            return Err((
                ErrorCode::InvalidInput,
                "nginx vhost lacks parent directory".to_owned(),
            ));
        };
        let Some(file_name) = path.file_name() else {
            return Err((
                ErrorCode::InvalidInput,
                "nginx vhost lacks filename".to_owned(),
            ));
        };
        let dir_fd = openat(
            CWD,
            parent_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| match err {
            Errno::NOENT => (
                ErrorCode::NotFound,
                format!("nginx vhost `{}` not found", path.display()),
            ),
            Errno::LOOP | Errno::NOTDIR | Errno::ACCESS | Errno::PERM => (
                ErrorCode::Forbidden,
                format!(
                    "refusing to open nginx dir `{}`: {err}",
                    parent_dir.display()
                ),
            ),
            other => (
                ErrorCode::InternalError,
                format!(
                    "failed opening nginx dir `{}`: {other}",
                    parent_dir.display()
                ),
            ),
        })?;
        let fd = openat(
            &dir_fd,
            file_name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|err| match err {
            Errno::NOENT => (
                ErrorCode::NotFound,
                format!("nginx vhost `{}` not found", path.display()),
            ),
            Errno::LOOP | Errno::ISDIR => (
                ErrorCode::Forbidden,
                format!(
                    "refusing to read symlink or non-regular file `{}`",
                    path.display()
                ),
            ),
            Errno::ACCESS | Errno::PERM => (
                ErrorCode::Forbidden,
                format!(
                    "permission denied reading vhost `{}`: {err}",
                    path.display()
                ),
            ),
            other => (
                ErrorCode::InternalError,
                format!("failed opening vhost `{}`: {other}", path.display()),
            ),
        })?;
        let st = fstat(&fd).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fstatting vhost `{}`: {err}", path.display()),
            )
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "refusing to read symlink or non-regular file `{}`",
                    path.display()
                ),
            ));
        }
        let file = File::from(fd);
        let meta = file.metadata().map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed reading vhost metadata `{}`: {err}", path.display()),
            )
        })?;
        if meta.len() > MAX_NGINX_VHOST_BYTES as u64 {
            return Err((
                ErrorCode::InvalidInput,
                format!(
                    "nginx vhost `{}` exceeds maximum {MAX_NGINX_VHOST_BYTES} bytes",
                    path.display()
                ),
            ));
        }
        let mut buf = Vec::new();
        file.take(MAX_NGINX_VHOST_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed reading vhost `{}`: {err}", path.display()),
                )
            })?;
        if buf.len() > MAX_NGINX_VHOST_BYTES {
            return Err((
                ErrorCode::InvalidInput,
                format!("nginx vhost exceeds {MAX_NGINX_VHOST_BYTES} bytes"),
            ));
        }
        Ok(ReadVhostBytes {
            bytes: buf,
            mode_bits: meta.permissions().mode() & 0o0777,
            modified_at: DateTime::from_timestamp(meta.mtime(), 0),
        })
    }

    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                (
                    ErrorCode::NotFound,
                    format!("nginx vhost `{}` not found", path.display()),
                )
            } else {
                (
                    ErrorCode::InternalError,
                    format!("failed statting vhost `{}`: {err}", path.display()),
                )
            }
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err((
                ErrorCode::Forbidden,
                format!(
                    "refusing to read symlink or non-regular file `{}`",
                    path.display()
                ),
            ));
        }
        if meta.len() > MAX_NGINX_VHOST_BYTES as u64 {
            return Err((
                ErrorCode::InvalidInput,
                format!(
                    "nginx vhost `{}` exceeds maximum {MAX_NGINX_VHOST_BYTES} bytes",
                    path.display()
                ),
            ));
        }
        let file = File::open(path).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed opening vhost `{}`: {err}", path.display()),
            )
        })?;
        let mut buf = Vec::new();
        file.take(MAX_NGINX_VHOST_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed reading vhost `{}`: {err}", path.display()),
                )
            })?;
        if buf.len() > MAX_NGINX_VHOST_BYTES {
            return Err((
                ErrorCode::InvalidInput,
                format!("nginx vhost exceeds {MAX_NGINX_VHOST_BYTES} bytes"),
            ));
        }
        let modified_at = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .and_then(|s| DateTime::from_timestamp(s, 0));

        Ok(ReadVhostBytes {
            bytes: buf,
            mode_bits: SYSOPS_DEFAULT_FILE_MODE,
            modified_at,
        })
    }
}

fn atomic_write_file_blocking(
    target_path: &Path,
    bytes: &[u8],
    mode_bits: u32,
) -> Result<(), (ErrorCode, String)> {
    let Some(parent_dir) = target_path.parent() else {
        return Err((
            ErrorCode::InvalidInput,
            "target vhost lacks parent directory".to_owned(),
        ));
    };
    let Some(target_name) = target_path.file_name() else {
        return Err((
            ErrorCode::InvalidInput,
            "target vhost lacks filename".to_owned(),
        ));
    };
    let tmp_name = format!("{NGINX_TMP_PREFIX}{}", Uuid::new_v4());
    let tmp_path = parent_dir.join(&tmp_name);

    #[cfg(unix)]
    {
        use rustix::fs::{CWD, Mode, OFlags, fchmod, fsync, openat, renameat};

        let dir_fd = openat(
            CWD,
            parent_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("cannot open nginx dir {}: {err}", parent_dir.display()),
            )
        })?;
        let mut guard = NginxTempGuard::new(tmp_path);
        let mode = super::mode_from_u32(mode_bits & 0o0777);
        let fd = openat(
            &dir_fd,
            &tmp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode,
        )
        .map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed creating temp vhost file: {err}"),
            )
        })?;
        fchmod(&fd, mode).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed setting vhost file mode: {err}"),
            )
        })?;
        let mut file = File::from(fd);
        file.write_all(bytes).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed writing temp vhost file: {err}"),
            )
        })?;
        file.sync_all().map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing temp vhost file: {err}"),
            )
        })?;
        drop(file);
        renameat(&dir_fd, &tmp_name, &dir_fd, target_name).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed atomically renaming vhost file: {err}"),
            )
        })?;
        guard.disarm();
        fsync(&dir_fd).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing nginx dir: {err}"),
            )
        })?;
    }

    #[cfg(not(unix))]
    {
        let _ = (mode_bits, target_name);
        if !parent_dir.is_dir() {
            return Err((
                ErrorCode::NotFound,
                format!("nginx directory {} does not exist", parent_dir.display()),
            ));
        }
        let mut guard = NginxTempGuard::new(tmp_path.clone());
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed creating temp vhost file: {err}"),
                )
            })?;
        file.write_all(bytes).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed writing temp vhost file: {err}"),
            )
        })?;
        file.sync_all().map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing temp vhost file: {err}"),
            )
        })?;
        drop(file);
        fs::rename(&tmp_path, target_path).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed renaming temp vhost file: {err}"),
            )
        })?;
        guard.disarm();
    }

    Ok(())
}

fn unlink_regular_file_blocking(target_path: &Path) -> Result<(), (ErrorCode, String)> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fsync, openat, statat, unlinkat};

        let Some(parent_dir) = target_path.parent() else {
            return Err((ErrorCode::InvalidInput, "missing parent dir".to_owned()));
        };
        let Some(target_name) = target_path.file_name() else {
            return Err((ErrorCode::InvalidInput, "missing filename".to_owned()));
        };
        let dir_fd = openat(
            CWD,
            parent_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("cannot open nginx dir: {err}"),
            )
        })?;
        let st = statat(&dir_fd, target_name, AtFlags::SYMLINK_NOFOLLOW).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed statting vhost before delete: {err}"),
            )
        })?;
        if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
            return Err((
                ErrorCode::Forbidden,
                "refusing to unlink symlink or non-regular vhost".to_owned(),
            ));
        }
        unlinkat(&dir_fd, target_name, AtFlags::empty()).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed unlinking vhost: {err}"),
            )
        })?;
        fsync(&dir_fd).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed fsyncing nginx dir: {err}"),
            )
        })?;
    }

    #[cfg(not(unix))]
    {
        fs::remove_file(target_path).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed removing vhost: {err}"),
            )
        })?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_or_replace_symlink_unix(
    link_path: &Path,
    target_str: &str,
) -> Result<(), (ErrorCode, String)> {
    use rustix::fs::{CWD, Mode, OFlags, fsync, openat, renameat, symlinkat};

    let Some(parent_dir) = link_path.parent() else {
        return Err((
            ErrorCode::InvalidInput,
            "missing sites-enabled dir".to_owned(),
        ));
    };
    let Some(link_name) = link_path.file_name() else {
        return Err((
            ErrorCode::InvalidInput,
            "missing symlink filename".to_owned(),
        ));
    };
    let dir_fd = openat(
        CWD,
        parent_dir,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("cannot open sites-enabled dir: {err}"),
        )
    })?;
    let tmp_link_name = format!("{NGINX_TMP_PREFIX}{}", Uuid::new_v4());
    let mut guard = NginxTempGuard::new(parent_dir.join(&tmp_link_name));
    symlinkat(target_str, &dir_fd, &tmp_link_name).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("failed creating temp sites-enabled symlink: {err}"),
        )
    })?;
    renameat(&dir_fd, &tmp_link_name, &dir_fd, link_name).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("failed atomically replacing sites-enabled symlink: {err}"),
        )
    })?;
    guard.disarm();
    fsync(&dir_fd).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("failed fsyncing sites-enabled dir: {err}"),
        )
    })?;
    Ok(())
}

fn set_enabled_link_blocking(
    enabled_path: &Path,
    vhost_name: &str,
    avail_path: &Path,
) -> Result<(), (ErrorCode, String)> {
    #[cfg(unix)]
    {
        let _ = avail_path;
        let rel_target = format!("../sites-available/{vhost_name}");
        create_or_replace_symlink_unix(enabled_path, &rel_target)
    }

    #[cfg(not(unix))]
    {
        let _ = vhost_name;
        if fs::symlink_metadata(enabled_path).is_ok() {
            fs::remove_file(enabled_path).map_err(|err| {
                (
                    ErrorCode::InternalError,
                    format!("failed replacing sites-enabled entry: {err}"),
                )
            })?;
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(avail_path, enabled_path).is_ok() {
                return Ok(());
            }
        }
        // Fallback when Windows test runner lacks SeCreateSymbolicLinkPrivilege.
        fs::copy(avail_path, enabled_path).map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed creating sites-enabled entry: {err}"),
            )
        })?;
        Ok(())
    }
}

fn remove_enabled_link_blocking(enabled_path: &Path) -> Result<(), (ErrorCode, String)> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, fsync, openat, statat, unlinkat};
        use rustix::io::Errno;

        let Some(parent_dir) = enabled_path.parent() else {
            return Ok(());
        };
        let Some(link_name) = enabled_path.file_name() else {
            return Ok(());
        };
        let dir_fd = match openat(
            CWD,
            parent_dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(()),
            Err(err) => {
                return Err((
                    ErrorCode::InternalError,
                    format!("cannot open sites-enabled dir: {err}"),
                ));
            }
        };
        match statat(&dir_fd, link_name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
                    return Err((
                        ErrorCode::Forbidden,
                        format!(
                            "refusing to unlink non-symlink `{}` in sites-enabled",
                            enabled_path.display()
                        ),
                    ));
                }
                unlinkat(&dir_fd, link_name, AtFlags::empty()).map_err(|err| {
                    (
                        ErrorCode::InternalError,
                        format!("failed removing sites-enabled symlink: {err}"),
                    )
                })?;
                fsync(&dir_fd).map_err(|err| {
                    (
                        ErrorCode::InternalError,
                        format!("failed fsyncing sites-enabled dir: {err}"),
                    )
                })?;
            }
            Err(Errno::NOENT) => {}
            Err(err) => {
                return Err((
                    ErrorCode::InternalError,
                    format!("failed statting sites-enabled symlink: {err}"),
                ));
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        match fs::remove_file(enabled_path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err((
                ErrorCode::InternalError,
                format!("failed removing sites-enabled entry: {err}"),
            )),
        }
    }
}
