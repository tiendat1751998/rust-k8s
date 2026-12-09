//! Nginx reverse proxy inspection, public PEM SSL cert scanner, atomic vhost apply/delete, `nginx -t` gate & rollback.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(not(unix))]
use std::time::UNIX_EPOCH;

use chrono::{DateTime, Utc};
use common::{
    AgentResponse, ApplyHostNginxVhostRequest, DeleteHostNginxVhostRequest, ErrorCode,
    HostNginxSnapshot, HostNginxVhostApplied, HostNginxVhostContent, HostNginxVhostDeleted,
    InStreamRedactor, MAX_NGINX_VHOST_BYTES, MAX_NGINX_VHOSTS, MAX_SYSOPS_RESPONSE_FRAME_BYTES,
    NginxCertHealthStatus, NginxCertStatusDto, NginxConfigTestFailed, NginxRevisionChangeKind,
    NginxVhostLayout, NginxVhostSummaryDto, ReadHostNginxVhostRequest, inspect_pem_certificates,
    sha256_hex, validate_nginx_vhost_name,
};
use tokio::sync::Semaphore;
use uuid::Uuid;

use crate::config::SysOpsAgentConfig;
use crate::config::sysops::{
    NGINX_CERT_CRITICAL_DAYS, NGINX_CERT_MAX_BYTES, NGINX_CERT_WARN_DAYS,
    NGINX_RELOAD_STEP_TIMEOUT, NGINX_TEST_STEP_TIMEOUT, SYSOPS_DEFAULT_FILE_MODE,
};

use super::{
    SysOpsCmdError, busy_err, combine_bounded_output, run_sysops_command, sanitize_single_line,
};

const NGINX_TMP_PREFIX: &str = ".k8sagents-tmp-";

/// Parsed non-secret directive summary extracted from a single Nginx vhost file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedNginxDirectives {
    pub server_names: Vec<String>,
    pub listens: Vec<String>,
    pub proxy_passes: Vec<String>,
    pub ssl_cert_paths: Vec<String>,
}

struct ReadVhostBytes {
    bytes: Vec<u8>,
    modified_at: Option<DateTime<Utc>>,
}

struct VhostRollbackSnapshot {
    layout: NginxVhostLayout,
    target_path: PathBuf,
    enabled_path: Option<PathBuf>,
    existed: bool,
    prev_bytes: Vec<u8>,
    prev_mode: u32,
    prev_sha256: Option<String>,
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

fn nginx_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.nginx_bin {
        return b.as_str();
    }
    let _ = cfg;
    "nginx"
}

fn systemctl_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.systemctl_bin {
        return b.as_str();
    }
    let _ = cfg;
    "systemctl"
}

/// Inspects Nginx installation, active service state, layout, and bounded vhost summaries (incl. public PEM SSL cert health).
pub async fn inspect_host_nginx(cfg: &SysOpsAgentConfig) -> AgentResponse {
    let nginx = nginx_program(cfg);
    let ver_args = vec!["-v".to_owned()];
    let (installed, version) =
        match run_sysops_command(cfg, nginx, &ver_args, &[], cfg.fast_timeout).await {
            Ok(res) => {
                let (combined, _) = combine_bounded_output(&res.stdout, &res.stderr);
                let v = parse_nginx_version(&combined);
                (true, v)
            }
            Err(SysOpsCmdError::NotFound(_)) => (false, None),
            Err(err) => return err.into_response(nginx),
        };

    let active = if installed {
        let systemctl = systemctl_program(cfg);
        let active_args = vec!["is-active".to_owned(), "nginx".to_owned()];
        match run_sysops_command(cfg, systemctl, &active_args, &[], cfg.fast_timeout).await {
            Ok(res) => res.success && res.stdout.trim().eq_ignore_ascii_case("active"),
            Err(_) => false,
        }
    } else {
        false
    };

    let nginx_dir = cfg.nginx_dir.clone();
    let scan_res =
        tokio::task::spawn_blocking(move || scan_nginx_vhosts_blocking(&nginx_dir)).await;
    let (layout, vhosts, truncated) = match scan_res {
        Ok(res) => res,
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("nginx scan task join failed: {err}"),
            };
        }
    };

    let mut snap = HostNginxSnapshot {
        checked_at: Utc::now(),
        installed,
        active,
        version,
        layout,
        vhosts,
        truncated,
    };
    bound_nginx_snapshot(&mut snap);
    AgentResponse::HostNginxSnapshot(snap)
}

/// Reads a single Nginx vhost file + directive metadata without exposing private keys.
pub async fn read_host_nginx_vhost(
    cfg: &SysOpsAgentConfig,
    req: ReadHostNginxVhostRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    let nginx_dir = cfg.nginx_dir.clone();
    let res = tokio::task::spawn_blocking(move || read_vhost_blocking(&nginx_dir, &req)).await;
    match res {
        Ok(Ok(content)) => AgentResponse::HostNginxVhostContent(content),
        Ok(Err((code, message))) => AgentResponse::Error { code, message },
        Err(err) => AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("nginx vhost read join failed: {err}"),
        },
    }
}

/// Atomically applies an Nginx vhost under `nginx_sem(1)` -> runs `nginx -t` -> reloads ONLY on pass -> rolls back byte-for-byte on ANY failure!
pub async fn apply_host_nginx_vhost(
    cfg: &SysOpsAgentConfig,
    nginx_sem: &Arc<Semaphore>,
    req: ApplyHostNginxVhostRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = nginx_sem.try_acquire() else {
        return busy_err("nginx");
    };

    let nginx_dir = cfg.nginx_dir.clone();
    let req_clone = req.clone();
    let staged =
        tokio::task::spawn_blocking(move || stage_apply_vhost_blocking(&nginx_dir, &req_clone))
            .await;
    let (snapshot, change_kind, new_sha256) = match staged {
        Ok(Ok(res)) => res,
        Ok(Err((code, message))) => return AgentResponse::Error { code, message },
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("nginx apply staging join failed: {err}"),
            };
        }
    };

    let test_timeout = cfg.nginx_timeout.min(NGINX_TEST_STEP_TIMEOUT);
    let nginx = nginx_program(cfg);
    let test_args = vec!["-t".to_owned()];
    let test_res = match run_sysops_command(cfg, nginx, &test_args, &[], test_timeout).await {
        Ok(res) if res.success => res,
        Ok(res) => {
            let (stderr_out, _) = combine_bounded_output(&res.stderr, &res.stdout);
            let layout = snapshot.layout;
            let path_str = snapshot.target_path.to_string_lossy().into_owned();
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            return AgentResponse::NginxConfigTestFailed(NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: res.exit_code,
                stderr: stderr_out,
                rolled_back,
                restore_error,
            });
        }
        Err(err) => {
            let layout = snapshot.layout;
            let path_str = snapshot.target_path.to_string_lossy().into_owned();
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let err_msg = match err {
                SysOpsCmdError::NotFound(m) => m,
                SysOpsCmdError::Timeout(d) => {
                    format!("{nginx} -t timed out after {}s", d.as_secs())
                }
                SysOpsCmdError::Spawn(m) => m,
            };
            return AgentResponse::NginxConfigTestFailed(NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: -1,
                stderr: err_msg,
                rolled_back,
                restore_error,
            });
        }
    };

    let (test_output, _) = combine_bounded_output(&test_res.stdout, &test_res.stderr);
    let reload_timeout = cfg.nginx_timeout.min(NGINX_RELOAD_STEP_TIMEOUT);
    let systemctl = systemctl_program(cfg);
    let reload_args = vec!["reload".to_owned(), "nginx".to_owned()];
    match run_sysops_command(cfg, systemctl, &reload_args, &[], reload_timeout).await {
        Ok(res) if res.success => {
            let applied = HostNginxVhostApplied {
                name: req.name,
                layout: snapshot.layout,
                path: snapshot.target_path.to_string_lossy().into_owned(),
                enabled: req.enabled,
                change_kind,
                sha256: new_sha256,
                previous_sha256: snapshot.prev_sha256,
                bytes_written: req.content.len() as u64,
                test_output,
                reloaded: true,
                applied_at: Utc::now(),
            };
            AgentResponse::HostNginxVhostApplied(applied)
        }
        Ok(res) => {
            let (reload_err, _) = combine_bounded_output(&res.stderr, &res.stdout);
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let rb_note = format_rollback_note(rolled_back, restore_error.as_deref());
            AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!(
                    "systemctl reload nginx failed (exit {}, {rb_note}): {}",
                    res.exit_code,
                    sanitize_single_line(&reload_err, 512)
                ),
            }
        }
        Err(err) => {
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let rb_note = format_rollback_note(rolled_back, restore_error.as_deref());
            match err {
                SysOpsCmdError::Timeout(d) => AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: format!(
                        "systemctl reload nginx timed out after {}s ({rb_note})",
                        d.as_secs()
                    ),
                },
                other => {
                    let base = other.into_response(systemctl);
                    match base {
                        AgentResponse::Error { code, message } => AgentResponse::Error {
                            code,
                            message: format!("{message} ({rb_note})"),
                        },
                        other_resp => other_resp,
                    }
                }
            }
        }
    }
}

/// Atomically deletes an Nginx vhost under `nginx_sem(1)` -> `nginx -t` -> `systemctl reload nginx` -> automatic restore on failure!
pub async fn delete_host_nginx_vhost(
    cfg: &SysOpsAgentConfig,
    nginx_sem: &Arc<Semaphore>,
    req: DeleteHostNginxVhostRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = nginx_sem.try_acquire() else {
        return busy_err("nginx");
    };

    let nginx_dir = cfg.nginx_dir.clone();
    let req_clone = req.clone();
    let staged =
        tokio::task::spawn_blocking(move || stage_delete_vhost_blocking(&nginx_dir, &req_clone))
            .await;
    let snapshot = match staged {
        Ok(Ok(snap)) => snap,
        Ok(Err((code, message))) => return AgentResponse::Error { code, message },
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("nginx delete staging join failed: {err}"),
            };
        }
    };

    let prev_sha = snapshot.prev_sha256.clone().unwrap_or_default();
    let test_timeout = cfg.nginx_timeout.min(NGINX_TEST_STEP_TIMEOUT);
    let nginx = nginx_program(cfg);
    let test_args = vec!["-t".to_owned()];
    let test_res = match run_sysops_command(cfg, nginx, &test_args, &[], test_timeout).await {
        Ok(res) if res.success => res,
        Ok(res) => {
            let (stderr_out, _) = combine_bounded_output(&res.stderr, &res.stdout);
            let layout = snapshot.layout;
            let path_str = snapshot.target_path.to_string_lossy().into_owned();
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            return AgentResponse::NginxConfigTestFailed(NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: res.exit_code,
                stderr: stderr_out,
                rolled_back,
                restore_error,
            });
        }
        Err(err) => {
            let layout = snapshot.layout;
            let path_str = snapshot.target_path.to_string_lossy().into_owned();
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let err_msg = match err {
                SysOpsCmdError::NotFound(m) => m,
                SysOpsCmdError::Timeout(d) => {
                    format!("{nginx} -t timed out after {}s", d.as_secs())
                }
                SysOpsCmdError::Spawn(m) => m,
            };
            return AgentResponse::NginxConfigTestFailed(NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: -1,
                stderr: err_msg,
                rolled_back,
                restore_error,
            });
        }
    };

    let (test_output, _) = combine_bounded_output(&test_res.stdout, &test_res.stderr);
    let reload_timeout = cfg.nginx_timeout.min(NGINX_RELOAD_STEP_TIMEOUT);
    let systemctl = systemctl_program(cfg);
    let reload_args = vec!["reload".to_owned(), "nginx".to_owned()];
    match run_sysops_command(cfg, systemctl, &reload_args, &[], reload_timeout).await {
        Ok(res) if res.success => AgentResponse::HostNginxVhostDeleted(HostNginxVhostDeleted {
            name: req.name,
            layout: snapshot.layout,
            path: snapshot.target_path.to_string_lossy().into_owned(),
            previous_sha256: prev_sha,
            test_output,
            reloaded: true,
            deleted_at: Utc::now(),
        }),
        Ok(res) => {
            let (reload_err, _) = combine_bounded_output(&res.stderr, &res.stdout);
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let rb_note = format_rollback_note(rolled_back, restore_error.as_deref());
            AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!(
                    "systemctl reload nginx failed after delete (exit {}, {rb_note}): {}",
                    res.exit_code,
                    sanitize_single_line(&reload_err, 512)
                ),
            }
        }
        Err(err) => {
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let rb_note = format_rollback_note(rolled_back, restore_error.as_deref());
            match err {
                SysOpsCmdError::Timeout(d) => AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: format!(
                        "systemctl reload nginx timed out after {}s ({rb_note})",
                        d.as_secs()
                    ),
                },
                other => match other.into_response(systemctl) {
                    AgentResponse::Error { code, message } => AgentResponse::Error {
                        code,
                        message: format!("{message} ({rb_note})"),
                    },
                    other_resp => other_resp,
                },
            }
        }
    }
}

fn format_rollback_note(rolled_back: bool, restore_error: Option<&str>) -> String {
    if rolled_back {
        "previous vhost rolled back cleanly".to_owned()
    } else {
        format!(
            "ROLLBACK FAILED: {}",
            restore_error.unwrap_or("unknown restore error")
        )
    }
}

async fn restore_snapshot_async(snapshot: VhostRollbackSnapshot) -> (bool, Option<String>) {
    match tokio::task::spawn_blocking(move || restore_vhost_snapshot_blocking(&snapshot)).await {
        Ok(Ok(())) => (true, None),
        Ok(Err(err)) => (false, Some(err)),
        Err(err) => (false, Some(format!("rollback worker join failed: {err}"))),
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

fn scan_nginx_vhosts_blocking(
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
        let Ok(ReadVhostBytes { bytes, modified_at }) = read_regular_vhost_bytes(&path) else {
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

fn read_vhost_blocking(
    nginx_dir: &Path,
    req: &ReadHostNginxVhostRequest,
) -> Result<HostNginxVhostContent, (ErrorCode, String)> {
    let (layout, target_path, enabled_path) = resolve_vhost_paths(nginx_dir, &req.name, req.layout);
    let ReadVhostBytes { bytes, .. } = read_regular_vhost_bytes(&target_path)?;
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
    Ok(HostNginxVhostContent {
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
    })
}

fn stage_apply_vhost_blocking(
    nginx_dir: &Path,
    req: &ApplyHostNginxVhostRequest,
) -> Result<(VhostRollbackSnapshot, NginxRevisionChangeKind, String), (ErrorCode, String)> {
    let (layout, target_path, enabled_path) = resolve_vhost_paths(nginx_dir, &req.name, req.layout);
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

fn stage_delete_vhost_blocking(
    nginx_dir: &Path,
    req: &DeleteHostNginxVhostRequest,
) -> Result<VhostRollbackSnapshot, (ErrorCode, String)> {
    let (layout, target_path, enabled_path) = resolve_vhost_paths(nginx_dir, &req.name, req.layout);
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
    let (existed, prev_bytes, prev_mode, prev_sha256) = match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err((
                    ErrorCode::Forbidden,
                    format!(
                        "refusing to modify symlink or non-regular vhost `{}`",
                        target_path.display()
                    ),
                ));
            }
            let ReadVhostBytes { bytes, .. } = read_regular_vhost_bytes(target_path)?;
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode() & 0o0777
            };
            #[cfg(not(unix))]
            let mode = SYSOPS_DEFAULT_FILE_MODE;
            let sha = sha256_hex(&bytes);
            (true, bytes, mode, Some(sha))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            (false, Vec::new(), SYSOPS_DEFAULT_FILE_MODE, None)
        }
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                format!("failed inspecting vhost `{}`: {err}", target_path.display()),
            ));
        }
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

fn restore_vhost_snapshot_blocking(snapshot: &VhostRollbackSnapshot) -> Result<(), String> {
    if snapshot.existed {
        atomic_write_file_blocking(
            &snapshot.target_path,
            &snapshot.prev_bytes,
            snapshot.prev_mode,
        )
        .map_err(|(_, m)| m)?;
    } else if fs::symlink_metadata(&snapshot.target_path).is_ok() {
        unlink_regular_file_blocking(&snapshot.target_path).map_err(|(_, m)| m)?;
    }

    if let Some(ref ep) = snapshot.enabled_path {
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
                create_or_replace_symlink_unix(ep, &link_target).map_err(|(_, m)| m)?;
            }
            #[cfg(not(unix))]
            {
                let name = snapshot
                    .target_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                set_enabled_link_blocking(ep, name, &snapshot.target_path).map_err(|(_, m)| m)?;
            }
        } else if fs::symlink_metadata(ep).is_ok() {
            remove_enabled_link_blocking(ep).map_err(|(_, m)| m)?;
        }
    }
    Ok(())
}

fn read_regular_vhost_bytes(path: &Path) -> Result<ReadVhostBytes, (ErrorCode, String)> {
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
    #[cfg(unix)]
    let modified_at = {
        use std::os::unix::fs::MetadataExt;
        DateTime::from_timestamp(meta.mtime(), 0)
    };
    #[cfg(not(unix))]
    let modified_at = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .and_then(|s| DateTime::from_timestamp(s, 0));

    Ok(ReadVhostBytes {
        bytes: buf,
        modified_at,
    })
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

/// Parses `nginx version: nginx/1.24.0 (...)` from `nginx -v` stderr.
pub fn parse_nginx_version(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nginx version:") {
            let v = sanitize_single_line(rest, 256);
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

/// Parses `server_name`, `listen`, scrubbed `proxy_pass`, and public `ssl_certificate` paths (NEVER `ssl_certificate_key`!).
pub fn parse_nginx_vhost_directives(content: &str) -> ParsedNginxDirectives {
    let mut out = ParsedNginxDirectives::default();

    for raw_line in content.lines() {
        let stripped = strip_nginx_comment(raw_line);
        for stmt in stripped.split(';') {
            let tokens: Vec<&str> = stmt.split_whitespace().collect();
            if tokens.len() < 2 {
                continue;
            }
            let directive = tokens[0].trim_start_matches('{').trim_start_matches('}');
            let args = &tokens[1..];
            match directive {
                "server_name" => {
                    for &tok in args {
                        let clean = tok.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                        if !clean.is_empty()
                            && out.server_names.len() < 32
                            && !out.server_names.iter().any(|s| s == clean)
                        {
                            out.server_names.push(sanitize_single_line(clean, 256));
                        }
                    }
                }
                "listen" => {
                    let joined = args
                        .iter()
                        .map(|t| t.trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}')))
                        .filter(|t| !t.is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    if !joined.is_empty()
                        && out.listens.len() < 16
                        && !out.listens.iter().any(|l| l == &joined)
                    {
                        out.listens.push(sanitize_single_line(&joined, 128));
                    }
                }
                "proxy_pass" => {
                    let target = args[0].trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                    if !target.is_empty() && out.proxy_passes.len() < 32 {
                        let scrubbed = InStreamRedactor::redact_str(target);
                        let cleaned = sanitize_single_line(&scrubbed, 256);
                        if !out.proxy_passes.iter().any(|p| p == &cleaned) {
                            out.proxy_passes.push(cleaned);
                        }
                    }
                }
                "ssl_certificate" => {
                    // Strictly `ssl_certificate` ONLY — NEVER `ssl_certificate_key`.
                    let cert_path = args[0].trim_matches(|c| matches!(c, '"' | '\'' | '{' | '}'));
                    if !cert_path.is_empty()
                        && out.ssl_cert_paths.len() < 8
                        && !out.ssl_cert_paths.iter().any(|p| p == cert_path)
                    {
                        out.ssl_cert_paths
                            .push(sanitize_single_line(cert_path, 512));
                    }
                }
                _ => {}
            }
        }
    }

    out
}

fn strip_nginx_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Inspects a public PEM certificate referenced by `ssl_certificate` via `common::inspect_pem_certificates`,
/// refusing any file containing private key material or exceeding `64 KiB`.
pub fn inspect_ssl_cert_pem_path(cert_path: &str, now: DateTime<Utc>) -> NginxCertStatusDto {
    let clean_path = sanitize_single_line(cert_path, 512);
    let path = Path::new(cert_path);
    let abs_ok = cert_path.starts_with('/') || path.is_absolute();
    if !abs_ok || cert_path.contains('\0') || cert_path.split(['/', '\\']).any(|seg| seg == "..") {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return invalid_cert_dto(clean_path, NginxCertHealthStatus::Missing);
        }
        Err(_) => return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid),
    };
    if !meta.is_file() || meta.len() > NGINX_CERT_MAX_BYTES {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    let Ok(file) = File::open(path) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    let mut buf = Vec::new();
    if file
        .take(NGINX_CERT_MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .is_err()
        || (buf.len() as u64) > NGINX_CERT_MAX_BYTES
    {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }
    // Never inspect files that contain private key material.
    let pem_text = String::from_utf8_lossy(&buf);
    if pem_text.contains("PRIVATE KEY-----") {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    }

    let Ok(certs) = inspect_pem_certificates(&buf) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    let Some(leaf) = certs.into_iter().min_by_key(|c| c.not_after) else {
        return invalid_cert_dto(clean_path, NginxCertHealthStatus::Invalid);
    };
    let days = (leaf.not_after - now).num_seconds().div_euclid(86_400);
    let health = if days < 0 {
        NginxCertHealthStatus::Expired
    } else if days <= NGINX_CERT_CRITICAL_DAYS {
        NginxCertHealthStatus::Critical
    } else if days <= NGINX_CERT_WARN_DAYS {
        NginxCertHealthStatus::ExpiringSoon
    } else {
        NginxCertHealthStatus::Ok
    };

    NginxCertStatusDto {
        cert_path: clean_path,
        subject: Some(sanitize_single_line(&leaf.subject, 512)),
        not_after: Some(leaf.not_after),
        days_remaining: Some(days),
        status: health,
    }
}

fn invalid_cert_dto(cert_path: String, status: NginxCertHealthStatus) -> NginxCertStatusDto {
    NginxCertStatusDto {
        cert_path,
        subject: None,
        not_after: None,
        days_remaining: None,
        status,
    }
}

fn bound_nginx_snapshot(snap: &mut HostNginxSnapshot) {
    while serde_json::to_vec(snap).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if snap.vhosts.len() > 1 {
            let next_len = snap.vhosts.len() / 2;
            snap.vhosts.truncate(next_len);
            snap.truncated = true;
        } else {
            break;
        }
    }
}
