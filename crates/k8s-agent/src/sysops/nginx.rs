//! Nginx reverse proxy inspection, atomic vhost apply/delete orchestration, `nginx -t` gate & rollback.

use std::sync::Arc;

use chrono::Utc;
use common::{
    AgentResponse, ApplyHostNginxVhostRequest, DeleteHostNginxVhostRequest, ErrorCode,
    HostNginxSnapshot, HostNginxVhostApplied, HostNginxVhostDeleted, InStreamRedactor,
    MAX_SYSOPS_OUTPUT_BYTES, MAX_SYSOPS_RESPONSE_FRAME_BYTES, NginxConfigTestFailed,
    ReadHostNginxVhostRequest,
};
use tokio::sync::Semaphore;

use super::nginx_fs::{
    VhostRollbackSnapshot, read_vhost_blocking, restore_vhost_snapshot_blocking,
    scan_nginx_vhosts_blocking, stage_apply_vhost_blocking, stage_delete_vhost_blocking,
};
#[cfg(any(test, feature = "test-support"))]
pub use super::nginx_parse::inspect_ssl_cert_pem_path_in_roots;
pub use super::nginx_parse::{
    ParsedNginxDirectives, filter_nginx_test_stderr, inspect_ssl_cert_pem_path,
    parse_nginx_version, parse_nginx_vhost_directives,
};
use super::{
    SysOpsCmdError, busy_err, cap_utf8_str, combine_bounded_output, run_sysops_command,
    sanitize_single_line, truncate_utf8_bytes,
};
use crate::config::SysOpsAgentConfig;
use crate::config::sysops::{NGINX_RELOAD_STEP_TIMEOUT, NGINX_TEST_STEP_TIMEOUT};

pub(super) fn nginx_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.bin_overrides.nginx_bin {
        return b.as_str();
    }
    let _ = cfg;
    "nginx"
}

pub(super) fn systemctl_program(cfg: &SysOpsAgentConfig) -> &str {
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
    if let Err((code, message)) =
        super::nginx_dns::validate_nginx_vhost_upstreams_dns(&req.content).await
    {
        return AgentResponse::Error { code, message };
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
            let filtered = filter_nginx_test_stderr(
                &stderr_out,
                &snapshot.target_path,
                snapshot.enabled_path.as_deref(),
            );
            let layout = snapshot.layout;
            let path_str = snapshot.target_path.to_string_lossy().into_owned();
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let mut failed = NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: res.exit_code,
                stderr: sanitize_output_block(&filtered),
                rolled_back,
                restore_error,
            };
            bound_nginx_test_failed(&mut failed);
            return AgentResponse::NginxConfigTestFailed(failed);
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
            let mut failed = NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: -1,
                stderr: sanitize_output_block(&err_msg),
                rolled_back,
                restore_error,
            };
            bound_nginx_test_failed(&mut failed);
            return AgentResponse::NginxConfigTestFailed(failed);
        }
    };

    let (raw_test_output, _) = combine_bounded_output(&test_res.stdout, &test_res.stderr);
    let test_output = filter_nginx_test_stderr(
        &raw_test_output,
        &snapshot.target_path,
        snapshot.enabled_path.as_deref(),
    );
    let reload_timeout = cfg.nginx_timeout.min(NGINX_RELOAD_STEP_TIMEOUT);
    let systemctl = systemctl_program(cfg);
    let reload_args = vec!["reload".to_owned(), "nginx".to_owned()];
    match run_sysops_command(cfg, systemctl, &reload_args, &[], reload_timeout).await {
        Ok(res) if res.success => {
            let mut applied = HostNginxVhostApplied {
                name: req.name,
                layout: snapshot.layout,
                path: snapshot.target_path.to_string_lossy().into_owned(),
                enabled: req.enabled,
                change_kind,
                sha256: new_sha256,
                previous_sha256: snapshot.prev_sha256,
                bytes_written: req.content.len() as u64,
                test_output: sanitize_output_block(&test_output),
                reloaded: true,
                applied_at: Utc::now(),
            };
            bound_nginx_applied(&mut applied);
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
            let filtered = filter_nginx_test_stderr(
                &stderr_out,
                &snapshot.target_path,
                snapshot.enabled_path.as_deref(),
            );
            let layout = snapshot.layout;
            let path_str = snapshot.target_path.to_string_lossy().into_owned();
            let (rolled_back, restore_error) = restore_snapshot_async(snapshot).await;
            let mut failed = NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: res.exit_code,
                stderr: sanitize_output_block(&filtered),
                rolled_back,
                restore_error,
            };
            bound_nginx_test_failed(&mut failed);
            return AgentResponse::NginxConfigTestFailed(failed);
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
            let mut failed = NginxConfigTestFailed {
                name: req.name,
                layout,
                path: path_str,
                exit_code: -1,
                stderr: sanitize_output_block(&err_msg),
                rolled_back,
                restore_error,
            };
            bound_nginx_test_failed(&mut failed);
            return AgentResponse::NginxConfigTestFailed(failed);
        }
    };

    let (raw_test_output, _) = combine_bounded_output(&test_res.stdout, &test_res.stderr);
    let test_output = filter_nginx_test_stderr(
        &raw_test_output,
        &snapshot.target_path,
        snapshot.enabled_path.as_deref(),
    );
    let reload_timeout = cfg.nginx_timeout.min(NGINX_RELOAD_STEP_TIMEOUT);
    let systemctl = systemctl_program(cfg);
    let reload_args = vec!["reload".to_owned(), "nginx".to_owned()];
    match run_sysops_command(cfg, systemctl, &reload_args, &[], reload_timeout).await {
        Ok(res) if res.success => {
            let mut deleted = HostNginxVhostDeleted {
                name: req.name,
                layout: snapshot.layout,
                path: snapshot.target_path.to_string_lossy().into_owned(),
                previous_sha256: prev_sha,
                test_output: sanitize_output_block(&test_output),
                reloaded: true,
                deleted_at: Utc::now(),
            };
            bound_nginx_deleted(&mut deleted);
            AgentResponse::HostNginxVhostDeleted(deleted)
        }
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
        Ok(Err(err)) => (false, Some(sanitize_output_block(&err))),
        Err(err) => (
            false,
            Some(sanitize_output_block(&format!(
                "rollback worker join failed: {err}"
            ))),
        ),
    }
}

fn sanitize_output_block(raw: &str) -> String {
    let redacted = InStreamRedactor::redact_str(raw).replace('\0', "");
    cap_utf8_str(&redacted, MAX_SYSOPS_OUTPUT_BYTES).0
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

fn bound_nginx_test_failed(failed: &mut NginxConfigTestFailed) {
    while serde_json::to_vec(failed).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if let Some(ref mut err) = failed.restore_error
            && err.len() > 256
        {
            let next_len = err.len() / 2;
            *err = truncate_utf8_bytes(err, next_len);
            continue;
        }
        if failed.stderr.len() > 256 {
            let next_len = failed.stderr.len() / 2;
            failed.stderr = truncate_utf8_bytes(&failed.stderr, next_len);
        } else {
            break;
        }
    }
}

fn bound_nginx_applied(applied: &mut HostNginxVhostApplied) {
    while serde_json::to_vec(applied).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if applied.test_output.len() > 256 {
            let next_len = applied.test_output.len() / 2;
            applied.test_output = truncate_utf8_bytes(&applied.test_output, next_len);
        } else {
            break;
        }
    }
}

fn bound_nginx_deleted(deleted: &mut HostNginxVhostDeleted) {
    while serde_json::to_vec(deleted).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if deleted.test_output.len() > 256 {
            let next_len = deleted.test_output.len() / 2;
            deleted.test_output = truncate_utf8_bytes(&deleted.test_output, next_len);
        } else {
            break;
        }
    }
}
