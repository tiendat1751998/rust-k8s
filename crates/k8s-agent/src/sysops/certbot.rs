//! Fail-closed Certbot TLS issuance/renewal runner (`AGENT_ALLOW_CERTBOT=false`, shell-free argv, `ChildPgidDropGuard`, jailed PEM inspection).

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, IssueNginxTlsCertRequest, IssueNginxTlsCertResult,
    MAX_SYSOPS_OUTPUT_BYTES, MAX_SYSOPS_RESPONSE_FRAME_BYTES, NginxCertHealthStatus,
};
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::config::SysOpsAgentConfig;
use crate::config::child_env::PIPE_DRAIN_BOUNDED_GRACE;
#[cfg(unix)]
use crate::config::sysops::SYSOPS_SAFE_PATH_UNIX;
use crate::config::sysops::{DEFAULT_CERTBOT_LIVE_DIR, SYSOPS_SAFE_LC_ALL};
use crate::process_guard::{
    ChildPgidDropGuard, child_pgid, drain_pipe_task_bounded, reap_child_process_group,
};

use super::nginx_parse::inspect_ssl_cert_pem_path;
#[cfg(any(test, feature = "test-support"))]
use super::nginx_parse::inspect_ssl_cert_pem_path_in_roots;
use super::{
    busy_err, cap_utf8_str, combine_bounded_output, read_capped_pipe, sanitize_single_line,
    truncate_utf8_bytes,
};

const MAX_ERR_DETAIL_BYTES: usize = 1024;

fn certbot_program(cfg: &SysOpsAgentConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = cfg.certbot_bin_override {
        return b.as_str();
    }
    let _ = cfg;
    "certbot"
}

fn certbot_live_dir(cfg: &SysOpsAgentConfig) -> PathBuf {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref dir) = cfg.certbot_live_dir_override {
        return dir.clone();
    }
    let _ = cfg;
    PathBuf::from(DEFAULT_CERTBOT_LIVE_DIR)
}

#[cfg(any(test, feature = "test-support"))]
fn uses_override_live_dir(cfg: &SysOpsAgentConfig) -> bool {
    cfg.certbot_live_dir_override.is_some()
}

/// Issues or renews a Let's Encrypt TLS certificate via shell-free `certbot certonly --nginx`,
/// gated fail-closed by `cfg.allow_certbot` (`AGENT_ALLOW_CERTBOT=true`) and serialized under `nginx_sem(1)`.
pub async fn issue_nginx_tls_cert(
    cfg: &SysOpsAgentConfig,
    nginx_sem: &Arc<Semaphore>,
    req: IssueNginxTlsCertRequest,
) -> AgentResponse {
    issue_nginx_tls_cert_with_lease(cfg, nginx_sem, req, false).await
}

/// Issues or renews a Let's Encrypt TLS certificate, honoring an optional signed `CertbotIssue` lease.
pub async fn issue_nginx_tls_cert_with_lease(
    cfg: &SysOpsAgentConfig,
    nginx_sem: &Arc<Semaphore>,
    req: IssueNginxTlsCertRequest,
    lease_granted: bool,
) -> AgentResponse {
    if !cfg.allow_nginx && !lease_granted {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "host sysops `nginx` is disabled (AGENT_ENABLE_SYSOPS/AGENT_SYSOPS_ALLOW_NGINX is false)".to_owned(),
        };
    }
    if !cfg.allow_certbot && !lease_granted {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "certbot TLS issuance requires a signed CertbotIssue lease or AGENT_ALLOW_CERTBOT=true".to_owned(),
        };
    }
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = nginx_sem.try_acquire() else {
        return busy_err("nginx");
    };

    let domain = req.domain.trim().to_ascii_lowercase();
    let email = req.email.trim().to_owned();
    let live_dir = certbot_live_dir(cfg);
    let cert_fs_path = live_dir.join(&domain).join("fullchain.pem");
    let key_fs_path = live_dir.join(&domain).join("privkey.pem");

    let check_existing = cert_fs_path.clone();
    let existed_before =
        tokio::task::spawn_blocking(move || fs::symlink_metadata(&check_existing).is_ok())
            .await
            .unwrap_or(false);

    let mut args = vec![
        "certonly".to_owned(),
        "--nginx".to_owned(),
        "--non-interactive".to_owned(),
        "--agree-tos".to_owned(),
        "--keep-until-expiring".to_owned(),
    ];
    if req.staging {
        args.push("--staging".to_owned());
    }
    args.push("--email".to_owned());
    args.push(email);
    args.push("-d".to_owned());
    args.push(domain.clone());

    let program = certbot_program(cfg);
    let cmd_out = match run_certbot_command(cfg, program, &args).await {
        Ok(out) => out,
        Err((code, message)) => return AgentResponse::Error { code, message },
    };

    let (output, _) = combine_bounded_output(&cmd_out.stdout, &cmd_out.stderr);
    if !cmd_out.success {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!(
                "certbot failed (exit {}): {}",
                cmd_out.exit_code,
                sanitize_single_line(&output, 512)
            ),
        };
    }

    #[cfg(any(test, feature = "test-support"))]
    let override_live = uses_override_live_dir(cfg);
    let verify_live_dir = live_dir.clone();
    let verify_cert_path = cert_fs_path.clone();
    let verify_key_path = key_fs_path.clone();

    let verified = tokio::task::spawn_blocking(move || {
        #[cfg(any(test, feature = "test-support"))]
        let inspect_live_override = override_live;
        #[cfg(not(any(test, feature = "test-support")))]
        let inspect_live_override = false;

        verify_issued_cert_and_key(
            &verify_live_dir,
            &verify_cert_path,
            &verify_key_path,
            inspect_live_override,
        )
    })
    .await;

    match verified {
        Ok(Ok(())) => {}
        Ok(Err((code, message))) => return AgentResponse::Error { code, message },
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("certbot certificate verification task failed: {err}"),
            };
        }
    }

    let cert_path = format!("{DEFAULT_CERTBOT_LIVE_DIR}/{domain}/fullchain.pem");
    let key_path = format!("{DEFAULT_CERTBOT_LIVE_DIR}/{domain}/privkey.pem");
    let mut result = IssueNginxTlsCertResult {
        domain,
        cert_path,
        key_path,
        output,
        renewed: existed_before,
    };
    bound_certbot_result(&mut result);

    if let Err(err) = result.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    AgentResponse::IssueNginxTlsCert(result)
}

struct CertbotCmdOut {
    exit_code: i32,
    success: bool,
    stdout: String,
    stderr: String,
}

async fn run_certbot_command(
    cfg: &SysOpsAgentConfig,
    program: &str,
    args: &[String],
) -> Result<CertbotCmdOut, (ErrorCode, String)> {
    if cfg.certbot_timeout.is_zero() {
        return Err((
            ErrorCode::UpstreamTimeout,
            "certbot timeout must be > 0".to_owned(),
        ));
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env("LC_ALL", SYSOPS_SAFE_LC_ALL)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    {
        cmd.process_group(0);
        cmd.env("PATH", SYSOPS_SAFE_PATH_UNIX);
    }
    #[cfg(windows)]
    {
        cmd.env("SYSTEMROOT", &cfg.windows_system_root);
        let td = std::env::temp_dir();
        cmd.env("TEMP", &td);
        cmd.env("TMP", &td);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err((
                ErrorCode::AgentUnreachable,
                format!("RUNTIME_UNAVAILABLE: {program} is not installed"),
            ));
        }
        Err(err) => {
            return Err((
                ErrorCode::InternalError,
                truncate_utf8_bytes(
                    &InStreamRedactor::redact_str(&format!("failed to spawn {program}: {err}")),
                    MAX_ERR_DETAIL_BYTES,
                ),
            ));
        }
    };

    let pgid = child_pgid(&child);
    let mut pgid_guard = ChildPgidDropGuard::new(pgid);
    let out_task = tokio::spawn(read_capped_pipe(child.stdout.take()));
    let err_task = tokio::spawn(read_capped_pipe(child.stderr.take()));

    let waited = tokio::time::timeout(cfg.certbot_timeout, child.wait()).await;
    let status = match waited {
        Ok(Ok(st)) => {
            pgid_guard.disarm();
            st
        }
        Ok(Err(err)) => {
            out_task.abort();
            err_task.abort();
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            return Err((
                ErrorCode::InternalError,
                truncate_utf8_bytes(
                    &InStreamRedactor::redact_str(&format!("{program} wait failed: {err}")),
                    MAX_ERR_DETAIL_BYTES,
                ),
            ));
        }
        Err(_) => {
            out_task.abort();
            err_task.abort();
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            return Err((
                ErrorCode::UpstreamTimeout,
                format!(
                    "{program} timed out after {}s",
                    cfg.certbot_timeout.as_secs()
                ),
            ));
        }
    };

    let (out_bytes, _) = drain_pipe_task_bounded(out_task, PIPE_DRAIN_BOUNDED_GRACE).await;
    let (err_bytes, _) = drain_pipe_task_bounded(err_task, PIPE_DRAIN_BOUNDED_GRACE).await;
    let out_raw =
        InStreamRedactor::redact_str(&String::from_utf8_lossy(&out_bytes)).replace('\0', "");
    let err_raw =
        InStreamRedactor::redact_str(&String::from_utf8_lossy(&err_bytes)).replace('\0', "");
    let (stdout, _) = cap_utf8_str(&out_raw, MAX_SYSOPS_OUTPUT_BYTES);
    let (stderr, _) = cap_utf8_str(&err_raw, MAX_SYSOPS_OUTPUT_BYTES);

    Ok(CertbotCmdOut {
        exit_code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout,
        stderr,
    })
}

fn verify_issued_cert_and_key(
    live_dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    use_override_roots: bool,
) -> Result<(), (ErrorCode, String)> {
    let now = Utc::now();
    let cert_str = cert_path.to_string_lossy();
    let override_archive_dir: Option<PathBuf> =
        if use_override_roots && live_dir.file_name().and_then(|n| n.to_str()) == Some("live") {
            live_dir.parent().map(|p| p.join("archive"))
        } else {
            None
        };

    let inspected = if use_override_roots {
        #[cfg(any(test, feature = "test-support"))]
        {
            let mut canonical_roots: Vec<&Path> = vec![live_dir];
            if let Some(ref archive_dir) = override_archive_dir {
                canonical_roots.push(archive_dir.as_path());
            }
            inspect_ssl_cert_pem_path_in_roots(&cert_str, now, &[live_dir], &canonical_roots)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        {
            let _ = live_dir;
            inspect_ssl_cert_pem_path(&cert_str, now)
        }
    } else {
        inspect_ssl_cert_pem_path(&cert_str, now)
    };

    if !matches!(
        inspected.status,
        NginxCertHealthStatus::Ok
            | NginxCertHealthStatus::ExpiringSoon
            | NginxCertHealthStatus::Critical
    ) {
        return Err((
            ErrorCode::InternalError,
            format!(
                "issued certificate verification failed ({:?}) for {}",
                inspected.status,
                sanitize_single_line(&cert_str, 256)
            ),
        ));
    }

    // Verify private key exists and resolves inside the allowed live/archive root WITHOUT reading its bytes.
    let Ok(canonical_key) = fs::canonicalize(key_path) else {
        return Err((
            ErrorCode::InternalError,
            "issued private key file was not found after certbot succeeded".to_owned(),
        ));
    };
    let Ok(key_meta) = fs::symlink_metadata(&canonical_key) else {
        return Err((
            ErrorCode::InternalError,
            "failed stating issued private key file".to_owned(),
        ));
    };
    if key_meta.file_type().is_symlink() || !key_meta.is_file() {
        return Err((
            ErrorCode::Forbidden,
            "issued private key path is not a regular file".to_owned(),
        ));
    }
    if use_override_roots {
        let mut allowed_roots =
            vec![fs::canonicalize(live_dir).unwrap_or_else(|_| live_dir.to_path_buf())];
        if let Some(ref archive_dir) = override_archive_dir
            && let Ok(canon_archive) = fs::canonicalize(archive_dir)
        {
            allowed_roots.push(canon_archive);
        }
        if !allowed_roots
            .iter()
            .any(|root| canonical_key.starts_with(root))
        {
            return Err((
                ErrorCode::Forbidden,
                "issued private key symlink escaped certbot live/archive root".to_owned(),
            ));
        }
    } else if let Some(canon_str) = canonical_key.to_str() {
        let in_allowed = common::ALLOWED_NGINX_KEY_CANONICAL_ROOTS
            .iter()
            .any(|root| canon_str.starts_with(root) && canon_str.len() > root.len());
        if !in_allowed {
            return Err((
                ErrorCode::Forbidden,
                "issued private key resolved outside allowed TLS canonical key roots".to_owned(),
            ));
        }
    } else {
        return Err((
            ErrorCode::Forbidden,
            "issued private key path is not valid UTF-8".to_owned(),
        ));
    }

    Ok(())
}

fn bound_certbot_result(res: &mut IssueNginxTlsCertResult) {
    while serde_json::to_vec(res).is_ok_and(|b| b.len() > MAX_SYSOPS_RESPONSE_FRAME_BYTES) {
        if res.output.len() > 256 {
            let next = res.output.len() / 2;
            res.output = truncate_utf8_bytes(&res.output, next);
        } else {
            break;
        }
    }
}
