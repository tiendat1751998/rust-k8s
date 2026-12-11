//! Hardened shell-free `git` clone/checkout, dual SSRF validation, and symlink-free repo path resolution.

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentResponse, ErrorCode, validate_commit_sha, validate_https_url_with_allowed_private,
    validate_relative_repo_path, validate_resolved_addrs,
};
use secrecy::{ExposeSecret, SecretString};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::git_deploy::{DEFAULT_GIT_BIN, GIT_DEPLOY_DNS_TIMEOUT, GitDeployConfig};
use crate::docker_ops::truncate_utf8_bytes;
use crate::process_guard::StreamEmitter;

use super::process::{
    DeployRunCtx, combine_logs, ensure_dir_0700_no_symlink, internal_err, io_err,
    run_command_bounded, run_command_maybe_stream, scrub_deploy_text,
};

/// Ephemeral `0700` clone directory cleaned up asynchronously on normal completion and via `Drop` on panic/cancel.
pub(crate) struct TempCloneDir(Option<PathBuf>);

impl TempCloneDir {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    pub(crate) fn path(&self) -> &Path {
        self.0.as_deref().unwrap_or_else(|| Path::new(""))
    }

    /// Removes the ephemeral clone directory off the Tokio `current_thread` runtime.
    pub(crate) async fn cleanup(mut self) {
        if let Some(path) = self.0.take()
            && let Err(join_err) = tokio::task::spawn_blocking(move || {
                if let Err(err) = fs::remove_dir_all(&path)
                    && err.kind() != ErrorKind::NotFound
                {
                    tracing::debug!(
                        path = %path.display(),
                        error = %err,
                        "async cleanup temp git clone dir failed"
                    );
                }
            })
            .await
        {
            tracing::debug!(error = %join_err, "async temp git clone cleanup join failed");
        }
    }
}

impl Drop for TempCloneDir {
    fn drop(&mut self) {
        if let Some(path) = self.0.take()
            && let Err(err) = fs::remove_dir_all(&path)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(path = %path.display(), error = %err, "cleanup temp git clone dir failed");
        }
    }
}

pub(crate) struct ClonedRepo {
    pub(crate) dir: TempCloneDir,
    pub(crate) commit_sha: String,
    pub(crate) clone_log: String,
    pub(crate) truncated: bool,
}

pub(crate) enum ValidatedGitTarget {
    Https {
        url: String,
        origin_prefix: String,
        host: String,
        port: u16,
        is_ip_literal: bool,
        resolved_addrs: Vec<std::net::IpAddr>,
    },
    #[cfg(any(test, feature = "test-support"))]
    LocalBareTestRepo { path: String },
}

pub(crate) fn git_program(cfg: &GitDeployConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref bin) = cfg.git_bin_override {
        return bin.as_str();
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = cfg;
    DEFAULT_GIT_BIN
}

/// Validates a Git repository URL with dual SSRF defense (URL syntax + DNS IP check).
pub(crate) async fn validate_git_repo_url(
    cfg: &GitDeployConfig,
    repo_url: &str,
) -> Result<ValidatedGitTarget, Box<AgentResponse>> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref allowed_root) = cfg.allowed_local_repo_root_for_tests
        && !repo_url.contains("://")
    {
        let root_canon = fs::canonicalize(allowed_root).map_err(|e| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: format!("test repo root invalid: {e}"),
            })
        })?;
        let cand_canon = fs::canonicalize(Path::new(repo_url)).map_err(|e| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("local test repo path invalid: {e}"),
            })
        })?;
        if !cand_canon.starts_with(&root_canon) {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: "local test repo escapes allowed test repo root".to_owned(),
            }));
        }
        let raw_path = cand_canon.to_string_lossy();
        #[cfg(windows)]
        let clean_path = raw_path
            .strip_prefix(r"\\?\")
            .unwrap_or(&raw_path)
            .to_owned();
        #[cfg(not(windows))]
        let clean_path = raw_path.into_owned();
        return Ok(ValidatedGitTarget::LocalBareTestRepo { path: clean_path });
    }

    let validated =
        validate_https_url_with_allowed_private(repo_url, None, &cfg.allow_private_git_cidrs)
            .map_err(|err| {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: err.to_string(),
                })
            })?;

    #[cfg(any(test, feature = "test-support"))]
    let skip_dns = cfg.git_bin_override.is_some();
    #[cfg(not(any(test, feature = "test-support")))]
    let skip_dns = false;

    let mut resolved_addrs: Vec<std::net::IpAddr> = Vec::new();
    if !skip_dns && validated.ip.is_none() {
        let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(
            GIT_DEPLOY_DNS_TIMEOUT,
            tokio::net::lookup_host((validated.host.as_str(), validated.port)),
        )
        .await
        .map_err(|_| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message: "git repository DNS lookup timed out".to_owned(),
            })
        })?
        .map_err(|err| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("git repository DNS lookup failed: {err}"),
            })
        })?
        .collect();
        let validated_addrs = validate_resolved_addrs(&addrs, &cfg.allow_private_git_cidrs)
            .map_err(|err| {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: err.to_string(),
                })
            })?;
        for sa in validated_addrs {
            let ip = sa.ip();
            if !resolved_addrs.contains(&ip) {
                resolved_addrs.push(ip);
                if resolved_addrs.len() >= 8 {
                    break;
                }
            }
        }
    }

    let origin_prefix = format!("{}/", validated.url.origin().ascii_serialization());
    Ok(ValidatedGitTarget::Https {
        url: validated.url.to_string(),
        origin_prefix,
        host: validated.host,
        port: validated.port,
        is_ip_literal: validated.ip.is_some(),
        resolved_addrs,
    })
}

pub(crate) struct CloneRepoOpts<'a> {
    pub(crate) repo_url: &'a str,
    pub(crate) branch: &'a str,
    pub(crate) pinned_commit_sha: Option<&'a str>,
    pub(crate) deploy_username: Option<&'a str>,
    pub(crate) deploy_token: Option<&'a SecretString>,
    pub(crate) deadline: Instant,
    pub(crate) secrets: &'a [String],
    pub(crate) stream: Option<(&'a StreamEmitter, &'a CancellationToken)>,
}

pub(crate) fn remaining_before_deadline(
    deadline: Instant,
    step: &str,
) -> Result<Duration, Box<AgentResponse>> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            message: format!("deploy wall-time deadline exhausted before {step}"),
        }));
    }
    Ok(rem)
}

/// Clones a validated Git repository with shell-free hardened flags, origin-pinned PAT, and shared deadline.
pub(crate) async fn clone_repo_hardened(
    cfg: &GitDeployConfig,
    opts: CloneRepoOpts<'_>,
) -> Result<ClonedRepo, Box<AgentResponse>> {
    let CloneRepoOpts {
        repo_url,
        branch,
        pinned_commit_sha,
        deploy_username,
        deploy_token,
        deadline,
        secrets,
        stream,
    } = opts;
    let target = validate_git_repo_url(cfg, repo_url).await?;

    let apps_dir = cfg.apps_dir.clone();
    let clone_parent = tokio::task::spawn_blocking(move || {
        ensure_dir_0700_no_symlink(&apps_dir, "AGENT_DEPLOY_APPS_DIR")?;
        let ephem = apps_dir.join(format!(".clone-{}", Uuid::new_v4()));
        ensure_dir_0700_no_symlink(&ephem, "AGENT_DEPLOY_APPS_DIR")?;
        Ok::<TempCloneDir, Box<AgentResponse>>(TempCloneDir::new(ephem))
    })
    .await
    .map_err(|e| internal_err(format!("clone dir join failed: {e}")))??;

    let work_dir = clone_parent.path().join("repo");
    let (target_url, origin_prefix, dns_pin, allow_local_file) = match &target {
        ValidatedGitTarget::Https {
            url,
            origin_prefix,
            host,
            port,
            is_ip_literal,
            resolved_addrs,
        } => {
            let pin = (!*is_ip_literal && !resolved_addrs.is_empty())
                .then(|| format_git_curlopt_resolve(host, *port, resolved_addrs));
            (url.as_str(), Some(origin_prefix.as_str()), pin, false)
        }
        #[cfg(any(test, feature = "test-support"))]
        ValidatedGitTarget::LocalBareTestRepo { path } => (path.as_str(), None, None, true),
    };

    let mut args = hardened_git_base_args(allow_local_file);
    args.push("clone".to_owned());
    args.push("--no-recurse-submodules".to_owned());
    if pinned_commit_sha.is_none() {
        args.push("--depth".to_owned());
        args.push("1".to_owned());
    }
    args.extend([
        "--branch".to_owned(),
        branch.to_owned(),
        "--single-branch".to_owned(),
        "--".to_owned(),
        target_url.to_owned(),
        work_dir.to_string_lossy().into_owned(),
    ]);

    let extra_env = build_git_env(
        cfg,
        clone_parent.path(),
        origin_prefix,
        dns_pin.as_deref(),
        deploy_username,
        deploy_token,
        allow_local_file,
    );
    let git_bin = git_program(cfg);
    let clone_budget = remaining_before_deadline(deadline, "git clone")?;
    let clone_out = run_command_maybe_stream(
        git_bin,
        &args,
        clone_parent.path(),
        &extra_env,
        clone_budget,
        DeployRunCtx {
            cfg,
            docker_sock_path: None,
            stream,
        },
    )
    .await?;

    let mut clone_log =
        scrub_deploy_text(&combine_logs(&clone_out.stdout, &clone_out.stderr), secrets);
    let mut truncated = clone_out.truncated;

    if !clone_out.success {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: format!(
                "git clone exited with code {}: {}",
                clone_out.exit_code,
                truncate_utf8_bytes(&clone_log, 1024)
            ),
        }));
    }

    if let Some(sha) = pinned_commit_sha {
        let mut co_args = hardened_git_base_args(allow_local_file);
        co_args.extend([
            "-C".to_owned(),
            work_dir.to_string_lossy().into_owned(),
            "checkout".to_owned(),
            "--detach".to_owned(),
            sha.to_owned(),
        ]);
        let co_env = build_git_env(
            cfg,
            clone_parent.path(),
            None,
            None,
            None,
            None,
            allow_local_file,
        );
        let co_budget = remaining_before_deadline(deadline, "git checkout")?;
        let co_out = run_command_maybe_stream(
            git_bin,
            &co_args,
            clone_parent.path(),
            &co_env,
            co_budget,
            DeployRunCtx {
                cfg,
                docker_sock_path: None,
                stream,
            },
        )
        .await?;
        if !co_out.success {
            let co_msg = scrub_deploy_text(&combine_logs(&co_out.stdout, &co_out.stderr), secrets);
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::UnprocessableEntity,
                message: format!(
                    "git checkout {sha} failed (code {}): {}",
                    co_out.exit_code,
                    truncate_utf8_bytes(&co_msg, 1024)
                ),
            }));
        }
        truncated |= co_out.truncated;
        if !co_out.stderr.trim().is_empty() {
            let extra = scrub_deploy_text(&co_out.stderr, secrets);
            clone_log = combine_logs(&clone_log, &extra);
        }
    }

    let mut rev_args = hardened_git_base_args(allow_local_file);
    rev_args.extend([
        "-C".to_owned(),
        work_dir.to_string_lossy().into_owned(),
        "rev-parse".to_owned(),
        "HEAD".to_owned(),
    ]);
    let rev_env = build_git_env(
        cfg,
        clone_parent.path(),
        None,
        None,
        None,
        None,
        allow_local_file,
    );
    let rev_budget = remaining_before_deadline(deadline, "git rev-parse")?;
    let rev_out = run_command_bounded(
        git_bin,
        &rev_args,
        clone_parent.path(),
        &rev_env,
        rev_budget,
        cfg,
        None,
    )
    .await?;
    let commit_sha = rev_out.stdout.trim().to_ascii_lowercase();
    if !rev_out.success || validate_commit_sha(&commit_sha).is_err() {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: "failed capturing valid 40-char git commit SHA from HEAD".to_owned(),
        }));
    }

    Ok(ClonedRepo {
        dir: clone_parent,
        commit_sha,
        clone_log,
        truncated,
    })
}

fn null_device() -> &'static str {
    #[cfg(windows)]
    {
        "NUL"
    }
    #[cfg(not(windows))]
    {
        "/dev/null"
    }
}

fn hardened_git_base_args(allow_local_file: bool) -> Vec<String> {
    let null_dev = null_device();
    let proto_rule = if allow_local_file {
        "protocol.file.allow=always"
    } else {
        "protocol.https.allow=always"
    };
    vec![
        "-c".to_owned(),
        format!("core.hooksPath={null_dev}"),
        "-c".to_owned(),
        "core.fsmonitor=false".to_owned(),
        "-c".to_owned(),
        "core.symlinks=false".to_owned(),
        "-c".to_owned(),
        "protocol.allow=never".to_owned(),
        "-c".to_owned(),
        proto_rule.to_owned(),
        "-c".to_owned(),
        "http.followRedirects=false".to_owned(),
        "-c".to_owned(),
        "http.sslVerify=true".to_owned(),
    ]
}

/// Formats a curl `CURLOPT_RESOLVE` permanent DNS-pinning string (`<host>:<port>:<ip1>,<ip2>`),
/// omitting `+` so libcurl pins DNS for the entire process lifetime and wrapping IPv6 literals in `[...]`.
pub fn format_git_curlopt_resolve(host: &str, port: u16, addrs: &[std::net::IpAddr]) -> String {
    let joined = addrs
        .iter()
        .take(8)
        .map(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.to_string(),
            std::net::IpAddr::V6(v6) => format!("[{v6}]"),
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("{host}:{port}:{joined}")
}

/// Builds deterministic `GIT_CONFIG_*` entries in strict order:
/// 0 (only when `deploy_token` present): `http.<origin>.extraHeader` = `Authorization: Basic ...`
/// next (when non-IP host & validated IPs present): `http.curloptResolve` = `<host>:<port>:<ips>`
/// next: `http.followRedirects` = `false`
pub fn build_git_config_env_entries(
    origin_prefix: Option<&str>,
    curlopt_resolve: Option<&str>,
    deploy_username: Option<&str>,
    deploy_token: Option<&SecretString>,
) -> Vec<(String, Zeroizing<String>)> {
    let mut pairs: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(3);
    if let (Some(tok), Some(origin)) = (deploy_token, origin_prefix) {
        let user = deploy_username.unwrap_or("x-access-token");
        let pair = Zeroizing::new(format!("{user}:{}", tok.expose_secret()));
        let b64 = Zeroizing::new(B64.encode(pair.as_bytes()));
        pairs.push((
            format!("http.{origin}.extraHeader"),
            Zeroizing::new(format!("Authorization: Basic {}", b64.as_str())),
        ));
    }
    if let Some(resolve_val) = curlopt_resolve {
        pairs.push((
            "http.curloptResolve".to_owned(),
            Zeroizing::new(resolve_val.to_owned()),
        ));
    }
    pairs.push((
        "http.followRedirects".to_owned(),
        Zeroizing::new("false".to_owned()),
    ));

    let mut out = Vec::with_capacity(1 + pairs.len() * 2);
    out.push((
        "GIT_CONFIG_COUNT".to_owned(),
        Zeroizing::new(pairs.len().to_string()),
    ));
    for (idx, (k, v)) in pairs.into_iter().enumerate() {
        out.push((format!("GIT_CONFIG_KEY_{idx}"), Zeroizing::new(k)));
        out.push((format!("GIT_CONFIG_VALUE_{idx}"), v));
    }
    out
}

fn build_git_env(
    cfg: &GitDeployConfig,
    home_dir: &Path,
    origin_prefix: Option<&str>,
    curlopt_resolve: Option<&str>,
    deploy_username: Option<&str>,
    deploy_token: Option<&SecretString>,
    allow_local_file: bool,
) -> Vec<(String, Zeroizing<String>)> {
    let mut env = vec![
        (
            "GIT_TERMINAL_PROMPT".to_owned(),
            Zeroizing::new("0".to_owned()),
        ),
        (
            "GIT_LFS_SKIP_SMUDGE".to_owned(),
            Zeroizing::new("1".to_owned()),
        ),
        (
            "GIT_CONFIG_NOSYSTEM".to_owned(),
            Zeroizing::new("1".to_owned()),
        ),
        (
            "GIT_CONFIG_GLOBAL".to_owned(),
            Zeroizing::new(null_device().to_owned()),
        ),
        (
            "GIT_ALLOW_PROTOCOL".to_owned(),
            Zeroizing::new(if allow_local_file { "file" } else { "https" }.to_owned()),
        ),
        (
            "HOME".to_owned(),
            Zeroizing::new(home_dir.to_string_lossy().into_owned()),
        ),
    ];
    #[cfg(windows)]
    if let Some(ref p) = cfg.windows_path {
        env.push(("PATH".to_owned(), Zeroizing::new(p.clone())));
    }
    #[cfg(not(windows))]
    let _ = cfg;

    env.extend(build_git_config_env_entries(
        origin_prefix,
        curlopt_resolve,
        deploy_username,
        deploy_token,
    ));
    env
}

/// Resolves a relative path strictly inside `repo_root`, rejecting any symlink component or escape.
pub fn resolve_path_in_clone_root(
    repo_root: &Path,
    rel_path: &str,
    require_regular_file: bool,
) -> Result<PathBuf, Box<AgentResponse>> {
    validate_relative_repo_path(rel_path).map_err(|err| {
        Box::new(AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        })
    })?;
    let canon_root = fs::canonicalize(repo_root).map_err(|e| io_err("canonicalizing repo", e))?;
    if rel_path == "." {
        if require_regular_file {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "expected regular file path, got '.'".to_owned(),
            }));
        }
        return Ok(canon_root);
    }

    let mut cur = repo_root.to_path_buf();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur).map_err(|e| {
                    if e.kind() == ErrorKind::NotFound {
                        Box::new(AgentResponse::Error {
                            code: ErrorCode::NotFound,
                            message: format!("path '{rel_path}' not found in cloned repository"),
                        })
                    } else {
                        io_err("inspecting cloned repo path", e)
                    }
                })?;
                if meta.file_type().is_symlink() {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::Forbidden,
                        message: format!(
                            "symlink component rejected inside cloned repository ('{rel_path}')"
                        ),
                    }));
                }
            }
            _ => {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!("forbidden path component in '{rel_path}'"),
                }));
            }
        }
    }

    let final_meta = fs::symlink_metadata(&cur).map_err(|e| io_err("inspecting target path", e))?;
    if final_meta.file_type().is_symlink() {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!("target '{rel_path}' must not be a symlink"),
        }));
    }
    if require_regular_file && !final_meta.is_file() {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!("target '{rel_path}' must be a regular file"),
        }));
    }
    let canon_target =
        fs::canonicalize(&cur).map_err(|e| io_err("canonicalizing target path", e))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!("path '{rel_path}' escapes cloned repository root"),
        }));
    }
    Ok(canon_target)
}
