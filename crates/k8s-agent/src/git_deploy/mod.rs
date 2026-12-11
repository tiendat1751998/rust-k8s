//! Stage 5 M5 / Stage 6 Track 3A — Coolify-grade Git-to-Deploy CI/CD agent engine with blue-green zero-downtime swaps.

pub mod container_swap;
pub mod docker_build;
pub mod dockerfile_guard;
pub mod git_clone;
pub mod healthcheck;
pub mod nginx_proxy;
pub mod process;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    AgentResponse, DEFAULT_DEPLOY_HEALTHCHECK_PATH, DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
    DEPLOY_IMAGE_PREFIX, DeleteHostNginxVhostRequest, DeployBuildKind, DeployReleaseStatus,
    ErrorCode, GitDeployBuildRequest, GitDeployOutcome, GitDeployRollbackRequest,
    GitDeployTeardownRequest, GitDeployTeardownResult, GitFetchManifestRequest,
    GitManifestFetchedResult, HealthcheckKind, MAX_DEPLOY_BUILD_LOG_BYTES,
    MAX_DEPLOY_MANIFEST_BYTES, MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES, sha256_hex,
};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::config::AgentConfig;
use crate::config::git_deploy::{GitDeployConfig, MAX_DEPLOY_APP_LOCKS};
use crate::docker_ops::{DockerOps, truncate_utf8_bytes};
use crate::process_guard::StreamEmitter;
use crate::sysops::HostSysOpsService;

use container_swap::{AppSwapParams, swap_app_container_zero_downtime, teardown_app_containers};
use docker_build::{
    ComposeDeployOpts, DockerfileBuildOpts, build_dockerfile_image, deploy_compose_from_clone,
    teardown_compose_app,
};
use git_clone::{CloneRepoOpts, clone_repo_hardened, resolve_path_in_clone_root};
use process::{collect_deploy_secrets, combine_logs, read_regular_file_bounded};

struct ClonedBuildCtx<'a> {
    repo_dir: &'a Path,
    commit_sha: &'a str,
    clone_log: &'a str,
    clone_trunc: bool,
    deadline: Instant,
    secrets: &'a [String],
    started: Instant,
    sysops: &'a HostSysOpsService,
    stream: Option<(&'a StreamEmitter, &'a CancellationToken)>,
}

/// Bounded, fail-closed Git-to-Deploy runner with strict per-app -> global semaphore lock ordering.
#[derive(Clone)]
pub struct GitDeployService {
    cfg: GitDeployConfig,
    docker: DockerOps,
    docker_sock_path: PathBuf,
    allowed_volume_roots: Vec<PathBuf>,
    deploy_sem: Arc<Semaphore>,
    app_locks: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl GitDeployService {
    pub fn from_agent_config(config: &AgentConfig, docker: DockerOps) -> Self {
        let max_conc = config.git_deploy.max_concurrency.max(1);
        Self {
            cfg: config.git_deploy.clone(),
            docker,
            docker_sock_path: config.docker_sock_path.clone(),
            allowed_volume_roots: config.allowed_volume_roots.clone(),
            deploy_sem: Arc::new(Semaphore::new(max_conc)),
            app_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_git_bin_override(&mut self, bin: Option<String>) {
        self.cfg.git_bin_override = bin;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_docker_bin_override(&mut self, bin: Option<String>) {
        self.cfg.docker_bin_override = bin;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_allowed_local_repo_root_for_tests(&mut self, root: Option<PathBuf>) {
        self.cfg.allowed_local_repo_root_for_tests = root;
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_timeout_for_tests(&mut self, timeout: Duration) {
        self.cfg.timeout = timeout;
    }

    /// Executes `AgentCommand::GitDeployBuild` (Dockerfile blue-green / zero-downtime swap or hardened Compose).
    pub async fn execute_build(
        &self,
        req: GitDeployBuildRequest,
        sysops: &HostSysOpsService,
    ) -> AgentResponse {
        self.execute_build_inner(req, sysops, None).await
    }

    /// Executes `AgentCommand::StreamGitDeployBuild`, streaming live scrubbed `Phase` + `Log` chunks
    /// from `git clone` -> `docker build`/`compose` -> `healthcheck` -> `swap` -> `Done`/`Error`.
    pub async fn execute_build_stream(
        &self,
        req: GitDeployBuildRequest,
        sysops: &HostSysOpsService,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        let resp = self
            .execute_build_inner(req, sysops, Some((emitter, cancel)))
            .await;
        match resp {
            AgentResponse::GitDeployResult(outcome) => {
                let exit_code = if outcome.status == DeployReleaseStatus::Succeeded {
                    0
                } else {
                    1
                };
                emitter
                    .finish_done(exit_code, serde_json::to_value(&outcome).ok())
                    .await;
            }
            AgentResponse::Error { code, message } => {
                if cancel.is_cancelled() {
                    emitter.finish_done(-1, None).await;
                } else {
                    emitter.finish_error(code, message).await;
                }
            }
            other => {
                emitter
                    .finish_error(
                        ErrorCode::InternalError,
                        format!("unexpected deploy response variant: {other:?}"),
                    )
                    .await;
            }
        }
    }

    async fn execute_build_inner(
        &self,
        req: GitDeployBuildRequest,
        sysops: &HostSysOpsService,
        stream: Option<(&StreamEmitter, &CancellationToken)>,
    ) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        if req.build_kind == DeployBuildKind::K8sManifest {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "k8s_manifest apps must use GitFetchManifest command".to_owned(),
            };
        }
        if req.nginx_auto_proxy {
            if !sysops.cfg.allow_nginx {
                return AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "host sysops `nginx` is disabled (AGENT_ENABLE_SYSOPS/AGENT_SYSOPS_ALLOW_NGINX is false)".to_owned(),
                };
            }
            if let Some(domain) = req.public_domain.as_deref() {
                let nginx_dir = sysops.cfg.nginx_dir.clone();
                let slug = req.slug.clone();
                let vhost = format!("{DEPLOY_IMAGE_PREFIX}{}.conf", req.slug);
                let domain_owned = domain.to_owned();
                match tokio::task::spawn_blocking(move || {
                    nginx_proxy::inspect_managed_vhost_and_domain_conflicts(
                        &nginx_dir,
                        &slug,
                        &vhost,
                        &domain_owned,
                    )
                })
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err((code, message))) => return AgentResponse::Error { code, message },
                    Err(err) => {
                        return AgentResponse::Error {
                            code: ErrorCode::InternalError,
                            message: format!("nginx pre-check join failed: {err}"),
                        };
                    }
                }
            }
        }

        // Strict deadlock-free lock order: per-app tokio::Mutex -> global deploy_sem (cancel-safe).
        let app_lock = match self.acquire_app_lock(&req.slug) {
            Ok(l) => l,
            Err(resp) => return *resp,
        };
        let (_app_guard, _permit) = match crate::process_guard::acquire_lock_and_permit_cancel_safe(
            app_lock,
            &self.deploy_sem,
            stream.map(|(_, c)| c),
            "git deploy",
        )
        .await
        {
            Ok(pair) => pair,
            Err((code, message)) => return AgentResponse::Error { code, message },
        };

        let started = Instant::now();
        let deadline = started + self.effective_timeout(req.timeout_secs);
        let secrets = collect_deploy_secrets(
            req.deploy_username.as_deref(),
            req.deploy_token.as_ref(),
            &req.env_vars,
            &req.registries,
        );
        let scrubbed_emitter = stream.map(|(em, _)| em.with_secret_literals(secrets.clone()));
        let active_stream = match (scrubbed_emitter.as_ref(), stream) {
            (Some(em), Some((_, cancel))) => Some((em, cancel)),
            _ => None,
        };

        if let Some((em, cancel)) = active_stream {
            if cancel.is_cancelled() {
                return AgentResponse::Error {
                    code: ErrorCode::Conflict,
                    message: "deploy cancelled before clone".to_owned(),
                };
            }
            if em
                .emit_phase(
                    "clone",
                    format!("Cloning repository branch `{}`", req.branch),
                )
                .await
                .is_err()
            {
                return AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: "stream consumer closed or stalled before clone".to_owned(),
                };
            }
        }

        let cloned = match clone_repo_hardened(
            &self.cfg,
            CloneRepoOpts {
                repo_url: &req.repo_url,
                branch: &req.branch,
                pinned_commit_sha: req.pinned_commit_sha.as_deref(),
                deploy_username: req.deploy_username.as_deref(),
                deploy_token: req.deploy_token.as_ref(),
                deadline,
                secrets: &secrets,
                stream: active_stream,
            },
        )
        .await
        {
            Ok(c) => c,
            Err(resp) => return *resp,
        };

        let repo_dir = cloned.dir.path().join("repo");
        let commit_sha = cloned.commit_sha.clone();
        let build_ctx = ClonedBuildCtx {
            repo_dir: &repo_dir,
            commit_sha: &commit_sha,
            clone_log: &cloned.clone_log,
            clone_trunc: cloned.truncated,
            deadline,
            secrets: &secrets,
            started,
            sysops,
            stream: active_stream,
        };
        let mut outcome = match req.build_kind {
            DeployBuildKind::Dockerfile => self.run_dockerfile_deploy(&req, &build_ctx).await,
            DeployBuildKind::Compose => self.run_compose_deploy(&req, &build_ctx).await,
            DeployBuildKind::K8sManifest => AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "k8s_manifest apps must use GitFetchManifest command".to_owned(),
            },
        };

        cloned.dir.cleanup().await;
        if let AgentResponse::GitDeployResult(res) = &mut outcome {
            enforce_outcome_frame_cap(res);
        }
        outcome
    }

    async fn run_dockerfile_deploy(
        &self,
        req: &GitDeployBuildRequest,
        ctx: &ClonedBuildCtx<'_>,
    ) -> AgentResponse {
        let df_rel = req.dockerfile_path.as_deref().unwrap_or("Dockerfile");
        let ctx_rel = req.build_context_dir.as_deref().unwrap_or(".");
        let r_dir = ctx.repo_dir.to_path_buf();
        let df_s = df_rel.to_owned();
        let ctx_s = ctx_rel.to_owned();
        let (df_abs, ctx_abs) = match tokio::task::spawn_blocking(move || {
            let df = resolve_path_in_clone_root(&r_dir, &df_s, true)?;
            let ctx = resolve_path_in_clone_root(&r_dir, &ctx_s, false)?;
            Ok::<_, Box<AgentResponse>>((df, ctx))
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(resp)) => return *resp,
            Err(e) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("path containment join failed: {e}"),
                };
            }
        };

        let short_sha = &ctx.commit_sha[..12.min(ctx.commit_sha.len())];
        let image_tag = format!("{DEPLOY_IMAGE_PREFIX}{}:{short_sha}", req.slug);
        if let Some((em, _)) = ctx.stream
            && let Err(err) = em
                .emit_phase("build", format!("Building Docker image `{image_tag}`"))
                .await
        {
            tracing::debug!(?err, "build phase emit dropped");
        }

        let (ok, exit_code, build_log, build_trunc) = match build_dockerfile_image(
            &self.cfg,
            DockerfileBuildOpts {
                docker_sock_path: &self.docker_sock_path,
                image_tag: &image_tag,
                dockerfile_abs: &df_abs,
                context_abs: &ctx_abs,
                build_args: &req.build_args,
                registries: &req.registries,
                deadline: ctx.deadline,
                secrets: ctx.secrets,
                stream: ctx.stream,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(resp) => return *resp,
        };

        let full_log = truncate_utf8_bytes(
            &combine_logs(ctx.clone_log, &build_log),
            MAX_DEPLOY_BUILD_LOG_BYTES,
        );
        let truncated =
            ctx.clone_trunc || build_trunc || full_log.len() >= MAX_DEPLOY_BUILD_LOG_BYTES;
        if !ok {
            return AgentResponse::GitDeployResult(GitDeployOutcome {
                release_id: req.release_id,
                slug: req.slug.clone(),
                status: DeployReleaseStatus::Failed,
                commit_sha: Some(ctx.commit_sha.to_owned()),
                image_tag: Some(image_tag),
                container_id: None,
                build_log: full_log,
                truncated,
                error_message: Some(format!("docker build exited with code {exit_code}")),
                duration_ms: elapsed_ms(ctx.started),
                active_slot: None,
                active_upstream_port: None,
                nginx_vhost_filename: None,
            });
        }

        match swap_app_container_zero_downtime(
            &self.docker,
            AppSwapParams {
                slug: &req.slug,
                release_id: req.release_id,
                image_tag: &image_tag,
                env_vars: &req.env_vars,
                preserve_existing_env_if_empty: false,
                preserve_existing_ports_if_none: false,
                target_port: req.target_port,
                host_port: req.host_port,
                allow_privileged_ports: req.allow_privileged_ports,
                healthcheck_kind: req.healthcheck_kind,
                healthcheck_path: &req.healthcheck_path,
                healthcheck_timeout_secs: req.healthcheck_timeout_secs,
                run_pre_stop_probe: true,
                nginx_auto_proxy: req.nginx_auto_proxy,
                public_domain: req.public_domain.as_deref(),
                active_slot: req.active_slot,
                blue_green_drain: self.cfg.blue_green_drain,
                memory_mb: req.memory_mb,
                cpu_millicores: req.cpu_millicores,
                docker_network: req.docker_network.as_deref(),
                volume_bindings: &req.volume_bindings,
                allow_bind_mounts: req.allow_bind_mounts,
                allow_existing_volumes: req.allow_existing_volumes,
                allowed_volume_roots: &self.allowed_volume_roots,
                sysops: Some(ctx.sysops),
                stream: ctx.stream,
                secrets: ctx.secrets,
            },
        )
        .await
        {
            Ok(swapped) => AgentResponse::GitDeployResult(GitDeployOutcome {
                release_id: req.release_id,
                slug: req.slug.clone(),
                status: DeployReleaseStatus::Succeeded,
                commit_sha: Some(ctx.commit_sha.to_owned()),
                image_tag: Some(image_tag),
                container_id: Some(swapped.container_id),
                build_log: full_log,
                truncated,
                error_message: None,
                duration_ms: elapsed_ms(ctx.started),
                active_slot: swapped.active_slot,
                active_upstream_port: swapped.active_upstream_port,
                nginx_vhost_filename: swapped.nginx_vhost_filename,
            }),
            Err(fail) => {
                if let Some(code) = fail.error_code {
                    return AgentResponse::Error {
                        code,
                        message: fail.reason,
                    };
                }
                AgentResponse::GitDeployResult(GitDeployOutcome {
                    release_id: req.release_id,
                    slug: req.slug.clone(),
                    status: if fail.rolled_back {
                        DeployReleaseStatus::RolledBack
                    } else {
                        DeployReleaseStatus::Failed
                    },
                    commit_sha: Some(ctx.commit_sha.to_owned()),
                    image_tag: Some(image_tag),
                    container_id: None,
                    build_log: full_log,
                    truncated,
                    error_message: Some(fail.reason),
                    duration_ms: elapsed_ms(ctx.started),
                    active_slot: None,
                    active_upstream_port: None,
                    nginx_vhost_filename: None,
                })
            }
        }
    }

    async fn run_compose_deploy(
        &self,
        req: &GitDeployBuildRequest,
        ctx: &ClonedBuildCtx<'_>,
    ) -> AgentResponse {
        let rel = req.compose_path.as_deref().unwrap_or("docker-compose.yml");
        let r_dir = ctx.repo_dir.to_path_buf();
        let rel_s = rel.to_owned();
        let compose_abs = match tokio::task::spawn_blocking(move || {
            resolve_path_in_clone_root(&r_dir, &rel_s, true)
        })
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(resp)) => return *resp,
            Err(e) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("compose path resolution join failed: {e}"),
                };
            }
        };

        if let Some((em, _)) = ctx.stream
            && let Err(err) = em
                .emit_phase("build", format!("Deploying Compose stack `{}`", req.slug))
                .await
        {
            tracing::debug!(?err, "compose phase emit dropped");
        }

        let (ok, exit_code, compose_log, comp_trunc) = match deploy_compose_from_clone(
            &self.cfg,
            ComposeDeployOpts {
                docker: &self.docker,
                docker_sock_path: &self.docker_sock_path,
                allowed_volume_roots: &self.allowed_volume_roots,
                slug: &req.slug,
                clone_repo_dir: ctx.repo_dir,
                compose_rel_path: rel,
                compose_abs_in_clone: &compose_abs,
                allow_bind_mounts: req.allow_bind_mounts,
                allow_existing_volumes: req.allow_existing_volumes,
                allow_privileged_ports: req.allow_privileged_ports,
                env_vars: &req.env_vars,
                registries: &req.registries,
                deadline: ctx.deadline,
                secrets: ctx.secrets,
                stream: ctx.stream,
            },
        )
        .await
        {
            Ok(res) => res,
            Err(resp) => return *resp,
        };

        let full_log = truncate_utf8_bytes(
            &combine_logs(ctx.clone_log, &compose_log),
            MAX_DEPLOY_BUILD_LOG_BYTES,
        );
        let truncated =
            ctx.clone_trunc || comp_trunc || full_log.len() >= MAX_DEPLOY_BUILD_LOG_BYTES;
        AgentResponse::GitDeployResult(GitDeployOutcome {
            release_id: req.release_id,
            slug: req.slug.clone(),
            status: if ok {
                DeployReleaseStatus::Succeeded
            } else {
                DeployReleaseStatus::Failed
            },
            commit_sha: Some(ctx.commit_sha.to_owned()),
            image_tag: None,
            container_id: None,
            build_log: full_log,
            truncated,
            error_message: (!ok).then(|| format!("docker compose exited with code {exit_code}")),
            duration_ms: elapsed_ms(ctx.started),
            active_slot: None,
            active_upstream_port: None,
            nginx_vhost_filename: None,
        })
    }

    /// Executes `AgentCommand::GitDeployRollback` without git clone, swapping to local `k8sagents-app-<slug>:<tag>`.
    pub async fn execute_rollback(
        &self,
        req: GitDeployRollbackRequest,
        sysops: &HostSysOpsService,
    ) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        if req.nginx_auto_proxy && !sysops.cfg.allow_nginx {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: "host sysops `nginx` is disabled (AGENT_ENABLE_SYSOPS/AGENT_SYSOPS_ALLOW_NGINX is false)".to_owned(),
            };
        }
        let app_lock = match self.acquire_app_lock(&req.slug) {
            Ok(l) => l,
            Err(resp) => return *resp,
        };
        let _app_guard = app_lock.lock_owned().await;
        let Ok(_permit) = Arc::clone(&self.deploy_sem).acquire_owned().await else {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "git deploy concurrency semaphore closed".to_owned(),
            };
        };

        let started = Instant::now();
        let secrets = collect_deploy_secrets(None, None, &req.env_vars, &[]);
        match swap_app_container_zero_downtime(
            &self.docker,
            AppSwapParams {
                slug: &req.slug,
                release_id: req.release_id,
                image_tag: &req.image_tag,
                env_vars: &req.env_vars,
                preserve_existing_env_if_empty: !req.replace_env,
                preserve_existing_ports_if_none: true,
                target_port: req.target_port,
                host_port: req.host_port,
                allow_privileged_ports: req.allow_privileged_ports,
                healthcheck_kind: HealthcheckKind::Container,
                healthcheck_path: DEFAULT_DEPLOY_HEALTHCHECK_PATH,
                healthcheck_timeout_secs: DEFAULT_DEPLOY_HEALTHCHECK_TIMEOUT_SECS,
                run_pre_stop_probe: false,
                nginx_auto_proxy: req.nginx_auto_proxy,
                public_domain: req.public_domain.as_deref(),
                active_slot: req.active_slot,
                blue_green_drain: self.cfg.blue_green_drain,
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: &[],
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                allowed_volume_roots: &self.allowed_volume_roots,
                sysops: Some(sysops),
                stream: None,
                secrets: &secrets,
            },
        )
        .await
        {
            Ok(swapped) => AgentResponse::GitDeployResult(GitDeployOutcome {
                release_id: req.release_id,
                slug: req.slug,
                status: DeployReleaseStatus::RolledBack,
                commit_sha: None,
                image_tag: Some(req.image_tag),
                container_id: Some(swapped.container_id),
                build_log: String::new(),
                truncated: false,
                error_message: None,
                duration_ms: elapsed_ms(started),
                active_slot: swapped.active_slot,
                active_upstream_port: swapped.active_upstream_port,
                nginx_vhost_filename: swapped.nginx_vhost_filename,
            }),
            Err(fail) => {
                if let Some(code) = fail.error_code {
                    return AgentResponse::Error {
                        code,
                        message: fail.reason,
                    };
                }
                AgentResponse::GitDeployResult(GitDeployOutcome {
                    release_id: req.release_id,
                    slug: req.slug,
                    status: DeployReleaseStatus::Failed,
                    commit_sha: None,
                    image_tag: Some(req.image_tag),
                    container_id: None,
                    build_log: String::new(),
                    truncated: false,
                    error_message: Some(fail.reason),
                    duration_ms: elapsed_ms(started),
                    active_slot: None,
                    active_upstream_port: None,
                    nginx_vhost_filename: None,
                })
            }
        }
    }

    /// Executes `AgentCommand::GitDeployTeardown`: stops/removes all managed containers/compose stack
    /// for `req.app_slug` and optionally deletes the managed `k8sagents-app-<slug>.conf` Nginx vhost.
    pub async fn execute_teardown(
        &self,
        req: GitDeployTeardownRequest,
        sysops: &HostSysOpsService,
    ) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let app_lock = match self.acquire_app_lock(&req.app_slug) {
            Ok(l) => l,
            Err(resp) => return *resp,
        };
        let _app_guard = app_lock.lock_owned().await;
        let Ok(_permit) = Arc::clone(&self.deploy_sem).acquire_owned().await else {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "git deploy concurrency semaphore closed".to_owned(),
            };
        };

        let vhost_name = format!("{DEPLOY_IMAGE_PREFIX}{}.conf", req.app_slug);
        let owned_vhost_exists = if req.remove_nginx_vhost {
            let nginx_dir = sysops.cfg.nginx_dir.clone();
            let slug_owned = req.app_slug.clone();
            let vhost_check = vhost_name.clone();
            match tokio::task::spawn_blocking(move || {
                nginx_proxy::verify_managed_vhost_ownership_for_teardown(
                    &nginx_dir,
                    &slug_owned,
                    &vhost_check,
                )
            })
            .await
            {
                Ok(Ok(exists)) => exists,
                Ok(Err((code, message))) => return AgentResponse::Error { code, message },
                Err(err) => {
                    return AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!("nginx teardown ownership check join failed: {err}"),
                    };
                }
            }
        } else {
            false
        };

        let mut warnings = Vec::new();
        if req.build_kind == DeployBuildKind::Compose {
            match teardown_compose_app(&self.cfg, &self.docker_sock_path, &req.app_slug).await {
                Ok(w) => warnings.extend(w),
                Err(resp) => {
                    if let AgentResponse::Error { message, .. } = *resp {
                        warnings.push(message);
                    }
                }
            }
        }

        let (removed_containers, container_warnings) =
            teardown_app_containers(&self.docker, &req.app_slug).await;
        warnings.extend(container_warnings);

        let mut removed_nginx_vhost = false;
        if req.remove_nginx_vhost && owned_vhost_exists {
            match sysops
                .delete_nginx_vhost(DeleteHostNginxVhostRequest {
                    name: vhost_name,
                    layout: None,
                    expected_sha256: None,
                })
                .await
            {
                AgentResponse::HostNginxVhostDeleted(_) => {
                    removed_nginx_vhost = true;
                }
                AgentResponse::Error {
                    code: ErrorCode::NotFound,
                    ..
                } => {}
                AgentResponse::Error { message, .. } => {
                    warnings.push(format!("nginx vhost teardown skipped: {message}"));
                }
                AgentResponse::NginxConfigTestFailed(failed) => {
                    warnings.push(format!(
                        "nginx vhost teardown failed validation: {}",
                        truncate_utf8_bytes(&failed.stderr, 256)
                    ));
                }
                other => {
                    warnings.push(format!("unexpected nginx teardown response: {other:?}"));
                }
            }
        }

        warnings.truncate(32);
        AgentResponse::GitDeployTeardown(GitDeployTeardownResult {
            removed_containers,
            removed_nginx_vhost,
            warnings,
        })
    }

    /// Executes `AgentCommand::GitFetchManifest` in an ephemeral `0700` clone tempdir wiped on drop.
    pub async fn execute_fetch_manifest(&self, req: GitFetchManifestRequest) -> AgentResponse {
        if !self.cfg.enabled {
            return disabled_error();
        }
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
        let app_lock = match self.acquire_app_lock(&req.slug) {
            Ok(l) => l,
            Err(resp) => return *resp,
        };
        let _app_guard = app_lock.lock_owned().await;
        let Ok(_permit) = Arc::clone(&self.deploy_sem).acquire_owned().await else {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "git deploy concurrency semaphore closed".to_owned(),
            };
        };

        let started = Instant::now();
        let deadline = started + self.effective_timeout(req.timeout_secs);
        let secrets = collect_deploy_secrets(
            req.deploy_username.as_deref(),
            req.deploy_token.as_ref(),
            &[],
            &[],
        );

        let cloned = match clone_repo_hardened(
            &self.cfg,
            CloneRepoOpts {
                repo_url: &req.repo_url,
                branch: &req.branch,
                pinned_commit_sha: req.pinned_commit_sha.as_deref(),
                deploy_username: req.deploy_username.as_deref(),
                deploy_token: req.deploy_token.as_ref(),
                deadline,
                secrets: &secrets,
                stream: None,
            },
        )
        .await
        {
            Ok(c) => c,
            Err(resp) => return *resp,
        };

        let repo_dir = cloned.dir.path().join("repo");
        let manifest_rel = req.manifest_path.clone();
        let read_res = tokio::task::spawn_blocking(move || {
            let abs = resolve_path_in_clone_root(&repo_dir, &manifest_rel, true)?;
            read_regular_file_bounded(&abs, MAX_DEPLOY_MANIFEST_BYTES)
        })
        .await;
        let commit_sha = cloned.commit_sha.clone();
        cloned.dir.cleanup().await;

        let manifest_yaml = match read_res {
            Ok(Ok(y)) => y,
            Ok(Err(resp)) => return *resp,
            Err(e) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("manifest read join failed: {e}"),
                };
            }
        };
        let manifest_sha256 = sha256_hex(manifest_yaml.as_bytes());
        AgentResponse::GitManifestFetched(GitManifestFetchedResult {
            slug: req.slug,
            commit_sha,
            manifest_path: req.manifest_path,
            manifest_yaml,
            manifest_sha256,
            duration_ms: elapsed_ms(started),
        })
    }

    fn effective_timeout(&self, requested: Option<u32>) -> Duration {
        match requested {
            Some(secs) => Duration::from_secs(u64::from(secs)).min(self.cfg.timeout),
            None => self.cfg.timeout,
        }
    }

    fn acquire_app_lock(
        &self,
        slug: &str,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, Box<AgentResponse>> {
        let mut map = self
            .app_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = map.get(slug) {
            return Ok(Arc::clone(existing));
        }
        if map.len() >= MAX_DEPLOY_APP_LOCKS {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        if map.len() >= MAX_DEPLOY_APP_LOCKS {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Conflict,
                message: format!(
                    "maximum {MAX_DEPLOY_APP_LOCKS} concurrent app deploy locks reached"
                ),
            }));
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(slug.to_owned(), Arc::clone(&lock));
        Ok(lock)
    }
}

fn disabled_error() -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::Forbidden,
        message: "git deploy is disabled (AGENT_ENABLE_GIT_DEPLOY is false)".to_owned(),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn enforce_outcome_frame_cap(outcome: &mut GitDeployOutcome) {
    for _ in 0..64 {
        let Ok(bytes) = serde_json::to_vec(outcome) else {
            return;
        };
        if bytes.len() <= MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES {
            return;
        }
        outcome.truncated = true;
        if outcome.build_log.is_empty() {
            break;
        }
        let next = outcome.build_log.len() / 2;
        outcome.build_log = truncate_utf8_bytes(&outcome.build_log, next);
    }
}
