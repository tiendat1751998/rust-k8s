//! Stage 5 M5 Pillar A — Coolify-style Git-to-Deploy CI/CD agent engine.

pub mod container_swap;
pub mod docker_build;
pub mod dockerfile_guard;
pub mod git_clone;
pub mod process;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    AgentResponse, DEPLOY_IMAGE_PREFIX, DeployBuildKind, DeployReleaseStatus, ErrorCode,
    GitDeployBuildRequest, GitDeployOutcome, GitDeployRollbackRequest, GitFetchManifestRequest,
    GitManifestFetchedResult, MAX_DEPLOY_BUILD_LOG_BYTES, MAX_DEPLOY_MANIFEST_BYTES,
    MAX_GIT_DEPLOY_RESPONSE_FRAME_BYTES, sha256_hex,
};
use tokio::sync::Semaphore;

use crate::config::AgentConfig;
use crate::config::git_deploy::{GitDeployConfig, MAX_DEPLOY_APP_LOCKS};
use crate::docker_ops::{DockerOps, truncate_utf8_bytes};

use container_swap::{AppSwapParams, swap_app_container_zero_downtime};
use docker_build::{
    ComposeDeployOpts, DockerfileBuildOpts, build_dockerfile_image, deploy_compose_from_clone,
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
}

/// Bounded, fail-closed Git-to-Deploy runner with strict per-app -> global semaphore lock ordering.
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

    /// Executes `AgentCommand::GitDeployBuild` (Dockerfile zero-downtime swap or hardened Compose).
    pub async fn execute_build(&self, req: GitDeployBuildRequest) -> AgentResponse {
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

        // Strict deadlock-free lock order: per-app tokio::Mutex -> global deploy_sem.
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
            &req.env_vars,
            &req.registries,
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
                secrets: ctx.secrets,
            },
        )
        .await
        {
            Ok(container_id) => AgentResponse::GitDeployResult(GitDeployOutcome {
                release_id: req.release_id,
                slug: req.slug.clone(),
                status: DeployReleaseStatus::Succeeded,
                commit_sha: Some(ctx.commit_sha.to_owned()),
                image_tag: Some(image_tag),
                container_id: Some(container_id),
                build_log: full_log,
                truncated,
                error_message: None,
                duration_ms: elapsed_ms(ctx.started),
            }),
            Err(fail) => AgentResponse::GitDeployResult(GitDeployOutcome {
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
            }),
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
                env_vars: &req.env_vars,
                registries: &req.registries,
                deadline: ctx.deadline,
                secrets: ctx.secrets,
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
        })
    }

    /// Executes `AgentCommand::GitDeployRollback` without git clone, swapping to local `k8sagents-app-<slug>:<tag>`.
    pub async fn execute_rollback(&self, req: GitDeployRollbackRequest) -> AgentResponse {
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
                secrets: &secrets,
            },
        )
        .await
        {
            Ok(container_id) => AgentResponse::GitDeployResult(GitDeployOutcome {
                release_id: req.release_id,
                slug: req.slug,
                status: DeployReleaseStatus::RolledBack,
                commit_sha: None,
                image_tag: Some(req.image_tag),
                container_id: Some(container_id),
                build_log: String::new(),
                truncated: false,
                error_message: None,
                duration_ms: elapsed_ms(started),
            }),
            Err(fail) => AgentResponse::GitDeployResult(GitDeployOutcome {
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
            }),
        }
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
