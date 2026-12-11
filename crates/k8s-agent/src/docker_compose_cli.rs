//! Shell-free `docker compose` v2 Studio runner with atomic `0700`/`0600` workspace files,
//! RAII `DOCKER_CONFIG` auth cleanup, bounded per-stack locks, and literal `.env` secret scrubbing.

use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(unix)]
use common::DOCKER_COMPOSE_PROJECT_DIR_MODE;
use common::{
    AgentResponse, ComposeActionKind, ComposeDeployStatus, ComposeNamedVolumeRef,
    ComposeServiceStatus, ComposeStackActionRequest, ComposeStackActionResult,
    DEFAULT_COMPOSE_LOG_TAIL_LINES, DOCKER_COMPOSE_SECRET_FILE_MODE, EphemeralRegistryAuth,
    ErrorCode, InStreamRedactor, MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_COMPOSE_ENV_BYTES,
    MAX_COMPOSE_LOG_TAIL_LINES, MAX_COMPOSE_SERVICES, MAX_COMPOSE_YAML_BYTES,
    MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES, ValidatedComposeReport, sha256_hex,
    validate_compose_yaml_security, validate_safe_bind_source,
};
use secrecy::ExposeSecret;
use serde_json::{Map, Value};
use tokio::process::Command;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::backup::path_jail::validate_contained_path;
#[cfg(unix)]
use crate::config::docker_compose::COMPOSE_SAFE_PATH_UNIX;
use crate::config::docker_compose::{
    COMPOSE_SAFE_LC_ALL, DEFAULT_DOCKER_BIN, MAX_STACK_LOCKS,
    verify_existing_ancestors_symlink_free,
};
use crate::config::{AgentConfig, DockerComposeAgentConfig};
use crate::docker_ops::{
    DockerOps, extract_compose_image_registry_host, map_path_jail_err, truncate_utf8_bytes,
    validate_registry_auth, validate_registry_ssrf,
};
use crate::docker_volume_policy::{
    NamedVolumeVerifyMode, resolve_compose_volume_names, verify_named_volumes_with_docker_ops,
};
use crate::process_guard::{
    ChildPgidDropGuard, StreamEmitter, child_pgid, reap_child_process_group,
    run_prepared_streaming_command,
};

const MIN_LITERAL_SECRET_LEN: usize = 4;

/// Bounded shell-free `docker compose` v2 runner for edge nodes.
#[derive(Clone)]
pub struct DockerComposeRunner {
    cfg: DockerComposeAgentConfig,
    docker: Option<Arc<DockerOps>>,
    docker_sock_path: PathBuf,
    allowed_volume_roots: Vec<PathBuf>,
    compose_sem: Arc<Semaphore>,
    stack_locks: Arc<std::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl DockerComposeRunner {
    pub fn from_agent_config(config: &AgentConfig) -> Self {
        Self::from_agent_config_with_docker(config, None)
    }

    pub fn from_agent_config_with_docker(
        config: &AgentConfig,
        docker: Option<Arc<DockerOps>>,
    ) -> Self {
        Self {
            cfg: config.docker_compose.clone(),
            docker,
            docker_sock_path: config.docker_sock_path.clone(),
            allowed_volume_roots: config.allowed_volume_roots.clone(),
            compose_sem: Arc::new(Semaphore::new(config.docker_compose.max_concurrency)),
            stack_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_docker_bin_override(&mut self, bin: Option<String>) {
        self.cfg.docker_bin_override = bin;
    }

    /// Executes a validated `ComposeStackActionRequest` strictly inside `<stacks_dir>/<stack_name>/`.
    pub async fn execute(&self, req: ComposeStackActionRequest) -> AgentResponse {
        self.execute_inner(req, None).await
    }

    /// Streaming variant of [`execute`]: emits live scrubbed `docker compose` chunks and finishes with `Done`/`Error`.
    pub async fn execute_stream(
        &self,
        req: ComposeStackActionRequest,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        match self.execute_inner(req, Some((emitter, cancel))).await {
            AgentResponse::ComposeStackResult(res) => {
                emitter
                    .finish_done(res.exit_code, serde_json::to_value(&res).ok())
                    .await;
            }
            AgentResponse::Error { code, message } if !cancel.is_cancelled() => {
                emitter.finish_error(code, message).await;
            }
            AgentResponse::Error { .. } => emitter.finish_done(-1, None).await,
            other => {
                emitter
                    .finish_error(
                        ErrorCode::InternalError,
                        format!("unexpected compose response: {other:?}"),
                    )
                    .await;
            }
        }
    }

    async fn execute_inner(
        &self,
        req: ComposeStackActionRequest,
        stream: Option<(&StreamEmitter, &CancellationToken)>,
    ) -> AgentResponse {
        let started = Instant::now();
        if let Err(err) = req.validate() {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }

        for reg in &req.registries {
            if let Err(resp) = validate_registry_auth(reg).await {
                return *resp;
            }
        }

        // Validate compose YAML security, bind-mount confinement, named-volume policy, and image registry SSRF BEFORE touching disk.
        if let Some(ref yaml) = req.compose_yaml {
            let report = match validate_yaml_and_binds(yaml, &self.allowed_volume_roots) {
                Ok(r) => r,
                Err(resp) => return *resp,
            };
            if matches!(req.action, ComposeActionKind::Up | ComposeActionKind::Pull)
                && let Err(resp) = validate_compose_images_ssrf(&report.images).await
            {
                return *resp;
            }
            if req.action == ComposeActionKind::Up {
                let effective_vols =
                    resolve_compose_volume_names(&req.stack_name, &report.named_volumes);
                if let Err((code, message)) = verify_named_volumes_with_docker_ops(
                    self.docker.as_deref(),
                    &effective_vols,
                    req.allow_existing_volumes,
                    Some(&req.stack_name),
                    NamedVolumeVerifyMode::CreateOrDeploy,
                )
                .await
                {
                    return AgentResponse::Error { code, message };
                }
            }
        }

        // Strict deadlock-free lock ordering: per-stack tokio::Mutex -> global compose_sem (cancel-safe).
        let stack_lock = match self.acquire_stack_lock_handle(&req.stack_name) {
            Ok(lock) => lock,
            Err(resp) => return *resp,
        };
        let (_stack_guard, _sem_permit) =
            match crate::process_guard::acquire_lock_and_permit_cancel_safe(
                stack_lock,
                &self.compose_sem,
                stream.map(|(_, c)| c),
                "docker compose",
            )
            .await
            {
                Ok(pair) => pair,
                Err((code, message)) => return AgentResponse::Error { code, message },
            };

        let stacks_dir = self.cfg.stacks_dir.clone();
        let allowed_roots = self.allowed_volume_roots.clone();
        let stack_name = req.stack_name.clone();
        let action = req.action;
        let compose_yaml = req.compose_yaml.clone();
        let env_dotenv = req.env_dotenv.clone();
        let clear_env = req.clear_env;
        let registries = req.registries.clone();

        let prepared = match tokio::task::spawn_blocking(move || {
            prepare_compose_workspace_blocking(
                &stacks_dir,
                &stack_name,
                action,
                compose_yaml.as_deref(),
                env_dotenv.as_ref().map(ExposeSecret::expose_secret),
                clear_env,
                &registries,
                &allowed_roots,
            )
        })
        .await
        {
            Ok(Ok(prep)) => prep,
            Ok(Err(resp)) => return *resp,
            Err(err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("compose workspace preparation join failed: {err}"),
                };
            }
        };

        // Defense-in-depth: also enforce image SSRF and named-volume policy on pre-existing disk compose.yml for Up/Pull.
        if req.compose_yaml.is_none()
            && matches!(req.action, ComposeActionKind::Up | ComposeActionKind::Pull)
            && let Err(resp) = validate_compose_images_ssrf(&prepared.disk_images).await
        {
            prepared.docker_config_dir.cleanup().await;
            return *resp;
        }
        if req.compose_yaml.is_none() && req.action == ComposeActionKind::Up {
            let effective_vols =
                resolve_compose_volume_names(&req.stack_name, &prepared.disk_named_volumes);
            if let Err((code, message)) = verify_named_volumes_with_docker_ops(
                self.docker.as_deref(),
                &effective_vols,
                req.allow_existing_volumes,
                Some(&req.stack_name),
                NamedVolumeVerifyMode::CreateOrDeploy,
            )
            .await
            {
                prepared.docker_config_dir.cleanup().await;
                return AgentResponse::Error { code, message };
            }
        }

        let docker_bin = self.docker_program().to_owned();
        let args = build_compose_args(&req, &prepared.stack_dir, &prepared.compose_file);
        let scrubbed_em =
            stream.map(|(em, _)| em.with_secret_literals(prepared.env_literal_secrets.clone()));
        let active_stream = match (scrubbed_em.as_ref(), stream) {
            (Some(em), Some((_, cancel))) => {
                if let Err(err) = em
                    .emit_phase(
                        "compose",
                        format!("Running docker compose {:?}", req.action),
                    )
                    .await
                {
                    tracing::debug!(?err, "compose phase emit dropped");
                }
                Some((em, cancel))
            }
            _ => None,
        };
        let run_res = run_compose_subprocess(
            &self.cfg,
            &docker_bin,
            &args,
            &prepared.stack_dir,
            &prepared.docker_config_dir,
            &self.docker_sock_path,
            active_stream,
        )
        .await;

        // Explicitly wipe ephemeral DOCKER_CONFIG/HOME/XDG dir off the Tokio worker immediately after subprocess exits.
        prepared.docker_config_dir.cleanup().await;

        let cmd_out = match run_res {
            Ok(out) => out,
            Err(resp) => {
                if req.action == ComposeActionKind::Down && req.clear_env {
                    let env_path = prepared.stack_dir.join(".env");
                    if let Err(join_err) = tokio::task::spawn_blocking(move || {
                        if let Err(err) = unlink_regular_file_if_exists(&env_path) {
                            tracing::warn!(error = ?err, "post-down .env cleanup failed");
                        }
                    })
                    .await
                    {
                        tracing::warn!(error = ?join_err, "post-down .env cleanup join failed");
                    }
                }
                return *resp;
            }
        };

        // Post-`down` cleanup: `.env` stays intact during `docker compose down` for variable
        // interpolation (`${VAR:?...}` / `${PORT}:80`), then is removed (or stack dir purged on `remove_files`).
        if req.action == ComposeActionKind::Down
            && (req.clear_env || (req.remove_files && cmd_out.success))
        {
            let stacks_root = self.cfg.stacks_dir.clone();
            let stack_dir_cleanup = prepared.stack_dir.clone();
            let remove_dir = req.remove_files && cmd_out.success;
            let clear_env = req.clear_env;
            if let Err(join_err) = tokio::task::spawn_blocking(move || {
                cleanup_compose_down_files_blocking(
                    &stacks_root,
                    &stack_dir_cleanup,
                    remove_dir,
                    clear_env,
                );
            })
            .await
            {
                tracing::warn!(error = ?join_err, "post-down compose cleanup task join failed");
            }
        }

        let env_secrets = prepared.env_literal_secrets;
        let scrubbed_stdout = scrub_compose_text(&cmd_out.stdout, &env_secrets);
        let scrubbed_stderr = scrub_compose_text(&cmd_out.stderr, &env_secrets);
        let services = if req.action == ComposeActionKind::Ps && cmd_out.success {
            parse_compose_ps_json(&scrubbed_stdout, &env_secrets)
        } else {
            Vec::new()
        };

        let (combined_output, combine_trunc) = combine_and_cap(&scrubbed_stdout, &scrubbed_stderr);
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let status = if cmd_out.success {
            ComposeDeployStatus::Succeeded
        } else {
            ComposeDeployStatus::Failed
        };

        let mut result = ComposeStackActionResult {
            stack_name: req.stack_name,
            action: req.action,
            status,
            exit_code: cmd_out.exit_code,
            output: combined_output,
            truncated: cmd_out.truncated || combine_trunc,
            services,
            compose_sha256: prepared.compose_sha256,
            duration_ms,
        };
        enforce_compose_response_frame_cap(&mut result);
        AgentResponse::ComposeStackResult(result)
    }

    fn docker_program(&self) -> &str {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(ref bin) = self.cfg.docker_bin_override {
            return bin.as_str();
        }
        #[cfg(not(any(test, feature = "test-support")))]
        let _ = self;
        DEFAULT_DOCKER_BIN
    }

    fn acquire_stack_lock_handle(
        &self,
        stack_name: &str,
    ) -> Result<Arc<tokio::sync::Mutex<()>>, Box<AgentResponse>> {
        let mut map = self
            .stack_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = map.get(stack_name) {
            return Ok(Arc::clone(existing));
        }
        if map.len() >= MAX_STACK_LOCKS {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        if map.len() >= MAX_STACK_LOCKS {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Conflict,
                message: format!(
                    "maximum {MAX_STACK_LOCKS} concurrent compose stack locks reached"
                ),
            }));
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(stack_name.to_owned(), Arc::clone(&lock));
        Ok(lock)
    }
}

struct PreparedComposeWorkspace {
    stack_dir: PathBuf,
    compose_file: PathBuf,
    compose_sha256: Option<String>,
    disk_images: Vec<String>,
    disk_named_volumes: Vec<ComposeNamedVolumeRef>,
    env_literal_secrets: Vec<String>,
    docker_config_dir: TempDockerConfigDir,
}

struct TempFileGuard(Option<PathBuf>);

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.0
            && let Err(err) = fs::remove_file(p)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(path = %p.display(), error = %err, "cleanup temp compose file failed");
        }
    }
}

fn create_dir_0700(path: &Path, ctx: &str) -> Result<(), Box<AgentResponse>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(DOCKER_COMPOSE_PROJECT_DIR_MODE)
            .create(path)
            .map_err(|e| io_err(ctx, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path).map_err(|e| io_err(ctx, e))?;
    }
    Ok(())
}

fn cleanup_temp_docker_dir(root: &Path) {
    if root.as_os_str().is_empty() {
        return;
    }
    let cfg_file = root.join("docker").join("config.json");
    if let Err(err) = fs::remove_file(&cfg_file)
        && err.kind() != ErrorKind::NotFound
    {
        tracing::debug!(path = %cfg_file.display(), error = %err, "cleanup temp docker config.json failed");
    }
    if let Err(err) = fs::remove_dir_all(root)
        && err.kind() != ErrorKind::NotFound
    {
        tracing::debug!(path = %root.display(), error = %err, "cleanup temp DOCKER_CONFIG dir failed");
    }
}

/// Ephemeral `0700` per-invocation Docker home/config/cache directory inside `stacks_dir`,
/// ensuring `ProtectHome=yes` parity with async `cleanup().await` and synchronous `Drop` fallback.
struct TempDockerConfigDir {
    root: PathBuf,
    cleaned: bool,
}

impl TempDockerConfigDir {
    fn create(
        stacks_dir: &Path,
        registries: &[EphemeralRegistryAuth],
    ) -> Result<Self, Box<AgentResponse>> {
        ensure_dir_0700_no_symlink(stacks_dir)?;
        let root = stacks_dir.join(format!(".docker-cfg-{}", Uuid::new_v4()));
        create_dir_0700(&root, "creating ephemeral compose docker work root")?;
        let guard = Self {
            root,
            cleaned: false,
        };
        create_dir_0700(&guard.home_dir(), "creating ephemeral compose HOME dir")?;
        create_dir_0700(
            &guard.xdg_config_dir(),
            "creating ephemeral compose XDG_CONFIG_HOME dir",
        )?;
        create_dir_0700(
            &guard.xdg_cache_dir(),
            "creating ephemeral compose XDG_CACHE_HOME dir",
        )?;
        let docker_dir = guard.docker_config_dir();
        create_dir_0700(&docker_dir, "creating ephemeral compose DOCKER_CONFIG dir")?;

        if !registries.is_empty() {
            write_ephemeral_docker_config_json(&docker_dir, registries)?;
        }
        Ok(guard)
    }

    fn home_dir(&self) -> PathBuf {
        self.root.join("home")
    }

    fn xdg_config_dir(&self) -> PathBuf {
        self.root.join("config")
    }

    fn xdg_cache_dir(&self) -> PathBuf {
        self.root.join("cache")
    }

    fn docker_config_dir(&self) -> PathBuf {
        self.root.join("docker")
    }

    async fn cleanup(mut self) {
        self.cleaned = true;
        let root = std::mem::take(&mut self.root);
        if let Err(join_err) =
            tokio::task::spawn_blocking(move || cleanup_temp_docker_dir(&root)).await
        {
            tracing::debug!(error = %join_err, "async temp compose DOCKER_CONFIG cleanup join failed");
        }
    }
}

impl Drop for TempDockerConfigDir {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            cleanup_temp_docker_dir(&self.root);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_compose_workspace_blocking(
    stacks_dir: &Path,
    stack_name: &str,
    action: ComposeActionKind,
    compose_yaml: Option<&str>,
    env_dotenv: Option<&str>,
    clear_env: bool,
    registries: &[EphemeralRegistryAuth],
    allowed_volume_roots: &[PathBuf],
) -> Result<PreparedComposeWorkspace, Box<AgentResponse>> {
    verify_existing_ancestors_symlink_free(stacks_dir).map_err(|err| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: err.to_string(),
        })
    })?;
    ensure_dir_0700_no_symlink(stacks_dir)?;

    let stack_dir = stacks_dir.join(stack_name);
    ensure_dir_0700_no_symlink(&stack_dir)?;

    let compose_file = stack_dir.join("compose.yml");
    let mut disk_images = Vec::new();
    let mut disk_named_volumes = Vec::new();
    let compose_sha256 = if let Some(yaml) = compose_yaml {
        atomic_write_file(
            &stack_dir,
            "compose.yml",
            yaml.as_bytes(),
            DOCKER_COMPOSE_SECRET_FILE_MODE,
        )?;
        Some(sha256_hex(yaml.as_bytes()))
    } else {
        // Defense-in-depth: verify existing compose.yml on disk is regular non-symlink and still passes guard.
        let disk_yaml = read_regular_file_bounded(&compose_file, MAX_COMPOSE_YAML_BYTES)?;
        let report = validate_yaml_and_binds(&disk_yaml, allowed_volume_roots)?;
        disk_images = report.images;
        disk_named_volumes = report.named_volumes;
        Some(sha256_hex(disk_yaml.as_bytes()))
    };

    let env_file = stack_dir.join(".env");
    let mut literal_secrets = BTreeSet::new();

    if action == ComposeActionKind::Down {
        // Keep `.env` available during `docker compose down` so `${VAR:?...}` interpolation succeeds;
        // post-`down` cleanup unlinks `.env` / purges the stack directory after the subprocess finishes.
        if let Some(dotenv_text) = env_dotenv {
            collect_dotenv_secret_values(dotenv_text, &mut literal_secrets);
            atomic_write_file(
                &stack_dir,
                ".env",
                dotenv_text.as_bytes(),
                DOCKER_COMPOSE_SECRET_FILE_MODE,
            )?;
        } else {
            match read_regular_file_bounded(&env_file, MAX_COMPOSE_ENV_BYTES) {
                Ok(existing_env) => {
                    collect_dotenv_secret_values(&existing_env, &mut literal_secrets)
                }
                Err(resp)
                    if matches!(
                        *resp,
                        AgentResponse::Error {
                            code: ErrorCode::NotFound,
                            ..
                        }
                    ) => {}
                Err(resp) => return Err(resp),
            }
        }
    } else if clear_env {
        unlink_regular_file_if_exists(&env_file)?;
    } else if let Some(dotenv_text) = env_dotenv {
        collect_dotenv_secret_values(dotenv_text, &mut literal_secrets);
        atomic_write_file(
            &stack_dir,
            ".env",
            dotenv_text.as_bytes(),
            DOCKER_COMPOSE_SECRET_FILE_MODE,
        )?;
    } else if matches!(action, ComposeActionKind::Up | ComposeActionKind::Pull) {
        unlink_regular_file_if_exists(&env_file)?;
    } else {
        match read_regular_file_bounded(&env_file, MAX_COMPOSE_ENV_BYTES) {
            Ok(existing_env) => collect_dotenv_secret_values(&existing_env, &mut literal_secrets),
            Err(resp)
                if matches!(
                    *resp,
                    AgentResponse::Error {
                        code: ErrorCode::NotFound,
                        ..
                    }
                ) => {}
            Err(resp) => return Err(resp),
        }
    }

    for reg in registries {
        if reg.secret.len() >= MIN_LITERAL_SECRET_LEN {
            literal_secrets.insert(reg.secret.as_str().to_owned());
        }
    }

    let docker_config_dir = TempDockerConfigDir::create(stacks_dir, registries)?;

    let mut env_literal_secrets: Vec<String> = literal_secrets.into_iter().collect();
    // Sort descending by length so longer secrets replace before shorter substrings.
    env_literal_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));

    Ok(PreparedComposeWorkspace {
        stack_dir,
        compose_file,
        compose_sha256,
        disk_images,
        disk_named_volumes,
        env_literal_secrets,
        docker_config_dir,
    })
}

async fn validate_compose_images_ssrf(images: &[String]) -> Result<(), Box<AgentResponse>> {
    for img in images {
        let host = extract_compose_image_registry_host(img).map_err(|msg| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: msg,
            })
        })?;
        validate_registry_ssrf(host).await?;
    }
    Ok(())
}

fn validate_yaml_and_binds(
    yaml: &str,
    allowed_volume_roots: &[PathBuf],
) -> Result<ValidatedComposeReport, Box<AgentResponse>> {
    let report = validate_compose_yaml_security(yaml).map_err(|err| {
        Box::new(AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        })
    })?;
    for src in &report.bind_sources {
        if let Err(msg) = validate_safe_bind_source(src) {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: msg,
            }));
        }
        if allowed_volume_roots.is_empty() {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: format!(
                    "compose bind mount '{src}' rejected: AGENT_ALLOWED_VOLUME_ROOTS is empty"
                ),
            }));
        }
        let jailed = validate_contained_path(
            Path::new(src),
            allowed_volume_roots,
            "AGENT_ALLOWED_VOLUME_ROOTS",
        )
        .map_err(map_path_jail_err)?;
        #[cfg(unix)]
        if let Err(msg) = validate_safe_bind_source(&jailed.to_string_lossy()) {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: format!("resolved compose bind mount rejected: {msg}"),
            }));
        }
        #[cfg(not(unix))]
        let _ = jailed;
    }
    Ok(report)
}

fn ensure_dir_0700_no_symlink(dir: &Path) -> Result<(), Box<AgentResponse>> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!(
                        "compose directory `{}` must be a real non-symlink directory",
                        dir.display()
                    ),
                }));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(DOCKER_COMPOSE_PROJECT_DIR_MODE)
                    .create(dir)
                    .map_err(|e| io_err("creating compose directory", e))?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir).map_err(|e| io_err("creating compose directory", e))?;
            }
        }
        Err(err) => return Err(io_err("inspecting compose directory", err)),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(
            dir,
            fs::Permissions::from_mode(DOCKER_COMPOSE_PROJECT_DIR_MODE),
        )
        .map_err(|e| io_err("setting 0700 permissions on compose directory", e))?;
    }
    Ok(())
}

fn atomic_write_file(
    dir: &Path,
    file_name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), Box<AgentResponse>> {
    let target = dir.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!(
                "compose target `{}` must not be a symlink or directory",
                target.display()
            ),
        }));
    }

    let tmp_path = dir.join(format!(".k8sagents-{file_name}-{}.tmp", Uuid::new_v4()));
    let mut guard = TempFileGuard::new(tmp_path.clone());

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| io_err("creating temp compose file", e))?;
    file.write_all(bytes)
        .map_err(|e| io_err("writing temp compose file", e))?;
    file.flush()
        .map_err(|e| io_err("flushing temp compose file", e))?;
    file.sync_all()
        .map_err(|e| io_err("syncing temp compose file", e))?;
    drop(file);

    fs::rename(&tmp_path, &target).map_err(|e| io_err("renaming temp compose file", e))?;
    guard.disarm();

    #[cfg(unix)]
    if let Ok(dir_handle) = File::open(dir)
        && let Err(err) = dir_handle.sync_all()
    {
        tracing::debug!(path = %dir.display(), error = %err, "fsync compose dir failed");
    }
    Ok(())
}

fn cleanup_compose_down_files_blocking(
    stacks_root: &Path,
    stack_dir: &Path,
    remove_dir: bool,
    clear_env: bool,
) {
    let env_file = stack_dir.join(".env");
    if clear_env && let Err(err) = unlink_regular_file_if_exists(&env_file) {
        tracing::warn!(error = ?err, path = %env_file.display(), "post-down .env unlink failed");
    }
    if remove_dir {
        if let Err(err) = verify_existing_ancestors_symlink_free(stacks_root) {
            tracing::warn!(error = %err, "skipping post-down remove_files: stacks_root symlink check failed");
            return;
        }
        match fs::symlink_metadata(stack_dir) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                if let Err(err) = fs::remove_dir_all(stack_dir)
                    && err.kind() != ErrorKind::NotFound
                {
                    tracing::warn!(error = %err, path = %stack_dir.display(), "post-down stack_dir removal failed");
                }
            }
            Ok(_) => {
                tracing::warn!(path = %stack_dir.display(), "refusing to remove non-directory or symlink stack_dir");
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                tracing::warn!(error = %err, path = %stack_dir.display(), "inspect stack_dir for removal failed");
            }
        }
    }
}

fn unlink_regular_file_if_exists(path: &Path) -> Result<(), Box<AgentResponse>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!("refusing to unlink non-regular file `{}`", path.display()),
                }));
            }
            fs::remove_file(path).map_err(|e| io_err("removing stale .env file", e))?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_err("inspecting .env file", err)),
    }
}

fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<String, Box<AgentResponse>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::NotFound,
                message: format!("compose file `{}` not found on host", path.display()),
            }));
        }
        Err(err) => return Err(io_err("inspecting compose file", err)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!(
                "compose file `{}` must be a regular non-symlink file",
                path.display()
            ),
        }));
    }
    let file = File::open(path).map_err(|e| io_err("opening compose file", e))?;
    let mut buf = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| io_err("reading compose file", e))?;
    if buf.len() > max_bytes {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!("compose file exceeds {max_bytes} byte limit"),
        }));
    }
    String::from_utf8(buf).map_err(|_| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "compose file must contain valid UTF-8".to_owned(),
        })
    })
}

fn write_ephemeral_docker_config_json(
    docker_dir: &Path,
    registries: &[EphemeralRegistryAuth],
) -> Result<(), Box<AgentResponse>> {
    let mut auths = Map::new();
    for reg in registries {
        let user = reg.username.as_deref().unwrap_or("");
        let pair = Zeroizing::new(format!("{user}:{}", reg.secret.as_str()));
        let encoded = Zeroizing::new(B64.encode(pair.as_bytes()));
        let mut entry = Map::new();
        entry.insert(
            "auth".to_owned(),
            Value::String(encoded.as_str().to_owned()),
        );
        auths.insert(reg.server_address.clone(), Value::Object(entry));
    }
    let mut root = Map::new();
    root.insert("auths".to_owned(), Value::Object(auths));
    let payload = Zeroizing::new(serde_json::to_vec(&Value::Object(root)).map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("serializing ephemeral docker config failed: {e}"),
        })
    })?);

    let cfg_path = docker_dir.join("config.json");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(DOCKER_COMPOSE_SECRET_FILE_MODE);
    }
    let mut file = opts
        .open(&cfg_path)
        .map_err(|e| io_err("creating ephemeral config.json", e))?;
    file.write_all(&payload)
        .map_err(|e| io_err("writing ephemeral config.json", e))?;
    file.flush()
        .map_err(|e| io_err("flushing ephemeral config.json", e))?;
    file.sync_all()
        .map_err(|e| io_err("syncing ephemeral config.json", e))?;

    Ok(())
}

fn build_compose_args(
    req: &ComposeStackActionRequest,
    stack_dir: &Path,
    compose_file: &Path,
) -> Vec<String> {
    let mut args = vec![
        "compose".to_owned(),
        "--project-name".to_owned(),
        req.stack_name.clone(),
        "--project-directory".to_owned(),
        stack_dir.to_string_lossy().into_owned(),
        "-f".to_owned(),
        compose_file.to_string_lossy().into_owned(),
    ];
    match req.action {
        ComposeActionKind::Up => {
            args.extend([
                "up".to_owned(),
                "-d".to_owned(),
                "--remove-orphans".to_owned(),
            ]);
            if let Some(ref svc) = req.service {
                args.push("--".to_owned());
                args.push(svc.clone());
            }
        }
        ComposeActionKind::Pull => {
            args.push("pull".to_owned());
            if let Some(ref svc) = req.service {
                args.push("--".to_owned());
                args.push(svc.clone());
            }
        }
        ComposeActionKind::Down => {
            args.push("down".to_owned());
            if req.remove_volumes {
                args.push("--volumes".to_owned());
            }
            args.push("--remove-orphans".to_owned());
        }
        ComposeActionKind::Restart => {
            args.push("restart".to_owned());
            if let Some(ref svc) = req.service {
                args.push("--".to_owned());
                args.push(svc.clone());
            }
        }
        ComposeActionKind::Logs => {
            let tail = req
                .tail_lines
                .unwrap_or(DEFAULT_COMPOSE_LOG_TAIL_LINES)
                .clamp(1, MAX_COMPOSE_LOG_TAIL_LINES);
            args.extend([
                "logs".to_owned(),
                "--no-color".to_owned(),
                "--tail".to_owned(),
                tail.to_string(),
            ]);
            if let Some(ref svc) = req.service {
                args.push("--".to_owned());
                args.push(svc.clone());
            }
        }
        ComposeActionKind::Ps => {
            args.extend([
                "ps".to_owned(),
                "-a".to_owned(),
                "--format".to_owned(),
                "json".to_owned(),
            ]);
            if let Some(ref svc) = req.service {
                args.push("--".to_owned());
                args.push(svc.clone());
            }
        }
    }
    args
}

struct SubprocessOutput {
    exit_code: i32,
    success: bool,
    stdout: String,
    stderr: String,
    truncated: bool,
}

async fn run_compose_subprocess(
    cfg: &DockerComposeAgentConfig,
    docker_bin: &str,
    args: &[String],
    working_dir: &Path,
    docker_config_dir: &TempDockerConfigDir,
    docker_sock_path: &Path,
    stream: Option<(&StreamEmitter, &CancellationToken)>,
) -> Result<SubprocessOutput, Box<AgentResponse>> {
    let mut cmd = Command::new(docker_bin);
    cmd.args(args)
        .current_dir(working_dir)
        .env_clear()
        .env("LC_ALL", COMPOSE_SAFE_LC_ALL)
        .env("DOCKER_CONFIG", docker_config_dir.docker_config_dir())
        .env("HOME", docker_config_dir.home_dir())
        .env("XDG_CONFIG_HOME", docker_config_dir.xdg_config_dir())
        .env("XDG_CACHE_HOME", docker_config_dir.xdg_cache_dir())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    {
        cmd.process_group(0);
        cmd.env("PATH", COMPOSE_SAFE_PATH_UNIX);
        if !docker_sock_path.as_os_str().is_empty() {
            cmd.env(
                "DOCKER_HOST",
                format!("unix://{}", docker_sock_path.display()),
            );
        }
    }
    #[cfg(windows)]
    {
        let _ = docker_sock_path;
        cmd.env("SYSTEMROOT", &cfg.windows_system_root);
    }

    if let Some((emitter, cancel)) = stream {
        let out = run_prepared_streaming_command(
            cmd,
            docker_bin,
            cfg.timeout,
            MAX_COMPOSE_DEPLOY_LOG_BYTES,
            emitter,
            cancel,
        )
        .await
        .map_err(|e| {
            let (code, message) = e.into_error_pair();
            Box::new(AgentResponse::Error { code, message })
        })?;
        out.check_abort("docker compose", cfg.timeout)?;
        return Ok(SubprocessOutput {
            exit_code: out.exit_code,
            success: out.success,
            stdout: out.captured_output,
            stderr: String::new(),
            truncated: out.captured_truncated,
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::AgentUnreachable,
                message: format!("RUNTIME_UNAVAILABLE: '{docker_bin}' binary is not installed"),
            }));
        }
        Err(err) => {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: InStreamRedactor::redact_str(&format!(
                    "failed spawning '{docker_bin} compose': {err}"
                )),
            }));
        }
    };

    let pgid = child_pgid(&child);
    let mut pgid_guard = ChildPgidDropGuard::new(pgid);
    let out_task = tokio::spawn(crate::process_guard::read_capped_pipe_bytes(
        child.stdout.take(),
        MAX_COMPOSE_DEPLOY_LOG_BYTES,
    ));
    let err_task = tokio::spawn(crate::process_guard::read_capped_pipe_bytes(
        child.stderr.take(),
        MAX_COMPOSE_DEPLOY_LOG_BYTES,
    ));

    let status = match tokio::time::timeout(cfg.timeout, child.wait()).await {
        Ok(Ok(st)) => {
            pgid_guard.disarm();
            st
        }
        err_or_timeout => {
            out_task.abort();
            err_task.abort();
            reap_child_process_group(&mut child, pgid).await;
            pgid_guard.disarm();
            let (code, message) = match err_or_timeout {
                Ok(Err(err)) => (
                    ErrorCode::InternalError,
                    InStreamRedactor::redact_str(&format!("docker compose wait failed: {err}")),
                ),
                _ => (
                    ErrorCode::UpstreamTimeout,
                    format!("docker compose timed out after {}s", cfg.timeout.as_secs()),
                ),
            };
            return Err(Box::new(AgentResponse::Error { code, message }));
        }
    };
    let grace = crate::config::child_env::PIPE_DRAIN_BOUNDED_GRACE;
    let (out_bytes, out_trunc) =
        crate::process_guard::drain_pipe_task_bounded(out_task, grace).await;
    let (err_bytes, err_trunc) =
        crate::process_guard::drain_pipe_task_bounded(err_task, grace).await;

    Ok(SubprocessOutput {
        exit_code: status.code().unwrap_or(-1),
        success: status.success(),
        stdout: String::from_utf8_lossy(&out_bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err_bytes).into_owned(),
        truncated: out_trunc || err_trunc,
    })
}

/// Extracts every `.env` value with `len >= 4` (stripping inline `# comments` on both quoted and unquoted lines)
/// for exact literal scrubbing on top of `InStreamRedactor`.
pub fn collect_dotenv_secret_values(dotenv: &str, out: &mut BTreeSet<String>) {
    for raw_line in dotenv.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_prefix("export ").unwrap_or(line).trim_start();
        let Some((_key, raw_val)) = body.split_once('=') else {
            continue;
        };
        let value = extract_dotenv_value(raw_val);
        if value.len() >= MIN_LITERAL_SECRET_LEN {
            out.insert(value);
        }
    }
}

fn extract_dotenv_value(raw_val: &str) -> String {
    let trimmed = raw_val.trim_start();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    match escaped {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        other => out.push(other),
                    }
                }
            } else if ch == '$' && chars.peek() == Some(&'$') {
                chars.next();
                out.push('$');
            } else if ch == '"' {
                return out;
            } else {
                out.push(ch);
            }
        }
        return strip_unquoted_dotenv_comment(&out).to_owned();
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        if let Some(end_idx) = rest.find('\'') {
            return rest[..end_idx].to_owned();
        }
        return strip_unquoted_dotenv_comment(rest).to_owned();
    }
    strip_unquoted_dotenv_comment(trimmed).to_owned()
}

fn strip_unquoted_dotenv_comment(val: &str) -> &str {
    let bytes = val.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return val[..i].trim_end();
        }
    }
    val.trim_end()
}

fn scrub_compose_text(raw: &str, env_secrets: &[String]) -> String {
    let mut text = InStreamRedactor::redact_str(raw).replace('\0', "");
    for secret in env_secrets {
        if secret.len() >= MIN_LITERAL_SECRET_LEN && text.contains(secret.as_str()) {
            text = text.replace(secret.as_str(), "[REDACTED]");
        }
    }
    text
}

fn combine_and_cap(stdout: &str, stderr: &str) -> (String, bool) {
    let combined = match (stdout.trim().is_empty(), stderr.trim().is_empty()) {
        (true, true) => String::new(),
        (false, true) => stdout.to_owned(),
        (true, false) => stderr.to_owned(),
        (false, false) => format!("{stdout}\n{stderr}"),
    };
    if combined.len() <= MAX_COMPOSE_DEPLOY_LOG_BYTES {
        (combined, false)
    } else {
        (
            truncate_utf8_bytes(&combined, MAX_COMPOSE_DEPLOY_LOG_BYTES),
            true,
        )
    }
}

fn parse_compose_ps_json(stdout: &str, env_secrets: &[String]) -> Vec<ComposeServiceStatus> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let items: Vec<Value> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<Value>>(trimmed).unwrap_or_default()
    } else {
        trimmed
            .lines()
            .filter_map(|line| {
                let l = line.trim();
                if l.is_empty() {
                    None
                } else {
                    serde_json::from_str::<Value>(l).ok()
                }
            })
            .collect()
    };

    items
        .into_iter()
        .take(MAX_COMPOSE_SERVICES)
        .filter_map(|val| map_compose_ps_item(&val, env_secrets))
        .collect()
}

fn map_compose_ps_item(val: &Value, env_secrets: &[String]) -> Option<ComposeServiceStatus> {
    let obj = val.as_object()?;
    let service = str_field(obj, &["Service", "service"])?;
    let container_name = str_field(obj, &["Name", "name"]).unwrap_or_default();
    let container_id = str_field(obj, &["ID", "Id", "id"]).filter(|s| !s.is_empty());
    let image = str_field(obj, &["Image", "image"]).unwrap_or_default();
    let state = str_field(obj, &["State", "state"]).unwrap_or_else(|| "unknown".to_owned());
    let status = str_field(obj, &["Status", "status"]).unwrap_or_default();
    let health = str_field(obj, &["Health", "health"]).filter(|s| !s.is_empty());

    let mut ports = Vec::new();
    if let Some(pubs) = obj.get("Publishers").and_then(Value::as_array) {
        for p in pubs.iter().take(64) {
            if let Some(po) = p.as_object() {
                let target = po.get("TargetPort").and_then(Value::as_u64).unwrap_or(0);
                let published = po.get("PublishedPort").and_then(Value::as_u64).unwrap_or(0);
                let proto = po
                    .get("Protocol")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("tcp");
                if target > 0 {
                    let s = if published > 0 {
                        format!("{published}:{target}/{proto}")
                    } else {
                        format!("{target}/{proto}")
                    };
                    ports.push(truncate_utf8_bytes(
                        &scrub_compose_text(&s, env_secrets),
                        128,
                    ));
                }
            }
        }
    } else if let Some(raw_ports) = str_field(obj, &["Ports", "ports"]) {
        for part in raw_ports.split(',').take(64) {
            let clean = part.trim();
            if !clean.is_empty() {
                ports.push(truncate_utf8_bytes(
                    &scrub_compose_text(clean, env_secrets),
                    128,
                ));
            }
        }
    }

    Some(ComposeServiceStatus {
        service: truncate_utf8_bytes(&scrub_compose_text(&service, env_secrets), 128),
        container_name: truncate_utf8_bytes(&scrub_compose_text(&container_name, env_secrets), 256),
        container_id: container_id
            .map(|c| truncate_utf8_bytes(&scrub_compose_text(&c, env_secrets), 128)),
        image: truncate_utf8_bytes(&scrub_compose_text(&image, env_secrets), 512),
        state: truncate_utf8_bytes(&scrub_compose_text(&state, env_secrets), 64),
        status: truncate_utf8_bytes(&scrub_compose_text(&status, env_secrets), 256),
        ports,
        health: health.map(|h| truncate_utf8_bytes(&scrub_compose_text(&h, env_secrets), 64)),
    })
}

fn str_field(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::to_owned)
}

/// Iteratively bounds `result` so its serialized JSON strictly fits within `MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES`
/// even under worst-case 6x JSON control-character escaping or oversized `services`/`ports` lists.
pub fn enforce_compose_response_frame_cap(result: &mut ComposeStackActionResult) {
    for _ in 0..128 {
        let Ok(bytes) = serde_json::to_vec(result) else {
            return;
        };
        if bytes.len() <= MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES {
            return;
        }
        result.truncated = true;

        if !result.output.is_empty() {
            let out_encoded =
                serde_json::to_vec(&result.output).map_or(result.output.len(), |v| v.len());
            let non_output = bytes.len().saturating_sub(out_encoded);
            if non_output.saturating_add(128) >= MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES {
                result.output.clear();
            } else {
                let target_encoded = MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES
                    .saturating_sub(non_output)
                    .saturating_sub(128);
                let proportional = usize::try_from(
                    (result.output.len() as u128).saturating_mul(target_encoded as u128)
                        / (out_encoded as u128).max(1),
                )
                .unwrap_or(0);
                // Guarantee strict progress every iteration even when escaped chars cluster early in output.
                let min_step = (result.output.len() / 8).max(1);
                let next_len = proportional.min(result.output.len().saturating_sub(min_step));
                result.output = truncate_utf8_bytes(&result.output, next_len);
            }
            continue;
        }

        if result.services.len() > 1 {
            let overflow = bytes
                .len()
                .saturating_sub(MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES);
            let drop_count = if overflow > 4096 && result.services.len() > 4 {
                (result.services.len() / 4).max(1)
            } else {
                1
            };
            let new_len = result.services.len().saturating_sub(drop_count);
            result.services.truncate(new_len);
            continue;
        }

        if let Some(svc) = result.services.first_mut()
            && !svc.ports.is_empty()
        {
            svc.ports.clear();
            continue;
        }

        if result.services.pop().is_some() {
            continue;
        }

        break;
    }

    if let Ok(bytes) = serde_json::to_vec(result)
        && bytes.len() > MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES
    {
        result.output.clear();
        result.services.clear();
        result.truncated = true;
    }
}

fn io_err(ctx: &str, err: io::Error) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code: ErrorCode::InternalError,
        message: InStreamRedactor::redact_str(&format!("{ctx}: {err}")),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn extract_dotenv_value_unescapes_dollar_and_scrubs_quote_dollar_secret() {
        let raw_secret = format!("{}'${}", concat!("agent_", "mix"), "9988");
        let dotenv = format!("MIXED_VAR=\"{}'$${}\"\n", concat!("agent_", "mix"), "9988");
        let mut secrets = BTreeSet::new();
        collect_dotenv_secret_values(&dotenv, &mut secrets);
        assert!(
            secrets.contains(&raw_secret),
            "expected unescaped secret in {secrets:?}"
        );
        let list: Vec<String> = secrets.into_iter().collect();
        let scrubbed = scrub_compose_text(&format!("leak={raw_secret}"), &list);
        assert!(
            !scrubbed.contains(&raw_secret) && scrubbed.contains("[REDACTED]"),
            "agent-side scrubber must redact quote+dollar secret: {scrubbed}"
        );
    }
}
