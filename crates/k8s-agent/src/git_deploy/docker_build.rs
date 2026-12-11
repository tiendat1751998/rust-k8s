//! Shell-free `docker build` and hardened Compose v2 deploy with RAII `0600` `.env` & `0700` `DOCKER_CONFIG`/`HOME`.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentResponse, DEPLOY_DIR_MODE, DEPLOY_IMAGE_PREFIX, DEPLOY_SECRET_FILE_MODE,
    DeployRuntimeEnvSecret, EphemeralRegistryAuth, ErrorCode, MAX_COMPOSE_YAML_BYTES,
    MAX_DEPLOY_BUILD_LOG_BYTES, validate_compose_yaml_security, validate_safe_bind_source,
};
use secrecy::ExposeSecret;
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::backup::path_jail::validate_contained_path;
use crate::config::git_deploy::{DEFAULT_DEPLOY_DOCKER_BIN, GitDeployConfig};
use crate::docker_ops::{
    DockerOps, extract_compose_image_registry_host, map_path_jail_err, truncate_utf8_bytes,
    validate_registry_auth, validate_registry_ssrf,
};
use crate::docker_volume_policy::{
    NamedVolumeVerifyMode, resolve_compose_volume_names, verify_named_volumes_with_docker_ops,
};
use crate::process_guard::StreamEmitter;

pub use super::dockerfile_guard::{
    extract_dockerfile_from_images, extract_dockerfile_from_images_for_network,
};
use super::git_clone::remaining_before_deadline;
use super::process::{
    DeployRunCtx, combine_logs, ensure_dir_0700_no_symlink, io_err, read_regular_file_bounded,
    run_command_bounded, run_command_maybe_stream, scrub_deploy_text,
};

const MAX_DOCKERFILE_BYTES: usize = 256 * 1024;

/// RAII guard for ephemeral `0600` `.env` files written during Compose deploys; unlinks immediately on Drop.
pub(crate) struct TempEnvFileGuard(PathBuf);

impl TempEnvFileGuard {
    fn write_0600(
        app_dir: &Path,
        env_vars: &[DeployRuntimeEnvSecret],
    ) -> Result<Self, Box<AgentResponse>> {
        let env_path = app_dir.join(".env");
        if let Ok(meta) = fs::symlink_metadata(&env_path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "compose .env target must not be a symlink or directory".to_owned(),
                }));
            }
            fs::remove_file(&env_path)
                .map_err(|e| io_err("removing stale compose .env before atomic recreate", e))?;
        }
        let mut content = Zeroizing::new(String::new());
        for entry in env_vars {
            let escaped = format_dotenv_value(entry.value.expose_secret());
            content.push_str(&format!("{}={}\n", entry.key, escaped));
        }

        #[cfg(unix)]
        let mut file = {
            use rustix::fs::{CWD, Mode, OFlags, openat};
            let _ = DEPLOY_SECRET_FILE_MODE;
            let fd = openat(
                CWD,
                &env_path,
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|err| {
                if err == rustix::io::Errno::LOOP || err == rustix::io::Errno::EXIST {
                    Box::new(AgentResponse::Error {
                        code: ErrorCode::Forbidden,
                        message: "compose .env atomic O_NOFOLLOW creation failed".to_owned(),
                    })
                } else {
                    io_err("creating ephemeral compose .env", std::io::Error::from(err))
                }
            })?;
            std::fs::File::from(fd)
        };
        #[cfg(not(unix))]
        let mut file = {
            let _ = DEPLOY_SECRET_FILE_MODE;
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&env_path)
                .map_err(|e| io_err("creating ephemeral compose .env", e))?
        };
        let guard = Self(env_path.clone());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(DEPLOY_SECRET_FILE_MODE))
                .map_err(|e| io_err("fchmod 0600 compose .env", e))?;
        }
        file.write_all(content.as_bytes())
            .map_err(|e| io_err("writing ephemeral compose .env", e))?;
        file.flush()
            .map_err(|e| io_err("flushing ephemeral compose .env", e))?;
        file.sync_all()
            .map_err(|e| io_err("syncing ephemeral compose .env", e))?;
        Ok(guard)
    }
}

impl Drop for TempEnvFileGuard {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.0)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::warn!(path = %self.0.display(), error = %err, "failed unlinking ephemeral compose .env");
        }
    }
}

fn create_dir_0700(path: &Path, ctx: &str) -> Result<(), Box<AgentResponse>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(DEPLOY_DIR_MODE)
            .create(path)
            .map_err(|e| io_err(ctx, e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = DEPLOY_DIR_MODE;
        fs::create_dir(path).map_err(|e| io_err(ctx, e))?;
    }
    Ok(())
}

fn write_docker_config_json_0600(
    docker_dir: &Path,
    registries: &[EphemeralRegistryAuth],
) -> Result<(), Box<AgentResponse>> {
    let mut auths = Map::new();
    for reg in registries {
        let user = reg.username.as_deref().unwrap_or("");
        let pair = Zeroizing::new(format!("{user}:{}", reg.secret.as_str()));
        let enc = Zeroizing::new(B64.encode(pair.as_bytes()));
        let mut entry = Map::new();
        entry.insert("auth".to_owned(), Value::String(enc.as_str().to_owned()));
        auths.insert(reg.server_address.clone(), Value::Object(entry));
    }
    let mut root = Map::new();
    root.insert("auths".to_owned(), Value::Object(auths));
    let payload = Zeroizing::new(serde_json::to_vec(&Value::Object(root)).map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("serializing docker config failed: {e}"),
        })
    })?);

    let cfg_path = docker_dir.join("config.json");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(DEPLOY_SECRET_FILE_MODE);
    }
    let mut file = opts
        .open(&cfg_path)
        .map_err(|e| io_err("creating ephemeral docker config.json", e))?;
    file.write_all(&payload)
        .map_err(|e| io_err("writing ephemeral docker config.json", e))?;
    file.flush()
        .map_err(|e| io_err("flushing ephemeral docker config.json", e))?;
    file.sync_all()
        .map_err(|e| io_err("syncing ephemeral docker config.json", e))?;
    Ok(())
}

fn cleanup_temp_docker_dir(root: &Path) {
    if root.as_os_str().is_empty() {
        return;
    }
    if let Err(err) = fs::remove_file(root.join("docker").join("config.json"))
        && err.kind() != ErrorKind::NotFound
    {
        tracing::debug!(error = %err, "cleanup temp docker config.json failed");
    }
    if let Err(err) = fs::remove_dir_all(root)
        && err.kind() != ErrorKind::NotFound
    {
        tracing::debug!(error = %err, "cleanup temp DOCKER_CONFIG dir failed");
    }
}

/// Ephemeral `0700` per-invocation Docker home/config/cache directory inside `apps_dir`, wiped on cleanup/Drop.
struct TempDockerConfigDir {
    root: PathBuf,
    cleaned: bool,
}

impl TempDockerConfigDir {
    fn create(
        parent_dir: &Path,
        registries: &[EphemeralRegistryAuth],
    ) -> Result<Self, Box<AgentResponse>> {
        ensure_dir_0700_no_symlink(parent_dir, "AGENT_DEPLOY_APPS_DIR")?;
        let root = parent_dir.join(format!(".deploy-docker-cfg-{}", Uuid::new_v4()));
        create_dir_0700(&root, "creating ephemeral docker work root")?;
        let guard = Self {
            root,
            cleaned: false,
        };
        create_dir_0700(&guard.home_dir(), "creating ephemeral docker HOME dir")?;
        create_dir_0700(
            &guard.xdg_config_dir(),
            "creating ephemeral docker XDG_CONFIG_HOME dir",
        )?;
        create_dir_0700(
            &guard.xdg_cache_dir(),
            "creating ephemeral docker XDG_CACHE_HOME dir",
        )?;
        let docker_dir = guard.docker_config_dir();
        create_dir_0700(&docker_dir, "creating ephemeral DOCKER_CONFIG dir")?;

        if !registries.is_empty() {
            write_docker_config_json_0600(&docker_dir, registries)?;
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

    fn env_vars(&self) -> Vec<(String, Zeroizing<String>)> {
        vec![
            (
                "DOCKER_CONFIG".to_owned(),
                Zeroizing::new(self.docker_config_dir().to_string_lossy().into_owned()),
            ),
            (
                "HOME".to_owned(),
                Zeroizing::new(self.home_dir().to_string_lossy().into_owned()),
            ),
            (
                "XDG_CONFIG_HOME".to_owned(),
                Zeroizing::new(self.xdg_config_dir().to_string_lossy().into_owned()),
            ),
            (
                "XDG_CACHE_HOME".to_owned(),
                Zeroizing::new(self.xdg_cache_dir().to_string_lossy().into_owned()),
            ),
        ]
    }

    /// Removes the ephemeral `0700` docker work/home/config directory off the Tokio runtime.
    async fn cleanup(mut self) {
        self.cleaned = true;
        let root = std::mem::take(&mut self.root);
        if let Err(join_err) =
            tokio::task::spawn_blocking(move || cleanup_temp_docker_dir(&root)).await
        {
            tracing::debug!(error = %join_err, "async temp docker work dir cleanup join failed");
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

pub(crate) fn docker_program(cfg: &GitDeployConfig) -> &str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref bin) = cfg.docker_bin_override {
        return bin.as_str();
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = cfg;
    DEFAULT_DEPLOY_DOCKER_BIN
}

pub(crate) struct DockerfileBuildOpts<'a> {
    pub(crate) docker_sock_path: &'a Path,
    pub(crate) image_tag: &'a str,
    pub(crate) dockerfile_abs: &'a Path,
    pub(crate) context_abs: &'a Path,
    pub(crate) build_args: &'a BTreeMap<String, String>,
    pub(crate) registries: &'a [EphemeralRegistryAuth],
    pub(crate) deadline: Instant,
    pub(crate) secrets: &'a [String],
    pub(crate) stream: Option<(&'a StreamEmitter, &'a CancellationToken)>,
}

/// Runs shell-free `docker build` using ONLY non-secret `build_args` and returns scrubbed bounded log.
pub(crate) async fn build_dockerfile_image(
    cfg: &GitDeployConfig,
    opts: DockerfileBuildOpts<'_>,
) -> Result<(bool, i32, String, bool), Box<AgentResponse>> {
    let DockerfileBuildOpts {
        docker_sock_path,
        image_tag,
        dockerfile_abs,
        context_abs,
        build_args,
        registries,
        deadline,
        secrets,
        stream,
    } = opts;
    for reg in registries {
        validate_registry_auth(reg).await?;
    }

    // Parse Dockerfile FROM images and validate every base image registry against SSRF before build!
    let df_for_read = dockerfile_abs.to_path_buf();
    let dockerfile_src = tokio::task::spawn_blocking(move || {
        read_regular_file_bounded(&df_for_read, MAX_DOCKERFILE_BYTES)
    })
    .await
    .map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("dockerfile read join failed: {e}"),
        })
    })??;
    let from_images =
        extract_dockerfile_from_images_for_network(&dockerfile_src, cfg.build_network)?;
    for img in &from_images {
        let host = extract_compose_image_registry_host(img).map_err(|msg| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!("Dockerfile FROM '{img}': {msg}"),
            })
        })?;
        validate_registry_ssrf(host).await?;
    }

    let apps_dir = cfg.apps_dir.clone();
    let regs_owned = registries.to_vec();
    let docker_cfg =
        tokio::task::spawn_blocking(move || TempDockerConfigDir::create(&apps_dir, &regs_owned))
            .await
            .map_err(|e| {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("docker config join failed: {e}"),
                })
            })??;

    let mut args = vec![
        "build".to_owned(),
        format!("--network={}", cfg.build_network.as_docker_flag_value()),
        "--add-host=host.docker.internal:0.0.0.0".to_owned(),
        "--add-host=metadata.google.internal:0.0.0.0".to_owned(),
        "-t".to_owned(),
        image_tag.to_owned(),
        "-f".to_owned(),
        dockerfile_abs.to_string_lossy().into_owned(),
    ];
    for (k, v) in build_args {
        args.push("--build-arg".to_owned());
        args.push(format!("{k}={v}"));
    }
    args.push(context_abs.to_string_lossy().into_owned());

    let mut extra_env = docker_cfg.env_vars();
    extra_env.push(("DOCKER_BUILDKIT".to_owned(), Zeroizing::new("1".to_owned())));
    extra_env.push((
        "BUILDKIT_PROGRESS".to_owned(),
        Zeroizing::new("plain".to_owned()),
    ));
    let build_budget = remaining_before_deadline(deadline, "docker build")?;
    let out = run_command_maybe_stream(
        docker_program(cfg),
        &args,
        context_abs,
        &extra_env,
        build_budget,
        DeployRunCtx {
            cfg,
            docker_sock_path: Some(docker_sock_path),
            stream,
        },
    )
    .await;
    docker_cfg.cleanup().await;

    let out = out?;
    let scrubbed = scrub_deploy_text(&combine_logs(&out.stdout, &out.stderr), secrets);
    let truncated = out.truncated || scrubbed.len() > MAX_DEPLOY_BUILD_LOG_BYTES;
    let bounded = truncate_utf8_bytes(&scrubbed, MAX_DEPLOY_BUILD_LOG_BYTES);
    Ok((out.success, out.exit_code, bounded, truncated))
}

pub(crate) struct ComposeDeployOpts<'a> {
    pub(crate) docker: &'a DockerOps,
    pub(crate) docker_sock_path: &'a Path,
    pub(crate) allowed_volume_roots: &'a [PathBuf],
    pub(crate) slug: &'a str,
    pub(crate) clone_repo_dir: &'a Path,
    pub(crate) compose_rel_path: &'a str,
    pub(crate) compose_abs_in_clone: &'a Path,
    pub(crate) allow_bind_mounts: bool,
    pub(crate) allow_existing_volumes: bool,
    pub(crate) allow_privileged_ports: bool,
    pub(crate) env_vars: &'a [DeployRuntimeEnvSecret],
    pub(crate) registries: &'a [EphemeralRegistryAuth],
    pub(crate) deadline: Instant,
    pub(crate) secrets: &'a [String],
    pub(crate) stream: Option<(&'a StreamEmitter, &'a CancellationToken)>,
}

/// Validates cloned Compose YAML, syncs to `<apps_dir>/<slug>`, writes RAII `0600` `.env`, and runs `docker compose up -d --build`.
pub(crate) async fn deploy_compose_from_clone(
    cfg: &GitDeployConfig,
    opts: ComposeDeployOpts<'_>,
) -> Result<(bool, i32, String, bool), Box<AgentResponse>> {
    let ComposeDeployOpts {
        docker,
        docker_sock_path,
        allowed_volume_roots,
        slug,
        clone_repo_dir,
        compose_rel_path,
        compose_abs_in_clone,
        allow_bind_mounts,
        allow_existing_volumes,
        allow_privileged_ports,
        env_vars,
        registries,
        deadline,
        secrets,
        stream,
    } = opts;
    for reg in registries {
        validate_registry_auth(reg).await?;
    }

    let compose_abs_clone = compose_abs_in_clone.to_path_buf();
    let allowed_roots = allowed_volume_roots.to_vec();
    let report = tokio::task::spawn_blocking(move || {
        let yaml = read_regular_file_bounded(&compose_abs_clone, MAX_COMPOSE_YAML_BYTES)?;
        let report = validate_compose_yaml_security(&yaml).map_err(|err| {
            Box::new(AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            })
        })?;
        if report.has_privileged_ports() && !allow_privileged_ports {
            return Err(Box::new(AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: format!(
                    "compose exposes privileged host port(s) {:?} (< 1024); requires allow_privileged_ports=true",
                    report.privileged_ports
                ),
            }));
        }
        for src in &report.bind_sources {
            if !allow_bind_mounts {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!("compose bind mount '{src}' requires allow_bind_mounts=true"),
                }));
            }
            validate_safe_bind_source(src).map_err(|msg| {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: msg,
                })
            })?;
            if allowed_roots.is_empty() {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "AGENT_ALLOWED_VOLUME_ROOTS is empty".to_owned(),
                }));
            }
            let jailed = validate_contained_path(
                Path::new(src),
                &allowed_roots,
                "AGENT_ALLOWED_VOLUME_ROOTS",
            )
            .map_err(map_path_jail_err)?;
            validate_safe_bind_source(&jailed.to_string_lossy()).map_err(|msg| {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!("canonicalized bind source rejected: {msg}"),
                })
            })?;
        }
        Ok::<_, Box<AgentResponse>>(report)
    })
    .await
    .map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("compose guard join failed: {e}"),
        })
    })??;

    for img in &report.images {
        let host = extract_compose_image_registry_host(img).map_err(|msg| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: msg,
            })
        })?;
        validate_registry_ssrf(host).await?;
    }

    let project_name = format!("{DEPLOY_IMAGE_PREFIX}{slug}");
    let effective_vols = resolve_compose_volume_names(&project_name, &report.named_volumes);
    if !effective_vols.is_empty() {
        verify_named_volumes_with_docker_ops(
            Some(docker),
            &effective_vols,
            allow_existing_volumes,
            Some(&project_name),
            NamedVolumeVerifyMode::CreateOrDeploy,
        )
        .await
        .map_err(|(code, message)| Box::new(AgentResponse::Error { code, message }))?;
    }

    let apps_dir = cfg.apps_dir.clone();
    let slug_owned = slug.to_owned();
    let src_dir = clone_repo_dir.to_path_buf();
    let env_owned = env_vars.to_vec();
    let regs_owned = registries.to_vec();
    let compose_rel_owned = compose_rel_path.to_owned();

    let (app_dir, env_guard, docker_cfg) = tokio::task::spawn_blocking(move || {
        ensure_dir_0700_no_symlink(&apps_dir, "AGENT_DEPLOY_APPS_DIR")?;
        let app_dir = apps_dir.join(&slug_owned);
        ensure_dir_0700_no_symlink(&app_dir, "AGENT_DEPLOY_APPS_DIR")?;
        clean_dir_contents_no_symlinks(&app_dir)?;
        copy_tree_no_symlinks(&src_dir, &app_dir)?;
        fs::write(
            app_dir.join(".k8sagents-compose-path"),
            compose_rel_owned.as_bytes(),
        )
        .map_err(|e| io_err("writing compose path marker", e))?;
        let env_guard = TempEnvFileGuard::write_0600(&app_dir, &env_owned)?;
        let docker_cfg = TempDockerConfigDir::create(&apps_dir, &regs_owned)?;
        Ok::<_, Box<AgentResponse>>((app_dir, env_guard, docker_cfg))
    })
    .await
    .map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("compose workspace sync join failed: {e}"),
        })
    })??;

    let compose_file = app_dir.join(compose_rel_path);
    let args = vec![
        "compose".to_owned(),
        "-p".to_owned(),
        project_name,
        "--project-directory".to_owned(),
        app_dir.to_string_lossy().into_owned(),
        "-f".to_owned(),
        compose_file.to_string_lossy().into_owned(),
        "up".to_owned(),
        "-d".to_owned(),
        "--build".to_owned(),
    ];
    let extra_env = docker_cfg.env_vars();

    let compose_budget = remaining_before_deadline(deadline, "docker compose")?;
    let out = run_command_maybe_stream(
        docker_program(cfg),
        &args,
        &app_dir,
        &extra_env,
        compose_budget,
        DeployRunCtx {
            cfg,
            docker_sock_path: Some(docker_sock_path),
            stream,
        },
    )
    .await;

    // Unlink `.env` and ephemeral `DOCKER_CONFIG`/home dirs immediately on completion or error.
    drop(env_guard);
    docker_cfg.cleanup().await;

    let out = out?;
    let scrubbed = scrub_deploy_text(&combine_logs(&out.stdout, &out.stderr), secrets);
    let truncated = out.truncated || scrubbed.len() > MAX_DEPLOY_BUILD_LOG_BYTES;
    let bounded = truncate_utf8_bytes(&scrubbed, MAX_DEPLOY_BUILD_LOG_BYTES);
    Ok((out.success, out.exit_code, bounded, truncated))
}

/// Tears down a managed Git-deploy Compose stack (`docker compose -p k8sagents-app-<slug> down --remove-orphans`)
/// and removes its `<apps_dir>/<slug>` workspace cleanly.
pub(crate) async fn teardown_compose_app(
    cfg: &GitDeployConfig,
    docker_sock_path: &Path,
    slug: &str,
) -> Result<Vec<String>, Box<AgentResponse>> {
    let mut warnings = Vec::new();
    let apps_dir = cfg.apps_dir.clone();
    let app_dir = apps_dir.join(slug);
    let check_dir = app_dir.clone();
    let dir_exists = tokio::task::spawn_blocking(move || match fs::symlink_metadata(&check_dir) {
        Ok(meta) => Ok(!meta.file_type().is_symlink() && meta.is_dir()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(err) => Err(io_err("inspecting compose app dir for teardown", err)),
    })
    .await
    .map_err(|e| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("compose teardown check join failed: {e}"),
        })
    })??;

    if !dir_exists {
        return Ok(warnings);
    }

    let project_name = format!("{DEPLOY_IMAGE_PREFIX}{slug}");
    let resolve_dir = app_dir.clone();
    let compose_file = tokio::task::spawn_blocking(move || {
        let marker_path = resolve_dir.join(".k8sagents-compose-path");
        if let Ok(meta) = fs::symlink_metadata(&marker_path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && let Ok(rel) = fs::read_to_string(&marker_path)
        {
            let trimmed = rel.trim();
            if !trimmed.is_empty()
                && let Ok(resolved) =
                    super::git_clone::resolve_path_in_clone_root(&resolve_dir, trimmed, true)
            {
                return Some(resolved);
            }
        }
        for candidate in [
            "docker-compose.yml",
            "docker-compose.yaml",
            "compose.yml",
            "compose.yaml",
        ] {
            if let Ok(resolved) =
                super::git_clone::resolve_path_in_clone_root(&resolve_dir, candidate, true)
            {
                return Some(resolved);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();

    let mut args = vec![
        "compose".to_owned(),
        "-p".to_owned(),
        project_name,
        "--project-directory".to_owned(),
        app_dir.to_string_lossy().into_owned(),
    ];
    if let Some(ref cf) = compose_file {
        args.push("-f".to_owned());
        args.push(cf.to_string_lossy().into_owned());
    }
    args.push("down".to_owned());
    args.push("--remove-orphans".to_owned());
    match run_command_bounded(
        docker_program(cfg),
        &args,
        &app_dir,
        &[],
        cfg.timeout,
        cfg,
        Some(docker_sock_path),
    )
    .await
    {
        Ok(out) if out.success => {}
        Ok(out) => {
            let detail = scrub_deploy_text(&combine_logs(&out.stdout, &out.stderr), &[]);
            warnings.push(format!(
                "docker compose down exited {}: {}",
                out.exit_code,
                truncate_utf8_bytes(&detail, 256)
            ));
        }
        Err(resp) => {
            if let AgentResponse::Error { message, .. } = *resp {
                warnings.push(format!("docker compose down warning: {message}"));
            }
        }
    }

    let remove_dir = app_dir.clone();
    let rm_res = tokio::task::spawn_blocking(move || match fs::remove_dir_all(&remove_dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    })
    .await;
    if let Ok(Err(err)) = rm_res {
        warnings.push(format!("failed removing compose workspace dir: {err}"));
    }

    Ok(warnings)
}

fn clean_dir_contents_no_symlinks(dir: &Path) -> Result<(), Box<AgentResponse>> {
    for entry in fs::read_dir(dir).map_err(|e| io_err("reading app deploy dir for cleanup", e))? {
        let entry = entry.map_err(|e| io_err("iterating app deploy dir for cleanup", e))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| io_err("stat stale entry", e))?;
        if meta.file_type().is_symlink() || meta.is_file() {
            fs::remove_file(&path).map_err(|e| io_err("removing stale file", e))?;
        } else if meta.is_dir() {
            fs::remove_dir_all(&path).map_err(|e| io_err("removing stale subdir", e))?;
        }
    }
    Ok(())
}

fn copy_tree_no_symlinks(src: &Path, dst: &Path) -> Result<(), Box<AgentResponse>> {
    for entry in fs::read_dir(src).map_err(|e| io_err("reading cloned repo dir", e))? {
        let entry = entry.map_err(|e| io_err("iterating cloned repo dir", e))?;
        let name = entry.file_name();
        if name == ".git" || name == ".env" {
            continue;
        }
        let s_path = entry.path();
        let meta = fs::symlink_metadata(&s_path).map_err(|e| io_err("stat cloned entry", e))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let d_path = dst.join(&name);
        if meta.is_dir() {
            ensure_dir_0700_no_symlink(&d_path, "AGENT_DEPLOY_APPS_DIR")?;
            copy_tree_no_symlinks(&s_path, &d_path)?;
        } else if meta.is_file() {
            if let Ok(dm) = fs::symlink_metadata(&d_path)
                && dm.file_type().is_symlink()
            {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: "refusing to overwrite symlink in app deploy dir".to_owned(),
                }));
            }
            fs::copy(&s_path, &d_path).map_err(|e| io_err("copying repo file to app dir", e))?;
        }
    }
    Ok(())
}

fn format_dotenv_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '$' => out.push_str("$$"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}
