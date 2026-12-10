//! Shell-free `docker build` and hardened Compose v2 deploy with RAII `0600` `.env` & `DOCKER_CONFIG`.

use std::collections::{BTreeMap, HashSet};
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
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::backup::path_jail::validate_contained_path;
use crate::config::git_deploy::{DEFAULT_DEPLOY_DOCKER_BIN, GitDeployConfig};
use crate::docker_ops::{
    extract_compose_image_registry_host, map_path_jail_err, truncate_utf8_bytes,
    validate_registry_auth, validate_registry_ssrf,
};

use super::git_clone::remaining_before_deadline;
use super::process::{
    combine_logs, ensure_dir_0700_no_symlink, io_err, read_regular_file_bounded,
    run_command_bounded, scrub_deploy_text,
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

struct TempDockerConfigDir(PathBuf);

impl TempDockerConfigDir {
    fn create(
        parent_dir: &Path,
        registries: &[EphemeralRegistryAuth],
    ) -> Result<Self, Box<AgentResponse>> {
        let dir_path = parent_dir.join(format!(".deploy-docker-cfg-{}", Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(DEPLOY_DIR_MODE)
                .create(&dir_path)
                .map_err(|e| io_err("creating ephemeral DOCKER_CONFIG dir", e))?;
        }
        #[cfg(not(unix))]
        {
            let _ = DEPLOY_DIR_MODE;
            fs::create_dir(&dir_path).map_err(|e| io_err("creating ephemeral DOCKER_CONFIG", e))?;
        }
        let guard = Self(dir_path.clone());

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

        let cfg_path = dir_path.join("config.json");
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
        file.sync_all()
            .map_err(|e| io_err("syncing ephemeral docker config.json", e))?;
        Ok(guard)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDockerConfigDir {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(self.0.join("config.json"))
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(error = %err, "cleanup temp docker config.json failed");
        }
        if let Err(err) = fs::remove_dir_all(&self.0)
            && err.kind() != ErrorKind::NotFound
        {
            tracing::debug!(error = %err, "cleanup temp DOCKER_CONFIG dir failed");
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
    let from_images = extract_dockerfile_from_images(&dockerfile_src)?;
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
    let docker_cfg = if !regs_owned.is_empty() {
        Some(
            tokio::task::spawn_blocking(move || {
                TempDockerConfigDir::create(&apps_dir, &regs_owned)
            })
            .await
            .map_err(|e| {
                Box::new(AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("docker config join failed: {e}"),
                })
            })??,
        )
    } else {
        None
    };

    let mut args = vec![
        "build".to_owned(),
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

    let mut extra_env = Vec::new();
    if let Some(ref dc) = docker_cfg {
        extra_env.push((
            "DOCKER_CONFIG".to_owned(),
            Zeroizing::new(dc.path().to_string_lossy().into_owned()),
        ));
    }
    let build_budget = remaining_before_deadline(deadline, "docker build")?;
    let out = run_command_bounded(
        docker_program(cfg),
        &args,
        context_abs,
        &extra_env,
        build_budget,
        cfg,
        Some(docker_sock_path),
    )
    .await;
    drop(docker_cfg);

    let out = out?;
    let scrubbed = scrub_deploy_text(&combine_logs(&out.stdout, &out.stderr), secrets);
    let truncated = out.truncated || scrubbed.len() > MAX_DEPLOY_BUILD_LOG_BYTES;
    let bounded = truncate_utf8_bytes(&scrubbed, MAX_DEPLOY_BUILD_LOG_BYTES);
    Ok((out.success, out.exit_code, bounded, truncated))
}

/// Extracts external image refs from `Dockerfile` `FROM`, `COPY/ADD --from=`, and `RUN --mount=...from=...`
/// while rejecting `# syntax=` / non-`\` `# escape=` parser directives and `$` registry host interpolation.
pub fn extract_dockerfile_from_images(dockerfile: &str) -> Result<Vec<String>, Box<AgentResponse>> {
    let cleaned = dockerfile.strip_prefix('\u{feff}').unwrap_or(dockerfile);
    let mut logical_lines = Vec::new();
    let mut current = String::new();
    let mut in_directives = true;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if in_directives {
            if let Some(comment) = trimmed.strip_prefix('#') {
                if let Some((k, v)) = comment.trim().split_once('=') {
                    let key = k.trim();
                    let val = v.trim();
                    if key.eq_ignore_ascii_case("syntax") {
                        return Err(Box::new(AgentResponse::Error {
                            code: ErrorCode::InvalidInput,
                            message: "Dockerfile '# syntax=' parser directive is forbidden"
                                .to_owned(),
                        }));
                    }
                    if key.eq_ignore_ascii_case("escape") && val != "\\" {
                        return Err(Box::new(AgentResponse::Error {
                            code: ErrorCode::InvalidInput,
                            message: "Dockerfile '# escape=' directive must be '\\'".to_owned(),
                        }));
                    }
                }
                continue;
            }
            if trimmed.is_empty() {
                continue;
            }
            in_directives = false;
        }
        if trimmed.starts_with('#') {
            continue;
        }
        if current.is_empty() && trimmed.is_empty() {
            continue;
        }
        if let Some(cont) = trimmed.strip_suffix('\\') {
            current.push_str(cont);
            current.push(' ');
        } else {
            current.push_str(trimmed);
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        logical_lines.push(current);
    }

    let mut stages: HashSet<String> = HashSet::new();
    let mut images = Vec::new();
    for line in logical_lines {
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first.eq_ignore_ascii_case("FROM") {
            let mut image_tok: Option<&str> = None;
            let mut stage_alias: Option<String> = None;
            while let Some(tok) = tokens.next() {
                if tok.starts_with("--") && image_tok.is_none() {
                    continue;
                }
                if image_tok.is_none() {
                    image_tok = Some(tok);
                } else if tok.eq_ignore_ascii_case("AS") {
                    if let Some(name) = tokens.next() {
                        stage_alias = Some(name.to_ascii_lowercase());
                    }
                    break;
                }
            }
            if let Some(img) = image_tok {
                push_external_dockerfile_image(img, &stages, &mut images, "FROM", false)?;
            }
            if let Some(alias) = stage_alias {
                stages.insert(alias);
            }
        } else if first.eq_ignore_ascii_case("COPY") || first.eq_ignore_ascii_case("ADD") {
            for tok in tokens {
                if !tok.starts_with("--") {
                    break;
                }
                if tok.len() > 7 && tok[..7].eq_ignore_ascii_case("--from=") {
                    let src = tok[7..].trim_matches(|c| c == '"' || c == '\'');
                    push_external_dockerfile_image(
                        src,
                        &stages,
                        &mut images,
                        "COPY/ADD --from",
                        true,
                    )?;
                }
            }
        } else if first.eq_ignore_ascii_case("RUN") {
            for tok in tokens {
                if !tok.starts_with("--") {
                    break;
                }
                if tok.len() > 8 && tok[..8].eq_ignore_ascii_case("--mount=") {
                    for opt in tok[8..].split(',') {
                        if opt.len() > 5 && opt[..5].eq_ignore_ascii_case("from=") {
                            let src = opt[5..].trim_matches(|c| c == '"' || c == '\'');
                            push_external_dockerfile_image(
                                src,
                                &stages,
                                &mut images,
                                "RUN --mount from",
                                true,
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(images)
}

fn push_external_dockerfile_image(
    raw: &str,
    stages: &HashSet<String>,
    images: &mut Vec<String>,
    directive: &str,
    allow_numeric_stage: bool,
) -> Result<(), Box<AgentResponse>> {
    let img = raw.trim();
    if img.is_empty() {
        return Ok(());
    }
    let lower = img.to_ascii_lowercase();
    if lower == "scratch"
        || stages.contains(&lower)
        || (allow_numeric_stage && img.bytes().all(|b| b.is_ascii_digit()))
    {
        return Ok(());
    }
    if img.starts_with('$') || img.split('/').next().is_some_and(|seg| seg.contains('$')) {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!(
                "Dockerfile {directive} '{img}' forbids variable interpolation in image registry host"
            ),
        }));
    }
    images.push(img.to_owned());
    Ok(())
}

pub(crate) struct ComposeDeployOpts<'a> {
    pub(crate) docker_sock_path: &'a Path,
    pub(crate) allowed_volume_roots: &'a [PathBuf],
    pub(crate) slug: &'a str,
    pub(crate) clone_repo_dir: &'a Path,
    pub(crate) compose_rel_path: &'a str,
    pub(crate) compose_abs_in_clone: &'a Path,
    pub(crate) allow_bind_mounts: bool,
    pub(crate) env_vars: &'a [DeployRuntimeEnvSecret],
    pub(crate) registries: &'a [EphemeralRegistryAuth],
    pub(crate) deadline: Instant,
    pub(crate) secrets: &'a [String],
}

/// Validates cloned Compose YAML, syncs to `<apps_dir>/<slug>`, writes RAII `0600` `.env`, and runs `docker compose up -d --build`.
pub(crate) async fn deploy_compose_from_clone(
    cfg: &GitDeployConfig,
    opts: ComposeDeployOpts<'_>,
) -> Result<(bool, i32, String, bool), Box<AgentResponse>> {
    let ComposeDeployOpts {
        docker_sock_path,
        allowed_volume_roots,
        slug,
        clone_repo_dir,
        compose_rel_path,
        compose_abs_in_clone,
        allow_bind_mounts,
        env_vars,
        registries,
        deadline,
        secrets,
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

    let apps_dir = cfg.apps_dir.clone();
    let slug_owned = slug.to_owned();
    let src_dir = clone_repo_dir.to_path_buf();
    let env_owned = env_vars.to_vec();
    let regs_owned = registries.to_vec();

    let (app_dir, env_guard, docker_cfg) = tokio::task::spawn_blocking(move || {
        ensure_dir_0700_no_symlink(&apps_dir, "AGENT_DEPLOY_APPS_DIR")?;
        let app_dir = apps_dir.join(&slug_owned);
        ensure_dir_0700_no_symlink(&app_dir, "AGENT_DEPLOY_APPS_DIR")?;
        clean_dir_contents_no_symlinks(&app_dir)?;
        copy_tree_no_symlinks(&src_dir, &app_dir)?;
        let env_guard = TempEnvFileGuard::write_0600(&app_dir, &env_owned)?;
        let docker_cfg = if !regs_owned.is_empty() {
            Some(TempDockerConfigDir::create(&apps_dir, &regs_owned)?)
        } else {
            None
        };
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
    let project_name = format!("{DEPLOY_IMAGE_PREFIX}{slug}");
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
    let mut extra_env = Vec::new();
    if let Some(ref dc) = docker_cfg {
        extra_env.push((
            "DOCKER_CONFIG".to_owned(),
            Zeroizing::new(dc.path().to_string_lossy().into_owned()),
        ));
    }

    let compose_budget = remaining_before_deadline(deadline, "docker compose")?;
    let out = run_command_bounded(
        docker_program(cfg),
        &args,
        &app_dir,
        &extra_env,
        compose_budget,
        cfg,
        Some(docker_sock_path),
    )
    .await;

    // Unlink `.env` and ephemeral `DOCKER_CONFIG` immediately on completion or error.
    drop(env_guard);
    drop(docker_cfg);

    let out = out?;
    let scrubbed = scrub_deploy_text(&combine_logs(&out.stdout, &out.stderr), secrets);
    let truncated = out.truncated || scrubbed.len() > MAX_DEPLOY_BUILD_LOG_BYTES;
    let bounded = truncate_utf8_bytes(&scrubbed, MAX_DEPLOY_BUILD_LOG_BYTES);
    Ok((out.success, out.exit_code, bounded, truncated))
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
