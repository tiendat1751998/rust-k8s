//! `bollard` Docker image list/pull/remove/prune operations with ephemeral in-memory registry auth.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bollard::Docker;
use bollard::auth::DockerCredentials;
use bollard::image::{
    CreateImageOptions, ListImagesOptions, PruneImagesOptions, RemoveImageOptions,
};
use chrono::DateTime;
use common::{
    AgentResponse, DockerImageDto, DockerPruneReport, EphemeralRegistryAuth, ErrorCode,
    PullDockerImageRequest, StreamFd,
};
use futures_util::StreamExt;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

pub use crate::docker_ops::extract_image_registry_host;
use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};
use crate::docker_ops::{validate_registry_auth, validate_registry_ssrf};
use crate::docker_resources::{compact_docker_repo_tags, pack_docker_list_within_frame};
use crate::process_guard::StreamEmitter;

pub const DOCKER_PULL_TIMEOUT: Duration = Duration::from_secs(240);
const MAX_PULL_PROGRESS_CHUNKS: usize = 100_000;

/// Splits an image reference into `(from_image, tag)` without misreading registry ports (`host:5000/repo:tag`).
pub fn split_image_repo_and_tag(image: &str) -> (&str, &str) {
    let trimmed = image.trim();
    if trimmed.contains('@') {
        return (trimmed, "");
    }
    let last_slash = trimmed.rfind('/');
    let tag_colon = match last_slash {
        Some(idx) => trimmed[idx..].rfind(':').map(|c| idx + c),
        None => trimmed.rfind(':'),
    };
    if let Some(pos) = tag_colon {
        let repo = &trimmed[..pos];
        let tag = &trimmed[pos + 1..];
        if !repo.is_empty() && !tag.is_empty() {
            return (repo, tag);
        }
    }
    (trimmed, "latest")
}

/// Returns the canonical image reference (appending `:latest` when no tag or digest is specified).
pub(crate) fn canonical_image_ref(image: &str) -> String {
    let trimmed = image.trim();
    let (repo, tag) = split_image_repo_and_tag(trimmed);
    if tag.is_empty() {
        trimmed.to_owned()
    } else {
        format!("{repo}:{tag}")
    }
}

/// Matches `image`'s registry host against the provided `EphemeralRegistryAuth` list.
pub fn match_registry_auth<'a>(
    image: &str,
    registries: &'a [EphemeralRegistryAuth],
) -> Option<&'a EphemeralRegistryAuth> {
    let image_host = extract_image_registry_host(image).ok()?;
    registries
        .iter()
        .find(|auth| registry_hosts_match(image_host, &auth.server_address))
}

fn parse_registry_host_port(raw: &str) -> Option<(String, Option<u16>, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = if trimmed.contains("://") {
        trimmed.to_owned()
    } else {
        format!("https://{trimmed}")
    };
    let parsed = url::Url::parse(&normalized).ok()?;
    let host = parsed
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    Some((host, parsed.port(), parsed.port_or_known_default()))
}

fn is_docker_hub_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    )
}

/// Verifies `image_host` matches the registry `server_address` host (and port when explicitly specified).
pub fn registry_hosts_match(image_host: &str, server_address: &str) -> bool {
    let Some((img_host, img_explicit_port, img_eff_port)) = parse_registry_host_port(image_host)
    else {
        return false;
    };
    let Some((srv_host, srv_explicit_port, srv_eff_port)) =
        parse_registry_host_port(server_address)
    else {
        return false;
    };

    if is_docker_hub_host(&img_host) && is_docker_hub_host(&srv_host) {
        return img_explicit_port.is_none_or(|p| p == 443)
            && srv_explicit_port.is_none_or(|p| p == 443);
    }
    if img_host != srv_host {
        return false;
    }
    if img_explicit_port.is_none() && srv_explicit_port.is_none() {
        return true;
    }
    img_eff_port == srv_eff_port
}

/// Converts [`EphemeralRegistryAuth`] into in-memory `bollard` [`DockerCredentials`] for a single pull.
pub fn to_bollard_credentials(auth: &EphemeralRegistryAuth) -> DockerCredentials {
    DockerCredentials {
        username: auth.username.clone(),
        password: Some(auth.secret.as_str().to_owned()),
        serveraddress: Some(auth.server_address.clone()),
        ..Default::default()
    }
}

fn invalid_input_err(msg: impl Into<String>) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code: ErrorCode::InvalidInput,
        message: msg.into(),
    })
}

pub(crate) async fn pull_image_stream(
    docker: &Docker,
    image: &str,
    auth: Option<&EphemeralRegistryAuth>,
) -> Result<(), Box<AgentResponse>> {
    let image_host = extract_image_registry_host(image).map_err(invalid_input_err)?;
    validate_registry_ssrf(image_host).await?;
    if let Some(reg) = auth {
        validate_registry_auth(reg).await?;
        if !registry_hosts_match(image_host, &reg.server_address) {
            return Err(invalid_input_err(format!(
                "registry credential host '{}' does not match image registry '{image_host}'",
                reg.server_address
            )));
        }
    }
    let (from_image, tag) = split_image_repo_and_tag(image);
    let opts = CreateImageOptions {
        from_image,
        tag,
        ..Default::default()
    };
    let creds = auth.map(to_bollard_credentials);
    let mut stream = docker.create_image(Some(opts), None, creds);
    let mut chunks: usize = 0;

    let drain_fut = async {
        while let Some(item) = stream.next().await {
            chunks += 1;
            if chunks > MAX_PULL_PROGRESS_CHUNKS {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: "docker image pull progress stream exceeded limit".to_owned(),
                }));
            }
            if let Err(err) = item {
                return Err(Box::new(map_bollard_err("pull_image", err)));
            }
        }
        Ok(())
    };

    match tokio::time::timeout(DOCKER_PULL_TIMEOUT, drain_fut).await {
        Ok(res) => res,
        Err(_) => Err(Box::new(timeout_err("pull_image"))),
    }
}

pub(crate) async fn ensure_image_present_for_stack(
    docker: &Docker,
    image: &str,
    auth: Option<&EphemeralRegistryAuth>,
) -> Result<(), Box<AgentResponse>> {
    let trimmed = image.trim();
    let image_host = extract_image_registry_host(trimmed).map_err(invalid_input_err)?;
    validate_registry_ssrf(image_host).await?;
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(trimmed)).await {
        Ok(Ok(_)) => return Ok(()),
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        })) => {}
        Ok(Err(err)) => return Err(Box::new(map_bollard_err("inspect_image", err))),
        Err(_) => return Err(Box::new(timeout_err("inspect_image"))),
    }
    pull_image_stream(docker, trimmed, auth).await
}

pub(crate) async fn list_docker_images(docker: &Docker) -> AgentResponse {
    let opts = ListImagesOptions::<String> {
        all: false,
        ..Default::default()
    };
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.list_images(Some(opts))).await {
        Ok(Ok(list)) => {
            let images: Vec<DockerImageDto> = list
                .into_iter()
                .map(|img| DockerImageDto {
                    id: img.id,
                    repo_tags: compact_docker_repo_tags(img.repo_tags),
                    size_bytes: u64::try_from(img.size.max(0)).unwrap_or(0),
                    created_at: img.created,
                })
                .collect();
            pack_docker_list_within_frame(images, |images, truncated, total_count| {
                AgentResponse::DockerImages {
                    images,
                    truncated,
                    total_count,
                }
            })
        }
        Ok(Err(err)) => map_bollard_err("list_images", err),
        Err(_) => timeout_err("list_images"),
    }
}

pub(crate) async fn pull_docker_image(
    docker: &Docker,
    op_sem: &Arc<Semaphore>,
    image: &str,
    registry: Option<EphemeralRegistryAuth>,
) -> AgentResponse {
    let trimmed = image.trim();
    let image_host = match extract_image_registry_host(trimmed) {
        Ok(h) => h,
        Err(message) => {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message,
            };
        }
    };
    if let Err(resp) = validate_registry_ssrf(image_host).await {
        return *resp;
    }
    if let Some(ref reg) = registry {
        if let Err(resp) = validate_registry_auth(reg).await {
            return *resp;
        }
        if !registry_hosts_match(image_host, &reg.server_address) {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: format!(
                    "registry credential host '{}' does not match image registry '{image_host}'",
                    reg.server_address
                ),
            };
        }
    }

    let Ok(_permit) = Arc::clone(op_sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "docker operation semaphore closed".to_owned(),
        };
    };

    if let Err(resp) = pull_image_stream(docker, trimmed, registry.as_ref()).await {
        return *resp;
    }
    drop(registry);

    let inspect_primary = canonical_image_ref(trimmed);
    let inspect_res =
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(&inspect_primary)).await {
            Ok(Ok(info)) => Some(info),
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            })) if inspect_primary != trimmed => {
                match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(trimmed)).await {
                    Ok(Ok(info)) => Some(info),
                    _ => None,
                }
            }
            _ => None,
        };

    let dto = match inspect_res {
        Some(info) => {
            let created_at = info
                .created
                .as_deref()
                .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
                .map(|dt| dt.timestamp())
                .unwrap_or(0);
            DockerImageDto {
                id: info.id.unwrap_or_default(),
                repo_tags: info.repo_tags.unwrap_or_else(|| vec![inspect_primary]),
                size_bytes: u64::try_from(info.size.unwrap_or(0).max(0)).unwrap_or(0),
                created_at,
            }
        }
        None => DockerImageDto {
            id: String::new(),
            repo_tags: vec![inspect_primary],
            size_bytes: 0,
            created_at: 0,
        },
    };
    AgentResponse::DockerImagePulled(dto)
}

/// Streaming variant of [`pull_docker_image`]: validates SSRF/registry auth, acquires `op_sem`,
/// streams bollard `create_image` progress & status lines over `emitter`, and finishes with `Done`/`Error`.
pub(crate) async fn stream_pull_docker_image(
    docker: &Docker,
    op_sem: &Arc<Semaphore>,
    req: PullDockerImageRequest,
    emitter: &StreamEmitter,
    cancel: &CancellationToken,
) {
    if let Err(err) = req.validate() {
        emitter
            .finish_error(err.error_code(), err.to_string())
            .await;
        return;
    }
    let trimmed = req.image.trim().to_owned();
    let image_host = match extract_image_registry_host(&trimmed) {
        Ok(h) => h,
        Err(message) => {
            emitter.finish_error(ErrorCode::InvalidInput, message).await;
            return;
        }
    };
    if let Err(resp) = validate_registry_ssrf(image_host).await {
        if let AgentResponse::Error { code, message } = *resp {
            emitter.finish_error(code, message).await;
        }
        return;
    }
    let mut secret_literals = Vec::new();
    if let Some(ref reg) = req.registry {
        if let Err(resp) = validate_registry_auth(reg).await {
            if let AgentResponse::Error { code, message } = *resp {
                emitter.finish_error(code, message).await;
            }
            return;
        }
        if !registry_hosts_match(image_host, &reg.server_address) {
            emitter
                .finish_error(
                    ErrorCode::InvalidInput,
                    format!(
                        "registry credential host '{}' does not match image registry '{image_host}'",
                        reg.server_address
                    ),
                )
                .await;
            return;
        }
        secret_literals.push(reg.secret.as_str().to_owned());
    }

    let safe_emitter = emitter.with_secret_literals(secret_literals);
    let _permit = tokio::select! {
        biased;
        () = cancel.cancelled() => {
            safe_emitter.finish_done(-1, None).await;
            return;
        }
        acquired = Arc::clone(op_sem).acquire_owned() => match acquired {
            Ok(p) => p,
            Err(_) => {
                safe_emitter
                    .finish_error(ErrorCode::InternalError, "docker operation semaphore closed")
                    .await;
                return;
            }
        }
    };

    if safe_emitter
        .emit_phase("pull", format!("Pulling image `{trimmed}`"))
        .await
        .is_err()
    {
        return;
    }

    let (from_image, tag) = split_image_repo_and_tag(&trimmed);
    let opts = CreateImageOptions {
        from_image,
        tag,
        ..Default::default()
    };
    let creds = req.registry.as_ref().map(to_bollard_credentials);
    let mut stream = docker.create_image(Some(opts), None, creds);
    let deadline = tokio::time::sleep(DOCKER_PULL_TIMEOUT);
    tokio::pin!(deadline);

    let mut chunks: usize = 0;
    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                safe_emitter.finish_done(-1, None).await;
                return;
            }
            () = &mut deadline => {
                safe_emitter
                    .finish_error(ErrorCode::UpstreamTimeout, "docker pull_image timed out")
                    .await;
                return;
            }
            maybe_item = stream.next() => {
                let Some(item) = maybe_item else {
                    break;
                };
                chunks += 1;
                if chunks > MAX_PULL_PROGRESS_CHUNKS {
                    safe_emitter
                        .finish_error(
                            ErrorCode::UpstreamTimeout,
                            "docker image pull progress stream exceeded limit",
                        )
                        .await;
                    return;
                }
                match item {
                    Ok(info) => {
                        if let Some(detail) = info.progress_detail
                            && let Some(cur) = detail.current.and_then(|v| u64::try_from(v).ok())
                        {
                            let total = detail.total.and_then(|v| u64::try_from(v).ok());
                            let label = match (info.id.as_deref(), info.status.as_deref()) {
                                (Some(id), Some(st)) => format!("{id}: {st}"),
                                (None, Some(st)) => st.to_owned(),
                                (Some(id), None) => id.to_owned(),
                                (None, None) => trimmed.clone(),
                            };
                            if safe_emitter.emit_progress(cur, total, label).await.is_err() {
                                return;
                            }
                        } else if let Some(status) = info.status {
                            let line = match (info.id.as_deref(), info.progress.as_deref()) {
                                (Some(id), Some(p)) if !p.is_empty() => format!("{id}: {status} {p}\n"),
                                (Some(id), _) => format!("{id}: {status}\n"),
                                (None, Some(p)) if !p.is_empty() => format!("{status} {p}\n"),
                                (None, _) => format!("{status}\n"),
                            };
                            if safe_emitter.emit_log(StreamFd::Stdout, &line).await.is_err() {
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        if let AgentResponse::Error { code, message } = map_bollard_err("pull_image", err) {
                            safe_emitter.finish_error(code, message).await;
                        }
                        return;
                    }
                }
            }
        }
    }

    let inspect_primary = canonical_image_ref(&trimmed);
    let inspect_res =
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(&inspect_primary)).await {
            Ok(Ok(info)) => Some(info),
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            })) if inspect_primary != trimmed => {
                match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(&trimmed)).await {
                    Ok(Ok(info)) => Some(info),
                    _ => None,
                }
            }
            _ => None,
        };
    let dto = match inspect_res {
        Some(info) => {
            let created_at = info
                .created
                .as_deref()
                .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
                .map(|dt| dt.timestamp())
                .unwrap_or(0);
            DockerImageDto {
                id: info.id.unwrap_or_default(),
                repo_tags: info.repo_tags.unwrap_or_else(|| vec![inspect_primary]),
                size_bytes: u64::try_from(info.size.unwrap_or(0).max(0)).unwrap_or(0),
                created_at,
            }
        }
        None => DockerImageDto {
            id: String::new(),
            repo_tags: vec![inspect_primary],
            size_bytes: 0,
            created_at: 0,
        },
    };
    safe_emitter
        .finish_done(0, serde_json::to_value(&dto).ok())
        .await;
}

pub(crate) async fn remove_docker_image(
    docker: &Docker,
    image_id: &str,
    force: bool,
) -> AgentResponse {
    let trimmed = image_id.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "invalid image_id".to_owned(),
        };
    }
    let opts = RemoveImageOptions {
        force,
        noprune: false,
    };
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.remove_image(trimmed, Some(opts), None),
    )
    .await
    {
        Ok(Ok(_)) => AgentResponse::DockerImageRemoved {
            image_id: trimmed.to_owned(),
        },
        Ok(Err(err)) => map_bollard_err("remove_image", err),
        Err(_) => timeout_err("remove_image"),
    }
}

pub(crate) async fn prune_docker_images(docker: &Docker, dangling_only: bool) -> AgentResponse {
    let mut filters = HashMap::new();
    filters.insert(
        "dangling".to_owned(),
        vec![if dangling_only { "true" } else { "false" }.to_owned()],
    );
    let opts = PruneImagesOptions { filters };
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.prune_images(Some(opts))).await {
        Ok(Ok(res)) => {
            let removed_ids: Vec<String> = res
                .images_deleted
                .unwrap_or_default()
                .into_iter()
                .filter_map(|item| item.deleted.or(item.untagged))
                .collect();
            let removed_count = removed_ids.len() as u64;
            let reclaimed_bytes =
                u64::try_from(res.space_reclaimed.unwrap_or(0).max(0)).unwrap_or(0);
            AgentResponse::DockerPruned(DockerPruneReport {
                removed_count,
                reclaimed_bytes,
                removed_ids,
            })
        }
        Ok(Err(err)) => map_bollard_err("prune_images", err),
        Err(_) => timeout_err("prune_images"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn split_image_repo_and_tag_handles_ports_tags_and_digests() {
        assert_eq!(split_image_repo_and_tag("nginx:1.27"), ("nginx", "1.27"));
        assert_eq!(split_image_repo_and_tag("nginx"), ("nginx", "latest"));
        assert_eq!(
            split_image_repo_and_tag("registry.example.com:5000/team/api:2.1"),
            ("registry.example.com:5000/team/api", "2.1")
        );
        assert_eq!(
            split_image_repo_and_tag("registry.example.com:5000/team/api"),
            ("registry.example.com:5000/team/api", "latest")
        );
        assert_eq!(
            split_image_repo_and_tag("ghcr.io/org/app@sha256:abcdef"),
            ("ghcr.io/org/app@sha256:abcdef", "")
        );
    }

    #[test]
    fn match_registry_auth_matches_host_and_dockerhub_without_leaking() {
        let regs = vec![
            EphemeralRegistryAuth {
                server_address: "https://ghcr.io".to_owned(),
                username: Some("octo".to_owned()),
                secret: Zeroizing::new("gh_secret_1".to_owned()),
                tls_verify: true,
            },
            EphemeralRegistryAuth {
                server_address: "https://index.docker.io/v1/".to_owned(),
                username: Some("hubuser".to_owned()),
                secret: Zeroizing::new("hub_secret_2".to_owned()),
                tls_verify: true,
            },
        ];

        let gh = match_registry_auth("ghcr.io/acme/app:1.0", &regs).unwrap();
        assert_eq!(gh.username.as_deref(), Some("octo"));
        let creds = to_bollard_credentials(gh);
        assert_eq!(creds.password.as_deref(), Some("gh_secret_1"));
        assert_eq!(creds.serveraddress.as_deref(), Some("https://ghcr.io"));

        let hub = match_registry_auth("nginx:1.27", &regs).unwrap();
        assert_eq!(hub.username.as_deref(), Some("hubuser"));

        assert!(match_registry_auth("quay.io/coreos/etcd:v3.5", &regs).is_none());
    }

    #[test]
    fn extract_registry_host_and_match_enforce_ipv6_and_port_bounds() {
        assert_eq!(
            extract_image_registry_host("[fd00:ec2::254]:5000/app:1").unwrap(),
            "[fd00:ec2::254]:5000"
        );
        assert_eq!(
            extract_image_registry_host("[fd00:ec2::254]/x:1").unwrap(),
            "[fd00:ec2::254]"
        );
        assert_eq!(
            extract_image_registry_host("169.254.169.254/latest/meta-data:1").unwrap(),
            "169.254.169.254"
        );
        assert_eq!(
            extract_image_registry_host("metadata.google.internal/x:1").unwrap(),
            "metadata.google.internal"
        );
        assert_eq!(
            extract_image_registry_host("library/nginx:1.27").unwrap(),
            "docker.io"
        );
        assert!(extract_image_registry_host("http://169.254.169.254/x:1").is_err());
        assert!(extract_image_registry_host("169.254.169.254:80").is_err());

        assert!(registry_hosts_match(
            "[2001:db8::1]:5000",
            "https://[2001:0db8::1]:5000"
        ));
        assert!(!registry_hosts_match(
            "registry.example.com:5000",
            "https://registry.example.com"
        ));
        assert!(!registry_hosts_match(
            "evil.example.com",
            "https://registry.example.com"
        ));
    }
}
