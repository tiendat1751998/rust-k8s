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
use common::{AgentResponse, DockerImageDto, DockerPruneReport, EphemeralRegistryAuth, ErrorCode};
use futures_util::StreamExt;
use tokio::sync::Semaphore;

use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};
use crate::docker_ops::validate_registry_ssrf;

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
    let image_host = extract_image_registry_host(image);
    registries
        .iter()
        .find(|auth| registry_hosts_match(image_host, &auth.server_address))
}

fn extract_image_registry_host(image: &str) -> &str {
    let trimmed = image.trim();
    if let Some((first, _rest)) = trimmed.split_once('/')
        && (first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost"))
    {
        return first;
    }
    "docker.io"
}

fn normalize_registry_host(raw: &str) -> &str {
    let trimmed = raw.trim();
    let no_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);
    no_scheme.split('/').next().unwrap_or(no_scheme)
}

fn is_docker_hub_host(host: &str) -> bool {
    matches!(
        host.to_ascii_lowercase().as_str(),
        "docker.io" | "index.docker.io" | "registry-1.docker.io"
    )
}

fn registry_hosts_match(image_host: &str, server_address: &str) -> bool {
    let norm_server = normalize_registry_host(server_address);
    image_host.eq_ignore_ascii_case(norm_server)
        || (is_docker_hub_host(image_host) && is_docker_hub_host(norm_server))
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

pub(crate) async fn pull_image_stream(
    docker: &Docker,
    image: &str,
    auth: Option<&EphemeralRegistryAuth>,
) -> Result<(), Box<AgentResponse>> {
    if let Some(reg) = auth {
        validate_registry_ssrf(&reg.server_address).await?;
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
            let images = list
                .into_iter()
                .take(200)
                .map(|img| DockerImageDto {
                    id: img.id,
                    repo_tags: img.repo_tags,
                    size_bytes: u64::try_from(img.size.max(0)).unwrap_or(0),
                    created_at: img.created,
                })
                .collect();
            AgentResponse::DockerImages(images)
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
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "invalid image reference".to_owned(),
        };
    }
    if let Some(ref reg) = registry
        && let Err(resp) = validate_registry_ssrf(&reg.server_address).await
    {
        return *resp;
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
}
