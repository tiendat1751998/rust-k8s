//! `bollard` Docker image list/pull/remove/prune operations with ephemeral in-memory registry auth.

use std::collections::HashMap;
use std::net::IpAddr;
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
use crate::docker_ops::{validate_registry_auth, validate_registry_ssrf};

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

/// Extracts the registry host[:port] from an image reference, handling IPv6 brackets and rejecting malformed/SSRF forms.
pub fn extract_image_registry_host(image: &str) -> Result<&str, String> {
    let trimmed = image.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid image reference".to_owned());
    }
    if trimmed.contains("://")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
    {
        return Err("image reference must not contain URL scheme, query, or fragment".to_owned());
    }
    let name_part = match trimmed.split_once('@') {
        Some((name, digest)) => {
            if name.is_empty() || digest.is_empty() || digest.contains('@') {
                return Err("invalid image digest reference".to_owned());
            }
            name
        }
        None => trimmed,
    };

    if let Some((first, rest)) = name_part.split_once('/') {
        if first.is_empty() || rest.is_empty() || first.contains('@') {
            return Err("invalid image registry reference".to_owned());
        }
        if first.starts_with('[') {
            let Some(close_idx) = first.find(']') else {
                return Err("unclosed IPv6 bracket in image registry host".to_owned());
            };
            if close_idx <= 1 || first[1..close_idx].contains('[') {
                return Err("invalid IPv6 bracket syntax in image registry host".to_owned());
            }
            let suffix = &first[close_idx + 1..];
            if !suffix.is_empty()
                && (!suffix.starts_with(':')
                    || suffix.len() < 2
                    || !suffix[1..].bytes().all(|b| b.is_ascii_digit()))
            {
                return Err("invalid port syntax in IPv6 image registry host".to_owned());
            }
            return Ok(first);
        }
        if first.contains('[') || first.contains(']') {
            return Err("invalid bracket syntax in image registry host".to_owned());
        }
        if first.contains('.') || first.contains(':') || first.eq_ignore_ascii_case("localhost") {
            return Ok(first);
        }
        return Ok("docker.io");
    }

    if name_part.contains('[') || name_part.contains(']') || name_part.matches(':').count() > 1 {
        return Err("invalid bare image reference syntax".to_owned());
    }
    let bare_repo = name_part.split(':').next().unwrap_or(name_part);
    if bare_repo.parse::<IpAddr>().is_ok() || common::is_blocked_domain(bare_repo) {
        return Err(format!(
            "SSRF guard blocked bare image repository '{bare_repo}'"
        ));
    }
    Ok("docker.io")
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
