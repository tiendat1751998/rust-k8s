//! `bollard` Docker volume and network list/create/remove/prune operations.

use std::collections::{BTreeMap, HashMap};

use bollard::Docker;
use bollard::network::{
    CreateNetworkOptions, InspectNetworkOptions, ListNetworksOptions, PruneNetworksOptions,
};
use bollard::volume::{
    CreateVolumeOptions, ListVolumesOptions, PruneVolumesOptions, RemoveVolumeOptions,
};
use common::{
    AgentResponse, DockerNetworkDto, DockerPruneReport, DockerVolumeDto, ErrorCode,
    MAX_TUNNEL_FRAME_BYTES, is_reserved_network_name, is_valid_docker_name,
    validate_network_driver, validate_volume_driver,
};

use crate::docker_ops::truncate_utf8_bytes;
use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};

/// Maximum serialized JSON byte budget for Docker volume/network/image list RPC responses (`16 KiB` under `MAX_TUNNEL_FRAME_BYTES`).
pub const MAX_DOCKER_LIST_FRAME_BYTES: usize = MAX_TUNNEL_FRAME_BYTES - 16_384;
/// Maximum number of Docker label entries retained per volume/network list item.
pub const MAX_DOCKER_LABELS_PER_ITEM: usize = 32;
/// Maximum UTF-8 byte length per Docker label key in list responses.
pub const MAX_DOCKER_LABEL_KEY_BYTES: usize = 128;
/// Maximum UTF-8 byte length per Docker label value in list responses.
pub const MAX_DOCKER_LABEL_VAL_BYTES: usize = 512;
/// Maximum number of `repo_tags` entries retained per Docker image list item.
pub const MAX_DOCKER_REPO_TAGS: usize = 32;
/// Maximum UTF-8 byte length per `repo_tags` entry in Docker image list responses.
pub const MAX_DOCKER_REPO_TAG_BYTES: usize = 256;

/// Deterministically bounds Docker label maps (`<= 32` sorted entries, keys `<= 128B`, values `<= 512B`).
pub(crate) fn compact_docker_labels<I>(raw: I) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (String, String)>,
{
    let sorted: BTreeMap<String, String> = raw.into_iter().collect();
    let mut out = BTreeMap::new();
    for (k, v) in sorted {
        if out.len() >= MAX_DOCKER_LABELS_PER_ITEM {
            break;
        }
        let key = truncate_utf8_bytes(&k, MAX_DOCKER_LABEL_KEY_BYTES);
        let val = truncate_utf8_bytes(&v, MAX_DOCKER_LABEL_VAL_BYTES);
        out.insert(key, val);
    }
    out
}

/// Deterministically bounds Docker image `repo_tags` (`<= 32` entries, each `<= 256B` UTF-8 safe).
pub(crate) fn compact_docker_repo_tags(raw: Vec<String>) -> Vec<String> {
    raw.into_iter()
        .take(MAX_DOCKER_REPO_TAGS)
        .map(|t| truncate_utf8_bytes(&t, MAX_DOCKER_REPO_TAG_BYTES))
        .collect()
}

/// Packs Docker list items in `O(N)` so the resulting `AgentResponse` strictly stays within `MAX_DOCKER_LIST_FRAME_BYTES`.
pub(crate) fn pack_docker_list_within_frame<T, F>(items: Vec<T>, build_resp: F) -> AgentResponse
where
    T: serde::Serialize,
    F: Fn(Vec<T>, bool, u64) -> AgentResponse,
{
    let raw_len = items.len();
    let total_count = u64::try_from(raw_len).unwrap_or(u64::MAX);
    // Measure envelope with `truncated = false` (`"false"` is 1 byte longer than `"true"`, giving a safe upper bound).
    let envelope_bytes =
        serde_json::to_vec(&build_resp(Vec::new(), false, total_count)).map_or(128, |v| v.len());
    let mut running_bytes = envelope_bytes;
    let mut kept = Vec::with_capacity(raw_len.min(256));

    for item in items {
        let Ok(item_len) = serde_json::to_vec(&item).map(|v| v.len()) else {
            break;
        };
        let sep = usize::from(!kept.is_empty());
        if running_bytes.saturating_add(sep).saturating_add(item_len) > MAX_DOCKER_LIST_FRAME_BYTES
        {
            break;
        }
        running_bytes = running_bytes.saturating_add(sep).saturating_add(item_len);
        kept.push(item);
    }

    let truncated = kept.len() < raw_len;
    let mut resp = build_resp(kept, truncated, total_count);
    if serde_json::to_vec(&resp).is_ok_and(|b| b.len() > MAX_DOCKER_LIST_FRAME_BYTES) {
        resp = build_resp(Vec::new(), raw_len > 0, total_count);
    }
    resp
}

pub(crate) async fn list_docker_volumes(docker: &Docker) -> AgentResponse {
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_volumes(None::<ListVolumesOptions<String>>),
    )
    .await
    {
        Ok(Ok(res)) => {
            let volumes: Vec<DockerVolumeDto> = res
                .volumes
                .unwrap_or_default()
                .into_iter()
                .map(map_volume_dto_compacted)
                .collect();
            pack_docker_list_within_frame(volumes, |volumes, truncated, total_count| {
                AgentResponse::DockerVolumes {
                    volumes,
                    truncated,
                    total_count,
                }
            })
        }
        Ok(Err(err)) => map_bollard_err("list_volumes", err),
        Err(_) => timeout_err("list_volumes"),
    }
}

pub(crate) async fn create_docker_volume(
    docker: &Docker,
    name: String,
    driver: Option<String>,
    labels: BTreeMap<String, String>,
) -> AgentResponse {
    let trimmed_name = name.trim().to_owned();
    if !is_valid_docker_name(&trimmed_name) {
        return invalid_in("invalid docker volume name");
    }
    let clean_driver = driver.as_deref().map(|d| d.trim().to_owned());
    if let Err(msg) = validate_volume_driver(clean_driver.as_deref()) {
        return invalid_in(&msg);
    }
    if labels.len() > 64 {
        return invalid_in("too many volume labels");
    }
    if labels.keys().any(|k| is_reserved_k8sagents_label(k)) {
        return invalid_in(
            "volume labels starting with 'com.k8sagents.', 'com.docker.compose.', or 'com.docker.volume.anonymous' are reserved",
        );
    }

    let opts = CreateVolumeOptions {
        name: trimmed_name,
        driver: clean_driver.unwrap_or_else(|| "local".to_owned()),
        driver_opts: HashMap::new(),
        labels: labels.into_iter().collect(),
    };
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.create_volume(opts)).await {
        Ok(Ok(vol)) => AgentResponse::DockerVolumeCreated(map_volume_dto(vol)),
        Ok(Err(err)) => map_bollard_err("create_volume", err),
        Err(_) => timeout_err("create_volume"),
    }
}

pub(crate) async fn remove_docker_volume(
    docker: &Docker,
    name: &str,
    force: bool,
) -> AgentResponse {
    let trimmed = name.trim();
    if !is_valid_docker_name(trimmed) {
        return invalid_in("invalid docker volume name");
    }
    let opts = Some(RemoveVolumeOptions { force });
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_volume(trimmed, opts)).await {
        Ok(Ok(())) => AgentResponse::DockerVolumeRemoved {
            name: trimmed.to_owned(),
        },
        Ok(Err(err)) => map_bollard_err("remove_volume", err),
        Err(_) => timeout_err("remove_volume"),
    }
}

pub(crate) async fn prune_docker_volumes(docker: &Docker) -> AgentResponse {
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.prune_volumes(None::<PruneVolumesOptions<String>>),
    )
    .await
    {
        Ok(Ok(res)) => {
            let removed_ids = res.volumes_deleted.unwrap_or_default();
            let removed_count = removed_ids.len() as u64;
            let reclaimed_bytes =
                u64::try_from(res.space_reclaimed.unwrap_or(0).max(0)).unwrap_or(0);
            AgentResponse::DockerPruned(DockerPruneReport {
                removed_count,
                reclaimed_bytes,
                removed_ids,
            })
        }
        Ok(Err(err)) => map_bollard_err("prune_volumes", err),
        Err(_) => timeout_err("prune_volumes"),
    }
}

pub(crate) async fn list_docker_networks(docker: &Docker) -> AgentResponse {
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_networks(None::<ListNetworksOptions<String>>),
    )
    .await
    {
        Ok(Ok(list)) => {
            let networks: Vec<DockerNetworkDto> =
                list.into_iter().map(map_network_dto_compacted).collect();
            pack_docker_list_within_frame(networks, |networks, truncated, total_count| {
                AgentResponse::DockerNetworks {
                    networks,
                    truncated,
                    total_count,
                }
            })
        }
        Ok(Err(err)) => map_bollard_err("list_networks", err),
        Err(_) => timeout_err("list_networks"),
    }
}

pub(crate) async fn create_docker_network(
    docker: &Docker,
    name: String,
    driver: Option<String>,
    internal: bool,
    attachable: bool,
    labels: BTreeMap<String, String>,
) -> AgentResponse {
    let trimmed_name = name.trim().to_owned();
    if !is_valid_docker_name(&trimmed_name) || is_reserved_network_name(&trimmed_name) {
        return invalid_in("invalid or reserved docker network name");
    }
    let clean_driver = driver.as_deref().map(|d| d.trim().to_owned());
    if let Err(msg) = validate_network_driver(clean_driver.as_deref()) {
        return invalid_in(&msg);
    }
    if labels.len() > 64 {
        return invalid_in("too many network labels");
    }
    if labels.keys().any(|k| is_reserved_k8sagents_label(k)) {
        return invalid_in(
            "network labels starting with 'com.k8sagents.', 'com.docker.compose.', or 'com.docker.volume.anonymous' are reserved",
        );
    }

    let driver_val = clean_driver.unwrap_or_else(|| "bridge".to_owned());
    let opts = CreateNetworkOptions {
        name: trimmed_name.clone(),
        check_duplicate: true,
        driver: driver_val.clone(),
        internal,
        attachable,
        labels: labels.clone().into_iter().collect(),
        ..Default::default()
    };
    let created = match tokio::time::timeout(DOCKER_TIMEOUT, docker.create_network(opts)).await {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return map_bollard_err("create_network", err),
        Err(_) => return timeout_err("create_network"),
    };

    let dto = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.inspect_network(&created.id, None::<InspectNetworkOptions<String>>),
    )
    .await
    {
        Ok(Ok(net)) => map_network_dto(net),
        _ => DockerNetworkDto {
            id: created.id,
            name: trimmed_name,
            driver: driver_val,
            scope: "local".to_owned(),
            internal,
            attachable,
            containers_count: 0,
            labels,
        },
    };
    AgentResponse::DockerNetworkCreated(dto)
}

pub(crate) async fn remove_docker_network(docker: &Docker, id_or_name: &str) -> AgentResponse {
    let trimmed = id_or_name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || is_reserved_network_name(trimmed) {
        return invalid_in("invalid or reserved docker network id_or_name");
    }
    if let Ok(Ok(net)) = tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.inspect_network(trimmed, None::<InspectNetworkOptions<String>>),
    )
    .await
        && net.name.as_deref().is_some_and(is_reserved_network_name)
    {
        return invalid_in("built-in bridge/host/none networks cannot be removed");
    }

    match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_network(trimmed)).await {
        Ok(Ok(())) => AgentResponse::DockerNetworkRemoved {
            id_or_name: trimmed.to_owned(),
        },
        Ok(Err(err)) => map_bollard_err("remove_network", err),
        Err(_) => timeout_err("remove_network"),
    }
}

pub(crate) async fn prune_docker_networks(docker: &Docker) -> AgentResponse {
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.prune_networks(None::<PruneNetworksOptions<String>>),
    )
    .await
    {
        Ok(Ok(res)) => {
            let removed_ids = res.networks_deleted.unwrap_or_default();
            let removed_count = removed_ids.len() as u64;
            AgentResponse::DockerPruned(DockerPruneReport {
                removed_count,
                reclaimed_bytes: 0,
                removed_ids,
            })
        }
        Ok(Err(err)) => map_bollard_err("prune_networks", err),
        Err(_) => timeout_err("prune_networks"),
    }
}

fn map_volume_dto(vol: bollard::models::Volume) -> DockerVolumeDto {
    let scope = vol
        .scope
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "local".to_owned());
    DockerVolumeDto {
        name: vol.name,
        driver: vol.driver,
        mountpoint: vol.mountpoint,
        created_at: vol.created_at,
        labels: vol.labels.into_iter().collect(),
        scope,
    }
}

fn map_volume_dto_compacted(vol: bollard::models::Volume) -> DockerVolumeDto {
    let mut dto = map_volume_dto(vol);
    dto.labels = compact_docker_labels(dto.labels);
    dto
}

fn map_network_dto(net: bollard::models::Network) -> DockerNetworkDto {
    DockerNetworkDto {
        id: net.id.unwrap_or_default(),
        name: net.name.unwrap_or_default(),
        driver: net.driver.unwrap_or_default(),
        scope: net.scope.unwrap_or_else(|| "local".to_owned()),
        internal: net.internal.unwrap_or(false),
        attachable: net.attachable.unwrap_or(false),
        containers_count: u64::try_from(net.containers.map(|m| m.len()).unwrap_or(0)).unwrap_or(0),
        labels: net.labels.unwrap_or_default().into_iter().collect(),
    }
}

fn map_network_dto_compacted(net: bollard::models::Network) -> DockerNetworkDto {
    let mut dto = map_network_dto(net);
    dto.labels = compact_docker_labels(dto.labels);
    dto
}

pub(crate) fn is_reserved_k8sagents_label(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    lower.starts_with("com.k8sagents.")
        || lower.starts_with("com.docker.compose.")
        || lower == "com.docker.volume.anonymous"
}

fn invalid_in(msg: &str) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::InvalidInput,
        message: msg.to_owned(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn validates_volume_and_network_drivers_and_reserved_names() {
        assert!(validate_volume_driver(None).is_ok());
        assert!(validate_volume_driver(Some("local")).is_ok());
        assert!(validate_volume_driver(Some("nfs")).is_err());

        assert!(validate_network_driver(None).is_ok());
        assert!(validate_network_driver(Some("bridge")).is_ok());
        assert!(validate_network_driver(Some("overlay")).is_ok());
        assert!(validate_network_driver(Some("macvlan")).is_err());

        assert!(is_reserved_network_name("bridge"));
        assert!(is_reserved_network_name("HOST"));
        assert!(is_reserved_network_name("none"));
        assert!(!is_reserved_network_name("app-net"));

        assert!(is_reserved_k8sagents_label("com.k8sagents.stack"));
        assert!(is_reserved_k8sagents_label("COM.K8SAGENTS.MANAGED"));
        assert!(is_reserved_k8sagents_label(" com.k8sagents.custom"));
        assert!(is_reserved_k8sagents_label("com.docker.compose.project"));
        assert!(is_reserved_k8sagents_label("COM.DOCKER.COMPOSE.SERVICE"));
        assert!(is_reserved_k8sagents_label("com.docker.volume.anonymous"));
        assert!(!is_reserved_k8sagents_label("com.example.stack"));
    }

    #[test]
    fn compacts_multibyte_utf8_labels_and_repo_tags_safely_at_byte_boundaries() {
        // 4-byte emoji ('🦀' = 4 bytes) straddling exact byte caps 128, 512, and 256.
        let key_straddle = format!("{}🦀tail", "k".repeat(MAX_DOCKER_LABEL_KEY_BYTES - 2));
        let val_straddle = format!("{}🦀tail", "v".repeat(MAX_DOCKER_LABEL_VAL_BYTES - 1));
        let labels = compact_docker_labels([(key_straddle, val_straddle)]);
        assert_eq!(labels.len(), 1);
        let (k, v) = labels.iter().next().unwrap();
        assert_eq!(k.len(), MAX_DOCKER_LABEL_KEY_BYTES - 2);
        assert_eq!(v.len(), MAX_DOCKER_LABEL_VAL_BYTES - 1);
        assert!(k.is_char_boundary(k.len()));
        assert!(v.is_char_boundary(v.len()));
        assert!(!k.contains('🦀'));
        assert!(!v.contains('🦀'));

        let tag_straddle = format!("{}🦀:v1", "t".repeat(MAX_DOCKER_REPO_TAG_BYTES - 3));
        let tags = compact_docker_repo_tags(vec![tag_straddle; MAX_DOCKER_REPO_TAGS + 5]);
        assert_eq!(tags.len(), MAX_DOCKER_REPO_TAGS);
        for t in &tags {
            assert_eq!(t.len(), MAX_DOCKER_REPO_TAG_BYTES - 3);
            assert!(t.is_char_boundary(t.len()));
            assert!(!t.contains('🦀'));
        }
    }
}
