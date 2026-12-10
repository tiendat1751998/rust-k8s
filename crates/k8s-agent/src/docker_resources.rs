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
    is_reserved_network_name, is_valid_docker_name, validate_network_driver,
    validate_volume_driver,
};

use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};

pub(crate) async fn list_docker_volumes(docker: &Docker) -> AgentResponse {
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_volumes(None::<ListVolumesOptions<String>>),
    )
    .await
    {
        Ok(Ok(res)) => {
            let volumes = res
                .volumes
                .unwrap_or_default()
                .into_iter()
                .take(200)
                .map(map_volume_dto)
                .collect();
            AgentResponse::DockerVolumes(volumes)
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
            let networks = list.into_iter().take(200).map(map_network_dto).collect();
            AgentResponse::DockerNetworks(networks)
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
}
