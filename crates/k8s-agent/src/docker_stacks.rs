//! Declarative label-tracked Docker Compose stack reconciler (`DeployDockerStack`, `InspectDockerStack`, `RemoveDockerStack`).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bollard::Docker;
use bollard::container::{
    Config, CreateContainerOptions, ListContainersOptions, NetworkingConfig,
    RemoveContainerOptions, StartContainerOptions, StopContainerOptions,
};
use bollard::models::{
    ContainerSummary, EndpointSettings, HostConfig, Mount, MountTypeEnum, PortBinding, PortMap,
    RestartPolicy, RestartPolicyNameEnum,
};
use bollard::network::{ConnectNetworkOptions, CreateNetworkOptions, ListNetworksOptions};
use bollard::volume::{CreateVolumeOptions, ListVolumesOptions, RemoveVolumeOptions};
use common::{
    AgentResponse, DockerMountKind, DockerMountSpec, DockerPortPublishSpec,
    DockerStackInspectReport, DockerStackServiceSpec, DockerStackServiceStatus, DockerStackSpec,
    EphemeralRegistryAuth, ErrorCode, is_reserved_network_name, is_valid_docker_name, sha256_hex,
    validate_network_driver, validate_safe_bind_source, validate_volume_driver,
};
use serde::Serialize;
use tokio::sync::Semaphore;

use crate::backup::path_jail::validate_contained_path;
use crate::docker_images::{
    ensure_image_present_for_stack, extract_image_registry_host, match_registry_auth,
};
use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};
use crate::docker_ops::{map_path_jail_err, validate_registry_auth, validate_registry_ssrf};
use crate::docker_resources::is_reserved_k8sagents_label;
use crate::docker_volume_policy::{NamedVolumeVerifyMode, verify_named_volumes_policy};

pub const LABEL_MANAGED: &str = "com.k8sagents.managed";
pub const LABEL_STACK: &str = "com.k8sagents.stack";
pub const LABEL_SERVICE: &str = "com.k8sagents.service";
pub const LABEL_SPEC_HASH: &str = "com.k8sagents.spec_hash";
pub const LABEL_STACK_HASH: &str = "com.k8sagents.stack_hash";

#[derive(Serialize)]
struct ServiceTemplateHashInput<'a> {
    service_name: &'a str,
    image: &'a str,
    command: &'a [String],
    environment: &'a BTreeMap<String, String>,
    ports: &'a [DockerPortPublishSpec],
    volumes: &'a [DockerMountSpec],
    networks: &'a [String],
    restart_policy: Option<&'a str>,
    labels: &'a BTreeMap<String, String>,
    memory_limit_bytes: Option<u64>,
    nano_cpus: Option<u64>,
}

/// Computes canonical SHA-256 of a service container template (excluding `replicas` so scaling keeps matching replicas).
pub fn compute_service_spec_sha256(
    service_name: &str,
    svc: &DockerStackServiceSpec,
) -> Result<String, String> {
    let input = ServiceTemplateHashInput {
        service_name,
        image: &svc.image,
        command: &svc.command,
        environment: &svc.environment,
        ports: &svc.ports,
        volumes: &svc.volumes,
        networks: &svc.networks,
        restart_policy: svc.restart_policy.as_deref(),
        labels: &svc.labels,
        memory_limit_bytes: svc.memory_limit_bytes,
        nano_cpus: svc.nano_cpus,
    };
    let bytes = serde_json::to_vec(&input)
        .map_err(|err| format!("failed serializing service spec for hash: {err}"))?;
    Ok(sha256_hex(&bytes))
}

struct PreparedServiceConfig {
    service_name: String,
    spec_hash: String,
    desired_replicas: u16,
    image: String,
    config: Config<String>,
    extra_networks: Vec<String>,
}

/// Validates mounts against `AGENT_ALLOWED_VOLUME_ROOTS` and runtime socket denylist, building Docker [`Mount`]s.
pub fn validate_and_resolve_service_mounts(
    svc_name: &str,
    svc: &DockerStackServiceSpec,
    stack_name: &str,
    spec: &DockerStackSpec,
    allowed_volume_roots: &[PathBuf],
) -> Result<Vec<Mount>, Box<AgentResponse>> {
    let mut mounts = Vec::with_capacity(svc.volumes.len());
    for m in &svc.volumes {
        match m.kind {
            DockerMountKind::Bind => {
                if let Err(msg) = validate_safe_bind_source(&m.source) {
                    return Err(invalid_in(format!("service '{svc_name}': {msg}")));
                }
                if allowed_volume_roots.is_empty() {
                    return Err(invalid_in(format!(
                        "service '{svc_name}' bind mount '{}' rejected: AGENT_ALLOWED_VOLUME_ROOTS is empty",
                        m.source
                    )));
                }
                let jailed = validate_contained_path(
                    Path::new(&m.source),
                    allowed_volume_roots,
                    "AGENT_ALLOWED_VOLUME_ROOTS",
                )
                .map_err(map_path_jail_err)?;
                let jailed_str = jailed.to_string_lossy().into_owned();
                #[cfg(unix)]
                if let Err(msg) = validate_safe_bind_source(&jailed_str) {
                    return Err(invalid_in(format!(
                        "service '{svc_name}' resolved bind mount rejected: {msg}"
                    )));
                }
                mounts.push(Mount {
                    target: Some(m.target.clone()),
                    source: Some(jailed_str),
                    typ: Some(MountTypeEnum::BIND),
                    read_only: Some(m.read_only),
                    ..Default::default()
                });
            }
            DockerMountKind::Volume => {
                if !is_valid_docker_name(&m.source) {
                    return Err(invalid_in(format!(
                        "service '{svc_name}' invalid named volume '{}'",
                        m.source
                    )));
                }
                let is_external = spec.volumes.get(&m.source).is_some_and(|v| v.external);
                let vol_name = if is_external {
                    m.source.clone()
                } else {
                    format!("{stack_name}_{}", m.source)
                };
                mounts.push(Mount {
                    target: Some(m.target.clone()),
                    source: Some(vol_name),
                    typ: Some(MountTypeEnum::VOLUME),
                    read_only: Some(m.read_only),
                    ..Default::default()
                });
            }
        }
    }
    Ok(mounts)
}

/// Builds a hardened [`HostConfig`] and enforces non-privileged, non-host-namespace, socket-free invariants.
pub fn build_safe_host_config(
    svc_name: &str,
    svc: &DockerStackServiceSpec,
    mounts: Vec<Mount>,
    primary_network: Option<String>,
) -> Result<HostConfig, Box<AgentResponse>> {
    if let Some(ref net) = primary_network
        && is_reserved_network_name(net)
    {
        return Err(invalid_in(format!(
            "service '{svc_name}' forbids reserved network_mode '{net}'"
        )));
    }
    let port_bindings = build_port_bindings(&svc.ports);
    let restart_policy = svc
        .restart_policy
        .as_deref()
        .map(parse_restart_policy)
        .transpose()
        .map_err(invalid_in)?;
    let memory = svc
        .memory_limit_bytes
        .map(|b| i64::try_from(b).map_err(|_| invalid_in("memory_limit_bytes overflows i64")))
        .transpose()?;
    let nano_cpus = svc
        .nano_cpus
        .map(|c| i64::try_from(c).map_err(|_| invalid_in("nano_cpus overflows i64")))
        .transpose()?;

    let host_config = HostConfig {
        privileged: Some(false),
        cap_add: None,
        pid_mode: None,
        ipc_mode: None,
        uts_mode: None,
        userns_mode: None,
        network_mode: primary_network,
        mounts: (!mounts.is_empty()).then_some(mounts),
        port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
        restart_policy,
        memory,
        nano_cpus,
        ..Default::default()
    };
    verify_host_config_invariants(svc_name, &host_config)?;
    Ok(host_config)
}

/// Verifies zero privileged mode, zero host namespaces, zero dangerous capabilities, and zero socket bind mounts.
pub fn verify_host_config_invariants(
    svc_name: &str,
    host_config: &HostConfig,
) -> Result<(), Box<AgentResponse>> {
    if host_config.privileged == Some(true) {
        return Err(invalid_in(format!(
            "service '{svc_name}' privileged containers are forbidden"
        )));
    }
    for (field, val) in [
        ("network_mode", host_config.network_mode.as_deref()),
        ("pid_mode", host_config.pid_mode.as_deref()),
        ("ipc_mode", host_config.ipc_mode.as_deref()),
        ("uts_mode", host_config.uts_mode.as_deref()),
        ("userns_mode", host_config.userns_mode.as_deref()),
    ] {
        if let Some(mode) = val {
            let norm = mode.trim().to_ascii_lowercase();
            if norm == "host"
                || norm.starts_with("host:")
                || norm.starts_with("container:")
                || norm.starts_with("ns:")
                || norm.starts_with("service:")
            {
                return Err(invalid_in(format!(
                    "service '{svc_name}' forbids {field} '{mode}'"
                )));
            }
        }
    }
    if host_config.cap_add.as_ref().is_some_and(|c| !c.is_empty()) {
        return Err(invalid_in(format!(
            "service '{svc_name}' cap_add is forbidden"
        )));
    }
    if let Some(ref mounts) = host_config.mounts {
        for m in mounts {
            if m.typ == Some(MountTypeEnum::BIND) {
                let src = m.source.as_deref().unwrap_or("");
                let lower = src.to_ascii_lowercase();
                if ["docker.sock", "containerd.sock", "crio.sock", "podman.sock"]
                    .iter()
                    .any(|s| lower.ends_with(s))
                {
                    return Err(invalid_in(format!(
                        "service '{svc_name}' runtime socket bind mount '{src}' is forbidden"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn deploy_docker_stack(
    docker: &Docker,
    op_sem: &Arc<Semaphore>,
    stack_name: &str,
    spec_sha256: &str,
    spec: DockerStackSpec,
    registries: Vec<EphemeralRegistryAuth>,
    allowed_volume_roots: &[PathBuf],
    allow_existing_volumes: bool,
    allow_privileged_ports: bool,
) -> AgentResponse {
    if let Err(resp) = validate_deploy_inputs(stack_name, spec_sha256, &spec) {
        return *resp;
    }
    if spec.has_privileged_ports() && !allow_privileged_ports {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: "stack exposes privileged host_port (< 1024); requires explicit allow_privileged_ports=true".to_owned(),
        };
    }
    for reg in &registries {
        if let Err(resp) = validate_registry_auth(reg).await {
            return *resp;
        }
    }
    let mut checked_image_hosts = BTreeSet::new();
    for svc in spec.services.values() {
        let image_host = match extract_image_registry_host(&svc.image) {
            Ok(h) => h,
            Err(msg) => return *invalid_in(msg),
        };
        if checked_image_hosts.insert(image_host)
            && let Err(resp) = validate_registry_ssrf(image_host).await
        {
            return *resp;
        }
    }
    let prepared = match prepare_all_services(stack_name, spec_sha256, &spec, allowed_volume_roots)
    {
        Ok(list) => list,
        Err(resp) => return *resp,
    };

    let Ok(_permit) = Arc::clone(op_sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "docker operation semaphore closed".to_owned(),
        };
    };

    let existing = match list_stack_containers(docker, stack_name).await {
        Ok(list) => list,
        Err(resp) => return *resp,
    };

    let named_volumes = collect_stack_named_volumes(stack_name, &spec);
    if !named_volumes.is_empty()
        && let Err((code, message)) = verify_named_volumes_policy(
            docker,
            &named_volumes,
            allow_existing_volumes,
            Some(stack_name),
            NamedVolumeVerifyMode::CreateOrDeploy,
        )
        .await
    {
        return AgentResponse::Error { code, message };
    }

    if let Err(resp) = ensure_stack_networks(docker, stack_name, &spec).await {
        return *resp;
    }
    if let Err(resp) = ensure_stack_volumes(docker, stack_name, &spec).await {
        return *resp;
    }

    let plan = compute_reconcile_plan(stack_name, &prepared, existing);

    // Pull missing/updated service images BEFORE tearing down running containers.
    let mut pulled_images = BTreeSet::new();
    for item in &prepared {
        if plan.services_needing_pull.contains(&item.service_name)
            && pulled_images.insert(item.image.clone())
        {
            let auth = match_registry_auth(&item.image, &registries);
            if let Err(resp) = ensure_image_present_for_stack(docker, &item.image, auth).await {
                return *resp;
            }
        }
    }
    drop(registries);

    for (cid, state) in &plan.to_remove {
        if let Err(resp) = stop_and_remove_container(docker, cid, state).await {
            return *resp;
        }
    }

    for item in &prepared {
        let Some(missing_indices) = plan.to_create.get(&item.service_name) else {
            continue;
        };
        for &idx in missing_indices {
            let cname = format!("{stack_name}-{}-{idx}", item.service_name);
            let opts = CreateContainerOptions {
                name: cname.as_str(),
                platform: None,
            };
            let created = match tokio::time::timeout(
                DOCKER_TIMEOUT,
                docker.create_container(Some(opts), item.config.clone()),
            )
            .await
            {
                Ok(Ok(res)) => res,
                Ok(Err(err)) => return map_bollard_err("create_container", err),
                Err(_) => return timeout_err("create_container"),
            };

            for net in &item.extra_networks {
                let conn_opts = ConnectNetworkOptions {
                    container: created.id.as_str(),
                    endpoint_config: EndpointSettings {
                        aliases: Some(vec![item.service_name.clone()]),
                        ..Default::default()
                    },
                };
                if let Err(resp) = match tokio::time::timeout(
                    DOCKER_TIMEOUT,
                    docker.connect_network(net, conn_opts),
                )
                .await
                {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(err)) => Err(map_bollard_err("connect_network", err)),
                    Err(_) => Err(timeout_err("connect_network")),
                } {
                    cleanup_failed_create(docker, &created.id).await;
                    return resp;
                }
            }

            match tokio::time::timeout(
                DOCKER_TIMEOUT,
                docker.start_container(&created.id, None::<StartContainerOptions<String>>),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    cleanup_failed_create(docker, &created.id).await;
                    return map_bollard_err("start_container", err);
                }
                Err(_) => {
                    cleanup_failed_create(docker, &created.id).await;
                    return timeout_err("start_container");
                }
            }
        }
    }

    let post_containers = match list_stack_containers(docker, stack_name).await {
        Ok(list) => list,
        Err(resp) => return *resp,
    };

    let mut svc_reports = Vec::with_capacity(prepared.len());
    let mut all_running = true;
    for item in &prepared {
        let mut running_replicas: u16 = 0;
        let mut container_ids = Vec::new();
        for c in &post_containers {
            let svc_label = c
                .labels
                .as_ref()
                .and_then(|l| l.get(LABEL_SERVICE))
                .map(String::as_str);
            if svc_label == Some(item.service_name.as_str()) {
                if let Some(ref cid) = c.id {
                    container_ids.push(cid.clone());
                }
                if c.state
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("running"))
                {
                    running_replicas = running_replicas.saturating_add(1);
                }
            }
        }
        let status = if running_replicas >= item.desired_replicas {
            "running"
        } else {
            all_running = false;
            "degraded"
        };
        svc_reports.push(DockerStackServiceStatus {
            name: item.service_name.clone(),
            image: item.image.clone(),
            desired_replicas: item.desired_replicas,
            running_replicas,
            status: status.to_owned(),
            container_ids,
        });
    }

    AgentResponse::DockerStackDeployed(DockerStackInspectReport {
        stack_name: stack_name.to_owned(),
        spec_sha256: spec_sha256.to_owned(),
        services: svc_reports,
        status: if all_running { "running" } else { "degraded" }.to_owned(),
    })
}

pub(crate) async fn inspect_docker_stack(docker: &Docker, stack_name: &str) -> AgentResponse {
    let trimmed = stack_name.trim();
    if !is_valid_docker_name(trimmed) {
        return *invalid_in("invalid stack_name");
    }
    let containers = match list_stack_containers(docker, trimmed).await {
        Ok(list) => list,
        Err(resp) => return *resp,
    };
    if containers.is_empty() {
        return AgentResponse::DockerStackInspected(DockerStackInspectReport {
            stack_name: trimmed.to_owned(),
            spec_sha256: String::new(),
            services: Vec::new(),
            status: "stopped".to_owned(),
        });
    }

    let mut spec_sha256 = String::new();
    let mut by_service: BTreeMap<String, Vec<&ContainerSummary>> = BTreeMap::new();
    for c in &containers {
        if spec_sha256.is_empty()
            && let Some(hash) = c
                .labels
                .as_ref()
                .and_then(|l| l.get(LABEL_STACK_HASH))
                .filter(|s| !s.is_empty())
        {
            spec_sha256 = hash.clone();
        }
        let svc_name = c
            .labels
            .as_ref()
            .and_then(|l| l.get(LABEL_SERVICE))
            .cloned()
            .unwrap_or_else(|| "unknown".to_owned());
        by_service.entry(svc_name).or_default().push(c);
    }

    let mut services = Vec::with_capacity(by_service.len());
    let mut total_desired: u32 = 0;
    let mut total_running: u32 = 0;
    for (svc_name, group) in by_service {
        let desired = u16::try_from(group.len()).unwrap_or(u16::MAX);
        let mut running: u16 = 0;
        let mut image = String::new();
        let mut container_ids = Vec::with_capacity(group.len());
        for c in group {
            if image.is_empty()
                && let Some(ref img) = c.image
            {
                image = img.clone();
            }
            if let Some(ref cid) = c.id {
                container_ids.push(cid.clone());
            }
            if c.state
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("running"))
            {
                running = running.saturating_add(1);
            }
        }
        total_desired += u32::from(desired);
        total_running += u32::from(running);
        let svc_status = if running >= desired && desired > 0 {
            "running"
        } else if running > 0 {
            "degraded"
        } else {
            "stopped"
        };
        services.push(DockerStackServiceStatus {
            name: svc_name,
            image,
            desired_replicas: desired,
            running_replicas: running,
            status: svc_status.to_owned(),
            container_ids,
        });
    }

    let stack_status = if total_desired > 0 && total_running >= total_desired {
        "running"
    } else if total_running > 0 {
        "degraded"
    } else {
        "stopped"
    };
    AgentResponse::DockerStackInspected(DockerStackInspectReport {
        stack_name: trimmed.to_owned(),
        spec_sha256,
        services,
        status: stack_status.to_owned(),
    })
}

pub(crate) async fn remove_docker_stack(
    docker: &Docker,
    op_sem: &Arc<Semaphore>,
    stack_name: &str,
    remove_volumes: bool,
) -> AgentResponse {
    let trimmed = stack_name.trim();
    if !is_valid_docker_name(trimmed) {
        return *invalid_in("invalid stack_name");
    }
    let Ok(_permit) = Arc::clone(op_sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "docker operation semaphore closed".to_owned(),
        };
    };

    let containers = match list_stack_containers(docker, trimmed).await {
        Ok(list) => list,
        Err(resp) => return *resp,
    };
    let mut removed_containers: u32 = 0;
    for c in containers {
        let Some(cid) = c.id else {
            continue;
        };
        let state = c.state.unwrap_or_default();
        if let Err(resp) = stop_and_remove_container(docker, &cid, &state).await {
            return *resp;
        }
        removed_containers = removed_containers.saturating_add(1);
    }

    let mut net_filters = HashMap::new();
    net_filters.insert("label".to_owned(), vec![format!("{LABEL_STACK}={trimmed}")]);
    let nets = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_networks(Some(ListNetworksOptions {
            filters: net_filters,
        })),
    )
    .await
    {
        Ok(Ok(list)) => list,
        Ok(Err(err)) => return map_bollard_err("list_stack_networks", err),
        Err(_) => return timeout_err("list_stack_networks"),
    };
    let mut removed_networks: u32 = 0;
    for net in nets {
        let is_managed_for_stack = net.labels.as_ref().is_some_and(|l| {
            l.get(LABEL_MANAGED).map(String::as_str) == Some("true")
                && l.get(LABEL_STACK).map(String::as_str) == Some(trimmed)
        });
        if !is_managed_for_stack {
            continue;
        }
        let Some(net_name) = net.name.as_deref().or(net.id.as_deref()) else {
            continue;
        };
        if is_reserved_network_name(net_name) {
            continue;
        }
        let target = net.id.as_deref().unwrap_or(net_name);
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_network(target)).await {
            Ok(Ok(())) => removed_networks = removed_networks.saturating_add(1),
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            })) => {}
            Ok(Err(err)) => return map_bollard_err("remove_stack_network", err),
            Err(_) => return timeout_err("remove_stack_network"),
        }
    }

    let mut removed_volumes: u32 = 0;
    if remove_volumes {
        let mut vol_filters = HashMap::new();
        vol_filters.insert("label".to_owned(), vec![format!("{LABEL_STACK}={trimmed}")]);
        let vols = match tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.list_volumes(Some(ListVolumesOptions {
                filters: vol_filters,
            })),
        )
        .await
        {
            Ok(Ok(res)) => res.volumes.unwrap_or_default(),
            Ok(Err(err)) => return map_bollard_err("list_stack_volumes", err),
            Err(_) => return timeout_err("list_stack_volumes"),
        };
        for vol in vols {
            let is_managed_for_stack = vol.labels.get(LABEL_MANAGED).map(String::as_str)
                == Some("true")
                && vol.labels.get(LABEL_STACK).map(String::as_str) == Some(trimmed);
            if is_managed_for_stack {
                let opts = Some(RemoveVolumeOptions { force: true });
                match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_volume(&vol.name, opts))
                    .await
                {
                    Ok(Ok(())) => removed_volumes = removed_volumes.saturating_add(1),
                    Ok(Err(bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    })) => {}
                    Ok(Err(err)) => return map_bollard_err("remove_stack_volume", err),
                    Err(_) => return timeout_err("remove_stack_volume"),
                }
            }
        }
    }

    AgentResponse::DockerStackRemoved {
        stack_name: trimmed.to_owned(),
        removed_containers,
        removed_networks,
        removed_volumes,
    }
}

pub(crate) fn validate_deploy_inputs(
    stack_name: &str,
    spec_sha256: &str,
    spec: &DockerStackSpec,
) -> Result<(), Box<AgentResponse>> {
    if !is_valid_docker_name(stack_name) {
        return Err(invalid_in("invalid stack_name"));
    }
    if spec_sha256.len() != 64 || !spec_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid_in("invalid spec_sha256"));
    }
    if spec.services.is_empty() {
        return Err(invalid_in("stack spec must define at least 1 service"));
    }
    spec.validate_bounds().map_err(invalid_in)?;
    for (svc_name, svc) in &spec.services {
        if svc.labels.keys().any(|k| is_reserved_k8sagents_label(k)) {
            return Err(invalid_in(format!(
                "service '{svc_name}' labels starting with 'com.k8sagents.' or 'com.docker.compose.' are reserved"
            )));
        }
    }
    for (net_name, net) in &spec.networks {
        if net.labels.keys().any(|k| is_reserved_k8sagents_label(k)) {
            return Err(invalid_in(format!(
                "network '{net_name}' labels starting with 'com.k8sagents.' or 'com.docker.compose.' are reserved"
            )));
        }
    }
    for (vol_name, vol) in &spec.volumes {
        if vol.labels.keys().any(|k| is_reserved_k8sagents_label(k)) {
            return Err(invalid_in(format!(
                "volume '{vol_name}' labels starting with 'com.k8sagents.' or 'com.docker.compose.' are reserved"
            )));
        }
    }
    Ok(())
}

fn prepare_all_services(
    stack_name: &str,
    spec_sha256: &str,
    spec: &DockerStackSpec,
    allowed_volume_roots: &[PathBuf],
) -> Result<Vec<PreparedServiceConfig>, Box<AgentResponse>> {
    let mut prepared = Vec::with_capacity(spec.services.len());
    for (svc_name, svc) in &spec.services {
        let spec_hash = compute_service_spec_sha256(svc_name, svc).map_err(invalid_in)?;
        let mounts = validate_and_resolve_service_mounts(
            svc_name,
            svc,
            stack_name,
            spec,
            allowed_volume_roots,
        )?;
        let resolved_nets = resolve_service_networks(stack_name, svc, spec);
        let primary_net = resolved_nets.first().cloned();
        let extra_networks = if resolved_nets.len() > 1 {
            resolved_nets[1..].to_vec()
        } else {
            Vec::new()
        };
        let host_config = build_safe_host_config(svc_name, svc, mounts, primary_net.clone())?;

        let mut labels: HashMap<String, String> = svc
            .labels
            .iter()
            .filter(|(k, _)| !is_reserved_k8sagents_label(k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
        labels.insert(LABEL_STACK.to_owned(), stack_name.to_owned());
        labels.insert(LABEL_SERVICE.to_owned(), svc_name.clone());
        labels.insert(LABEL_SPEC_HASH.to_owned(), spec_hash.clone());
        labels.insert(LABEL_STACK_HASH.to_owned(), spec_sha256.to_owned());

        let env: Vec<String> = svc
            .environment
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();

        let mut exposed_ports: HashMap<String, HashMap<(), ()>> = HashMap::new();
        for p in &svc.ports {
            exposed_ports.insert(
                format!("{}/{}", p.container_port, p.protocol),
                HashMap::new(),
            );
        }

        let networking_config = primary_net.map(|net| {
            let mut endpoints_config = HashMap::new();
            endpoints_config.insert(
                net,
                EndpointSettings {
                    aliases: Some(vec![svc_name.clone()]),
                    ..Default::default()
                },
            );
            NetworkingConfig { endpoints_config }
        });

        let config = Config {
            image: Some(svc.image.clone()),
            cmd: (!svc.command.is_empty()).then(|| svc.command.clone()),
            env: (!env.is_empty()).then_some(env),
            exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
            labels: Some(labels),
            host_config: Some(host_config),
            networking_config,
            ..Default::default()
        };

        prepared.push(PreparedServiceConfig {
            service_name: svc_name.clone(),
            spec_hash,
            desired_replicas: svc.replicas,
            image: svc.image.clone(),
            config,
            extra_networks,
        });
    }
    Ok(prepared)
}

fn resolve_service_networks(
    stack_name: &str,
    svc: &DockerStackServiceSpec,
    spec: &DockerStackSpec,
) -> Vec<String> {
    let mut out = Vec::with_capacity(svc.networks.len());
    for net in &svc.networks {
        let resolved = if spec.networks.get(net).is_some_and(|n| n.external) {
            net.clone()
        } else {
            format!("{stack_name}_{net}")
        };
        if !out.contains(&resolved) {
            out.push(resolved);
        }
    }
    out
}

struct ReconcilePlan {
    to_remove: Vec<(String, String)>,
    to_create: BTreeMap<String, Vec<u16>>,
    services_needing_pull: BTreeSet<String>,
}

fn compute_reconcile_plan(
    stack_name: &str,
    prepared: &[PreparedServiceConfig],
    existing: Vec<ContainerSummary>,
) -> ReconcilePlan {
    let desired_by_svc: BTreeMap<&str, &PreparedServiceConfig> = prepared
        .iter()
        .map(|p| (p.service_name.as_str(), p))
        .collect();
    let mut kept: BTreeMap<String, BTreeSet<u16>> = BTreeMap::new();
    let mut to_remove = Vec::new();

    for c in existing {
        let Some(cid) = c.id.clone() else {
            continue;
        };
        let state = c.state.clone().unwrap_or_default();
        let labels = c.labels.as_ref();
        let svc_name = labels
            .and_then(|l| l.get(LABEL_SERVICE))
            .map(String::as_str);
        let c_hash = labels
            .and_then(|l| l.get(LABEL_SPEC_HASH))
            .map(String::as_str);
        let c_name = c
            .names
            .as_ref()
            .and_then(|ns| ns.first())
            .map(|n| n.trim_start_matches('/'))
            .unwrap_or("");

        let keep_idx = svc_name.and_then(|sn| {
            let prep = desired_by_svc.get(sn)?;
            let idx = parse_replica_idx(stack_name, sn, c_name)?;
            let matches_hash = c_hash == Some(prep.spec_hash.as_str());
            let is_running = state.eq_ignore_ascii_case("running");
            let in_range = (1..=prep.desired_replicas).contains(&idx);
            let not_dup = !kept.get(sn).is_some_and(|indices| indices.contains(&idx));
            (matches_hash && is_running && in_range && not_dup).then_some((sn, idx))
        });

        match keep_idx {
            Some((sn, idx)) => {
                kept.entry(sn.to_owned()).or_default().insert(idx);
            }
            None => {
                to_remove.push((cid, state));
            }
        }
    }

    let mut to_create = BTreeMap::new();
    let mut services_needing_pull = BTreeSet::new();
    for item in prepared {
        let mut missing = Vec::new();
        for idx in 1..=item.desired_replicas {
            if !kept
                .get(&item.service_name)
                .is_some_and(|set| set.contains(&idx))
            {
                missing.push(idx);
            }
        }
        if !missing.is_empty() {
            services_needing_pull.insert(item.service_name.clone());
            to_create.insert(item.service_name.clone(), missing);
        }
    }

    ReconcilePlan {
        to_remove,
        to_create,
        services_needing_pull,
    }
}

fn parse_replica_idx(stack_name: &str, svc_name: &str, container_name: &str) -> Option<u16> {
    let prefix = format!("{stack_name}-{svc_name}-");
    let suffix = container_name.strip_prefix(&prefix)?;
    suffix.parse::<u16>().ok().filter(|&n| n >= 1)
}

async fn list_stack_containers(
    docker: &Docker,
    stack_name: &str,
) -> Result<Vec<ContainerSummary>, Box<AgentResponse>> {
    let mut filters = HashMap::new();
    filters.insert(
        "label".to_owned(),
        vec![format!("{LABEL_STACK}={stack_name}")],
    );
    let opts = ListContainersOptions {
        all: true,
        limit: Some(256),
        filters,
        ..Default::default()
    };
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.list_containers(Some(opts))).await {
        Ok(Ok(list)) => Ok(list
            .into_iter()
            .filter(|c| {
                let Some(labels) = c.labels.as_ref() else {
                    return false;
                };
                labels.get(LABEL_MANAGED).map(String::as_str) == Some("true")
                    && labels.get(LABEL_STACK).map(String::as_str) == Some(stack_name)
            })
            .collect()),
        Ok(Err(err)) => Err(Box::new(map_bollard_err("list_stack_containers", err))),
        Err(_) => Err(Box::new(timeout_err("list_stack_containers"))),
    }
}

fn collect_stack_named_volumes(stack_name: &str, spec: &DockerStackSpec) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (vol_name, vol_spec) in &spec.volumes {
        if vol_spec.external {
            out.insert(vol_name.clone());
        } else {
            out.insert(format!("{stack_name}_{vol_name}"));
        }
    }
    for svc in spec.services.values() {
        for m in &svc.volumes {
            if m.kind == DockerMountKind::Volume {
                let is_external = spec.volumes.get(&m.source).is_some_and(|v| v.external);
                if is_external {
                    out.insert(m.source.clone());
                } else {
                    out.insert(format!("{stack_name}_{}", m.source));
                }
            }
        }
    }
    out
}

async fn ensure_stack_networks(
    docker: &Docker,
    stack_name: &str,
    spec: &DockerStackSpec,
) -> Result<(), Box<AgentResponse>> {
    let mut desired: BTreeMap<String, (String, bool, bool, BTreeMap<String, String>)> =
        BTreeMap::new();
    for (net_name, net_spec) in &spec.networks {
        if net_spec.external {
            continue;
        }
        validate_network_driver(net_spec.driver.as_deref()).map_err(invalid_in)?;
        let scoped = format!("{stack_name}_{net_name}");
        let driver = net_spec.driver.as_deref().unwrap_or("bridge").to_owned();
        desired.insert(
            scoped,
            (
                driver,
                net_spec.internal,
                net_spec.attachable,
                net_spec.labels.clone(),
            ),
        );
    }
    for svc in spec.services.values() {
        if svc.networks.iter().any(|n| n == "default") && !spec.networks.contains_key("default") {
            let scoped = format!("{stack_name}_default");
            desired
                .entry(scoped)
                .or_insert_with(|| ("bridge".to_owned(), false, false, BTreeMap::new()));
        }
    }
    if desired.is_empty() {
        return Ok(());
    }

    let existing_names: BTreeSet<String> = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_networks(None::<ListNetworksOptions<String>>),
    )
    .await
    {
        Ok(Ok(list)) => list.into_iter().filter_map(|n| n.name).collect(),
        Ok(Err(err)) => return Err(Box::new(map_bollard_err("list_networks", err))),
        Err(_) => return Err(Box::new(timeout_err("list_networks"))),
    };

    for (scoped_name, (driver, internal, attachable, extra_labels)) in desired {
        if existing_names.contains(&scoped_name) {
            continue;
        }
        let mut labels: HashMap<String, String> = extra_labels
            .into_iter()
            .filter(|(k, _)| !is_reserved_k8sagents_label(k))
            .collect();
        labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
        labels.insert(LABEL_STACK.to_owned(), stack_name.to_owned());
        let opts = CreateNetworkOptions {
            name: scoped_name,
            check_duplicate: true,
            driver,
            internal,
            attachable,
            labels,
            ..Default::default()
        };
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.create_network(opts)).await {
            Ok(Ok(_)) => {}
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 409, ..
            })) => {}
            Ok(Err(err)) => return Err(Box::new(map_bollard_err("create_stack_network", err))),
            Err(_) => return Err(Box::new(timeout_err("create_stack_network"))),
        }
    }
    Ok(())
}

async fn ensure_stack_volumes(
    docker: &Docker,
    stack_name: &str,
    spec: &DockerStackSpec,
) -> Result<(), Box<AgentResponse>> {
    let mut desired: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (vol_name, vol_spec) in &spec.volumes {
        if vol_spec.external {
            continue;
        }
        validate_volume_driver(vol_spec.driver.as_deref()).map_err(invalid_in)?;
        let scoped = format!("{stack_name}_{vol_name}");
        desired.insert(scoped, vol_spec.labels.clone());
    }
    for svc in spec.services.values() {
        for m in &svc.volumes {
            if m.kind == DockerMountKind::Volume
                && !spec.volumes.get(&m.source).is_some_and(|v| v.external)
            {
                let scoped = format!("{stack_name}_{}", m.source);
                desired.entry(scoped).or_default();
            }
        }
    }
    if desired.is_empty() {
        return Ok(());
    }

    let existing_names: BTreeSet<String> = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.list_volumes(None::<ListVolumesOptions<String>>),
    )
    .await
    {
        Ok(Ok(res)) => res
            .volumes
            .unwrap_or_default()
            .into_iter()
            .map(|v| v.name)
            .collect(),
        Ok(Err(err)) => return Err(Box::new(map_bollard_err("list_volumes", err))),
        Err(_) => return Err(Box::new(timeout_err("list_volumes"))),
    };

    for (scoped_name, extra_labels) in desired {
        if existing_names.contains(&scoped_name) {
            continue;
        }
        let mut labels: HashMap<String, String> = extra_labels
            .into_iter()
            .filter(|(k, _)| !is_reserved_k8sagents_label(k))
            .collect();
        labels.insert(LABEL_MANAGED.to_owned(), "true".to_owned());
        labels.insert(LABEL_STACK.to_owned(), stack_name.to_owned());
        let opts = CreateVolumeOptions {
            name: scoped_name,
            driver: "local".to_owned(),
            driver_opts: HashMap::new(),
            labels,
        };
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.create_volume(opts)).await {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(Box::new(map_bollard_err("create_stack_volume", err))),
            Err(_) => return Err(Box::new(timeout_err("create_stack_volume"))),
        }
    }
    Ok(())
}

async fn stop_and_remove_container(
    docker: &Docker,
    cid: &str,
    state: &str,
) -> Result<(), Box<AgentResponse>> {
    if state.eq_ignore_ascii_case("running")
        || state.eq_ignore_ascii_case("restarting")
        || state.eq_ignore_ascii_case("paused")
    {
        let stop_opts = Some(StopContainerOptions { t: 2 });
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.stop_container(cid, stop_opts)).await {
            Ok(Ok(())) => {}
            Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304 | 404,
                ..
            })) => {}
            Ok(Err(err)) => return Err(Box::new(map_bollard_err("stop_container", err))),
            Err(_) => return Err(Box::new(timeout_err("stop_container"))),
        }
    }
    let rm_opts = Some(RemoveContainerOptions {
        v: false,
        force: true,
        link: false,
    });
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_container(cid, rm_opts)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        })) => Ok(()),
        Ok(Err(err)) => Err(Box::new(map_bollard_err("remove_container", err))),
        Err(_) => Err(Box::new(timeout_err("remove_container"))),
    }
}

async fn cleanup_failed_create(docker: &Docker, cid: &str) {
    let opts = Some(RemoveContainerOptions {
        v: false,
        force: true,
        link: false,
    });
    if let Err(err) = tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_container(cid, opts)).await
    {
        tracing::debug!(container_id = %cid, error = %err, "cleanup failed container create timed out");
    }
}

fn build_port_bindings(ports: &[DockerPortPublishSpec]) -> PortMap {
    let mut map: PortMap = HashMap::new();
    for p in ports {
        let key = format!("{}/{}", p.container_port, p.protocol);
        let binding = PortBinding {
            host_ip: p.host_ip.clone(),
            host_port: p.host_port.map(|hp| hp.to_string()),
        };
        map.entry(key)
            .or_insert_with(|| Some(Vec::new()))
            .get_or_insert_with(Vec::new)
            .push(binding);
    }
    map
}

fn parse_restart_policy(raw: &str) -> Result<RestartPolicy, String> {
    let trimmed = raw.trim();
    match trimmed {
        "no" => Ok(RestartPolicy {
            name: Some(RestartPolicyNameEnum::NO),
            maximum_retry_count: None,
        }),
        "always" => Ok(RestartPolicy {
            name: Some(RestartPolicyNameEnum::ALWAYS),
            maximum_retry_count: None,
        }),
        "unless-stopped" => Ok(RestartPolicy {
            name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            maximum_retry_count: None,
        }),
        "on-failure" => Ok(RestartPolicy {
            name: Some(RestartPolicyNameEnum::ON_FAILURE),
            maximum_retry_count: None,
        }),
        other => {
            if let Some(count_str) = other.strip_prefix("on-failure:")
                && let Ok(count) = count_str.parse::<i64>()
                && count >= 0
            {
                return Ok(RestartPolicy {
                    name: Some(RestartPolicyNameEnum::ON_FAILURE),
                    maximum_retry_count: Some(count),
                });
            }
            Err(format!("invalid restart_policy '{raw}'"))
        }
    }
}

fn invalid_in(msg: impl Into<String>) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code: ErrorCode::InvalidInput,
        message: msg.into(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn service_hash_is_deterministic_and_independent_of_replicas() {
        let svc1 = DockerStackServiceSpec {
            image: "nginx:1.27".to_owned(),
            command: vec!["nginx".to_owned()],
            environment: BTreeMap::from([("A".to_owned(), "1".to_owned())]),
            ports: vec![DockerPortPublishSpec {
                host_ip: None,
                host_port: Some(8080),
                container_port: 80,
                protocol: "tcp".to_owned(),
            }],
            volumes: Vec::new(),
            networks: vec!["frontend".to_owned()],
            restart_policy: Some("unless-stopped".to_owned()),
            replicas: 1,
            labels: BTreeMap::new(),
            memory_limit_bytes: Some(128 * 1024 * 1024),
            nano_cpus: Some(250_000_000),
        };
        let mut svc2 = svc1.clone();
        svc2.replicas = 4;

        let h1 = compute_service_spec_sha256("web", &svc1).unwrap();
        let h2 = compute_service_spec_sha256("web", &svc2).unwrap();
        assert_eq!(h1, h2, "scaling replicas must preserve service spec_hash");

        let mut svc3 = svc1;
        svc3.image = "nginx:1.28".to_owned();
        let h3 = compute_service_spec_sha256("web", &svc3).unwrap();
        assert_ne!(h1, h3);
    }

    #[test]
    fn host_config_builder_enforces_security_invariants() {
        let svc = DockerStackServiceSpec {
            image: "alpine:3.20".to_owned(),
            command: Vec::new(),
            environment: BTreeMap::new(),
            ports: vec![DockerPortPublishSpec {
                host_ip: Some("127.0.0.1".to_owned()),
                host_port: Some(9090),
                container_port: 90,
                protocol: "tcp".to_owned(),
            }],
            volumes: Vec::new(),
            networks: vec!["backend".to_owned()],
            restart_policy: Some("on-failure:5".to_owned()),
            replicas: 1,
            labels: BTreeMap::new(),
            memory_limit_bytes: Some(64 * 1024 * 1024),
            nano_cpus: Some(500_000_000),
        };
        let hc = build_safe_host_config("api", &svc, Vec::new(), Some("stack_backend".to_owned()))
            .unwrap();
        assert_eq!(hc.privileged, Some(false));
        assert!(hc.cap_add.is_none());
        assert!(hc.pid_mode.is_none());
        assert!(hc.ipc_mode.is_none());
        assert_eq!(hc.network_mode.as_deref(), Some("stack_backend"));

        // Verify direct invariant guard rejects privileged, host pid, cap_add, and socket bind.
        let mut bad_priv = hc.clone();
        bad_priv.privileged = Some(true);
        assert!(verify_host_config_invariants("api", &bad_priv).is_err());

        let mut bad_pid = hc.clone();
        bad_pid.pid_mode = Some("host".to_owned());
        assert!(verify_host_config_invariants("api", &bad_pid).is_err());

        let mut bad_cap = hc.clone();
        bad_cap.cap_add = Some(vec!["SYS_ADMIN".to_owned()]);
        assert!(verify_host_config_invariants("api", &bad_cap).is_err());

        let mut bad_sock = hc;
        bad_sock.mounts = Some(vec![Mount {
            target: Some("/var/run/docker.sock".to_owned()),
            source: Some("/var/run/docker.sock".to_owned()),
            typ: Some(MountTypeEnum::BIND),
            read_only: Some(false),
            ..Default::default()
        }]);
        assert!(verify_host_config_invariants("api", &bad_sock).is_err());
    }
}
