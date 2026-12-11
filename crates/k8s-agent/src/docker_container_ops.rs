//! `bollard 0.18` standalone container create & atomic pull-before-stop recreate with automatic rollback.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bollard::Docker;
use bollard::container::{
    Config, CreateContainerOptions, NetworkingConfig, RemoveContainerOptions,
    RenameContainerOptions, StartContainerOptions, StopContainerOptions,
};
use bollard::models::{
    ContainerInspectResponse, ContainerStateStatusEnum, EndpointSettings, HostConfig,
    HostConfigCgroupnsModeEnum, Mount, MountPointTypeEnum, MountTypeEnum, PortBinding, PortMap,
    RestartPolicy, RestartPolicyNameEnum,
};
use bollard::network::ConnectNetworkOptions;
use common::{
    AgentResponse, ContainerMountSpec, ContainerPortBinding, CreateContainerRequest,
    CreateContainerResult, DOCKER_RECREATE_BACKUP_SUFFIX, DockerMountKind, DockerPullPolicy,
    DockerRestartPolicy, ErrorCode, InStreamRedactor, MAX_CONTAINER_STOP_TIMEOUT_SECS,
    RecreateContainerRequest, RecreateContainerResult, is_reserved_network_name,
    is_unsafe_security_opt, is_valid_docker_ident, is_valid_docker_name, validate_safe_bind_source,
};
use secrecy::ExposeSecret;
use tokio::sync::Semaphore;

use crate::backup::path_jail::validate_contained_path;
use crate::docker_images::{
    ensure_image_present_for_stack, extract_image_registry_host, pull_image_stream,
    registry_hosts_match,
};
use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};
use crate::docker_ops::{
    map_path_jail_err, truncate_utf8_bytes, validate_registry_auth, validate_registry_ssrf,
};
use crate::docker_resources::is_reserved_k8sagents_label;
use crate::docker_stacks::verify_host_config_invariants;
use crate::docker_volume_policy::{
    NamedVolumeVerifyMode, extract_owned_stack_from_labels, verify_named_volumes_policy,
};

const MAX_DOCKER_CONTAINER_NAME_LEN: usize = 63;
const RECREATE_HEX_LEN: usize = 8;
const DOCKER_DEFAULT_NETWORK_MODE: &str = "default";
const DOCKER_BRIDGE_NETWORK_NAME: &str = "bridge";
const DOCKER_LOCAL_VOLUME_DRIVER: &str = "local";

/// Creates (and optionally starts) a hardened non-privileged standalone container via `bollard`.
pub(crate) async fn create_container(
    docker: &Docker,
    op_sem: &Arc<Semaphore>,
    req: CreateContainerRequest,
    allowed_volume_roots: &[PathBuf],
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    if req.labels.keys().any(|k| is_reserved_k8sagents_label(k)) {
        return invalid_in(
            "container labels starting with 'com.k8sagents.', 'com.docker.compose.', or 'com.docker.volume.anonymous' are reserved",
        );
    }

    let image_host = match extract_image_registry_host(&req.image) {
        Ok(h) => h,
        Err(msg) => return invalid_in(msg),
    };
    if req.pull_policy != DockerPullPolicy::Never {
        if let Err(resp) = validate_registry_ssrf(image_host).await {
            return *resp;
        }
        if let Some(ref reg) = req.registry {
            if let Err(resp) = validate_registry_auth(reg).await {
                return *resp;
            }
            if !registry_hosts_match(image_host, &reg.server_address) {
                return invalid_in(format!(
                    "registry credential host '{}' does not match image registry '{image_host}'",
                    reg.server_address
                ));
            }
        }
    }

    let mounts =
        match validate_and_build_mounts(&req.mounts, req.allow_bind_mounts, allowed_volume_roots) {
            Ok(m) => m,
            Err(resp) => return *resp,
        };

    let host_config = match build_create_host_config(&req, mounts) {
        Ok(hc) => hc,
        Err(resp) => return *resp,
    };

    let named_volumes: BTreeSet<String> = req
        .mounts
        .iter()
        .filter(|m| m.kind == DockerMountKind::Volume)
        .map(|m| m.source.clone())
        .collect();

    let Ok(_permit) = Arc::clone(op_sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "docker operation semaphore closed".to_owned(),
        };
    };

    if !named_volumes.is_empty()
        && let Err((code, message)) = verify_named_volumes_policy(
            docker,
            &named_volumes,
            req.allow_existing_volumes,
            None,
            NamedVolumeVerifyMode::CreateOrDeploy,
        )
        .await
    {
        return AgentResponse::Error { code, message };
    }

    match req.pull_policy {
        DockerPullPolicy::Always => {
            if let Err(resp) = pull_image_stream(docker, &req.image, req.registry.as_ref()).await {
                return *resp;
            }
        }
        DockerPullPolicy::Missing => {
            if let Err(resp) =
                ensure_image_present_for_stack(docker, &req.image, req.registry.as_ref()).await
            {
                return *resp;
            }
        }
        DockerPullPolicy::Never => {
            match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_image(req.image.trim())).await
            {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => return map_bollard_err("inspect_image", err),
                Err(_) => return timeout_err("inspect_image"),
            }
        }
    }
    let CreateContainerRequest {
        name,
        image,
        env,
        ports,
        network,
        extra_networks,
        cmd,
        entrypoint,
        working_dir,
        hostname,
        labels,
        start,
        registry,
        ..
    } = req;
    drop(registry);

    let env_vec: Vec<String> = env
        .iter()
        .map(|e| format!("{}={}", e.key, e.value.expose_secret()))
        .collect();
    drop(env);

    let mut exposed_ports: HashMap<String, HashMap<(), ()>> = HashMap::new();
    for p in &ports {
        exposed_ports.insert(
            format!("{}/{}", p.container_port, p.protocol.as_docker_str()),
            HashMap::new(),
        );
    }

    let networking_config = network
        .as_deref()
        .filter(|n| !is_reserved_network_name(n))
        .map(|net| {
            let mut endpoints_config = HashMap::new();
            endpoints_config.insert(net.to_owned(), EndpointSettings::default());
            NetworkingConfig { endpoints_config }
        });

    let cfg = Config {
        image: Some(image.clone()),
        hostname,
        working_dir,
        cmd: (!cmd.is_empty()).then_some(cmd),
        entrypoint: (!entrypoint.is_empty()).then_some(entrypoint),
        env: (!env_vec.is_empty()).then_some(env_vec),
        exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
        labels: (!labels.is_empty()).then(|| labels.into_iter().collect()),
        host_config: Some(host_config),
        networking_config,
        ..Default::default()
    };

    let create_opts = CreateContainerOptions {
        name: name.as_str(),
        platform: None,
    };
    let created = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.create_container(Some(create_opts), cfg),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return map_bollard_err("create_container", err),
        Err(_) => return timeout_err("create_container"),
    };

    for net in &extra_networks {
        if network.as_deref() == Some(net.as_str()) {
            continue;
        }
        let conn = ConnectNetworkOptions {
            container: created.id.as_str(),
            endpoint_config: EndpointSettings::default(),
        };
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.connect_network(net, conn)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                force_remove_without_volumes(docker, &created.id).await;
                return map_bollard_err("connect_network", err);
            }
            Err(_) => {
                force_remove_without_volumes(docker, &created.id).await;
                return timeout_err("connect_network");
            }
        }
    }

    if start {
        match tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.start_container(&created.id, None::<StartContainerOptions<String>>),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                force_remove_without_volumes(docker, &created.id).await;
                return map_bollard_err("start_container", err);
            }
            Err(_) => {
                force_remove_without_volumes(docker, &created.id).await;
                return timeout_err("start_container");
            }
        }
    }

    let state = if start {
        "running".to_owned()
    } else {
        "created".to_owned()
    };
    let warnings = created
        .warnings
        .into_iter()
        .take(64)
        .map(|w| sanitize_warning(&w))
        .collect();

    AgentResponse::ContainerCreated(CreateContainerResult {
        id: created.id,
        name,
        image,
        started: start,
        state,
        warnings,
    })
}

/// Safely recreates a live container:
/// 1) Inspect & validate host invariants + `AGENT_ALLOWED_VOLUME_ROOTS` BEFORE touching original.
/// 2) Pull image BEFORE stopping original (`0s` downtime if pull fails).
/// 3) Stop original (if running) & rename to `<truncated>-recreate-bak-<8hex>` (`<= 63` chars).
/// 4) Create replacement, attach multi-network endpoints (self-ID stripped), start, probe liveness.
/// 5) Auto-rollback on ANY step-4 failure; commit by removing backup with `force=false, v=false`.
pub(crate) async fn recreate_container(
    docker: &Docker,
    op_sem: &Arc<Semaphore>,
    req: RecreateContainerRequest,
    allowed_volume_roots: &[PathBuf],
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }

    let Ok(_permit) = Arc::clone(op_sem).acquire_owned().await else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "docker operation semaphore closed".to_owned(),
        };
    };

    // Step 1: Inspect live container and validate ALL security invariants BEFORE modifying anything.
    let inspected = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.inspect_container(&req.container_id, None),
    )
    .await
    {
        Ok(Ok(info)) => info,
        Ok(Err(err)) => return map_bollard_err("inspect_container", err),
        Err(_) => return timeout_err("inspect_container"),
    };

    let snapshot = match build_recreate_snapshot(inspected, &req, allowed_volume_roots) {
        Ok(s) => s,
        Err(resp) => return *resp,
    };
    if let Err((code, message)) = verify_named_volumes_policy(
        docker,
        &snapshot.named_volumes,
        req.allow_existing_volumes,
        snapshot.owned_stack_name.as_deref(),
        NamedVolumeVerifyMode::Recreate,
    )
    .await
    {
        return AgentResponse::Error { code, message };
    }

    // Step 2: Validate image syntax; if pulling, enforce registry SSRF + auth and pull BEFORE stopping original (0s downtime if pull fails!).
    let image_host = match extract_image_registry_host(&snapshot.target_image) {
        Ok(h) => h,
        Err(msg) => return invalid_in(msg),
    };
    if req.pull_image {
        if let Err(resp) = validate_registry_ssrf(image_host).await {
            return *resp;
        }
        if let Some(ref reg) = req.registry {
            if let Err(resp) = validate_registry_auth(reg).await {
                return *resp;
            }
            if !registry_hosts_match(image_host, &reg.server_address) {
                return invalid_in(format!(
                    "registry credential host '{}' does not match image registry '{image_host}'",
                    reg.server_address
                ));
            }
        }
        if let Err(resp) =
            pull_image_stream(docker, &snapshot.target_image, req.registry.as_ref()).await
        {
            return *resp;
        }
    }
    let stop_timeout_secs = req.stop_timeout_secs;
    drop(req);

    // Step 3: Stop old container if running.
    if snapshot.was_running {
        let clamped = stop_timeout_secs.clamp(1, MAX_CONTAINER_STOP_TIMEOUT_SECS);
        let rpc_timeout =
            Duration::from_secs(u64::from(clamped).saturating_add(DOCKER_TIMEOUT.as_secs()));
        let opts = Some(StopContainerOptions {
            t: i64::from(clamped),
        });
        match tokio::time::timeout(rpc_timeout, docker.stop_container(&snapshot.old_id, opts)).await
        {
            Ok(Ok(()))
            | Ok(Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 304, ..
            })) => {}
            Ok(Err(err)) => return map_bollard_err("stop_container", err),
            Err(_) => return timeout_err("stop_container"),
        }
    }

    // Step 4: Rename old container to `<truncated_name>-recreate-bak-<8hex>` (<= 63 chars).
    let backup_name = build_recreate_backup_name(&snapshot.orig_name);
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.rename_container(
            &snapshot.old_id,
            RenameContainerOptions {
                name: backup_name.as_str(),
            },
        ),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            let reason = sanitize_error_msg(&format!("rename backup failed: {err}"));
            let rollback_err = if snapshot.was_running {
                restart_original_for_rollback(docker, &snapshot.old_id).await
            } else {
                None
            };
            return AgentResponse::ContainerRecreated(RecreateContainerResult {
                old_container_id: snapshot.old_id,
                new_container_id: None,
                name: snapshot.orig_name,
                image: snapshot.target_image,
                recreated: false,
                rolled_back: rollback_err.is_none(),
                was_running: snapshot.was_running,
                failure_reason: Some(reason),
                rollback_error: rollback_err,
                warnings: Vec::new(),
            });
        }
        Err(_) => {
            let rollback_err = if snapshot.was_running {
                restart_original_for_rollback(docker, &snapshot.old_id).await
            } else {
                None
            };
            return AgentResponse::ContainerRecreated(RecreateContainerResult {
                old_container_id: snapshot.old_id,
                new_container_id: None,
                name: snapshot.orig_name,
                image: snapshot.target_image,
                recreated: false,
                rolled_back: rollback_err.is_none(),
                was_running: snapshot.was_running,
                failure_reason: Some("docker rename_container timed out".to_owned()),
                rollback_error: rollback_err,
                warnings: Vec::new(),
            });
        }
    }

    // Step 5: Create replacement under orig_name, connect secondary networks, start, and probe liveness.
    match bring_up_replacement(docker, &snapshot).await {
        Ok((new_id, mut warnings)) => {
            // Step 7: Commit on healthy start — remove backup container with force=false, v=false (NEVER v=true!).
            let rm_opts = Some(RemoveContainerOptions {
                force: false,
                v: false,
                link: false,
            });
            match tokio::time::timeout(
                DOCKER_TIMEOUT,
                docker.remove_container(&snapshot.old_id, rm_opts),
            )
            .await
            {
                Ok(Ok(()))
                | Ok(Err(bollard::errors::Error::DockerResponseServerError {
                    status_code: 404,
                    ..
                })) => {}
                Ok(Err(err)) => warnings.push(sanitize_warning(&format!(
                    "backup container '{backup_name}' could not be removed after commit: {err}"
                ))),
                Err(_) => warnings.push(format!(
                    "backup container '{backup_name}' removal timed out after commit"
                )),
            }

            AgentResponse::ContainerRecreated(RecreateContainerResult {
                old_container_id: snapshot.old_id,
                new_container_id: Some(new_id),
                name: snapshot.orig_name,
                image: snapshot.target_image,
                recreated: true,
                rolled_back: false,
                was_running: snapshot.was_running,
                failure_reason: None,
                rollback_error: None,
                warnings,
            })
        }
        Err((maybe_cand_id, failure_reason)) => {
            // Step 6: Automatic Rollback on ANY failure in step 5.
            let mut rollback_errs = Vec::new();
            if let Some(ref cand_id) = maybe_cand_id {
                let rm_opts = Some(RemoveContainerOptions {
                    force: true,
                    v: false,
                    link: false,
                });
                match tokio::time::timeout(
                    DOCKER_TIMEOUT,
                    docker.remove_container(cand_id, rm_opts),
                )
                .await
                {
                    Ok(Ok(()))
                    | Ok(Err(bollard::errors::Error::DockerResponseServerError {
                        status_code: 404,
                        ..
                    })) => {}
                    Ok(Err(err)) => rollback_errs.push(format!(
                        "failed removing failed candidate '{cand_id}': {err}"
                    )),
                    Err(_) => rollback_errs
                        .push(format!("timed out removing failed candidate '{cand_id}'")),
                }
            }

            match tokio::time::timeout(
                DOCKER_TIMEOUT,
                docker.rename_container(
                    &snapshot.old_id,
                    RenameContainerOptions {
                        name: snapshot.orig_name.as_str(),
                    },
                ),
            )
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(err)) => rollback_errs.push(format!(
                    "failed renaming backup back to '{}': {err}",
                    snapshot.orig_name
                )),
                Err(_) => rollback_errs.push(format!(
                    "timed out renaming backup back to '{}'",
                    snapshot.orig_name
                )),
            }

            if snapshot.was_running
                && let Some(err) = restart_original_for_rollback(docker, &snapshot.old_id).await
            {
                rollback_errs.push(err);
            }

            let rollback_error =
                (!rollback_errs.is_empty()).then(|| sanitize_error_msg(&rollback_errs.join("; ")));
            let rolled_back = rollback_error.is_none();

            AgentResponse::ContainerRecreated(RecreateContainerResult {
                old_container_id: snapshot.old_id,
                new_container_id: None,
                name: snapshot.orig_name,
                image: snapshot.target_image,
                recreated: false,
                rolled_back,
                was_running: snapshot.was_running,
                failure_reason: Some(sanitize_error_msg(&failure_reason)),
                rollback_error,
                warnings: Vec::new(),
            })
        }
    }
}

struct RecreateSnapshot {
    old_id: String,
    orig_name: String,
    was_running: bool,
    target_image: String,
    new_cfg: Config<String>,
    secondary_networks: Vec<(String, EndpointSettings)>,
    named_volumes: BTreeSet<String>,
    owned_stack_name: Option<String>,
}

fn build_recreate_snapshot(
    inspected: ContainerInspectResponse,
    req: &RecreateContainerRequest,
    allowed_volume_roots: &[PathBuf],
) -> Result<RecreateSnapshot, Box<AgentResponse>> {
    let old_id = inspected
        .id
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| req.container_id.clone());
    if !is_valid_docker_ident(&old_id) {
        return Err(Box::new(invalid_in(
            "inspected container returned an invalid container identifier",
        )));
    }
    let orig_name = inspected
        .name
        .as_deref()
        .unwrap_or("")
        .trim_start_matches('/')
        .to_owned();
    if !is_valid_docker_name(&orig_name) {
        return Err(Box::new(invalid_in(format!(
            "container '{old_id}' has invalid name '{orig_name}' for recreate"
        ))));
    }

    let was_running = inspected.state.as_ref().is_some_and(|st| {
        st.running == Some(true)
            || matches!(
                st.status,
                Some(ContainerStateStatusEnum::RUNNING | ContainerStateStatusEnum::RESTARTING)
            )
    });

    let old_cfg = inspected.config.unwrap_or_default();
    let target_image = req
        .new_image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .or_else(|| old_cfg.image.clone())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Box::new(invalid_in("container has no image configured")))?;

    let mut host_config = inspected.host_config.unwrap_or_default();
    let named_volumes = validate_recreate_host_config(
        &orig_name,
        &host_config,
        inspected.mounts.as_deref(),
        req.allow_bind_mounts,
        allowed_volume_roots,
    )?;

    let short_id = &old_id[..old_id.len().min(12)];
    let mut new_cfg = Config::from(old_cfg);
    new_cfg.image = Some(target_image.clone());
    if new_cfg
        .hostname
        .as_deref()
        .is_some_and(|h| h == short_id || h == old_id)
    {
        new_cfg.hostname = None;
    }

    // Apply Stage 6 Track 3B validated additive recreate overrides before re-verifying all security invariants.
    if !req.env_overrides.is_empty() {
        let mut merged_env = new_cfg.env.take().unwrap_or_default();
        for ov in &req.env_overrides {
            let prefix = format!("{}=", ov.key);
            merged_env.retain(|entry| !entry.starts_with(&prefix) && entry != &ov.key);
            merged_env.push(format!("{}={}", ov.key, ov.value.expose_secret()));
        }
        new_cfg.env = Some(merged_env);
    }
    if let Some(ref ports) = req.port_bindings {
        let port_map = build_port_map(ports);
        let exposed: HashMap<String, HashMap<(), ()>> = ports
            .iter()
            .map(|p| {
                (
                    format!("{}/{}", p.container_port, p.protocol.as_docker_str()),
                    HashMap::new(),
                )
            })
            .collect();
        host_config.port_bindings = (!port_map.is_empty()).then_some(port_map);
        new_cfg.exposed_ports = (!exposed.is_empty()).then_some(exposed);
    }
    enforce_recreate_privileged_ports(&orig_name, &host_config, req.allow_privileged_ports)?;
    if let Some(rp) = req.restart_policy {
        host_config.restart_policy = Some(match rp {
            DockerRestartPolicy::No => RestartPolicy {
                name: Some(RestartPolicyNameEnum::NO),
                maximum_retry_count: None,
            },
            DockerRestartPolicy::Always => RestartPolicy {
                name: Some(RestartPolicyNameEnum::ALWAYS),
                maximum_retry_count: None,
            },
            DockerRestartPolicy::UnlessStopped => RestartPolicy {
                name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
                maximum_retry_count: None,
            },
            DockerRestartPolicy::OnFailure => RestartPolicy {
                name: Some(RestartPolicyNameEnum::ON_FAILURE),
                maximum_retry_count: host_config
                    .restart_policy
                    .as_ref()
                    .and_then(|old| old.maximum_retry_count),
            },
        });
    }
    if let Some(mb) = req.memory_mb {
        let new_mem = i64::from(mb) * 1024 * 1024;
        host_config.memory = Some(new_mem);
        if let Some(swap) = host_config.memory_swap
            && swap > 0
            && swap < new_mem
        {
            host_config.memory_swap = None;
        }
    }
    if let Some(cpu_milli) = req.cpu_millicores {
        host_config.nano_cpus = Some(i64::from(cpu_milli) * 1_000_000);
    }

    // Re-verify all host config security invariants after applying overrides (never weakened!).
    verify_host_config_invariants(&orig_name, &host_config)?;
    verify_extended_host_config_security(&orig_name, &host_config)?;

    // Collect and sanitize multi-network endpoints, stripping old container's 12-char self-ID from aliases.
    let mut nets: Vec<(String, EndpointSettings)> = inspected
        .network_settings
        .and_then(|ns| ns.networks)
        .map(|map| {
            map.into_iter()
                .map(|(net_name, ep)| {
                    (net_name, sanitize_endpoint_settings(&ep, short_id, &old_id))
                })
                .collect()
        })
        .unwrap_or_default();
    nets.sort_by(|a, b| a.0.cmp(&b.0));

    let primary_mode = host_config.network_mode.clone().filter(|m| !m.is_empty());
    let mut primary_entry: Option<(String, EndpointSettings)> = None;
    let mut secondary_networks = Vec::new();

    for (net_name, ep) in nets {
        if primary_entry.is_none()
            && primary_mode
                .as_deref()
                .is_some_and(|pm| network_mode_matches_endpoint(pm, &net_name))
        {
            primary_entry = Some((net_name, ep));
        } else {
            secondary_networks.push((net_name, ep));
        }
    }
    if primary_entry.is_none() && !secondary_networks.is_empty() {
        let first = secondary_networks.remove(0);
        if host_config.network_mode.as_deref().unwrap_or("").is_empty() {
            host_config.network_mode = Some(first.0.clone());
        }
        primary_entry = Some(first);
    }

    new_cfg.networking_config = primary_entry.map(|(net_name, ep)| {
        let mut endpoints_config = HashMap::new();
        endpoints_config.insert(net_name, ep);
        NetworkingConfig { endpoints_config }
    });
    new_cfg.host_config = Some(host_config);

    let owned_stack_name = extract_owned_stack_from_labels(new_cfg.labels.as_ref());

    Ok(RecreateSnapshot {
        old_id,
        orig_name,
        was_running,
        target_image,
        new_cfg,
        secondary_networks,
        named_volumes,
        owned_stack_name,
    })
}

fn sanitize_endpoint_settings(
    orig: &EndpointSettings,
    short_id: &str,
    full_id: &str,
) -> EndpointSettings {
    let aliases = orig.aliases.as_ref().and_then(|list| {
        let filtered: Vec<String> = list
            .iter()
            .filter(|a| a.as_str() != short_id && a.as_str() != full_id)
            .cloned()
            .collect();
        (!filtered.is_empty()).then_some(filtered)
    });
    EndpointSettings {
        ipam_config: orig.ipam_config.clone(),
        links: orig.links.clone(),
        aliases,
        driver_opts: orig.driver_opts.clone(),
        ..Default::default()
    }
}

fn forbidden_mount(name: &str, detail: &str) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code: ErrorCode::Forbidden,
        message: format!("container '{name}': {detail}"),
    })
}

fn is_path_like_mount_source(src: &str) -> bool {
    src.starts_with('/')
        || src.starts_with('.')
        || src.starts_with('~')
        || src.contains('/')
        || src.contains('\\')
}

/// Validates Docker named and 64-char hex anonymous volume names (`1..=255` bytes, URL-path-safe).
fn is_valid_docker_volume_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    (1..=255).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        && !raw.contains("..")
}

fn split_legacy_bind_source(spec: &str) -> Option<&str> {
    let bytes = spec.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return spec[2..].find(':').map(|rel| &spec[..2 + rel]);
    }
    spec.split_once(':').map(|(src, _)| src)
}

fn validate_recreate_host_config(
    name: &str,
    host_config: &HostConfig,
    inspected_mounts: Option<&[bollard::models::MountPoint]>,
    allow_bind_mounts: bool,
    allowed_volume_roots: &[PathBuf],
) -> Result<BTreeSet<String>, Box<AgentResponse>> {
    verify_host_config_invariants(name, host_config)?;
    verify_extended_host_config_security(name, host_config)?;

    let check_bind = |src: &str| -> Result<(), Box<AgentResponse>> {
        if !allow_bind_mounts {
            return Err(forbidden_mount(
                name,
                &format!(
                    "uses bind mount '{src}'; admin allow_bind_mounts approval is required to recreate"
                ),
            ));
        }
        verify_bind_source_contained(name, src, allowed_volume_roots)?;
        Ok(())
    };

    let mut named_volumes = BTreeSet::new();

    // Exhaustively validate HostConfig.mounts (fail closed on unsupported/unspecified mount types and volume driver overrides).
    if let Some(ref mounts) = host_config.mounts {
        for m in mounts {
            match m.typ {
                Some(MountTypeEnum::BIND) => {
                    check_bind(m.source.as_deref().unwrap_or(""))?;
                }
                Some(MountTypeEnum::TMPFS) => {}
                Some(MountTypeEnum::VOLUME) => {
                    if let Some(ref vo) = m.volume_options
                        && let Some(ref dc) = vo.driver_config
                    {
                        if dc.options.as_ref().is_some_and(|opts| !opts.is_empty()) {
                            return Err(forbidden_mount(
                                name,
                                "volume mount with custom driver_config.options is forbidden",
                            ));
                        }
                        if dc
                            .name
                            .as_deref()
                            .is_some_and(|d| !d.is_empty() && d != DOCKER_LOCAL_VOLUME_DRIVER)
                        {
                            return Err(forbidden_mount(
                                name,
                                "volume mount with non-local driver_config.name is forbidden",
                            ));
                        }
                    }
                    if let Some(src) = m.source.as_deref().filter(|s| !s.is_empty()) {
                        if is_path_like_mount_source(src) || !is_valid_docker_volume_name(src) {
                            return Err(forbidden_mount(
                                name,
                                &format!("volume mount source '{src}' is not a safe named volume"),
                            ));
                        }
                        named_volumes.insert(src.to_owned());
                    }
                }
                Some(MountTypeEnum::NPIPE | MountTypeEnum::CLUSTER | MountTypeEnum::EMPTY)
                | None => {
                    return Err(forbidden_mount(
                        name,
                        &format!(
                            "unsupported or unspecified mount type {:?} is forbidden",
                            m.typ
                        ),
                    ));
                }
            }
        }
    }

    // Check legacy HostConfig.binds (`host_src:container_dst[:opts]` or `volume_name:container_dst[:opts]`).
    if let Some(ref binds) = host_config.binds {
        for b in binds {
            let Some(src) = split_legacy_bind_source(b).filter(|s| !s.is_empty()) else {
                return Err(forbidden_mount(
                    name,
                    "malformed legacy HostConfig.Binds entry is forbidden",
                ));
            };
            if is_path_like_mount_source(src) {
                check_bind(src)?;
            } else {
                if !is_valid_docker_volume_name(src) {
                    return Err(forbidden_mount(
                        name,
                        &format!("invalid named volume '{src}' in HostConfig.Binds"),
                    ));
                }
                named_volumes.insert(src.to_owned());
            }
        }
    }

    // Exhaustively validate runtime MountPoints reported by inspect.
    if let Some(mps) = inspected_mounts {
        for mp in mps {
            match mp.typ {
                Some(MountPointTypeEnum::BIND) => {
                    check_bind(mp.source.as_deref().unwrap_or(""))?;
                }
                Some(MountPointTypeEnum::TMPFS) => {}
                Some(MountPointTypeEnum::VOLUME) => {
                    if mp
                        .driver
                        .as_deref()
                        .is_some_and(|d| !d.is_empty() && d != DOCKER_LOCAL_VOLUME_DRIVER)
                    {
                        return Err(forbidden_mount(
                            name,
                            "inspected volume mount with non-local driver is forbidden",
                        ));
                    }
                    match mp.name.as_deref().filter(|s| !s.is_empty()) {
                        Some(vol_name) => {
                            if is_path_like_mount_source(vol_name)
                                || !is_valid_docker_volume_name(vol_name)
                            {
                                return Err(forbidden_mount(
                                    name,
                                    &format!("inspected volume name '{vol_name}' is invalid"),
                                ));
                            }
                            named_volumes.insert(vol_name.to_owned());
                        }
                        None if mp.source.as_deref().is_some_and(|s| !s.is_empty()) => {
                            return Err(forbidden_mount(
                                name,
                                "inspected volume mount missing volume name is forbidden",
                            ));
                        }
                        None => {}
                    }
                }
                Some(
                    MountPointTypeEnum::NPIPE
                    | MountPointTypeEnum::CLUSTER
                    | MountPointTypeEnum::EMPTY,
                )
                | None => {
                    return Err(forbidden_mount(
                        name,
                        &format!("unsupported inspected mount type {:?} is forbidden", mp.typ),
                    ));
                }
            }
        }
    }
    Ok(named_volumes)
}

fn network_mode_matches_endpoint(primary_mode: &str, net_name: &str) -> bool {
    primary_mode == net_name
        || (primary_mode.eq_ignore_ascii_case(DOCKER_DEFAULT_NETWORK_MODE)
            && net_name == DOCKER_BRIDGE_NETWORK_NAME)
}

fn verify_extended_host_config_security(
    name: &str,
    host_config: &HostConfig,
) -> Result<(), Box<AgentResponse>> {
    if host_config.devices.as_ref().is_some_and(|d| !d.is_empty()) {
        return Err(Box::new(invalid_in(format!(
            "container '{name}' host device passthrough is forbidden"
        ))));
    }
    if host_config
        .device_cgroup_rules
        .as_ref()
        .is_some_and(|r| !r.is_empty())
    {
        return Err(Box::new(invalid_in(format!(
            "container '{name}' device_cgroup_rules are forbidden"
        ))));
    }
    if host_config
        .device_requests
        .as_ref()
        .is_some_and(|r| !r.is_empty())
    {
        return Err(Box::new(invalid_in(format!(
            "container '{name}' GPU/device_requests passthrough is forbidden"
        ))));
    }
    if host_config
        .volumes_from
        .as_ref()
        .is_some_and(|v| !v.is_empty())
    {
        return Err(Box::new(invalid_in(format!(
            "container '{name}' volumes_from mount inheritance is forbidden"
        ))));
    }
    if host_config.cgroupns_mode == Some(HostConfigCgroupnsModeEnum::HOST) {
        return Err(Box::new(invalid_in(format!(
            "container '{name}' host cgroupns_mode is forbidden"
        ))));
    }
    if let Some(ref opts) = host_config.security_opt {
        for opt in opts {
            if is_unsafe_security_opt(opt) {
                return Err(Box::new(invalid_in(format!(
                    "container '{name}' unsafe security_opt '{opt}' is forbidden"
                ))));
            }
        }
    }
    for (field, raw_opt) in [
        ("network_mode", host_config.network_mode.as_deref()),
        ("pid_mode", host_config.pid_mode.as_deref()),
        ("ipc_mode", host_config.ipc_mode.as_deref()),
        ("uts_mode", host_config.uts_mode.as_deref()),
    ] {
        if let Some(val) = raw_opt
            && val.trim().to_ascii_lowercase().starts_with("container:")
        {
            return Err(Box::new(invalid_in(format!(
                "container '{name}' container-shared {field} '{val}' is forbidden"
            ))));
        }
    }
    Ok(())
}

fn verify_bind_source_contained(
    name: &str,
    src: &str,
    allowed_volume_roots: &[PathBuf],
) -> Result<String, Box<AgentResponse>> {
    if let Err(msg) = validate_safe_bind_source(src) {
        return Err(Box::new(invalid_in(format!("container '{name}': {msg}"))));
    }
    if allowed_volume_roots.is_empty() {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: format!(
                "container '{name}' bind mount '{src}' rejected: AGENT_ALLOWED_VOLUME_ROOTS is empty"
            ),
        }));
    }
    let jailed = validate_contained_path(
        Path::new(src),
        allowed_volume_roots,
        "AGENT_ALLOWED_VOLUME_ROOTS",
    )
    .map_err(map_path_jail_err)?;
    let jailed_str = jailed.to_string_lossy().into_owned();
    #[cfg(unix)]
    if let Err(msg) = validate_safe_bind_source(&jailed_str) {
        return Err(Box::new(invalid_in(format!(
            "container '{name}' resolved bind mount rejected: {msg}"
        ))));
    }
    Ok(jailed_str)
}

async fn bring_up_replacement(
    docker: &Docker,
    snapshot: &RecreateSnapshot,
) -> Result<(String, Vec<String>), (Option<String>, String)> {
    let create_opts = CreateContainerOptions {
        name: snapshot.orig_name.as_str(),
        platform: None,
    };
    let created = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.create_container(Some(create_opts), snapshot.new_cfg.clone()),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return Err((None, format!("create replacement failed: {err}"))),
        Err(_) => return Err((None, "create replacement timed out".to_owned())),
    };

    let new_id = created.id;
    let warnings: Vec<String> = created
        .warnings
        .into_iter()
        .take(64)
        .map(|w| sanitize_warning(&w))
        .collect();

    for (net_name, ep_cfg) in &snapshot.secondary_networks {
        let conn = ConnectNetworkOptions {
            container: new_id.as_str(),
            endpoint_config: ep_cfg.clone(),
        };
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.connect_network(net_name, conn)).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err((
                    Some(new_id),
                    format!("connect secondary network '{net_name}' failed: {err}"),
                ));
            }
            Err(_) => {
                return Err((
                    Some(new_id),
                    format!("connect secondary network '{net_name}' timed out"),
                ));
            }
        }
    }

    if snapshot.was_running {
        match tokio::time::timeout(
            DOCKER_TIMEOUT,
            docker.start_container(&new_id, None::<StartContainerOptions<String>>),
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                return Err((Some(new_id), format!("start replacement failed: {err}")));
            }
            Err(_) => {
                return Err((Some(new_id), "start replacement timed out".to_owned()));
            }
        }

        // Brief post-start liveness probe: if container exited non-zero or died immediately, roll back!
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(&new_id, None)).await {
            Ok(Ok(post)) => {
                if let Some(st) = post.state {
                    let crashed = (st.running == Some(false) && st.exit_code != Some(0))
                        || st.dead == Some(true)
                        || st.oom_killed == Some(true)
                        || st.restarting == Some(true)
                        || st.status == Some(ContainerStateStatusEnum::RESTARTING);
                    if crashed {
                        let code_txt = st
                            .exit_code
                            .map(|c| c.to_string())
                            .unwrap_or_else(|| "unknown".to_owned());
                        let err_txt = st.error.unwrap_or_default();
                        return Err((
                            Some(new_id),
                            format!(
                                "replacement container failed liveness probe (exit_code={code_txt}): {err_txt}"
                            ),
                        ));
                    }
                }
            }
            Ok(Err(err)) => {
                return Err((
                    Some(new_id),
                    format!("liveness inspect after start failed: {err}"),
                ));
            }
            Err(_) => {
                return Err((
                    Some(new_id),
                    "liveness inspect after start timed out".to_owned(),
                ));
            }
        }
    }

    Ok((new_id, warnings))
}

async fn restart_original_for_rollback(docker: &Docker, old_id: &str) -> Option<String> {
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.start_container(old_id, None::<StartContainerOptions<String>>),
    )
    .await
    {
        Ok(Ok(()))
        | Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 304, ..
        })) => None,
        Ok(Err(err)) => Some(format!("failed restarting original container: {err}")),
        Err(_) => Some("timed out restarting original container".to_owned()),
    }
}

async fn force_remove_without_volumes(docker: &Docker, cid: &str) {
    let opts = Some(RemoveContainerOptions {
        force: true,
        v: false,
        link: false,
    });
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_container(cid, opts)).await {
        Ok(Ok(()))
        | Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        })) => {}
        Ok(Err(err)) => {
            tracing::debug!(
                container_id = %cid,
                error = %err,
                "cleanup failed container returned docker error"
            );
        }
        Err(err) => {
            tracing::debug!(container_id = %cid, error = %err, "cleanup failed container timed out");
        }
    }
}

fn validate_and_build_mounts(
    specs: &[ContainerMountSpec],
    allow_bind_mounts: bool,
    allowed_volume_roots: &[PathBuf],
) -> Result<Vec<Mount>, Box<AgentResponse>> {
    let mut mounts = Vec::with_capacity(specs.len());
    for m in specs {
        match m.kind {
            DockerMountKind::Bind => {
                if !allow_bind_mounts {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::Forbidden,
                        message: "bind mounts are forbidden unless allow_bind_mounts=true"
                            .to_owned(),
                    }));
                }
                let jailed_str = verify_bind_source_contained(
                    "create_container",
                    &m.source,
                    allowed_volume_roots,
                )?;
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
                    return Err(Box::new(invalid_in(format!(
                        "invalid named volume '{}'",
                        m.source
                    ))));
                }
                mounts.push(Mount {
                    target: Some(m.target.clone()),
                    source: Some(m.source.clone()),
                    typ: Some(MountTypeEnum::VOLUME),
                    read_only: Some(m.read_only),
                    ..Default::default()
                });
            }
        }
    }
    Ok(mounts)
}

fn build_create_host_config(
    req: &CreateContainerRequest,
    mounts: Vec<Mount>,
) -> Result<HostConfig, Box<AgentResponse>> {
    let port_bindings = build_port_map(&req.ports);
    let restart_policy = Some(match req.restart_policy {
        DockerRestartPolicy::No => RestartPolicy {
            name: Some(RestartPolicyNameEnum::NO),
            maximum_retry_count: None,
        },
        DockerRestartPolicy::Always => RestartPolicy {
            name: Some(RestartPolicyNameEnum::ALWAYS),
            maximum_retry_count: None,
        },
        DockerRestartPolicy::UnlessStopped => RestartPolicy {
            name: Some(RestartPolicyNameEnum::UNLESS_STOPPED),
            maximum_retry_count: None,
        },
        DockerRestartPolicy::OnFailure => RestartPolicy {
            name: Some(RestartPolicyNameEnum::ON_FAILURE),
            maximum_retry_count: req.restart_max_retries.map(i64::from),
        },
    });
    let memory = req
        .memory_limit_bytes
        .map(|b| {
            i64::try_from(b).map_err(|_| Box::new(invalid_in("memory_limit_bytes overflows i64")))
        })
        .transpose()?;
    let nano_cpus = req
        .nano_cpus
        .map(|c| i64::try_from(c).map_err(|_| Box::new(invalid_in("nano_cpus overflows i64"))))
        .transpose()?;

    let host_config = HostConfig {
        privileged: Some(false),
        cap_add: None,
        devices: None,
        pid_mode: None,
        ipc_mode: None,
        uts_mode: None,
        userns_mode: None,
        network_mode: req.network.clone(),
        mounts: (!mounts.is_empty()).then_some(mounts),
        port_bindings: (!port_bindings.is_empty()).then_some(port_bindings),
        restart_policy,
        memory,
        nano_cpus,
        ..Default::default()
    };
    verify_host_config_invariants(&req.name, &host_config)?;
    verify_extended_host_config_security(&req.name, &host_config)?;
    Ok(host_config)
}

fn enforce_recreate_privileged_ports(
    orig_name: &str,
    host_config: &HostConfig,
    allow_privileged_ports: bool,
) -> Result<(), Box<AgentResponse>> {
    if allow_privileged_ports {
        return Ok(());
    }
    let Some(ref port_bindings) = host_config.port_bindings else {
        return Ok(());
    };
    for bindings in port_bindings.values().flatten() {
        for pb in bindings {
            let Some(raw_hp) = pb.host_port.as_deref() else {
                continue;
            };
            let trimmed = raw_hp.trim();
            if trimmed.is_empty() {
                continue;
            }
            let min_port = if let Some((start_s, end_s)) = trimmed.split_once('-') {
                let start = start_s
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p >= 1)
                    .ok_or_else(|| {
                        Box::new(invalid_in(format!(
                            "container '{orig_name}' has invalid host_port range '{trimmed}'"
                        )))
                    })?;
                let _end = end_s
                    .trim()
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p >= start)
                    .ok_or_else(|| {
                        Box::new(invalid_in(format!(
                            "container '{orig_name}' has invalid host_port range '{trimmed}'"
                        )))
                    })?;
                start
            } else {
                trimmed
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p >= 1)
                    .ok_or_else(|| {
                        Box::new(invalid_in(format!(
                            "container '{orig_name}' has invalid host_port '{trimmed}'"
                        )))
                    })?
            };
            if min_port < 1024 {
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    message: format!(
                        "container '{orig_name}' host_port '{trimmed}' (< 1024) requires explicit allow_privileged_ports=true"
                    ),
                }));
            }
        }
    }
    Ok(())
}

fn build_port_map(ports: &[ContainerPortBinding]) -> PortMap {
    let mut map: PortMap = HashMap::new();
    for p in ports {
        let key = format!("{}/{}", p.container_port, p.protocol.as_docker_str());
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

/// Builds a valid Docker backup container name `<truncated>-recreate-bak-<8hex>` strictly `<= 63` chars.
pub(crate) fn build_recreate_backup_name(orig_name: &str) -> String {
    let suffix_len = DOCKER_RECREATE_BACKUP_SUFFIX.len() + RECREATE_HEX_LEN;
    let max_prefix = MAX_DOCKER_CONTAINER_NAME_LEN.saturating_sub(suffix_len);
    let prefix_raw = &orig_name[..orig_name.len().min(max_prefix)];
    let prefix = prefix_raw.trim_end_matches('-');
    let clean_prefix = if prefix.is_empty() { "ctr" } else { prefix };
    let hex8 = format!("{:08x}", rand::random::<u32>());
    format!("{clean_prefix}{DOCKER_RECREATE_BACKUP_SUFFIX}{hex8}")
}

fn invalid_in(msg: impl Into<String>) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::InvalidInput,
        message: msg.into(),
    }
}

fn sanitize_warning(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw).replace('\0', "");
    truncate_utf8_bytes(&scrubbed, 2048)
}

fn sanitize_error_msg(raw: &str) -> String {
    let scrubbed = InStreamRedactor::redact_str(raw).replace('\0', "");
    truncate_utf8_bytes(&scrubbed, 4096)
}
