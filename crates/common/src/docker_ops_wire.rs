//! Wire-only secret passthrough serializers strictly for encrypted WSS `TunnelFrame` encoding.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use secrecy::ExposeSecret;
use serde::{Serialize, Serializer};

use crate::docker_ops_contracts::{
    ComposeActionKind, ComposeStackActionRequest, ContainerMountSpec, ContainerPortBinding,
    CreateContainerRequest, DockerPullPolicy, DockerRestartPolicy, PullDockerImageRequest,
    RecreateContainerRequest,
};
use crate::docker_stacks::EphemeralRegistryAuth;
use crate::swarm_ops::UpdateSwarmServiceRequest;

#[derive(Serialize)]
struct WireContainerEnvSecret<'a> {
    key: &'a str,
    value: &'a str,
}

pub(crate) fn serialize_wire_create_container<S: Serializer>(
    req: &CreateContainerRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireCreate<'a> {
        kind: &'static str,
        name: &'a str,
        image: &'a str,
        pull_policy: DockerPullPolicy,
        restart_policy: DockerRestartPolicy,
        #[serde(skip_serializing_if = "Option::is_none")]
        restart_max_retries: Option<u16>,
        env: Vec<WireContainerEnvSecret<'a>>,
        ports: &'a [ContainerPortBinding],
        mounts: &'a [ContainerMountSpec],
        allow_bind_mounts: bool,
        allow_existing_volumes: bool,
        allow_privileged_ports: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        network: Option<&'a str>,
        extra_networks: &'a [String],
        cmd: &'a [String],
        entrypoint: &'a [String],
        #[serde(skip_serializing_if = "Option::is_none")]
        working_dir: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        hostname: Option<&'a str>,
        labels: &'a BTreeMap<String, String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_limit_bytes: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        nano_cpus: Option<u64>,
        start: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    let env = req
        .env
        .iter()
        .map(|e| WireContainerEnvSecret {
            key: &e.key,
            value: e.value.expose_secret(),
        })
        .collect();

    WireCreate {
        kind: "create_container",
        name: &req.name,
        image: &req.image,
        pull_policy: req.pull_policy,
        restart_policy: req.restart_policy,
        restart_max_retries: req.restart_max_retries,
        env,
        ports: &req.ports,
        mounts: &req.mounts,
        allow_bind_mounts: req.allow_bind_mounts,
        allow_existing_volumes: req.allow_existing_volumes,
        allow_privileged_ports: req.allow_privileged_ports,
        network: req.network.as_deref(),
        extra_networks: &req.extra_networks,
        cmd: &req.cmd,
        entrypoint: &req.entrypoint,
        working_dir: req.working_dir.as_deref(),
        hostname: req.hostname.as_deref(),
        labels: &req.labels,
        memory_limit_bytes: req.memory_limit_bytes,
        nano_cpus: req.nano_cpus,
        start: req.start,
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_recreate_container<S: Serializer>(
    req: &RecreateContainerRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireRecreate<'a> {
        kind: &'static str,
        container_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        new_image: Option<&'a str>,
        pull_image: bool,
        stop_timeout_secs: u16,
        allow_bind_mounts: bool,
        allow_existing_volumes: bool,
        env_overrides: Vec<WireContainerEnvSecret<'a>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        port_bindings: Option<&'a [ContainerPortBinding]>,
        allow_privileged_ports: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        restart_policy: Option<DockerRestartPolicy>,
        #[serde(skip_serializing_if = "Option::is_none")]
        memory_mb: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        cpu_millicores: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    let env_overrides = req
        .env_overrides
        .iter()
        .map(|e| WireContainerEnvSecret {
            key: &e.key,
            value: e.value.expose_secret(),
        })
        .collect();

    WireRecreate {
        kind: "recreate_container",
        container_id: &req.container_id,
        new_image: req.new_image.as_deref(),
        pull_image: req.pull_image,
        stop_timeout_secs: req.stop_timeout_secs,
        allow_bind_mounts: req.allow_bind_mounts,
        allow_existing_volumes: req.allow_existing_volumes,
        env_overrides,
        port_bindings: req.port_bindings.as_deref(),
        allow_privileged_ports: req.allow_privileged_ports,
        restart_policy: req.restart_policy,
        memory_mb: req.memory_mb,
        cpu_millicores: req.cpu_millicores,
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_compose_stack_action<S: Serializer>(
    req: &ComposeStackActionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_wire_compose_stack_action_with_kind("compose_stack_action", req, serializer)
}

pub(crate) fn serialize_wire_stream_compose_stack_action<S: Serializer>(
    req: &ComposeStackActionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serialize_wire_compose_stack_action_with_kind("stream_compose_action", req, serializer)
}

fn serialize_wire_compose_stack_action_with_kind<S: Serializer>(
    kind: &'static str,
    req: &ComposeStackActionRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireCompose<'a> {
        kind: &'static str,
        stack_name: &'a str,
        action: ComposeActionKind,
        #[serde(skip_serializing_if = "Option::is_none")]
        compose_yaml: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        env_dotenv: Option<&'a str>,
        clear_env: bool,
        remove_volumes: bool,
        remove_files: bool,
        allow_existing_volumes: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        service: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        tail_lines: Option<u16>,
        registries: &'a [EphemeralRegistryAuth],
    }

    WireCompose {
        kind,
        stack_name: &req.stack_name,
        action: req.action,
        compose_yaml: req.compose_yaml.as_deref(),
        env_dotenv: req.env_dotenv.as_ref().map(ExposeSecret::expose_secret),
        clear_env: req.clear_env,
        remove_volumes: req.remove_volumes,
        remove_files: req.remove_files,
        allow_existing_volumes: req.allow_existing_volumes,
        service: req.service.as_deref(),
        tail_lines: req.tail_lines,
        registries: &req.registries,
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_stream_docker_pull<S: Serializer>(
    req: &PullDockerImageRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WirePull<'a> {
        kind: &'static str,
        image: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    WirePull {
        kind: "stream_docker_pull",
        image: &req.image,
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}

pub(crate) fn serialize_wire_update_swarm_service<S: Serializer>(
    req: &UpdateSwarmServiceRequest,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct WireUpdateSwarmService<'a> {
        kind: &'static str,
        service_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        image: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        replicas: Option<u16>,
        force_update: bool,
        rollback: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        env: Option<Vec<WireContainerEnvSecret<'a>>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        labels: Option<&'a BTreeMap<String, String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        registry: Option<&'a EphemeralRegistryAuth>,
    }

    let env = req.env.as_ref().map(|items| {
        items
            .iter()
            .map(|e| WireContainerEnvSecret {
                key: &e.key,
                value: e.value.expose_secret(),
            })
            .collect()
    });

    WireUpdateSwarmService {
        kind: "update_swarm_service",
        service_id: &req.service_id,
        image: req.image.as_deref(),
        replicas: req.replicas,
        force_update: req.force_update,
        rollback: req.rollback,
        env,
        labels: req.labels.as_ref(),
        registry: req.registry.as_ref(),
    }
    .serialize(serializer)
}
