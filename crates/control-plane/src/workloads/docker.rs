//! Control-plane Docker & Swarm adapter (`DockerWorkloadsAdapter`) dispatching over `TunnelHub`.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, DockerContainerInspect, DockerContainerSummary, DockerImageDto,
    DockerNetworkDto, DockerPruneReport, DockerStackInspectReport, DockerStackSpec,
    DockerVolumeDto, EphemeralRegistryAuth, ErrorCode, NodeId, SwarmNodeSummary,
    SwarmServiceInspect, SwarmServiceSummary, WorkspaceId,
};
use serde::Serialize;

use crate::AppState;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

#[cfg(any(test, feature = "test-support"))]
pub use super::docker_exec::exec_stream_router_with_timeout;
pub use super::docker_exec::{
    DEFAULT_EXEC_IDLE_TIMEOUT, ExecContainerWsQuery, exec_container_ws, map_agent_err,
};
use super::docker_exec::{map_command_ok, unexpected_resp_err};

pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(10);
pub const LONG_OPS_RPC_TIMEOUT: Duration = Duration::from_secs(250);

#[derive(Debug, Clone, Serialize)]
pub struct DockerStackRemovedReport {
    pub stack_name: String,
    pub removed_containers: u32,
    pub removed_networks: u32,
    pub removed_volumes: u32,
}

#[derive(Debug, Clone)]
pub struct CreateDockerNetworkOpts {
    pub name: String,
    pub driver: Option<String>,
    pub internal: bool,
    pub attachable: bool,
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeDockerContainerItem {
    pub node_id: NodeId,
    pub hostname: String,
    #[serde(flatten)]
    pub container: DockerContainerSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct DockerContainersListResponse {
    pub docker_available: bool,
    pub swarm_active: bool,
    pub items: Vec<NodeDockerContainerItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NodeSwarmServiceItem {
    pub node_id: NodeId,
    pub hostname: String,
    #[serde(flatten)]
    pub service: SwarmServiceSummary,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwarmServicesListResponse {
    pub docker_available: bool,
    pub swarm_active: bool,
    pub items: Vec<NodeSwarmServiceItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SwarmNodesListResponse {
    pub docker_available: bool,
    pub swarm_active: bool,
    pub items: Vec<SwarmNodeSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DockerResourcePage<T> {
    pub items: Vec<T>,
    pub truncated: bool,
    pub total_count: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandOutcomeDto {
    pub ok: bool,
    pub message: Option<String>,
    pub detail: Option<serde_json::Value>,
}

/// Control-plane Docker Standalone & Docker Swarm orchestrator consumed by T008 & T009/T012.
#[derive(Clone)]
pub struct DockerWorkloadsAdapter {
    state: AppState,
}

impl DockerWorkloadsAdapter {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    pub async fn list_containers(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        all: bool,
        allowed_nodes: Option<&HashSet<NodeId>>,
    ) -> Result<DockerContainersListResponse, AppError> {
        let targets = self
            .resolve_list_targets(workspace_id, node_id, allowed_nodes)
            .await?;
        let mut docker_available = false;
        let mut swarm_active = false;
        let mut items = Vec::new();

        for (nid, hostname) in targets {
            let resp = match self
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    workspace_id,
                    nid,
                    AgentCommand::ListContainers { all },
                    DEFAULT_RPC_TIMEOUT,
                )
                .await
            {
                Ok(r) => r,
                Err(err) if node_id.is_some() => return Err(err),
                Err(err) => {
                    tracing::warn!(node_id = %nid, error = ?err, "skipping unavailable node during container aggregation");
                    continue;
                }
            };
            match resp {
                AgentResponse::ContainersList {
                    docker_available: da,
                    swarm_active: sa,
                    containers,
                } => {
                    docker_available |= da;
                    swarm_active |= sa;
                    for container in containers {
                        if items.len() >= 200 {
                            break;
                        }
                        items.push(NodeDockerContainerItem {
                            node_id: nid,
                            hostname: hostname.clone(),
                            container,
                        });
                    }
                }
                AgentResponse::Error { code, message } => {
                    if node_id.is_some() {
                        return Err(map_agent_err(code, &message));
                    }
                    tracing::warn!(node_id = %nid, ?code, message = %message, "skipping node docker list");
                }
                other if node_id.is_some() => return Err(unexpected_resp_err(other)),
                other => {
                    tracing::warn!(node_id = %nid, ?other, "skipping unexpected node container list response");
                }
            }
        }

        Ok(DockerContainersListResponse {
            docker_available,
            swarm_active,
            items,
        })
    }

    pub async fn inspect_container(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        container_id: &str,
    ) -> Result<DockerContainerInspect, AppError> {
        let nid = self.resolve_single_target(workspace_id, node_id).await?;
        let cmd = AgentCommand::InspectContainer {
            container_id: container_id.to_owned(),
        };
        cmd.validate()?;
        let resp = self
            .state
            .tunnel_hub
            .dispatch_rpc_in_workspace(workspace_id, nid, cmd, DEFAULT_RPC_TIMEOUT)
            .await?;
        match resp {
            AgentResponse::ContainerInspect(info) => Ok(info),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn restart_container(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        container_id: &str,
    ) -> Result<CommandOutcomeDto, AppError> {
        let nid = self.resolve_single_target(workspace_id, node_id).await?;
        let cmd = AgentCommand::RestartContainer {
            container_id: container_id.to_owned(),
        };
        cmd.validate()?;
        let resp = self
            .state
            .tunnel_hub
            .dispatch_rpc_in_workspace(workspace_id, nid, cmd, DEFAULT_RPC_TIMEOUT)
            .await?;
        map_command_ok(resp)
    }

    pub async fn list_swarm_services(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        allowed_nodes: Option<&HashSet<NodeId>>,
    ) -> Result<SwarmServicesListResponse, AppError> {
        let targets = self
            .resolve_list_targets(workspace_id, node_id, allowed_nodes)
            .await?;
        let mut docker_available = false;
        let mut swarm_active = false;
        let mut items = Vec::new();

        for (nid, hostname) in targets {
            let resp = match self
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    workspace_id,
                    nid,
                    AgentCommand::ListSwarmServices {},
                    DEFAULT_RPC_TIMEOUT,
                )
                .await
            {
                Ok(r) => r,
                Err(err) if node_id.is_some() => return Err(err),
                Err(err) => {
                    tracing::warn!(node_id = %nid, error = ?err, "skipping unavailable node during swarm service aggregation");
                    continue;
                }
            };
            match resp {
                AgentResponse::SwarmServicesList {
                    docker_available: da,
                    swarm_active: sa,
                    services,
                } => {
                    docker_available |= da;
                    swarm_active |= sa;
                    for service in services {
                        if items.len() >= 200 {
                            break;
                        }
                        items.push(NodeSwarmServiceItem {
                            node_id: nid,
                            hostname: hostname.clone(),
                            service,
                        });
                    }
                    if sa && !items.is_empty() && node_id.is_none() {
                        break;
                    }
                }
                AgentResponse::Error { code, message } => {
                    if node_id.is_some() {
                        return Err(map_agent_err(code, &message));
                    }
                    tracing::warn!(node_id = %nid, ?code, message = %message, "skipping node swarm service list");
                }
                other if node_id.is_some() => return Err(unexpected_resp_err(other)),
                other => {
                    tracing::warn!(node_id = %nid, ?other, "skipping unexpected swarm service list response");
                }
            }
        }

        Ok(SwarmServicesListResponse {
            docker_available,
            swarm_active,
            items,
        })
    }

    pub async fn inspect_swarm_service(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        service_id: &str,
    ) -> Result<SwarmServiceInspect, AppError> {
        let nid = self.resolve_single_target(workspace_id, node_id).await?;
        let cmd = AgentCommand::InspectSwarmService {
            service_id: service_id.to_owned(),
        };
        cmd.validate()?;
        let resp = self
            .state
            .tunnel_hub
            .dispatch_rpc_in_workspace(workspace_id, nid, cmd, DEFAULT_RPC_TIMEOUT)
            .await?;
        match resp {
            AgentResponse::SwarmServiceInspect(info) => Ok(info),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn scale_swarm_service(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        service_id: &str,
        replicas: i64,
    ) -> Result<CommandOutcomeDto, AppError> {
        if !(0..=500).contains(&replicas) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "swarm service replicas must be between 0 and 500",
            ));
        }
        let nid = self.resolve_single_target(workspace_id, node_id).await?;
        let cmd = AgentCommand::ScaleSwarmService {
            service_id: service_id.to_owned(),
            replicas: replicas as u16,
        };
        cmd.validate()?;
        let resp = self
            .state
            .tunnel_hub
            .dispatch_rpc_in_workspace(workspace_id, nid, cmd, DEFAULT_RPC_TIMEOUT)
            .await?;
        map_command_ok(resp)
    }

    pub async fn list_swarm_nodes(
        &self,
        workspace_id: WorkspaceId,
        node_id: Option<NodeId>,
        allowed_nodes: Option<&HashSet<NodeId>>,
    ) -> Result<SwarmNodesListResponse, AppError> {
        let targets = self
            .resolve_list_targets(workspace_id, node_id, allowed_nodes)
            .await?;
        let mut docker_available = false;
        let mut swarm_active = false;
        let mut items = Vec::new();

        for (nid, _) in targets {
            let resp = match self
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    workspace_id,
                    nid,
                    AgentCommand::ListSwarmNodes {},
                    DEFAULT_RPC_TIMEOUT,
                )
                .await
            {
                Ok(r) => r,
                Err(err) if node_id.is_some() => return Err(err),
                Err(err) => {
                    tracing::warn!(node_id = %nid, error = ?err, "skipping unavailable node during swarm node aggregation");
                    continue;
                }
            };
            match resp {
                AgentResponse::SwarmNodesList {
                    docker_available: da,
                    swarm_active: sa,
                    nodes,
                } => {
                    docker_available |= da;
                    swarm_active |= sa;
                    items.extend(nodes.into_iter().take(200));
                    if sa && !items.is_empty() && node_id.is_none() {
                        break;
                    }
                }
                AgentResponse::Error { code, message } => {
                    if node_id.is_some() {
                        return Err(map_agent_err(code, &message));
                    }
                    tracing::warn!(node_id = %nid, ?code, message = %message, "skipping node swarm node list");
                }
                other if node_id.is_some() => return Err(unexpected_resp_err(other)),
                other => {
                    tracing::warn!(node_id = %nid, ?other, "skipping unexpected swarm node list response");
                }
            }
        }

        Ok(SwarmNodesListResponse {
            docker_available,
            swarm_active,
            items,
        })
    }

    /// Consumed by `T009` unified `POST /api/v1/hosts/{id}/drain` to set Swarm node `Availability::Drain`.
    pub async fn drain_swarm_node(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<(), AppError> {
        let target_hostname = self.lookup_node_hostname(workspace_id, node_id).await?;
        let cmd = AgentCommand::DrainNode {
            target_node: target_hostname,
        };
        cmd.validate()?;
        let resp = self
            .state
            .tunnel_hub
            .dispatch_rpc_in_workspace(workspace_id, node_id, cmd, DEFAULT_RPC_TIMEOUT)
            .await?;
        map_command_ok(resp).map(|_| ())
    }

    async fn resolve_list_targets(
        &self,
        workspace_id: WorkspaceId,
        explicit: Option<NodeId>,
        allowed_nodes: Option<&HashSet<NodeId>>,
    ) -> Result<Vec<(NodeId, String)>, AppError> {
        let connected = self
            .state
            .tunnel_hub
            .connected_agents_in_workspace(workspace_id)
            .await?;
        let is_allowed = |nid: NodeId| allowed_nodes.is_none_or(|set| set.contains(&nid));
        Ok(match explicit {
            Some(nid) if is_allowed(nid) => {
                let host = connected
                    .into_iter()
                    .find(|a| a.node_id == nid)
                    .map(|a| a.hostname)
                    .unwrap_or_default();
                vec![(nid, host)]
            }
            Some(_) => Vec::new(),
            None => connected
                .into_iter()
                .filter(|a| is_allowed(a.node_id))
                .map(|a| (a.node_id, a.hostname))
                .collect(),
        })
    }

    pub(crate) async fn resolve_single_target(
        &self,
        workspace_id: WorkspaceId,
        explicit: Option<NodeId>,
    ) -> Result<NodeId, AppError> {
        if let Some(nid) = explicit {
            return Ok(nid);
        }
        let connected = self
            .state
            .tunnel_hub
            .connected_agents_in_workspace(workspace_id)
            .await?;
        match connected.as_slice() {
            [only] => Ok(only.node_id),
            [] => Err(AppError::new(
                ErrorCode::AgentUnreachable,
                "no connected host agents available in workspace",
            )),
            _ => Err(AppError::new(
                ErrorCode::InvalidInput,
                "node_id is required when multiple agents are connected in workspace",
            )),
        }
    }

    async fn lookup_node_hostname(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<String, AppError> {
        let mut tx = begin_workspace_tx(&self.state.pool, workspace_id).await?;
        let hostname: Option<String> =
            sqlx::query_scalar("SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2")
                .bind(node_id.as_uuid())
                .bind(workspace_id.as_uuid())
                .fetch_optional(&mut *tx)
                .await?;
        tx.commit().await?;
        hostname.ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))
    }

    async fn dispatch_rpc(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: AgentCommand,
        timeout: Duration,
    ) -> Result<AgentResponse, AppError> {
        cmd.validate()?;
        self.state
            .tunnel_hub
            .dispatch_rpc_in_workspace(workspace_id, node_id, cmd, timeout)
            .await
    }
}

pub struct DeployDockerStackArgs {
    pub workspace_id: WorkspaceId,
    pub node_id: NodeId,
    pub stack_name: String,
    pub spec_sha256: String,
    pub spec: DockerStackSpec,
    pub registries: Vec<EphemeralRegistryAuth>,
    pub allow_existing_volumes: bool,
    pub allow_privileged_ports: bool,
}

impl DockerWorkloadsAdapter {
    pub async fn deploy_docker_stack(
        &self,
        args: DeployDockerStackArgs,
    ) -> Result<DockerStackInspectReport, AppError> {
        match self
            .dispatch_rpc(
                args.workspace_id,
                args.node_id,
                AgentCommand::DeployDockerStack {
                    stack_name: args.stack_name,
                    spec_sha256: args.spec_sha256,
                    spec: args.spec,
                    registries: args.registries,
                    allow_existing_volumes: args.allow_existing_volumes,
                    allow_privileged_ports: args.allow_privileged_ports,
                },
                LONG_OPS_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerStackDeployed(report) => Ok(report),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn inspect_docker_stack(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        stack_name: String,
    ) -> Result<DockerStackInspectReport, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::InspectDockerStack { stack_name },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerStackInspected(report) => Ok(report),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn remove_docker_stack(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        stack_name: String,
        remove_volumes: bool,
    ) -> Result<DockerStackRemovedReport, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::RemoveDockerStack {
                    stack_name,
                    remove_volumes,
                },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerStackRemoved {
                stack_name,
                removed_containers,
                removed_networks,
                removed_volumes,
            } => Ok(DockerStackRemovedReport {
                stack_name,
                removed_containers,
                removed_networks,
                removed_volumes,
            }),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn list_volumes(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<DockerResourcePage<DockerVolumeDto>, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::ListDockerVolumes,
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerVolumes {
                volumes,
                truncated,
                total_count,
            } => Ok(DockerResourcePage {
                total_count: total_count.max(u64::try_from(volumes.len()).unwrap_or(u64::MAX)),
                items: volumes,
                truncated,
            }),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn create_volume(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        name: String,
        driver: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> Result<DockerVolumeDto, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::CreateDockerVolume {
                    name,
                    driver,
                    labels,
                },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerVolumeCreated(vol) => Ok(vol),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn remove_volume(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        name: String,
        force: bool,
    ) -> Result<String, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::RemoveDockerVolume { name, force },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerVolumeRemoved { name } => Ok(name),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn prune_volumes(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<DockerPruneReport, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::PruneDockerVolumes,
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerPruned(report) => Ok(report),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn list_networks(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<DockerResourcePage<DockerNetworkDto>, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::ListDockerNetworks,
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerNetworks {
                networks,
                truncated,
                total_count,
            } => Ok(DockerResourcePage {
                total_count: total_count.max(u64::try_from(networks.len()).unwrap_or(u64::MAX)),
                items: networks,
                truncated,
            }),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn create_network(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        opts: CreateDockerNetworkOpts,
    ) -> Result<DockerNetworkDto, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::CreateDockerNetwork {
                    name: opts.name,
                    driver: opts.driver,
                    internal: opts.internal,
                    attachable: opts.attachable,
                    labels: opts.labels,
                },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerNetworkCreated(net) => Ok(net),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn remove_network(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        id_or_name: String,
    ) -> Result<String, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::RemoveDockerNetwork { id_or_name },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerNetworkRemoved { id_or_name } => Ok(id_or_name),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn prune_networks(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<DockerPruneReport, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::PruneDockerNetworks,
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerPruned(report) => Ok(report),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn list_images(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
    ) -> Result<DockerResourcePage<DockerImageDto>, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::ListDockerImages,
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerImages {
                images,
                truncated,
                total_count,
            } => Ok(DockerResourcePage {
                total_count: total_count.max(u64::try_from(images.len()).unwrap_or(u64::MAX)),
                items: images,
                truncated,
            }),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn pull_image(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        image: String,
        registry: Option<EphemeralRegistryAuth>,
    ) -> Result<DockerImageDto, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::PullDockerImage { image, registry },
                LONG_OPS_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerImagePulled(img) => Ok(img),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn remove_image(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        image_id: String,
        force: bool,
    ) -> Result<String, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::RemoveDockerImage { image_id, force },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerImageRemoved { image_id } => Ok(image_id),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }

    pub async fn prune_images(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        dangling_only: bool,
    ) -> Result<DockerPruneReport, AppError> {
        match self
            .dispatch_rpc(
                workspace_id,
                node_id,
                AgentCommand::PruneDockerImages { dangling_only },
                DEFAULT_RPC_TIMEOUT,
            )
            .await?
        {
            AgentResponse::DockerPruned(report) => Ok(report),
            AgentResponse::Error { code, message } => Err(map_agent_err(code, &message)),
            other => Err(unexpected_resp_err(other)),
        }
    }
}
