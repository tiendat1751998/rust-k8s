//! Control-plane Docker & Swarm adapter (`DockerWorkloadsAdapter`) dispatching over `TunnelHub`.

use std::collections::HashSet;
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, DockerContainerInspect, DockerContainerSummary, ErrorCode, NodeId,
    SwarmNodeSummary, SwarmServiceInspect, SwarmServiceSummary, WorkspaceId,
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
        #[cfg(any(test, feature = "test-support"))]
        if let Some(mem) = self.state.tunnel_hub.in_memory_store() {
            let rec = mem
                .get(node_id)
                .filter(|n| n.workspace_id == workspace_id)
                .ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))?;
            return Ok(rec.hostname);
        }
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
}
