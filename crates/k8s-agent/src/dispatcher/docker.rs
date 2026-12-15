//! Docker, Swarm, Compose, container exec, volumes, networks, and images RPC dispatch.

use common::{AgentCommand, NodeLeaseCapability, TunnelFrame};
use tokio::sync::mpsc;

use crate::docker_ops::ExecContainerOpts;
use crate::rpc_auth::RpcExecutionContext;
use crate::stream_dispatcher::StreamRegistry;

use super::{AgentDispatcher, DispatchOutcome};

impl AgentDispatcher {
    /// Overrides the `docker` CLI binary used by [`DockerComposeRunner`](crate::docker_compose_cli::DockerComposeRunner) in tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn with_docker_compose_bin_override(mut self, docker_bin: String) -> Self {
        self.docker_compose
            .set_docker_bin_override(Some(docker_bin));
        self
    }

    pub(super) async fn try_dispatch_docker(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        exec_ctx: &RpcExecutionContext,
        outbound: &mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> DispatchOutcome {
        let resp = match cmd {
            AgentCommand::ListContainers { all } => self.docker.list_containers(all).await,
            AgentCommand::InspectContainer { container_id } => {
                self.docker.inspect_container(&container_id).await
            }
            AgentCommand::RestartContainer { container_id } => {
                self.docker.restart_container(&container_id).await
            }
            AgentCommand::StartContainer { container_id } => {
                self.docker.start_container(&container_id).await
            }
            AgentCommand::StopContainer {
                container_id,
                timeout_secs,
            } => {
                self.docker
                    .stop_container(&container_id, timeout_secs)
                    .await
            }
            AgentCommand::RemoveContainer {
                container_id,
                force,
            } => self.docker.remove_container(&container_id, force).await,
            AgentCommand::ReadContainerLogs {
                container_id,
                tail_lines,
            } => {
                self.docker
                    .read_container_logs(&container_id, tail_lines)
                    .await
            }
            AgentCommand::PauseContainer { container_id } => {
                self.docker.pause_container(&container_id).await
            }
            AgentCommand::UnpauseContainer { container_id } => {
                self.docker.unpause_container(&container_id).await
            }
            AgentCommand::InspectContainerLiveStats { container_id } => {
                self.docker
                    .inspect_container_live_stats(container_id.as_deref())
                    .await
            }
            AgentCommand::CreateContainer(req) => {
                self.docker
                    .create_container(*req, &self.backup_cfg.allowed_volume_roots)
                    .await
            }
            AgentCommand::RecreateContainer(req) => {
                self.docker
                    .recreate_container(req, &self.backup_cfg.allowed_volume_roots)
                    .await
            }
            AgentCommand::ListSwarmServices {} => self.docker.list_swarm_services().await,
            AgentCommand::InspectSwarmService { service_id } => {
                self.docker.inspect_swarm_service(&service_id).await
            }
            AgentCommand::ScaleSwarmService {
                service_id,
                replicas,
            } => self.docker.scale_swarm_service(&service_id, replicas).await,
            AgentCommand::ListSwarmNodes {} => self.docker.list_swarm_nodes().await,
            AgentCommand::DrainNode { target_node } => self.docker.drain_node(&target_node).await,
            AgentCommand::ExecContainer {
                container_id,
                cmd: exec_cmd,
                cols,
                rows,
                fallback_to_sh,
                user,
            } => {
                self.docker
                    .exec_container_with_root_lease(
                        stream_id,
                        ExecContainerOpts {
                            container_id: &container_id,
                            cmd: exec_cmd,
                            cols,
                            rows,
                            fallback_to_sh,
                            user: user.as_deref(),
                        },
                        outbound.clone(),
                        streams,
                        exec_ctx.has_capability(NodeLeaseCapability::RootContainerExec),
                    )
                    .await
            }
            AgentCommand::DeployDockerStack {
                stack_name,
                spec_sha256,
                spec,
                registries,
                allow_existing_volumes,
                allow_privileged_ports,
            } => {
                self.docker
                    .deploy_docker_stack(
                        &stack_name,
                        &spec_sha256,
                        spec,
                        registries,
                        &self.backup_cfg.allowed_volume_roots,
                        allow_existing_volumes,
                        allow_privileged_ports,
                    )
                    .await
            }
            AgentCommand::InspectDockerStack { stack_name } => {
                self.docker.inspect_docker_stack(&stack_name).await
            }
            AgentCommand::RemoveDockerStack {
                stack_name,
                remove_volumes,
            } => {
                self.docker
                    .remove_docker_stack(&stack_name, remove_volumes)
                    .await
            }
            AgentCommand::ComposeStackAction(req) => self.docker_compose.execute(*req).await,
            AgentCommand::ListDockerVolumes => self.docker.list_docker_volumes().await,
            AgentCommand::CreateDockerVolume {
                name,
                driver,
                labels,
            } => self.docker.create_docker_volume(name, driver, labels).await,
            AgentCommand::RemoveDockerVolume { name, force } => {
                self.docker.remove_docker_volume(&name, force).await
            }
            AgentCommand::PruneDockerVolumes => self.docker.prune_docker_volumes().await,
            AgentCommand::InspectDockerVolumeUsage => {
                self.docker.inspect_docker_volume_usage().await
            }
            AgentCommand::ListDockerNetworks => self.docker.list_docker_networks().await,
            AgentCommand::CreateDockerNetwork {
                name,
                driver,
                internal,
                attachable,
                labels,
            } => {
                self.docker
                    .create_docker_network(name, driver, internal, attachable, labels)
                    .await
            }
            AgentCommand::RemoveDockerNetwork { id_or_name } => {
                self.docker.remove_docker_network(&id_or_name).await
            }
            AgentCommand::PruneDockerNetworks => self.docker.prune_docker_networks().await,
            AgentCommand::InspectDockerNetworkDetail { id_or_name } => {
                self.docker.inspect_docker_network_detail(&id_or_name).await
            }
            AgentCommand::ListDockerImages => self.docker.list_docker_images().await,
            AgentCommand::PullDockerImage { image, registry } => {
                self.docker.pull_docker_image(&image, registry).await
            }
            AgentCommand::RemoveDockerImage { image_id, force } => {
                self.docker.remove_docker_image(&image_id, force).await
            }
            AgentCommand::PruneDockerImages { dangling_only } => {
                self.docker.prune_docker_images(dangling_only).await
            }
            AgentCommand::SetSwarmNodeAvailability {
                target_node,
                availability,
            } => {
                self.docker
                    .set_swarm_node_availability(&target_node, availability)
                    .await
            }
            AgentCommand::ListSwarmTasks { service_id } => {
                self.docker
                    .list_swarm_tasks(Some(service_id.as_str()))
                    .await
            }
            AgentCommand::UpdateSwarmService(req) => self.docker.update_swarm_service(req).await,
            AgentCommand::ResolveDockerVolumeMount { volume_name } => {
                self.docker
                    .resolve_docker_volume_mount(
                        &volume_name,
                        &self.backup_cfg.allowed_volume_roots,
                    )
                    .await
            }
            other => return DispatchOutcome::unhandled(other),
        };
        DispatchOutcome::handled(resp)
    }
}
