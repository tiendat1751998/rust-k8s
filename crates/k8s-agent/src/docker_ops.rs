//! Cross-platform graceful Docker & Docker Swarm adapter (`Option<bollard::Docker>`).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{
    AgentResponse, ContainerLiveStatsDto, CreateContainerRequest, DockerStackSpec,
    EphemeralRegistryAuth, ErrorCode, InStreamRedactor, PullDockerImageRequest,
    RecreateContainerRequest, ResolvedDockerVolumeMount, SwarmNodeAvailability, TunnelFrame,
    UpdateSwarmServiceRequest,
};
#[cfg(any(unix, test, feature = "test-support"))]
use tokio::sync::Semaphore;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::backup::BackupExecError;
use crate::dispatcher::StreamRegistry;
use crate::process_guard::StreamEmitter;

/// Default Docker container exec idle timeout (`600s` / 10 minutes), matching control-plane WS idle limit.
pub const DEFAULT_EXEC_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[cfg(unix)]
#[path = "docker_swarm_unix.rs"]
mod swarm_unix;
#[cfg(any(unix, test, feature = "test-support"))]
#[path = "docker_unix.rs"]
pub(crate) mod unix;

/// Parameters for launching an interactive Docker container exec session.
#[derive(Debug, Clone)]
pub struct ExecContainerOpts<'a> {
    pub container_id: &'a str,
    pub cmd: Vec<String>,
    pub cols: u16,
    pub rows: u16,
    pub fallback_to_sh: bool,
    pub user: Option<&'a str>,
}

/// Default bare-metal / Docker Swarm status flags safe to share across tasks.
#[derive(Debug, Default)]
pub struct DockerRuntimeFlags {
    docker_available: AtomicBool,
    swarm_active: AtomicBool,
}

impl DockerRuntimeFlags {
    pub fn snapshot(&self) -> (bool, bool) {
        (
            self.docker_available.load(Ordering::Relaxed),
            self.swarm_active.load(Ordering::Relaxed),
        )
    }

    pub fn set(&self, docker_available: bool, swarm_active: bool) {
        self.docker_available
            .store(docker_available, Ordering::Relaxed);
        self.swarm_active.store(swarm_active, Ordering::Relaxed);
    }
}

/// Optional Docker / Swarm runtime handle degrading cleanly when the configured Docker socket is absent.
#[derive(Clone)]
pub struct DockerOps {
    #[cfg(any(unix, test, feature = "test-support"))]
    client: Option<bollard::Docker>,
    #[cfg(unix)]
    sock_path: PathBuf,
    #[cfg(any(test, feature = "test-support"))]
    http_test_url: Option<String>,
    exec_idle_timeout: Duration,
    custom_exec_idle_timeout: bool,
    allow_root_container_exec: bool,
    flags: Arc<DockerRuntimeFlags>,
    #[cfg(any(unix, test, feature = "test-support"))]
    op_sem: Arc<Semaphore>,
}

impl core::fmt::Debug for DockerOps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (docker_available, swarm_active) = self.flags.snapshot();
        f.debug_struct("DockerOps")
            .field("docker_available", &docker_available)
            .field("swarm_active", &swarm_active)
            .finish()
    }
}

impl DockerOps {
    /// Returns a bare-metal `None` adapter (`docker_available: false`, `swarm_active: false`).
    pub fn unavailable() -> Self {
        Self {
            #[cfg(any(unix, test, feature = "test-support"))]
            client: None,
            #[cfg(unix)]
            sock_path: PathBuf::new(),
            #[cfg(any(test, feature = "test-support"))]
            http_test_url: None,
            exec_idle_timeout: DEFAULT_EXEC_IDLE_TIMEOUT,
            custom_exec_idle_timeout: false,
            allow_root_container_exec: false,
            flags: Arc::new(DockerRuntimeFlags::default()),
            #[cfg(any(unix, test, feature = "test-support"))]
            op_sem: Arc::new(Semaphore::new(2)),
        }
    }

    #[cfg(unix)]
    pub(crate) fn from_unix_client(
        client: bollard::Docker,
        sock_path: PathBuf,
        exec_idle_timeout: Duration,
        custom_exec_idle_timeout: bool,
        flags: Arc<DockerRuntimeFlags>,
    ) -> Self {
        Self {
            client: Some(client),
            sock_path,
            #[cfg(any(test, feature = "test-support"))]
            http_test_url: None,
            exec_idle_timeout,
            custom_exec_idle_timeout,
            allow_root_container_exec: false,
            flags,
            op_sem: Arc::new(Semaphore::new(2)),
        }
    }

    /// Probes the configured Unix Docker socket gracefully with the default 600s exec idle timeout.
    pub async fn connect(sock_path: &Path) -> Self {
        Self::connect_internal(sock_path, DEFAULT_EXEC_IDLE_TIMEOUT, false).await
    }

    /// Probes the configured Unix Docker socket gracefully using `exec_idle_timeout` from `AgentConfig`.
    pub async fn connect_with_exec_idle_timeout(
        sock_path: &Path,
        exec_idle_timeout: Duration,
    ) -> Self {
        Self::connect_internal(sock_path, exec_idle_timeout, true).await
    }

    async fn connect_internal(
        sock_path: &Path,
        exec_idle_timeout: Duration,
        custom_exec_idle_timeout: bool,
    ) -> Self {
        #[cfg(unix)]
        {
            unix::connect_unix(sock_path, exec_idle_timeout, custom_exec_idle_timeout).await
        }
        #[cfg(not(unix))]
        {
            let _ = (sock_path, exec_idle_timeout, custom_exec_idle_timeout);
            Self::unavailable()
        }
    }

    /// Connects directly to an HTTP Docker API endpoint for cross-platform real-`bollard` integration tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn connect_http_for_tests(
        http_url: &str,
        exec_idle_timeout: Duration,
    ) -> anyhow::Result<DockerOps> {
        use anyhow::{Context, ensure};
        let parsed = url::Url::parse(http_url).context("invalid Docker test HTTP URL")?;
        ensure!(
            matches!(parsed.scheme(), "http" | "tcp") && parsed.host_str().is_some(),
            "Docker test URL must use http:// or tcp:// with an explicit host"
        );
        let addr = http_url.trim_end_matches('/');
        let docker = bollard::Docker::connect_with_http(addr, 30, bollard::API_DEFAULT_VERSION)
            .context("connecting bollard over HTTP for test")?;
        let flags = Arc::new(DockerRuntimeFlags::default());
        flags.set(true, false);
        Ok(Self {
            client: Some(docker),
            #[cfg(unix)]
            sock_path: PathBuf::new(),
            #[cfg(any(test, feature = "test-support"))]
            http_test_url: Some(addr.to_owned()),
            exec_idle_timeout,
            custom_exec_idle_timeout: true,
            allow_root_container_exec: false,
            flags,
            op_sem: Arc::new(Semaphore::new(2)),
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn set_swarm_active_for_tests(&self, active: bool) {
        let (docker_available, _) = self.flags.snapshot();
        self.flags.set(docker_available, active);
    }

    #[cfg(any(unix, test, feature = "test-support"))]
    fn swarm_api_endpoint(&self) -> Option<crate::docker_swarm::SwarmApiEndpoint<'_>> {
        #[cfg(any(test, feature = "test-support"))]
        if let Some(ref url) = self.http_test_url {
            return Some(crate::docker_swarm::SwarmApiEndpoint::Http(url.as_str()));
        }
        #[cfg(unix)]
        if !self.sock_path.as_os_str().is_empty() {
            return Some(crate::docker_swarm::SwarmApiEndpoint::Unix(&self.sock_path));
        }
        None
    }

    pub(crate) fn apply_config_exec_idle_timeout(&mut self, exec_idle_timeout: Duration) {
        if !self.custom_exec_idle_timeout {
            self.exec_idle_timeout = exec_idle_timeout;
        }
    }

    pub(crate) fn apply_allow_root_container_exec(&mut self, allow: bool) {
        self.allow_root_container_exec = allow;
    }

    #[cfg(any(unix, test, feature = "test-support"))]
    pub(crate) fn client(&self) -> Option<&bollard::Docker> {
        self.client.as_ref()
    }

    #[cfg(unix)]
    pub(crate) fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn is_available(&self) -> bool {
        self.flags.snapshot().0
    }

    pub fn is_swarm_active(&self) -> bool {
        self.flags.snapshot().1
    }

    pub fn status(&self) -> (bool, bool) {
        self.flags.snapshot()
    }

    pub async fn list_containers(&self, all: bool) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::list_containers(docker, &self.flags, all).await;
        }
        let _unused = all;
        let (docker_available, swarm_active) = self.flags.snapshot();
        AgentResponse::ContainersList {
            docker_available,
            swarm_active,
            containers: Vec::new(),
        }
    }

    pub async fn inspect_container(&self, container_id: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::inspect_container(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    pub async fn restart_container(&self, container_id: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::restart_container(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    pub async fn pause_container(&self, container_id: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::pause_container(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    pub async fn unpause_container(&self, container_id: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::unpause_container(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    pub async fn inspect_container_live_stats(&self, container_id: Option<&str>) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::inspect_container_live_stats(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    /// Best-effort bounded sampler returning `(stopped_containers, oom_killed_containers)` for heartbeat health summaries.
    pub async fn sample_unhealthy_containers(
        &self,
        timeout: Duration,
    ) -> (Vec<String>, Vec<String>) {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::sample_unhealthy_containers(docker, timeout).await;
        }
        let _unused = timeout;
        (Vec::new(), Vec::new())
    }

    pub async fn start_container(&self, container_id: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::start_container(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    pub async fn stop_container(&self, container_id: &str, timeout_secs: u16) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::stop_container(docker, container_id, timeout_secs).await;
        }
        let _unused = (container_id, timeout_secs);
        runtime_unavailable()
    }

    pub async fn remove_container(&self, container_id: &str, force: bool) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::remove_container(docker, container_id, force).await;
        }
        let _unused = (container_id, force);
        runtime_unavailable()
    }

    pub async fn read_container_logs(&self, container_id: &str, tail_lines: u16) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::read_container_logs(docker, container_id, tail_lines).await;
        }
        let _unused = (container_id, tail_lines);
        runtime_unavailable()
    }

    pub async fn stream_container_logs(
        &self,
        container_id: &str,
        tail: u32,
        timestamps: bool,
        follow: bool,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            unix::stream_container_logs(
                docker,
                container_id,
                tail,
                timestamps,
                follow,
                emitter,
                cancel,
            )
            .await;
            return;
        }
        let _ = (container_id, tail, timestamps, follow, cancel);
        emitter
            .finish_error(
                ErrorCode::AgentUnreachable,
                "RUNTIME_UNAVAILABLE: Docker daemon is not available on this host",
            )
            .await;
    }

    pub async fn stream_pull_docker_image(
        &self,
        req: PullDockerImageRequest,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            crate::docker_images::stream_pull_docker_image(
                docker,
                &self.op_sem,
                req,
                emitter,
                cancel,
            )
            .await;
            return;
        }
        let _ = (req, cancel);
        emitter
            .finish_error(
                ErrorCode::AgentUnreachable,
                "RUNTIME_UNAVAILABLE: Docker daemon is not available on this host",
            )
            .await;
    }

    pub async fn create_container(
        &self,
        req: CreateContainerRequest,
        allowed_volume_roots: &[PathBuf],
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_container_ops::create_container(
                docker,
                &self.op_sem,
                req,
                allowed_volume_roots,
            )
            .await;
        }
        let _unused = (req, allowed_volume_roots);
        runtime_unavailable()
    }

    pub async fn recreate_container(
        &self,
        req: RecreateContainerRequest,
        allowed_volume_roots: &[PathBuf],
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_container_ops::recreate_container(
                docker,
                &self.op_sem,
                req,
                allowed_volume_roots,
            )
            .await;
        }
        let _unused = (req, allowed_volume_roots);
        runtime_unavailable()
    }

    /// Collects bounded one-shot live container stats (`Semaphore(4)`, `2.5s` cap, `<= 32` containers).
    pub async fn collect_container_live_stats(&self) -> Vec<ContainerLiveStatsDto> {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::collect_container_live_stats(docker).await;
        }
        Vec::new()
    }

    pub async fn list_swarm_services(&self) -> AgentResponse {
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return swarm_unix::list_swarm_services(docker, &self.flags).await;
        }
        let (docker_available, swarm_active) = self.flags.snapshot();
        AgentResponse::SwarmServicesList {
            docker_available,
            swarm_active,
            services: Vec::new(),
        }
    }

    pub async fn inspect_swarm_service(&self, service_id: &str) -> AgentResponse {
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return swarm_unix::inspect_swarm_service(docker, service_id).await;
        }
        let _unused = service_id;
        runtime_unavailable()
    }

    pub async fn scale_swarm_service(&self, service_id: &str, replicas: u16) -> AgentResponse {
        if replicas > 500 {
            return AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "replicas must be between 0 and 500".to_owned(),
            };
        }
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return swarm_unix::scale_swarm_service(docker, &self.flags, service_id, replicas)
                .await;
        }
        let _unused = service_id;
        runtime_unavailable()
    }

    pub async fn list_swarm_nodes(&self) -> AgentResponse {
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return swarm_unix::list_swarm_nodes(docker, &self.sock_path, &self.flags).await;
        }
        let (docker_available, swarm_active) = self.flags.snapshot();
        AgentResponse::SwarmNodesList {
            docker_available,
            swarm_active,
            nodes: Vec::new(),
        }
    }

    pub async fn drain_node(&self, target_node: &str) -> AgentResponse {
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return swarm_unix::drain_node(docker, &self.sock_path, &self.flags, target_node).await;
        }
        let _unused = target_node;
        runtime_unavailable()
    }

    pub async fn set_swarm_node_availability(
        &self,
        target_node: &str,
        availability: SwarmNodeAvailability,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let (Some(docker), Some(endpoint)) = (&self.client, self.swarm_api_endpoint()) {
            return crate::docker_swarm::set_swarm_node_availability(
                docker,
                endpoint,
                &self.flags,
                target_node,
                availability,
            )
            .await;
        }
        let _unused = (target_node, availability);
        runtime_unavailable()
    }

    pub async fn list_swarm_tasks(&self, service_id: Option<&str>) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let (Some(docker), Some(endpoint)) = (&self.client, self.swarm_api_endpoint()) {
            return crate::docker_swarm::list_swarm_tasks(
                docker,
                endpoint,
                &self.flags,
                service_id,
            )
            .await;
        }
        let _unused = service_id;
        AgentResponse::SwarmTasks { tasks: Vec::new() }
    }

    pub async fn update_swarm_service(&self, req: UpdateSwarmServiceRequest) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_swarm::update_swarm_service(
                docker,
                &self.flags,
                &self.op_sem,
                req,
            )
            .await;
        }
        let _unused = req;
        runtime_unavailable()
    }

    pub async fn stream_swarm_service_logs(
        &self,
        service_id: &str,
        tail: u32,
        timestamps: bool,
        follow: bool,
        emitter: &StreamEmitter,
        cancel: &CancellationToken,
    ) {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let (Some(docker), Some(endpoint)) = (&self.client, self.swarm_api_endpoint()) {
            crate::docker_swarm::stream_swarm_service_logs(
                docker,
                endpoint,
                &self.flags,
                service_id,
                tail,
                timestamps,
                follow,
                emitter,
                cancel,
            )
            .await;
            return;
        }
        let _unused = (service_id, tail, timestamps, follow, cancel);
        emitter
            .finish_error(
                ErrorCode::AgentUnreachable,
                "RUNTIME_UNAVAILABLE: Docker daemon is not available on this host",
            )
            .await;
    }

    pub async fn resolve_docker_volume_mount(
        &self,
        volume_name: &str,
        allowed_volume_roots: &[PathBuf],
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_swarm::resolve_docker_volume_mount(
                docker,
                volume_name,
                allowed_volume_roots,
            )
            .await;
        }
        let _unused = (volume_name, allowed_volume_roots);
        runtime_unavailable()
    }

    pub(crate) async fn resolve_docker_volume_mount_host_path(
        &self,
        volume_name: &str,
        allowed_volume_roots: &[PathBuf],
    ) -> Result<(ResolvedDockerVolumeMount, PathBuf), (ErrorCode, String)> {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_swarm::resolve_docker_volume_mount_with_host_path(
                docker,
                volume_name,
                allowed_volume_roots,
            )
            .await;
        }
        let _unused = (volume_name, allowed_volume_roots);
        Err((
            ErrorCode::AgentUnreachable,
            "RUNTIME_UNAVAILABLE: Docker daemon socket is not available on this host".to_owned(),
        ))
    }

    pub async fn exec_container(
        &self,
        stream_id: u64,
        opts: ExecContainerOpts<'_>,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        self.exec_container_with_root_lease(stream_id, opts, outbound, streams, false)
            .await
    }

    /// Launches a container exec session, honoring an optional signed `RootContainerExec` lease.
    pub async fn exec_container_with_root_lease(
        &self,
        stream_id: u64,
        opts: ExecContainerOpts<'_>,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
        lease_root_exec: bool,
    ) -> AgentResponse {
        let allow_root = self.allow_root_container_exec || lease_root_exec;
        if let Some(u) = opts.user
            && let Err(msg) = validate_exec_user_policy(u, allow_root)
        {
            return AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message: msg,
            };
        }
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::exec_container(
                docker.clone(),
                stream_id,
                opts,
                self.exec_idle_timeout,
                allow_root,
                outbound,
                streams,
            )
            .await;
        }
        let _unused = (stream_id, opts, outbound, streams, allow_root);
        runtime_unavailable()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn deploy_docker_stack(
        &self,
        stack_name: &str,
        spec_sha256: &str,
        spec: DockerStackSpec,
        registries: Vec<EphemeralRegistryAuth>,
        allowed_volume_roots: &[PathBuf],
        allow_existing_volumes: bool,
        allow_privileged_ports: bool,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_stacks::deploy_docker_stack(
                docker,
                &self.op_sem,
                stack_name,
                spec_sha256,
                spec,
                registries,
                allowed_volume_roots,
                allow_existing_volumes,
                allow_privileged_ports,
            )
            .await;
        }
        let _unused = (
            stack_name,
            spec_sha256,
            spec,
            registries,
            allowed_volume_roots,
            allow_existing_volumes,
            allow_privileged_ports,
        );
        runtime_unavailable()
    }

    pub async fn inspect_docker_stack(&self, stack_name: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_stacks::inspect_docker_stack(docker, stack_name).await;
        }
        let _unused = stack_name;
        runtime_unavailable()
    }

    pub async fn remove_docker_stack(
        &self,
        stack_name: &str,
        remove_volumes: bool,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_stacks::remove_docker_stack(
                docker,
                &self.op_sem,
                stack_name,
                remove_volumes,
            )
            .await;
        }
        let _unused = (stack_name, remove_volumes);
        runtime_unavailable()
    }

    pub async fn list_docker_volumes(&self) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::list_docker_volumes(docker).await;
        }
        runtime_unavailable()
    }

    pub async fn create_docker_volume(
        &self,
        name: String,
        driver: Option<String>,
        labels: BTreeMap<String, String>,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::create_docker_volume(docker, name, driver, labels)
                .await;
        }
        let _unused = (name, driver, labels);
        runtime_unavailable()
    }

    pub async fn remove_docker_volume(&self, name: &str, force: bool) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::remove_docker_volume(docker, name, force).await;
        }
        let _unused = (name, force);
        runtime_unavailable()
    }

    pub async fn prune_docker_volumes(&self) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::prune_docker_volumes(docker).await;
        }
        runtime_unavailable()
    }

    pub async fn inspect_docker_volume_usage(&self) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::inspect_docker_volume_usage(docker).await;
        }
        runtime_unavailable()
    }

    pub async fn inspect_docker_network_detail(&self, id_or_name: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::inspect_docker_network_detail(docker, id_or_name)
                .await;
        }
        let _unused = id_or_name;
        runtime_unavailable()
    }

    pub async fn list_docker_networks(&self) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::list_docker_networks(docker).await;
        }
        runtime_unavailable()
    }

    pub async fn create_docker_network(
        &self,
        name: String,
        driver: Option<String>,
        internal: bool,
        attachable: bool,
        labels: BTreeMap<String, String>,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::create_docker_network(
                docker, name, driver, internal, attachable, labels,
            )
            .await;
        }
        let _unused = (name, driver, internal, attachable, labels);
        runtime_unavailable()
    }

    pub async fn remove_docker_network(&self, id_or_name: &str) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::remove_docker_network(docker, id_or_name).await;
        }
        let _unused = id_or_name;
        runtime_unavailable()
    }

    pub async fn prune_docker_networks(&self) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_resources::prune_docker_networks(docker).await;
        }
        runtime_unavailable()
    }

    pub async fn list_docker_images(&self) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_images::list_docker_images(docker).await;
        }
        runtime_unavailable()
    }

    pub async fn pull_docker_image(
        &self,
        image: &str,
        registry: Option<EphemeralRegistryAuth>,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_images::pull_docker_image(docker, &self.op_sem, image, registry)
                .await;
        }
        let _unused = (image, registry);
        runtime_unavailable()
    }

    pub async fn remove_docker_image(&self, image_id: &str, force: bool) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_images::remove_docker_image(docker, image_id, force).await;
        }
        let _unused = (image_id, force);
        runtime_unavailable()
    }

    pub async fn prune_docker_images(&self, dangling_only: bool) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return crate::docker_images::prune_docker_images(docker, dangling_only).await;
        }
        let _unused = dangling_only;
        runtime_unavailable()
    }

    /// Queries Docker `GET /info` (`3s` timeout) for baseline metadata, degrading to `(None, None, None)` when unavailable.
    pub async fn baseline_metadata(&self) -> (Option<String>, Option<String>, Option<String>) {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            match tokio::time::timeout(
                crate::config::zero_ssh::DOCKER_BASELINE_TIMEOUT,
                docker.info(),
            )
            .await
            {
                Ok(Ok(info)) => {
                    let version = clean_docker_meta_field(info.server_version.as_deref());
                    let storage = clean_docker_meta_field(info.driver.as_deref());
                    let cgroup_str = info.cgroup_driver.map(|d| d.to_string());
                    let cgroup = clean_docker_meta_field(cgroup_str.as_deref());
                    return (version, storage, cgroup);
                }
                Ok(Err(err)) => {
                    tracing::debug!(error = %err, "docker info failed during host baseline capture");
                }
                Err(_) => {
                    tracing::debug!("docker info timed out during host baseline capture");
                }
            }
        }
        (None, None, None)
    }

    /// Queries running containers (`3s` overall timeout, max 64 inspected, concurrency 4) and returns
    /// sorted, deduplicated names of any running `--privileged` containers for HIDS baseline drift detection.
    pub async fn list_privileged_running_containers(&self) -> Vec<String> {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            use bollard::container::ListContainersOptions;
            use futures_util::stream::{self, StreamExt};

            const MAX_INSPECT_RUNNING: usize = 64;
            const INSPECT_CONCURRENCY: usize = 4;

            let deadline = crate::config::zero_ssh::DOCKER_BASELINE_TIMEOUT;
            let scan_fut = async {
                let opts = ListContainersOptions::<String> {
                    all: false,
                    limit: Some(MAX_INSPECT_RUNNING as isize),
                    ..Default::default()
                };
                let running = match docker.list_containers(Some(opts)).await {
                    Ok(list) => list,
                    Err(err) => {
                        tracing::debug!(error = %err, "docker list_containers failed during HIDS baseline");
                        return Vec::new();
                    }
                };
                let targets: Vec<(String, Option<String>)> = running
                    .into_iter()
                    .take(MAX_INSPECT_RUNNING)
                    .filter_map(|c| {
                        let id = c.id?;
                        let first_name = c
                            .names
                            .and_then(|mut names| {
                                if names.is_empty() {
                                    None
                                } else {
                                    Some(names.remove(0))
                                }
                            })
                            .map(|n| n.trim_start_matches('/').to_owned())
                            .filter(|n| !n.is_empty());
                        Some((id, first_name))
                    })
                    .collect();

                let mut privileged: Vec<String> = stream::iter(targets)
                    .map(|(id, name_hint)| {
                        let client = docker.clone();
                        async move {
                            let inspected = client.inspect_container(&id, None).await.ok()?;
                            let is_priv = inspected
                                .host_config
                                .and_then(|hc| hc.privileged)
                                .unwrap_or(false);
                            if !is_priv {
                                return None;
                            }
                            let label = inspected
                                .name
                                .as_deref()
                                .map(|n| n.trim_start_matches('/'))
                                .filter(|n| !n.is_empty())
                                .or(name_hint.as_deref())
                                .unwrap_or(id.as_str());
                            clean_docker_meta_field(Some(label))
                        }
                    })
                    .buffer_unordered(INSPECT_CONCURRENCY)
                    .filter_map(|opt| async move { opt })
                    .collect()
                    .await;
                privileged.sort();
                privileged.dedup();
                privileged.truncate(common::MAX_HOST_BASELINE_PRIVILEGED_CONTAINERS);
                privileged
            };

            return match tokio::time::timeout(deadline, scan_fut).await {
                Ok(list) => list,
                Err(_) => {
                    tracing::debug!(
                        "docker privileged container scan timed out during host baseline capture"
                    );
                    Vec::new()
                }
            };
        }
        Vec::new()
    }
}

#[cfg(any(unix, test, feature = "test-support"))]
fn clean_docker_meta_field(raw: Option<&str>) -> Option<String> {
    let val = raw?;
    let redacted = InStreamRedactor::redact_str(val.trim());
    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.chars().take(128).collect())
    }
}

/// Fail-closed guard rejecting `root` / UID 0 / GID 0 container exec overrides unless explicitly enabled.
pub(crate) fn validate_exec_user_policy(user: &str, allow_root: bool) -> Result<(), String> {
    if allow_root {
        return Ok(());
    }
    let (u_part, g_part) = match user.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (user, None),
    };
    if is_root_or_zero_ident(u_part) || g_part.is_some_and(is_root_or_zero_ident) {
        return Err(format!(
            "container exec as root/UID 0/GID 0 ('{user}') is forbidden (AGENT_ALLOW_ROOT_CONTAINER_EXEC is false)"
        ));
    }
    Ok(())
}

fn is_root_or_zero_ident(part: &str) -> bool {
    let trimmed = part.trim();
    if trimmed.eq_ignore_ascii_case("root") {
        return true;
    }
    if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        if trimmed.bytes().all(|b| b == b'0') {
            return true;
        }
        if trimmed.parse::<u64>().ok() == Some(0) {
            return true;
        }
    }
    false
}

/// Extracts the registry `host[:port]` from an image reference, handling IPv6 brackets and rejecting malformed/SSRF forms.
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

/// Extracts the registry host from a Compose service `image:` reference, allowing variable interpolation
/// in tag suffixes (e.g. `nginx:${TAG:-1.27}`) while rejecting `$` in the registry host or bare repo.
pub(crate) fn extract_compose_image_registry_host(image: &str) -> Result<&str, String> {
    let trimmed = image.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid compose image reference".to_owned());
    }
    if trimmed.contains("://")
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.starts_with('/')
        || trimmed.ends_with('/')
    {
        return Err(
            "compose image reference must not contain URL scheme, query, or fragment".to_owned(),
        );
    }
    let name_part = match trimmed.split_once('@') {
        Some((name, digest)) => {
            if name.is_empty() || digest.is_empty() || digest.contains('@') {
                return Err("invalid compose image digest reference".to_owned());
            }
            name
        }
        None => trimmed,
    };

    if name_part.contains('/') {
        let host = extract_image_registry_host(trimmed)?;
        if host.contains('$') {
            return Err(format!(
                "variable interpolation is forbidden in compose image registry host '{host}'"
            ));
        }
        return Ok(host);
    }

    // Bare image without `/`: allow tag interpolation like `nginx:${TAG:-1.27}` while checking repo prefix.
    let (bare_repo, tag_opt) = match name_part.split_once(':') {
        Some((repo, tag)) => (repo, Some(tag)),
        None => (name_part, None),
    };
    if bare_repo.is_empty()
        || bare_repo.contains('$')
        || bare_repo.contains('[')
        || bare_repo.contains(']')
        || (bare_repo.contains('.') && name_part.contains('$'))
        || tag_opt.is_some_and(str::is_empty)
    {
        return Err("invalid bare compose image reference syntax".to_owned());
    }
    if bare_repo.parse::<IpAddr>().is_ok() || common::is_blocked_domain(bare_repo) {
        return Err(format!(
            "SSRF guard blocked bare compose image repository '{bare_repo}'"
        ));
    }
    Ok("docker.io")
}

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 character boundary.
pub(crate) fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Maps a bind-mount path-jail error into an [`AgentResponse::Error`].
pub(crate) fn map_path_jail_err(err: BackupExecError) -> Box<AgentResponse> {
    let code = match err {
        BackupExecError::Io(_) => ErrorCode::InvalidInput,
        ref other => other.error_code(),
    };
    Box::new(AgentResponse::Error {
        code,
        message: err.to_string(),
    })
}

/// Rejects empty DNS result sets or any resolved IP blocked by `common::is_ssrf_blocked_ip`.
pub fn check_resolved_registry_ips(host: &str, addrs: &[SocketAddr]) -> Result<(), String> {
    if addrs.is_empty() {
        return Err(format!(
            "DNS resolution returned no addresses for registry '{host}'"
        ));
    }
    for addr in addrs {
        if common::is_ssrf_blocked_ip(addr.ip(), &[]) {
            return Err(format!(
                "SSRF guard blocked resolved registry IP {} for '{host}'",
                addr.ip()
            ));
        }
    }
    Ok(())
}

/// Validates an [`EphemeralRegistryAuth`] (`tls_verify` vs `http://` and registry host SSRF rules).
pub async fn validate_registry_auth(reg: &EphemeralRegistryAuth) -> Result<(), Box<AgentResponse>> {
    let lower = reg.server_address.trim().to_ascii_lowercase();
    if reg.tls_verify && lower.starts_with("http://") {
        return Err(invalid_input(
            "http:// registry server_address requires tls_verify=false",
        ));
    }
    validate_registry_ssrf(&reg.server_address).await
}

/// Validates a registry `server_address` host against SSRF rules (and resolves DNS in production).
pub async fn validate_registry_ssrf(server_address: &str) -> Result<(), Box<AgentResponse>> {
    let trimmed = server_address.trim();
    if trimmed.is_empty()
        || trimmed.len() > 255
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid_input("invalid registry server_address"));
    }
    let normalized = if trimmed.contains("://") {
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("https://") && !lower.starts_with("http://") {
            return Err(invalid_input(
                "registry server_address scheme must be https:// or http://",
            ));
        }
        trimmed.to_owned()
    } else {
        if trimmed.contains('@')
            || trimmed.contains('/')
            || trimmed.contains('?')
            || trimmed.contains('#')
        {
            return Err(invalid_input(
                "registry server_address must be host[:port] without userinfo, path, query, or fragment",
            ));
        }
        format!("https://{trimmed}")
    };

    let after_scheme = normalized
        .split_once("://")
        .map_or(normalized.as_str(), |(_, rest)| rest);
    if after_scheme.ends_with(':') {
        return Err(invalid_input(
            "registry server_address missing port after ':'",
        ));
    }

    let parsed = Url::parse(&normalized)
        .map_err(|err| invalid_input(format!("invalid registry server_address: {err}")))?;
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.port() == Some(0)
    {
        return Err(invalid_input(
            "registry server_address must not contain userinfo, path, query, fragment, or port 0",
        ));
    }
    let host_raw = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| invalid_input("registry server_address missing host"))?;
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');
    let port = parsed.port_or_known_default().unwrap_or(443);

    if common::is_blocked_domain(host) {
        return Err(invalid_input(format!(
            "SSRF guard blocked internal registry hostname '{host}'"
        )));
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && common::is_ssrf_blocked_ip(ip, &[])
    {
        return Err(invalid_input(format!(
            "SSRF guard blocked registry IP {ip}"
        )));
    }

    #[cfg(not(any(test, feature = "test-support")))]
    {
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| invalid_input("registry DNS lookup timed out"))?
        .map_err(|err| invalid_input(format!("registry DNS lookup failed: {err}")))?
        .collect();
        check_resolved_registry_ips(host, &addrs).map_err(invalid_input)?;
    }

    #[cfg(any(test, feature = "test-support"))]
    {
        let _ = port;
    }

    Ok(())
}

fn invalid_input(msg: impl Into<String>) -> Box<AgentResponse> {
    Box::new(AgentResponse::Error {
        code: ErrorCode::InvalidInput,
        message: msg.into(),
    })
}

pub(crate) fn runtime_unavailable() -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::AgentUnreachable,
        message: "RUNTIME_UNAVAILABLE: Docker daemon socket is not available on this host"
            .to_owned(),
    }
}

/// Masks secret environment values (`*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*KEY*`, `*DSN*`, DB URIs).
pub fn scrub_docker_env(vars: &[String]) -> Vec<String> {
    vars.iter()
        .take(200)
        .map(|entry| match entry.split_once('=') {
            Some((k, v)) if is_sensitive_env_key(k) || has_sensitive_value_prefix(v) => {
                format!("{k}=[REDACTED]")
            }
            Some((k, v)) => format!("{k}={}", InStreamRedactor::redact_str(v)),
            None if has_sensitive_value_prefix(entry) => "[REDACTED]".to_owned(),
            None => InStreamRedactor::redact_str(entry),
        })
        .collect()
}

fn has_sensitive_value_prefix(value: &str) -> bool {
    let trimmed = value.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    [
        "postgres://",
        "postgresql://",
        "redis://",
        "rediss://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "amqp://",
        "amqps://",
        "bearer ",
        "basic ",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
        || ["ghp_", "github_pat_", "AKIA", "ASIA"]
            .iter()
            .any(|prefix| trimmed.starts_with(prefix))
}

fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    [
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "_PASS",
        "PRIVATE_KEY",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "AUTH_KEY",
        "AUTHORIZATION",
        "BASIC_AUTH",
        "BEARER",
        "CREDENTIAL",
        "DATABASE_URL",
        "DATABASE_URI",
        "REDIS_URL",
        "REDIS_URI",
        "POSTGRES_URL",
        "MONGO_URL",
        "AMQP_URL",
        "PGPASS",
        "COOKIE",
        "SALT",
        "DSN",
        "JWT",
    ]
    .iter()
    .any(|needle| upper.contains(needle))
        || upper.ends_with("_KEY")
}
