//! Cross-platform graceful Docker & Docker Swarm adapter (`Option<bollard::Docker>`).

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{AgentResponse, ErrorCode, InStreamRedactor, TunnelFrame};
use tokio::sync::mpsc;

use crate::dispatcher::StreamRegistry;

/// Default Docker container exec idle timeout (`600s` / 10 minutes), matching control-plane WS idle limit.
pub const DEFAULT_EXEC_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[cfg(unix)]
#[path = "docker_swarm_unix.rs"]
mod swarm_unix;
#[cfg(any(unix, test, feature = "test-support"))]
#[path = "docker_unix.rs"]
mod unix;

/// Parameters for launching an interactive Docker container exec session.
#[derive(Debug, Clone)]
pub struct ExecContainerOpts<'a> {
    pub container_id: &'a str,
    pub cmd: Vec<String>,
    pub cols: u16,
    pub rows: u16,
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
    exec_idle_timeout: Duration,
    custom_exec_idle_timeout: bool,
    flags: Arc<DockerRuntimeFlags>,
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
            exec_idle_timeout: DEFAULT_EXEC_IDLE_TIMEOUT,
            custom_exec_idle_timeout: false,
            flags: Arc::new(DockerRuntimeFlags::default()),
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
            exec_idle_timeout,
            custom_exec_idle_timeout: true,
            flags,
        })
    }

    pub(crate) fn apply_config_exec_idle_timeout(&mut self, exec_idle_timeout: Duration) {
        if !self.custom_exec_idle_timeout {
            self.exec_idle_timeout = exec_idle_timeout;
        }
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

    pub async fn exec_container(
        &self,
        stream_id: u64,
        opts: ExecContainerOpts<'_>,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        #[cfg(any(unix, test, feature = "test-support"))]
        if let Some(docker) = &self.client {
            return unix::exec_container(
                docker.clone(),
                stream_id,
                opts,
                self.exec_idle_timeout,
                outbound,
                streams,
            )
            .await;
        }
        let _unused = (stream_id, opts, outbound, streams);
        runtime_unavailable()
    }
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
