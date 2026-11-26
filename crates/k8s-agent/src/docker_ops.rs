//! Cross-platform graceful Docker & Docker Swarm adapter (`Option<bollard::Docker>` on Unix).

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{AgentResponse, ErrorCode, InStreamRedactor, TunnelFrame};
use tokio::sync::mpsc;

use crate::dispatcher::StreamRegistry;

#[cfg(unix)]
#[path = "docker_swarm_unix.rs"]
mod swarm_unix;
#[cfg(unix)]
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
    #[cfg(unix)]
    client: Option<bollard::Docker>,
    #[cfg(unix)]
    sock_path: PathBuf,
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
            #[cfg(unix)]
            client: None,
            #[cfg(unix)]
            sock_path: PathBuf::new(),
            flags: Arc::new(DockerRuntimeFlags::default()),
        }
    }

    /// Probes the configured Unix Docker socket gracefully without panicking or failing startup on bare metal.
    pub async fn connect(sock_path: &Path) -> Self {
        #[cfg(unix)]
        {
            unix::connect_unix(sock_path).await
        }
        #[cfg(not(unix))]
        {
            let _ = sock_path;
            Self::unavailable()
        }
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
        #[cfg(unix)]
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
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return unix::inspect_container(docker, container_id).await;
        }
        let _unused = container_id;
        runtime_unavailable()
    }

    pub async fn restart_container(&self, container_id: &str) -> AgentResponse {
        #[cfg(unix)]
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
        #[cfg(unix)]
        if let Some(docker) = &self.client {
            return unix::exec_container(docker.clone(), stream_id, opts, outbound, streams).await;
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
