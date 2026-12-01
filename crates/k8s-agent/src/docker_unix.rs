//! `bollard` Docker container & exec runtime adapter (Unix socket in production; loopback HTTP under tests).

use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bollard::Docker;
use bollard::container::{ListContainersOptions, LogOutput, RestartContainerOptions};
use bollard::exec::{CreateExecOptions, ResizeExecOptions, StartExecOptions, StartExecResults};
#[cfg(unix)]
use bollard::models::LocalNodeState;
use chrono::{DateTime, Utc};
use common::{
    AgentResponse, DockerContainerInspect, DockerContainerSummary, ErrorCode, FrameKind,
    InStreamRedactor, MAX_TERMINAL_STDIN_B64_LEN, TerminalStreamFrame, TunnelFrame,
};
use futures_util::StreamExt;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::dispatcher::StreamRegistry;
#[cfg(unix)]
use crate::docker_ops::DockerOps;
use crate::docker_ops::{DockerRuntimeFlags, scrub_docker_env};
use crate::pty_session::{send_stream_close, send_terminal_bytes, send_terminal_exit};

pub(crate) const DOCKER_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(unix)]
pub(super) async fn connect_unix(
    sock_path: &Path,
    exec_idle_timeout: Duration,
    custom_exec_idle_timeout: bool,
) -> DockerOps {
    if !sock_path.exists() {
        return DockerOps::unavailable();
    }
    let Some(sock_str) = sock_path.to_str() else {
        tracing::warn!(path = %sock_path.display(), "non-UTF8 docker socket path; running in bare-metal mode");
        return DockerOps::unavailable();
    };
    let Ok(raw_docker) = Docker::connect_with_unix(sock_str, 30, bollard::API_DEFAULT_VERSION)
    else {
        return DockerOps::unavailable();
    };
    let docker = match tokio::time::timeout(Duration::from_secs(2), raw_docker.negotiate_version())
        .await
    {
        Ok(Ok(d)) => d,
        Ok(Err(err)) => {
            tracing::debug!(error = %err, "docker API version negotiation skipped; using default client version");
            let Ok(fallback) =
                Docker::connect_with_unix(sock_str, 30, bollard::API_DEFAULT_VERSION)
            else {
                return DockerOps::unavailable();
            };
            fallback
        }
        Err(_) => {
            tracing::warn!(
                "docker API version negotiation timed out at startup; running in bare-metal mode"
            );
            return DockerOps::unavailable();
        }
    };
    let flags = Arc::new(DockerRuntimeFlags::default());
    match tokio::time::timeout(Duration::from_secs(2), docker.info()).await {
        Ok(Ok(info)) => {
            let swarm_active = info
                .swarm
                .as_ref()
                .and_then(|s| s.local_node_state)
                .is_some_and(|st| st == LocalNodeState::ACTIVE);
            flags.set(true, swarm_active);
            DockerOps::from_unix_client(
                docker,
                sock_path.to_path_buf(),
                exec_idle_timeout,
                custom_exec_idle_timeout,
                flags,
            )
        }
        Ok(Err(err)) => {
            tracing::info!(error = %err, "docker socket unreachable; running in bare-metal mode");
            DockerOps::unavailable()
        }
        Err(_) => {
            tracing::warn!("docker info timed out at startup; running in bare-metal mode");
            DockerOps::unavailable()
        }
    }
}

pub(super) async fn list_containers(
    docker: &Docker,
    flags: &DockerRuntimeFlags,
    all: bool,
) -> AgentResponse {
    let opts = ListContainersOptions::<String> {
        all,
        limit: Some(200),
        ..Default::default()
    };
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.list_containers(Some(opts))).await {
        Ok(Ok(list)) => {
            let (docker_available, swarm_active) = flags.snapshot();
            let containers = list
                .into_iter()
                .take(200)
                .map(|c| {
                    let created_at = c.created.and_then(|ts| DateTime::from_timestamp(ts, 0));
                    let ports = c
                        .ports
                        .unwrap_or_default()
                        .into_iter()
                        .map(|p| {
                            let proto = p
                                .typ
                                .map(|t| t.to_string())
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| "tcp".to_owned());
                            format!(
                                "{}{}/{proto}",
                                p.public_port.map(|pp| format!("{pp}:")).unwrap_or_default(),
                                p.private_port,
                            )
                        })
                        .collect();
                    DockerContainerSummary {
                        id: c.id.unwrap_or_default(),
                        names: c.names.unwrap_or_default(),
                        image: c.image.unwrap_or_default(),
                        state: c.state.unwrap_or_default(),
                        status: c.status.unwrap_or_default(),
                        created_at,
                        ports,
                        labels: c
                            .labels
                            .unwrap_or_default()
                            .into_iter()
                            .collect::<BTreeMap<_, _>>(),
                    }
                })
                .collect();
            AgentResponse::ContainersList {
                docker_available,
                swarm_active,
                containers,
            }
        }
        Ok(Err(err)) => map_bollard_err("list_containers", err),
        Err(_) => timeout_err("list_containers"),
    }
}

pub(super) async fn inspect_container(docker: &Docker, container_id: &str) -> AgentResponse {
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(container_id, None)).await {
        Ok(Ok(c)) => {
            let cfg = c.config.unwrap_or_default();
            let state = c
                .state
                .and_then(|s| s.status)
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_owned());
            let mounts = c
                .mounts
                .unwrap_or_default()
                .into_iter()
                .map(|m| {
                    format!(
                        "{}:{}",
                        m.source.unwrap_or_default(),
                        m.destination.unwrap_or_default()
                    )
                })
                .collect();
            let networks = c
                .network_settings
                .and_then(|n| n.networks)
                .map(|map| map.into_keys().collect())
                .unwrap_or_default();
            let env = scrub_docker_env(&cfg.env.unwrap_or_default());
            let created_at = c
                .created
                .as_deref()
                .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
                .map(|dt| dt.with_timezone(&Utc));

            AgentResponse::ContainerInspect(DockerContainerInspect {
                id: c.id.unwrap_or_else(|| container_id.to_owned()),
                name: c.name.unwrap_or_default(),
                image: cfg.image.unwrap_or_default(),
                state,
                restart_count: c.restart_count.unwrap_or(0).max(0) as u32,
                created_at,
                cmd: cfg.cmd.unwrap_or_default(),
                env,
                mounts,
                networks,
                labels: cfg
                    .labels
                    .unwrap_or_default()
                    .into_iter()
                    .collect::<BTreeMap<_, _>>(),
            })
        }
        Ok(Err(err)) => map_bollard_err("inspect_container", err),
        Err(_) => timeout_err("inspect_container"),
    }
}

pub(super) async fn restart_container(docker: &Docker, container_id: &str) -> AgentResponse {
    let opts = Some(RestartContainerOptions { t: 5 });
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.restart_container(container_id, opts)).await {
        Ok(Ok(())) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} restarted")),
            detail: Some(serde_json::json!({ "container_id": container_id })),
        },
        Ok(Err(err)) => map_bollard_err("restart_container", err),
        Err(_) => timeout_err("restart_container"),
    }
}

pub(super) async fn exec_container(
    docker: Docker,
    stream_id: u64,
    opts: crate::docker_ops::ExecContainerOpts<'_>,
    exec_idle_timeout: Duration,
    outbound: mpsc::Sender<TunnelFrame>,
    streams: &StreamRegistry,
) -> AgentResponse {
    let crate::docker_ops::ExecContainerOpts {
        container_id,
        cmd,
        cols,
        rows,
    } = opts;
    let exec_cfg = CreateExecOptions {
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        tty: Some(true),
        cmd: Some(cmd),
        ..Default::default()
    };
    let created = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.create_exec(container_id, exec_cfg),
    )
    .await
    {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => return map_bollard_err("create_exec", err),
        Err(_) => return timeout_err("create_exec"),
    };

    let started = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.start_exec(
            &created.id,
            Some(StartExecOptions {
                detach: false,
                tty: true,
                output_capacity: None,
            }),
        ),
    )
    .await
    {
        Ok(Ok(StartExecResults::Attached { output, input })) => (output, input),
        Ok(Ok(StartExecResults::Detached)) => {
            return AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: "Docker exec unexpectedly detached".to_owned(),
            };
        }
        Ok(Err(err)) => return map_bollard_err("start_exec", err),
        Err(_) => return timeout_err("start_exec"),
    };

    let (cols, rows) = TerminalStreamFrame::clamped_dims(cols, rows);
    if let Err(err) = docker
        .resize_exec(
            &created.id,
            ResizeExecOptions {
                width: cols,
                height: rows,
            },
        )
        .await
    {
        tracing::debug!(error = %err, "initial docker resize_exec failed");
    }

    let (mut rx, cancel) = streams.register(stream_id, 128);
    let reg = streams.clone();
    let exec_id = created.id;
    let (mut output, mut input) = started;

    tokio::spawn(async move {
        let mut redactor = InStreamRedactor::new();
        let mut idle = tokio::time::interval(exec_idle_timeout.max(Duration::from_millis(1)));
        idle.reset();
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                _ = idle.tick() => break,
                chunk = output.next() => {
                    match chunk {
                        Some(Ok(LogOutput::StdOut { message } | LogOutput::Console { message })) => {
                            idle.reset();
                            let scrubbed = redactor.redact_chunk(&message);
                            if !scrubbed.is_empty() && !send_terminal_bytes(stream_id, true, &scrubbed, &outbound).await {
                                break;
                            }
                        }
                        Some(Ok(LogOutput::StdErr { message })) => {
                            idle.reset();
                            let scrubbed = redactor.redact_chunk(&message);
                            if !scrubbed.is_empty() && !send_terminal_bytes(stream_id, false, &scrubbed, &outbound).await {
                                break;
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(_)) | None => break,
                    }
                }
                inbound = rx.recv() => {
                    match inbound {
                        Some(frame) if frame.kind == FrameKind::StreamClose => break,
                        Some(frame) if frame.kind == FrameKind::StreamData => {
                            idle.reset();
                            if let Ok(msg) = serde_json::from_slice::<TerminalStreamFrame>(&frame.payload) {
                                match msg {
                                    TerminalStreamFrame::Stdin { data_b64 } => {
                                        if data_b64.len() <= MAX_TERMINAL_STDIN_B64_LEN
                                            && let Ok(bytes) = B64.decode(data_b64.as_bytes())
                                            && bytes.len() <= 64 * 1024
                                        {
                                            if input.write_all(&bytes).await.is_err() {
                                                break;
                                            }
                                            if input.flush().await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    TerminalStreamFrame::Resize { cols, rows } => {
                                        let (w, h) = TerminalStreamFrame::clamped_dims(cols, rows);
                                        if let Err(err) = docker.resize_exec(&exec_id, ResizeExecOptions { width: w, height: h }).await {
                                            tracing::debug!(error = %err, "docker resize_exec failed");
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        Some(_) => {}
                        None => break,
                    }
                }
            }
        }
        let tail = redactor.finish();
        if !tail.is_empty() && !send_terminal_bytes(stream_id, true, &tail, &outbound).await {
            tracing::debug!(stream_id, "docker exec stream closed before final tail");
        }
        let exit_code = docker
            .inspect_exec(&exec_id)
            .await
            .ok()
            .and_then(|e| e.exit_code)
            .map(|c| i32::try_from(c).unwrap_or(-1))
            .unwrap_or(0);
        send_terminal_exit(stream_id, exit_code, &outbound).await;
        send_stream_close(stream_id, &outbound).await;
        reg.remove(stream_id);
    });

    AgentResponse::StreamOpened { stream_id }
}

pub(crate) fn map_bollard_err(op: &str, err: bollard::errors::Error) -> AgentResponse {
    match err {
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            message,
        } => AgentResponse::Error {
            code: ErrorCode::NotFound,
            message: InStreamRedactor::redact_str(&message),
        },
        bollard::errors::Error::DockerResponseServerError {
            status_code: 400,
            message,
        } => AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: InStreamRedactor::redact_str(&message),
        },
        bollard::errors::Error::DockerResponseServerError {
            status_code: 401,
            message,
        } => AgentResponse::Error {
            code: ErrorCode::Unauthorized,
            message: InStreamRedactor::redact_str(&message),
        },
        bollard::errors::Error::DockerResponseServerError {
            status_code: 403,
            message,
        } => AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: InStreamRedactor::redact_str(&message),
        },
        bollard::errors::Error::DockerResponseServerError {
            status_code: 409,
            message,
        } => AgentResponse::Error {
            code: ErrorCode::Conflict,
            message: InStreamRedactor::redact_str(&message),
        },
        bollard::errors::Error::DockerStreamError { error } => {
            let scrubbed = InStreamRedactor::redact_str(&error);
            let lower = scrubbed.to_ascii_lowercase();
            let code = if lower.contains("unauthorized")
                || lower.contains("authentication required")
                || lower.contains("denied")
            {
                ErrorCode::Unauthorized
            } else if lower.contains("not found") || lower.contains("manifest unknown") {
                ErrorCode::NotFound
            } else {
                ErrorCode::InvalidInput
            };
            AgentResponse::Error {
                code,
                message: format!("{op}: {scrubbed}"),
            }
        }
        other => AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: InStreamRedactor::redact_str(&format!("{op}: {other}")),
        },
    }
}

pub(crate) fn timeout_err(op: &str) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::UpstreamTimeout,
        message: format!("docker {op} timed out"),
    }
}
