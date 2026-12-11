//! `bollard` Docker container & exec runtime adapter (Unix socket in production; loopback HTTP under tests).

use std::collections::BTreeMap;
#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bollard::Docker;
use bollard::container::{
    ListContainersOptions, LogOutput, LogsOptions, MemoryStatsStats, RemoveContainerOptions,
    RestartContainerOptions, StartContainerOptions, Stats, StatsOptions, StopContainerOptions,
};
use bollard::exec::{CreateExecOptions, ResizeExecOptions, StartExecOptions, StartExecResults};
#[cfg(unix)]
use bollard::models::LocalNodeState;
use chrono::{DateTime, Utc};
use common::{
    AgentResponse, ContainerLiveStatsDto, DockerContainerInspect, DockerContainerLiveStatsSnapshot,
    DockerContainerSummary, EXEC_SHELL_PROBE_TIMEOUT_SECS, ErrorCode, FrameKind, InStreamRedactor,
    MAX_CONTAINER_LOG_TAIL_LINES, MAX_CONTAINER_LOGS_BYTES, MAX_CONTAINER_STOP_TIMEOUT_SECS,
    MAX_HEALTH_SUMMARY_ITEM_BYTES, MAX_HEALTH_SUMMARY_ITEMS, MAX_TELEMETRY_CONTAINERS,
    MAX_TERMINAL_STDIN_B64_LEN, TerminalStreamFrame, TunnelFrame,
};
use futures_util::StreamExt;
use futures_util::future::join_all;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, mpsc};

use crate::dispatcher::StreamRegistry;
#[cfg(unix)]
use crate::docker_ops::DockerOps;
use crate::docker_ops::{DockerRuntimeFlags, scrub_docker_env};
use crate::pty_session::{send_stream_close, send_terminal_bytes, send_terminal_exit};

pub(crate) const DOCKER_TIMEOUT: Duration = Duration::from_secs(5); // hardcode-allow: fixed bounded timeout for local Docker daemon socket RPCs
const CONTAINER_STATS_TIMEOUT: Duration = Duration::from_millis(2500); // hardcode-allow: fixed bounded budget for one-shot container live stats fanout
const CONTAINER_STATS_CONCURRENCY: usize = 4;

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

pub(super) async fn pause_container(docker: &Docker, container_id: &str) -> AgentResponse {
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.pause_container(container_id)).await {
        Ok(Ok(())) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} paused")),
            detail: Some(serde_json::json!({ "container_id": container_id })),
        },
        Ok(Err(err)) => map_bollard_err("pause_container", err),
        Err(_) => timeout_err("pause_container"),
    }
}

pub(super) async fn unpause_container(docker: &Docker, container_id: &str) -> AgentResponse {
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.unpause_container(container_id)).await {
        Ok(Ok(())) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} unpaused")),
            detail: Some(serde_json::json!({ "container_id": container_id })),
        },
        Ok(Err(err)) => map_bollard_err("unpause_container", err),
        Err(_) => timeout_err("unpause_container"),
    }
}

pub(super) async fn inspect_container_live_stats(
    docker: &Docker,
    container_id: Option<&str>,
) -> AgentResponse {
    let Some(cid) = container_id else {
        let containers = collect_container_live_stats(docker).await;
        return AgentResponse::ContainerLiveStats(DockerContainerLiveStatsSnapshot {
            captured_at: Utc::now(),
            docker_available: true,
            containers,
        });
    };

    let inspected =
        match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_container(cid, None)).await {
            Ok(Ok(info)) => info,
            Ok(Err(err)) => return map_bollard_err("inspect_container_live_stats", err),
            Err(_) => return timeout_err("inspect_container_live_stats"),
        };

    let real_id = inspected.id.unwrap_or_else(|| cid.to_owned());
    let name = inspected
        .name
        .as_deref()
        .unwrap_or("")
        .trim_start_matches('/')
        .to_owned();
    let image = inspected.config.and_then(|c| c.image).unwrap_or_default();
    let state = inspected
        .state
        .and_then(|s| s.status)
        .map(|s| s.to_string())
        .unwrap_or_else(|| "unknown".to_owned());

    let stats_fut = async {
        let mut stream = docker.stats(
            &real_id,
            Some(StatsOptions {
                stream: false,
                one_shot: true,
            }),
        );
        stream.next().await
    };
    let stats = match tokio::time::timeout(CONTAINER_STATS_TIMEOUT, stats_fut).await {
        Ok(Some(Ok(st))) => st,
        Ok(Some(Err(err))) => return map_bollard_err("container_stats", err),
        Ok(None) => {
            return AgentResponse::Error {
                code: ErrorCode::NotFound,
                message: format!("no live stats returned for container {cid}"),
            };
        }
        Err(_) => return timeout_err("container_stats"),
    };

    let dto = map_bollard_stats_dto(&real_id, &name, &image, &state, &stats);
    AgentResponse::ContainerLiveStats(DockerContainerLiveStatsSnapshot {
        captured_at: Utc::now(),
        docker_available: true,
        containers: vec![dto],
    })
}

/// Best-effort bounded sampler returning `(stopped_containers, oom_killed_containers)` within `timeout`.
pub(super) async fn sample_unhealthy_containers(
    docker: &Docker,
    timeout: Duration,
) -> (Vec<String>, Vec<String>) {
    let run_fut = async {
        let opts = ListContainersOptions::<String> {
            all: true,
            limit: Some(200),
            ..Default::default()
        };
        let Ok(list) = docker.list_containers(Some(opts)).await else {
            return (Vec::new(), Vec::new());
        };
        let mut stopped: Vec<String> = Vec::new();
        let mut oom_candidates: Vec<(String, String)> = Vec::new();

        for c in list {
            let st_lower = c.state.as_deref().unwrap_or("").to_ascii_lowercase();
            let is_stopped = matches!(st_lower.as_str(), "exited" | "dead");
            if !is_stopped {
                continue;
            }
            let display_name = c
                .names
                .as_ref()
                .and_then(|v| v.first())
                .map(|n| n.trim_start_matches('/').to_owned())
                .filter(|n| !n.is_empty())
                .or_else(|| c.id.as_deref().map(|id| id.chars().take(12).collect()))
                .unwrap_or_default();
            if display_name.is_empty() {
                continue;
            }
            let scrubbed: String = InStreamRedactor::redact_str(&display_name)
                .chars()
                .filter(|c| !c.is_control())
                .collect();
            let clean_name =
                truncate_utf8_str(scrubbed.trim(), MAX_HEALTH_SUMMARY_ITEM_BYTES).to_owned();
            if clean_name.is_empty() {
                continue;
            }
            if stopped.len() < MAX_HEALTH_SUMMARY_ITEMS {
                stopped.push(clean_name.clone());
            }
            if oom_candidates.len() < 16
                && let Some(cid) = c.id
                && !cid.is_empty()
            {
                oom_candidates.push((cid, clean_name));
            }
        }

        let sem = Arc::new(Semaphore::new(CONTAINER_STATS_CONCURRENCY));
        let tasks = oom_candidates.into_iter().map(|(cid, name)| {
            let docker = docker.clone();
            let sem = Arc::clone(&sem);
            async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let info = docker.inspect_container(&cid, None).await.ok()?;
                let oom = info.state.and_then(|s| s.oom_killed).unwrap_or(false);
                oom.then_some(name)
            }
        });
        let mut oom_killed: Vec<String> = join_all(tasks).await.into_iter().flatten().collect();
        oom_killed.truncate(MAX_HEALTH_SUMMARY_ITEMS);
        (stopped, oom_killed)
    };

    tokio::time::timeout(timeout, run_fut)
        .await
        .unwrap_or_default()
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

pub(super) async fn start_container(docker: &Docker, container_id: &str) -> AgentResponse {
    let fut = docker.start_container(container_id, None::<StartContainerOptions<String>>);
    match tokio::time::timeout(DOCKER_TIMEOUT, fut).await {
        Ok(Ok(())) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} started")),
            detail: Some(serde_json::json!({ "container_id": container_id })),
        },
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 304, ..
        })) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} already running")),
            detail: Some(
                serde_json::json!({ "container_id": container_id, "already_running": true }),
            ),
        },
        Ok(Err(err)) => map_bollard_err("start_container", err),
        Err(_) => timeout_err("start_container"),
    }
}

pub(super) async fn stop_container(
    docker: &Docker,
    container_id: &str,
    timeout_secs: u16,
) -> AgentResponse {
    let clamped = timeout_secs.clamp(1, MAX_CONTAINER_STOP_TIMEOUT_SECS);
    let rpc_timeout =
        Duration::from_secs(u64::from(clamped).saturating_add(DOCKER_TIMEOUT.as_secs()));
    let opts = Some(StopContainerOptions {
        t: i64::from(clamped),
    });
    match tokio::time::timeout(rpc_timeout, docker.stop_container(container_id, opts)).await {
        Ok(Ok(())) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} stopped")),
            detail: Some(
                serde_json::json!({ "container_id": container_id, "timeout_secs": clamped }),
            ),
        },
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 304, ..
        })) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} already stopped")),
            detail: Some(
                serde_json::json!({ "container_id": container_id, "already_stopped": true }),
            ),
        },
        Ok(Err(err)) => map_bollard_err("stop_container", err),
        Err(_) => timeout_err("stop_container"),
    }
}

pub(super) async fn remove_container(
    docker: &Docker,
    container_id: &str,
    force: bool,
) -> AgentResponse {
    let opts = Some(RemoveContainerOptions {
        force,
        v: false,
        link: false,
    });
    match tokio::time::timeout(DOCKER_TIMEOUT, docker.remove_container(container_id, opts)).await {
        Ok(Ok(())) => AgentResponse::CommandOk {
            message: Some(format!("container {container_id} removed")),
            detail: Some(serde_json::json!({ "container_id": container_id, "force": force })),
        },
        Ok(Err(err)) => map_bollard_err("remove_container", err),
        Err(_) => timeout_err("remove_container"),
    }
}

pub(super) async fn read_container_logs(
    docker: &Docker,
    container_id: &str,
    tail_lines: u16,
) -> AgentResponse {
    let clamped = tail_lines.clamp(1, MAX_CONTAINER_LOG_TAIL_LINES);
    let max_lines = usize::from(clamped);
    let opts = Some(LogsOptions::<String> {
        follow: false,
        stdout: true,
        stderr: true,
        timestamps: true,
        tail: clamped.to_string(),
        ..Default::default()
    });
    let mut stream = docker.logs(container_id, opts);
    let collect_fut = async {
        let mut lines = Vec::new();
        let mut pending = String::new();
        let mut total_bytes = 0_usize;
        let mut truncated = false;

        while let Some(item) = stream.next().await {
            let bytes = match item {
                Ok(
                    LogOutput::StdOut { message }
                    | LogOutput::StdErr { message }
                    | LogOutput::Console { message },
                ) => message,
                Ok(LogOutput::StdIn { .. }) => continue,
                Err(err) => return Err(err),
            };
            let chunk = String::from_utf8_lossy(&bytes);
            pending.push_str(&chunk);
            while let Some(pos) = pending.find('\n') {
                let raw_line = pending[..pos].trim_end_matches('\r').to_owned();
                pending.drain(..=pos);
                if !push_scrubbed_log_line(&mut lines, &mut total_bytes, max_lines, &raw_line) {
                    truncated = true;
                    break;
                }
            }
            if truncated {
                break;
            }
            if pending.len() > MAX_CONTAINER_LOGS_BYTES {
                let rem = MAX_CONTAINER_LOGS_BYTES.saturating_sub(total_bytes);
                let clipped = truncate_utf8_str(&pending, rem);
                let _ = push_scrubbed_log_line(&mut lines, &mut total_bytes, max_lines, clipped);
                pending.clear();
                truncated = true;
                break;
            }
        }
        if !truncated && !pending.is_empty() {
            let tail = pending.trim_end_matches('\r');
            if !push_scrubbed_log_line(&mut lines, &mut total_bytes, max_lines, tail) {
                truncated = true;
            }
        }
        Ok((lines, truncated))
    };

    match tokio::time::timeout(DOCKER_TIMEOUT, collect_fut).await {
        Ok(Ok((lines, truncated))) => AgentResponse::ContainerLogs {
            container_id: container_id.to_owned(),
            lines,
            truncated,
        },
        Ok(Err(err)) => map_bollard_err("read_container_logs", err),
        Err(_) => timeout_err("read_container_logs"),
    }
}

/// Streams live scrubbed Docker container logs (`bollard::Docker::logs` with `follow`) over a bounded `StreamEmitter`.
pub(super) async fn stream_container_logs(
    docker: &Docker,
    container_id: &str,
    tail: u32,
    timestamps: bool,
    follow: bool,
    emitter: &crate::process_guard::StreamEmitter,
    cancel: &tokio_util::sync::CancellationToken,
) {
    use crate::config::child_env::{
        STREAM_DOCKER_LOGS_ONESHOT_TIMEOUT, STREAM_FOLLOW_MAX_DURATION,
    };
    use crate::config::{STREAM_COALESCE_FLUSH_BYTES, STREAM_COALESCE_INTERVAL};

    let clamped_tail = if follow {
        tail.min(5000)
    } else {
        tail.clamp(1, 5000)
    };
    let opts = Some(LogsOptions::<String> {
        follow,
        stdout: true,
        stderr: true,
        timestamps,
        tail: clamped_tail.to_string(),
        ..Default::default()
    });
    let mut stream = docker.logs(container_id, opts);
    let mut stdout_redactor = InStreamRedactor::new();
    let mut stderr_redactor = InStreamRedactor::new();
    let mut pending_out = String::new();
    let mut pending_err = String::new();
    let mut flush_timer = tokio::time::interval(STREAM_COALESCE_INTERVAL);
    flush_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    flush_timer.tick().await;

    let max_dur = if follow {
        STREAM_FOLLOW_MAX_DURATION
    } else {
        STREAM_DOCKER_LOGS_ONESHOT_TIMEOUT
    };
    let deadline = tokio::time::sleep(max_dur);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            () = cancel.cancelled() => {
                emitter.finish_done(-1, None).await;
                return;
            }
            () = &mut deadline => {
                emitter
                    .finish_error(
                        ErrorCode::UpstreamTimeout,
                        format!("container log stream timed out after {}s", max_dur.as_secs()),
                    )
                    .await;
                return;
            }
            maybe_item = stream.next() => {
                let Some(item) = maybe_item else {
                    break;
                };
                match item {
                    Ok(LogOutput::StdOut { message } | LogOutput::Console { message }) => {
                        let red = stdout_redactor.redact_chunk(&message);
                        pending_out.push_str(&String::from_utf8_lossy(&red));
                        if pending_out.len() >= STREAM_COALESCE_FLUSH_BYTES {
                            let chunk = std::mem::take(&mut pending_out);
                            if emitter.emit_scrubbed_log(common::StreamFd::Stdout, &chunk).await.is_err() {
                                return;
                            }
                        }
                    }
                    Ok(LogOutput::StdErr { message }) => {
                        let red = stderr_redactor.redact_chunk(&message);
                        pending_err.push_str(&String::from_utf8_lossy(&red));
                        if pending_err.len() >= STREAM_COALESCE_FLUSH_BYTES {
                            let chunk = std::mem::take(&mut pending_err);
                            if emitter.emit_scrubbed_log(common::StreamFd::Stderr, &chunk).await.is_err() {
                                return;
                            }
                        }
                    }
                    Ok(LogOutput::StdIn { .. }) => {}
                    Err(err) => {
                        if let AgentResponse::Error { code, message } = map_bollard_err("stream_container_logs", err) {
                            emitter.finish_error(code, message).await;
                        }
                        return;
                    }
                }
            }
            _ = flush_timer.tick(), if !pending_out.is_empty() || !pending_err.is_empty() => {
                if !pending_out.is_empty() {
                    let chunk = std::mem::take(&mut pending_out);
                    if emitter.emit_scrubbed_log(common::StreamFd::Stdout, &chunk).await.is_err() {
                        return;
                    }
                }
                if !pending_err.is_empty() {
                    let chunk = std::mem::take(&mut pending_err);
                    if emitter.emit_scrubbed_log(common::StreamFd::Stderr, &chunk).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    let out_tail = stdout_redactor.finish();
    if !out_tail.is_empty() {
        pending_out.push_str(&String::from_utf8_lossy(&out_tail));
    }
    if !pending_out.is_empty()
        && emitter
            .emit_scrubbed_log(common::StreamFd::Stdout, &pending_out)
            .await
            .is_err()
    {
        return;
    }
    let err_tail = stderr_redactor.finish();
    if !err_tail.is_empty() {
        pending_err.push_str(&String::from_utf8_lossy(&err_tail));
    }
    if !pending_err.is_empty()
        && emitter
            .emit_scrubbed_log(common::StreamFd::Stderr, &pending_err)
            .await
            .is_err()
    {
        return;
    }

    emitter.finish_done(0, None).await;
}

fn push_scrubbed_log_line(
    lines: &mut Vec<String>,
    total_bytes: &mut usize,
    max_lines: usize,
    raw_line: &str,
) -> bool {
    if lines.len() >= max_lines {
        return false;
    }
    let scrubbed = InStreamRedactor::redact_str(raw_line);
    if total_bytes.saturating_add(scrubbed.len()) > MAX_CONTAINER_LOGS_BYTES {
        return false;
    }
    *total_bytes = total_bytes.saturating_add(scrubbed.len());
    lines.push(scrubbed);
    true
}

fn truncate_utf8_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) async fn collect_container_live_stats(docker: &Docker) -> Vec<ContainerLiveStatsDto> {
    let run_fut = async {
        let opts = ListContainersOptions::<String> {
            all: false,
            limit: Some(MAX_TELEMETRY_CONTAINERS as isize),
            ..Default::default()
        };
        let Ok(list) = docker.list_containers(Some(opts)).await else {
            return Vec::new();
        };
        let sem = Arc::new(Semaphore::new(CONTAINER_STATS_CONCURRENCY));
        let tasks = list.into_iter().take(MAX_TELEMETRY_CONTAINERS).map(|c| {
            let docker = docker.clone();
            let sem = Arc::clone(&sem);
            let cid = c.id.unwrap_or_default();
            let name = c
                .names
                .and_then(|v| v.into_iter().next())
                .map(|n| n.trim_start_matches('/').to_owned())
                .unwrap_or_default();
            let image = c.image.unwrap_or_default();
            let state = c.state.unwrap_or_default();
            async move {
                if cid.is_empty() {
                    return None;
                }
                let _permit = sem.acquire_owned().await.ok()?;
                let mut stream = docker.stats(
                    &cid,
                    Some(StatsOptions {
                        stream: false,
                        one_shot: true,
                    }),
                );
                let stats = match stream.next().await {
                    Some(Ok(st)) => st,
                    _ => return None,
                };
                Some(map_bollard_stats_dto(&cid, &name, &image, &state, &stats))
            }
        });
        join_all(tasks).await.into_iter().flatten().collect()
    };

    tokio::time::timeout(CONTAINER_STATS_TIMEOUT, run_fut)
        .await
        .unwrap_or_default()
}

fn map_bollard_stats_dto(
    container_id: &str,
    name: &str,
    image: &str,
    state: &str,
    stats: &Stats,
) -> ContainerLiveStatsDto {
    let cpu_delta = stats
        .cpu_stats
        .cpu_usage
        .total_usage
        .saturating_sub(stats.precpu_stats.cpu_usage.total_usage);
    let sys_delta = stats
        .cpu_stats
        .system_cpu_usage
        .unwrap_or(0)
        .saturating_sub(stats.precpu_stats.system_cpu_usage.unwrap_or(0));
    let online_cpus = stats
        .cpu_stats
        .online_cpus
        .or_else(|| {
            stats
                .cpu_stats
                .cpu_usage
                .percpu_usage
                .as_ref()
                .map(|v| v.len() as u64)
        })
        .unwrap_or(1)
        .max(1);
    let raw_cpu_pct = if sys_delta > 0 && cpu_delta > 0 {
        ((cpu_delta as f64 / sys_delta as f64) * online_cpus as f64 * 100.0) as f32
    } else {
        0.0
    };
    let cpu_pct = if raw_cpu_pct.is_finite() && raw_cpu_pct >= 0.0 {
        raw_cpu_pct
    } else {
        0.0
    };

    let mem_cache = match stats.memory_stats.stats {
        Some(MemoryStatsStats::V1(v1)) => v1.cache,
        Some(MemoryStatsStats::V2(v2)) => v2.inactive_file,
        None => 0,
    };
    let mem_usage_bytes = stats
        .memory_stats
        .usage
        .unwrap_or(0)
        .saturating_sub(mem_cache);
    let mem_limit_bytes = stats.memory_stats.limit.unwrap_or(0);

    let (net_rx_bytes, net_tx_bytes) = if let Some(ref nets) = stats.networks {
        nets.values().fold((0_u64, 0_u64), |(rx, tx), n| {
            (rx.saturating_add(n.rx_bytes), tx.saturating_add(n.tx_bytes))
        })
    } else if let Some(n) = stats.network {
        (n.rx_bytes, n.tx_bytes)
    } else {
        (0, 0)
    };

    let (block_read_bytes, block_write_bytes) = stats
        .blkio_stats
        .io_service_bytes_recursive
        .as_deref()
        .unwrap_or(&[])
        .iter()
        .fold((0_u64, 0_u64), |(r, w), entry| {
            if entry.op.eq_ignore_ascii_case("read") {
                (r.saturating_add(entry.value), w)
            } else if entry.op.eq_ignore_ascii_case("write") {
                (r, w.saturating_add(entry.value))
            } else {
                (r, w)
            }
        });

    ContainerLiveStatsDto {
        container_id: container_id.to_owned(),
        name: InStreamRedactor::redact_str(name),
        image: InStreamRedactor::redact_str(image),
        state: state.to_owned(),
        cpu_pct,
        mem_usage_bytes,
        mem_limit_bytes,
        net_rx_bytes,
        net_tx_bytes,
        block_read_bytes,
        block_write_bytes,
        pids: stats.pids_stats.current.unwrap_or(0),
    }
}

pub(super) async fn exec_container(
    docker: Docker,
    stream_id: u64,
    opts: crate::docker_ops::ExecContainerOpts<'_>,
    exec_idle_timeout: Duration,
    allow_root_container_exec: bool,
    outbound: mpsc::Sender<TunnelFrame>,
    streams: &StreamRegistry,
) -> AgentResponse {
    let crate::docker_ops::ExecContainerOpts {
        container_id,
        mut cmd,
        cols,
        rows,
        fallback_to_sh,
        user,
    } = opts;
    if let Some(u) = user
        && let Err(msg) = crate::docker_ops::validate_exec_user_policy(u, allow_root_container_exec)
    {
        return AgentResponse::Error {
            code: ErrorCode::Forbidden,
            message: msg,
        };
    }
    if fallback_to_sh
        && cmd.first().is_some_and(|bin| bin == "/bin/bash")
        && !probe_container_bash(&docker, container_id).await
    {
        tracing::debug!(
            container_id,
            "bash probe failed or timed out; falling back to /bin/sh -i"
        );
        cmd = vec!["/bin/sh".to_owned(), "-i".to_owned()];
    }
    let exec_cfg = CreateExecOptions {
        attach_stdin: Some(true),
        attach_stdout: Some(true),
        attach_stderr: Some(true),
        tty: Some(true),
        user: user.map(str::to_owned),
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

    let (mut rx, cancel, gen_id) = match streams.try_register(stream_id, 128) {
        Ok(reg) => reg,
        Err(code) => {
            return AgentResponse::Error {
                code,
                message: format!("stream_id {stream_id} is already active"),
            };
        }
    };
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
        reg.remove_generation(stream_id, gen_id);
    });

    AgentResponse::StreamOpened { stream_id }
}

async fn probe_container_bash(docker: &Docker, container_id: &str) -> bool {
    let probe_timeout = Duration::from_secs(EXEC_SHELL_PROBE_TIMEOUT_SECS);
    let probe_fut = async {
        let probe_cfg = CreateExecOptions {
            attach_stdin: Some(false),
            attach_stdout: Some(true),
            attach_stderr: Some(true),
            tty: Some(false),
            cmd: Some(vec!["/bin/bash", "-c", "true"]),
            ..Default::default()
        };
        let Ok(created) = docker.create_exec(container_id, probe_cfg).await else {
            return false;
        };
        let start_opts = Some(StartExecOptions {
            detach: false,
            tty: false,
            output_capacity: None,
        });
        match docker.start_exec(&created.id, start_opts).await {
            Ok(StartExecResults::Attached { mut output, .. }) => {
                let mut chunks: usize = 0;
                while chunks < 64 && output.next().await.is_some() {
                    chunks += 1;
                }
            }
            Ok(StartExecResults::Detached) => {}
            Err(_) => return false,
        }
        match docker.inspect_exec(&created.id).await {
            Ok(info) => info.running != Some(true) && info.exit_code == Some(0),
            Err(_) => false,
        }
    };
    tokio::time::timeout(probe_timeout, probe_fut)
        .await
        .unwrap_or(false)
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
