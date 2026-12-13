//! Stage 9 M9.4 Docker Swarm lifecycle operations and named Docker volume mount resolution.
//!
//! Uses `bollard` + Unix socket HTTP (Linux/Unix production) or loopback HTTP (`test-support` tests),
//! strict SSRF & `AGENT_ALLOWED_VOLUME_ROOTS` `O_NOFOLLOW` confinement, `InStreamRedactor`, and
//! cancel-safe bounded log streaming over `StreamEmitter`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bollard::Docker;
use bollard::models::{
    Node, NodeSpecAvailabilityEnum, ServiceSpecMode, ServiceSpecModeReplicated, Task,
};
use bollard::service::{InspectServiceOptions, UpdateServiceOptions};
use chrono::{DateTime, Utc};
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, MAX_DOCKER_MOUNTPOINT_LEN,
    MAX_SWARM_SERVICE_LOG_TAIL_LINES, MAX_SWARM_WARNING_LEN, MAX_SWARM_WARNINGS,
    ResolvedDockerVolumeMount, StreamFd, SwarmNodeAvailability, SwarmTaskSummary,
    UpdateSwarmServiceRequest, is_valid_docker_ident, is_valid_docker_name, validate_swarm_tasks,
};
use secrecy::ExposeSecret;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::backup::path_jail::validate_contained_path;
use crate::config::child_env::{STREAM_DOCKER_LOGS_ONESHOT_TIMEOUT, STREAM_FOLLOW_MAX_DURATION};
use crate::config::{STREAM_COALESCE_FLUSH_BYTES, STREAM_COALESCE_INTERVAL};
use crate::docker_images::{registry_hosts_match, to_bollard_credentials};
use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};
use crate::docker_ops::{
    DockerRuntimeFlags, extract_image_registry_host, validate_registry_auth, validate_registry_ssrf,
};
use crate::process_guard::StreamEmitter;
use crate::sysops::{sanitize_single_line, truncate_utf8_bytes};

const MAX_SWARM_TASKS_CAP: usize = 200;
const MAX_MUX_FRAME_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_DOCKER_JSON_BODY_BYTES: usize = 4 * 1024 * 1024;
#[cfg(unix)]
const MAX_SWARM_LOG_HTTP_ERR_BYTES: usize = 4_096;

/// Target transport for Docker Engine endpoints that `bollard 0.18` does not wrap directly
/// (`/nodes`, `/nodes/{id}/update`, `/tasks`, `/services/{id}/logs`).
#[derive(Clone, Copy)]
pub(crate) enum SwarmApiEndpoint<'a> {
    #[cfg(unix)]
    Unix(&'a Path),
    #[cfg(any(test, feature = "test-support"))]
    Http(&'a str),
}

/// Updates a Swarm node's scheduling availability (`active` | `pause` | `drain`).
pub(crate) async fn set_swarm_node_availability(
    docker: &Docker,
    endpoint: SwarmApiEndpoint<'_>,
    flags: &DockerRuntimeFlags,
    target_node: &str,
    availability: SwarmNodeAvailability,
) -> AgentResponse {
    if !is_valid_docker_ident(target_node) {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "invalid swarm target_node identifier".to_owned(),
        };
    }
    if !flags.snapshot().1 {
        return swarm_unavailable();
    }

    let api_ver = docker.client_version();
    let get_path = format!("/v{api_ver}/nodes/{target_node}");
    let node: Node = match swarm_api_json(endpoint, HttpVerb::Get, &get_path, None).await {
        Ok((200..=299, body)) => match serde_json::from_slice(&body) {
            Ok(n) => n,
            Err(err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("invalid Swarm node inspect payload: {err}"),
                };
            }
        },
        Ok((status, body)) => return http_status_err(status, &body),
        Err(err) => {
            return AgentResponse::Error {
                code: ErrorCode::AgentUnreachable,
                message: err,
            };
        }
    };

    let Some(version) = node.version.and_then(|v| v.index) else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "Swarm node missing version index".to_owned(),
        };
    };
    let node_id = node.id.unwrap_or_else(|| target_node.to_owned());
    let mut spec = node.spec.unwrap_or_default();
    spec.availability = Some(match availability {
        SwarmNodeAvailability::Active => NodeSpecAvailabilityEnum::ACTIVE,
        SwarmNodeAvailability::Pause => NodeSpecAvailabilityEnum::PAUSE,
        SwarmNodeAvailability::Drain => NodeSpecAvailabilityEnum::DRAIN,
    });

    let Ok(payload) = serde_json::to_vec(&spec) else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "failed encoding Swarm node spec".to_owned(),
        };
    };
    let post_path = format!("/v{api_ver}/nodes/{node_id}/update?version={version}");
    match swarm_api_json(endpoint, HttpVerb::Post, &post_path, Some(payload)).await {
        Ok((200..=299, _)) => AgentResponse::SwarmNodeAvailabilityUpdated {
            target_node: node_id,
            availability,
        },
        Ok((status, body)) => http_status_err(status, &body),
        Err(err) => AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: err,
        },
    }
}

/// Lists bounded Swarm tasks (`<= 200`), optionally filtered by `service_id`, enriched with node hostnames.
pub(crate) async fn list_swarm_tasks(
    docker: &Docker,
    endpoint: SwarmApiEndpoint<'_>,
    flags: &DockerRuntimeFlags,
    service_id: Option<&str>,
) -> AgentResponse {
    if let Some(sid) = service_id
        && !is_valid_docker_ident(sid)
    {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "invalid swarm service_id filter".to_owned(),
        };
    }
    if !flags.snapshot().1 {
        return AgentResponse::SwarmTasks { tasks: Vec::new() };
    }

    let api_ver = docker.client_version();
    let tasks_path = match service_id {
        Some(sid) => {
            let filter_json = serde_json::json!({ "service": [sid] }).to_string();
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("filters", &filter_json)
                .finish();
            format!("/v{api_ver}/tasks?{encoded}")
        }
        None => format!("/v{api_ver}/tasks"),
    };

    let raw_tasks: Vec<Task> =
        match swarm_api_json(endpoint, HttpVerb::Get, &tasks_path, None).await {
            Ok((200..=299, body)) => match serde_json::from_slice(&body) {
                Ok(list) => list,
                Err(err) => {
                    return AgentResponse::Error {
                        code: ErrorCode::InternalError,
                        message: format!("invalid Swarm tasks payload: {err}"),
                    };
                }
            },
            Ok((status, body)) => return http_status_err(status, &body),
            Err(err) => {
                return AgentResponse::Error {
                    code: ErrorCode::AgentUnreachable,
                    message: err,
                };
            }
        };

    let node_hostnames = fetch_node_hostname_map(endpoint, &api_ver).await;

    let tasks: Vec<SwarmTaskSummary> = raw_tasks
        .into_iter()
        .take(MAX_SWARM_TASKS_CAP)
        .map(|t| map_task_summary(t, &node_hostnames))
        .collect();

    if let Err(err) = validate_swarm_tasks(&tasks) {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: format!("swarm tasks response failed validation: {err}"),
        };
    }
    AgentResponse::SwarmTasks { tasks }
}

async fn fetch_node_hostname_map(
    endpoint: SwarmApiEndpoint<'_>,
    api_ver: &bollard::ClientVersion,
) -> HashMap<String, String> {
    let nodes_path = format!("/v{api_ver}/nodes");
    let Ok((200..=299, body)) = swarm_api_json(endpoint, HttpVerb::Get, &nodes_path, None).await
    else {
        return HashMap::new();
    };
    let Ok(nodes) = serde_json::from_slice::<Vec<Node>>(&body) else {
        return HashMap::new();
    };
    nodes
        .into_iter()
        .filter_map(|n| {
            let id = n.id?;
            let host = n.description.and_then(|d| d.hostname)?;
            Some((id, host))
        })
        .collect()
}

fn map_task_summary(t: Task, node_hostnames: &HashMap<String, String>) -> SwarmTaskSummary {
    let status = t.status.unwrap_or_default();
    let node_id = t.node_id.filter(|s| !s.is_empty());
    let node_hostname = node_id
        .as_ref()
        .and_then(|nid| node_hostnames.get(nid).cloned());
    let image = t
        .spec
        .and_then(|s| s.container_spec)
        .and_then(|c| c.image)
        .unwrap_or_default();
    let message = status
        .message
        .map(|m| sanitize_single_line(&m, 512))
        .filter(|m| !m.is_empty());
    let error = status
        .err
        .map(|e| sanitize_single_line(&e, 512))
        .filter(|e| !e.is_empty());
    let container_id = status
        .container_status
        .and_then(|cs| cs.container_id)
        .filter(|s| !s.is_empty());
    let updated_at = t
        .updated_at
        .as_deref()
        .and_then(parse_rfc3339_utc)
        .or_else(|| status.timestamp.as_deref().and_then(parse_rfc3339_utc));

    SwarmTaskSummary {
        id: t.id.unwrap_or_default(),
        service_id: t.service_id.unwrap_or_default(),
        node_id,
        node_hostname,
        slot: t.slot,
        desired_state: t
            .desired_state
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        current_state: status
            .state
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown".to_owned()),
        message,
        error,
        container_id,
        image,
        updated_at,
    }
}

fn parse_rfc3339_utc(raw: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Applies rolling update, force-update, replicas, env/labels, registry auth, or rollback to a Swarm service.
pub(crate) async fn update_swarm_service(
    docker: &Docker,
    flags: &DockerRuntimeFlags,
    op_sem: &Arc<Semaphore>,
    req: UpdateSwarmServiceRequest,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: err.to_string(),
        };
    }
    if !flags.snapshot().1 {
        return swarm_unavailable();
    }

    if let Some(ref img) = req.image {
        let image_host = match extract_image_registry_host(img) {
            Ok(h) => h,
            Err(msg) => {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: msg,
                };
            }
        };
        if let Err(err_resp) = validate_registry_ssrf(image_host).await {
            return *err_resp;
        }
        if let Some(ref reg) = req.registry {
            if let Err(err_resp) = validate_registry_auth(reg).await {
                return *err_resp;
            }
            if !registry_hosts_match(image_host, &reg.server_address) {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!(
                        "registry credential host '{}' does not match image registry '{image_host}'",
                        reg.server_address
                    ),
                };
            }
        }
    } else if let Some(ref reg) = req.registry
        && let Err(err_resp) = validate_registry_auth(reg).await
    {
        return *err_resp;
    }

    let Ok(_permit) =
        tokio::time::timeout(DOCKER_TIMEOUT, Arc::clone(op_sem).acquire_owned()).await
    else {
        return timeout_err("update_swarm_service_semaphore");
    };

    let svc = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.inspect_service(&req.service_id, None::<InspectServiceOptions>),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => return map_bollard_err("inspect_service_for_update", err),
        Err(_) => return timeout_err("update_swarm_service"),
    };

    let Some(version) = svc.version.and_then(|v| v.index) else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "Swarm service missing version index".to_owned(),
        };
    };
    let service_id = svc.id.unwrap_or_else(|| req.service_id.clone());
    let mut spec = svc.spec.unwrap_or_default();

    let (opts, creds) = if req.rollback {
        (
            UpdateServiceOptions {
                version,
                registry_auth_from: true,
                rollback: true,
            },
            None,
        )
    } else {
        if req.image.is_none()
            && let Some(ref reg) = req.registry
        {
            let existing_img = spec
                .task_template
                .as_ref()
                .and_then(|t| t.container_spec.as_ref())
                .and_then(|c| c.image.as_deref())
                .filter(|s| !s.is_empty());
            let Some(img) = existing_img else {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "cannot attach registry credentials: service has no existing image"
                        .to_owned(),
                };
            };
            let existing_host = match extract_image_registry_host(img) {
                Ok(h) => h,
                Err(msg) => {
                    return AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: msg,
                    };
                }
            };
            if !registry_hosts_match(existing_host, &reg.server_address) {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!(
                        "registry credential host '{}' does not match existing service image registry '{existing_host}'",
                        reg.server_address
                    ),
                };
            }
        }
        if let Some(replicas) = req.replicas {
            spec.mode = Some(ServiceSpecMode {
                replicated: Some(ServiceSpecModeReplicated {
                    replicas: Some(i64::from(replicas)),
                }),
                ..Default::default()
            });
        }
        if let Some(ref labels) = req.labels {
            let map = spec.labels.get_or_insert_with(HashMap::new);
            for (k, v) in labels {
                map.insert(k.clone(), v.clone());
            }
        }
        if req.force_update || req.image.is_some() || req.env.is_some() {
            let task = spec.task_template.get_or_insert_with(Default::default);
            if req.force_update {
                task.force_update = Some(task.force_update.unwrap_or(0).saturating_add(1));
            }
            if req.image.is_some() || req.env.is_some() {
                let cspec = task.container_spec.get_or_insert_with(Default::default);
                if let Some(ref img) = req.image {
                    cspec.image = Some(img.clone());
                }
                if let Some(ref env_updates) = req.env {
                    let existing = cspec.env.get_or_insert_with(Vec::new);
                    merge_service_env(existing, env_updates);
                }
            }
        }
        let creds = req.registry.as_ref().map(to_bollard_credentials);
        let opts = UpdateServiceOptions {
            version,
            registry_auth_from: creds.is_none(),
            rollback: false,
        };
        (opts, creds)
    };

    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.update_service(&service_id, spec, opts, creds),
    )
    .await
    {
        Ok(Ok(update_resp)) => {
            let warnings = update_resp
                .warnings
                .unwrap_or_default()
                .into_iter()
                .take(MAX_SWARM_WARNINGS)
                .map(|w| sanitize_single_line(&w, MAX_SWARM_WARNING_LEN))
                .filter(|w| !w.is_empty())
                .collect();
            AgentResponse::SwarmServiceUpdated {
                service_id,
                warnings,
            }
        }
        Ok(Err(err)) => map_bollard_err("update_swarm_service", err),
        Err(_) => timeout_err("update_swarm_service"),
    }
}

fn merge_service_env(existing: &mut Vec<String>, updates: &[common::ContainerEnvSecret]) {
    for item in updates {
        let prefix = format!("{}=", item.key);
        let entry = format!("{}={}", item.key, item.value.expose_secret());
        if let Some(slot) = existing.iter_mut().find(|e| e.starts_with(&prefix)) {
            *slot = entry;
        } else {
            existing.push(entry);
        }
    }
}

/// Streams Docker Swarm service logs (`/services/{id}/logs`) decoded from Docker's 8-byte multiplexed
/// framing, scrubbed through [`InStreamRedactor`], coalesced, and cancel-safe on `StreamClose`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_swarm_service_logs(
    docker: &Docker,
    endpoint: SwarmApiEndpoint<'_>,
    flags: &DockerRuntimeFlags,
    service_id: &str,
    tail: u32,
    timestamps: bool,
    follow: bool,
    emitter: &StreamEmitter,
    cancel: &CancellationToken,
) {
    if !is_valid_docker_ident(service_id) {
        emitter
            .finish_error(ErrorCode::InvalidInput, "invalid swarm service_id")
            .await;
        return;
    }
    if !flags.snapshot().1 {
        emitter
            .finish_error(
                ErrorCode::AgentUnreachable,
                "RUNTIME_UNAVAILABLE: Docker Swarm is not active on this node",
            )
            .await;
        return;
    }

    let clamped_tail = if follow {
        tail.min(MAX_SWARM_SERVICE_LOG_TAIL_LINES)
    } else {
        tail.clamp(1, MAX_SWARM_SERVICE_LOG_TAIL_LINES)
    };
    let api_ver = docker.client_version();
    let path = format!(
        "/v{api_ver}/services/{service_id}/logs?stdout=1&stderr=1&follow={}&timestamps={}&tail={clamped_tail}",
        if follow { 1 } else { 0 },
        if timestamps { 1 } else { 0 },
    );

    let mut chunk_stream = match open_swarm_log_byte_stream(endpoint, &path).await {
        Ok(s) => s,
        Err((code, msg)) => {
            emitter.finish_error(code, msg).await;
            return;
        }
    };

    let mut decoder = DockerMuxLogDecoder::new();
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
                        format!("swarm service log stream timed out after {}s", max_dur.as_secs()),
                    )
                    .await;
                return;
            }
            next_chunk = chunk_stream.next_chunk() => {
                match next_chunk {
                    Ok(Some(raw)) => {
                        let decoded_parts = match decoder.feed(&raw) {
                            Ok(parts) => parts,
                            Err(err_msg) => {
                                emitter.finish_error(ErrorCode::InternalError, err_msg).await;
                                return;
                            }
                        };
                        for (fd, payload) in decoded_parts {
                            match fd {
                                StreamFd::Stdout | StreamFd::System => {
                                    let red = stdout_redactor.redact_chunk(&payload);
                                    pending_out.push_str(&String::from_utf8_lossy(&red));
                                    if pending_out.len() >= STREAM_COALESCE_FLUSH_BYTES {
                                        let chunk = std::mem::take(&mut pending_out);
                                        if emitter.emit_scrubbed_log(StreamFd::Stdout, &chunk).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                                StreamFd::Stderr => {
                                    let red = stderr_redactor.redact_chunk(&payload);
                                    pending_err.push_str(&String::from_utf8_lossy(&red));
                                    if pending_err.len() >= STREAM_COALESCE_FLUSH_BYTES {
                                        let chunk = std::mem::take(&mut pending_err);
                                        if emitter.emit_scrubbed_log(StreamFd::Stderr, &chunk).await.is_err() {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(err_msg) => {
                        emitter.finish_error(ErrorCode::AgentUnreachable, err_msg).await;
                        return;
                    }
                }
            }
            _ = flush_timer.tick(), if !pending_out.is_empty() || !pending_err.is_empty() => {
                if !pending_out.is_empty() {
                    let chunk = std::mem::take(&mut pending_out);
                    if emitter.emit_scrubbed_log(StreamFd::Stdout, &chunk).await.is_err() {
                        return;
                    }
                }
                if !pending_err.is_empty() {
                    let chunk = std::mem::take(&mut pending_err);
                    if emitter.emit_scrubbed_log(StreamFd::Stderr, &chunk).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    if let Some((fd, tail_bytes)) = decoder.finish() {
        match fd {
            StreamFd::Stdout | StreamFd::System => {
                let red = stdout_redactor.redact_chunk(&tail_bytes);
                pending_out.push_str(&String::from_utf8_lossy(&red));
            }
            StreamFd::Stderr => {
                let red = stderr_redactor.redact_chunk(&tail_bytes);
                pending_err.push_str(&String::from_utf8_lossy(&red));
            }
        }
    }

    let out_tail = stdout_redactor.finish();
    if !out_tail.is_empty() {
        pending_out.push_str(&String::from_utf8_lossy(&out_tail));
    }
    if !pending_out.is_empty()
        && emitter
            .emit_scrubbed_log(StreamFd::Stdout, &pending_out)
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
            .emit_scrubbed_log(StreamFd::Stderr, &pending_err)
            .await
            .is_err()
    {
        return;
    }

    emitter.finish_done(0, None).await;
}

/// Resolves a named Docker volume via `inspect_volume`, validating canonical containment + `O_NOFOLLOW`
/// strictly inside `AGENT_ALLOWED_VOLUME_ROOTS`, returning both the wire DTO and real canonical host `PathBuf`.
pub(crate) async fn resolve_docker_volume_mount_with_host_path(
    docker: &Docker,
    volume_name: &str,
    allowed_volume_roots: &[PathBuf],
) -> Result<(ResolvedDockerVolumeMount, PathBuf), (ErrorCode, String)> {
    if !is_valid_docker_name(volume_name) {
        return Err((
            ErrorCode::InvalidInput,
            format!("invalid docker volume name `{volume_name}`"),
        ));
    }
    if allowed_volume_roots.is_empty() {
        return Err((
            ErrorCode::Forbidden,
            "AGENT_ALLOWED_VOLUME_ROOTS is empty; Docker volume mount resolution is disabled fail-closed"
                .to_owned(),
        ));
    }

    let vol = match tokio::time::timeout(DOCKER_TIMEOUT, docker.inspect_volume(volume_name)).await {
        Ok(Ok(v)) => v,
        Ok(Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        })) => {
            return Err((
                ErrorCode::NotFound,
                format!("Docker volume `{volume_name}` not found"),
            ));
        }
        Ok(Err(err)) => {
            return match map_bollard_err("inspect_volume", err) {
                AgentResponse::Error { code, message } => Err((code, message)),
                _ => Err((
                    ErrorCode::InternalError,
                    "unexpected inspect_volume error".to_owned(),
                )),
            };
        }
        Err(_) => {
            return Err((
                ErrorCode::UpstreamTimeout,
                format!("timed out inspecting Docker volume `{volume_name}`"),
            ));
        }
    };

    let raw_mount = vol.mountpoint.trim();
    if raw_mount.is_empty() {
        return Err((
            ErrorCode::Forbidden,
            format!("Docker volume `{volume_name}` has an empty mountpoint"),
        ));
    }

    let canon_host_path =
        resolve_and_verify_volume_mount_nofollow(Path::new(raw_mount), allowed_volume_roots)?;

    let display_mount = to_posix_mountpoint(&canon_host_path);
    let scope = vol.scope.and_then(|s| {
        let s_str = s.to_string();
        if s_str.is_empty() { None } else { Some(s_str) }
    });
    let dto = ResolvedDockerVolumeMount {
        volume_name: if vol.name.is_empty() {
            volume_name.to_owned()
        } else {
            vol.name
        },
        mountpoint: display_mount,
        driver: vol.driver,
        scope,
    };
    dto.validate()
        .map_err(|err| (ErrorCode::InvalidInput, err.to_string()))?;
    Ok((dto, canon_host_path))
}

/// RPC wrapper returning `AgentResponse::DockerVolumeMountResolved`.
pub(crate) async fn resolve_docker_volume_mount(
    docker: &Docker,
    volume_name: &str,
    allowed_volume_roots: &[PathBuf],
) -> AgentResponse {
    match resolve_docker_volume_mount_with_host_path(docker, volume_name, allowed_volume_roots)
        .await
    {
        Ok((dto, _)) => AgentResponse::DockerVolumeMountResolved(dto),
        Err((code, message)) => AgentResponse::Error { code, message },
    }
}

/// Enforces lexical root containment and step-by-step `O_NOFOLLOW | O_DIRECTORY` traversal from the
/// canonical allowed root BEFORE returning the canonical mountpoint (preventing pre-check symlink dereference).
fn resolve_and_verify_volume_mount_nofollow(
    raw_mount: &Path,
    allowed_volume_roots: &[PathBuf],
) -> Result<PathBuf, (ErrorCode, String)> {
    use std::path::Component;

    let raw_str = raw_mount.to_string_lossy();
    if raw_str.trim().is_empty()
        || raw_str.contains('\0')
        || raw_str.starts_with("\\\\?\\")
        || raw_str.starts_with("//?/")
        || raw_str.starts_with("\\\\?/")
        || raw_str.starts_with("//?\\")
        || raw_mount
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        || !raw_mount.is_absolute()
    {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "Docker volume mountpoint `{}` is invalid or attempts path traversal",
                raw_mount.display()
            ),
        ));
    }

    let mut matched_root: Option<(PathBuf, PathBuf)> = None;
    for root in allowed_volume_roots {
        let Ok(canon_root) = std::fs::canonicalize(root) else {
            continue;
        };
        let norm_canon_root = strip_verbatim_prefix(&canon_root);
        let norm_raw_mount = strip_verbatim_prefix(raw_mount);
        let norm_root = strip_verbatim_prefix(root);
        if let Ok(rel) = norm_raw_mount.strip_prefix(&norm_canon_root) {
            matched_root = Some((norm_canon_root, rel.to_path_buf()));
            break;
        }
        if let Ok(rel) = norm_raw_mount.strip_prefix(&norm_root) {
            matched_root = Some((norm_canon_root, rel.to_path_buf()));
            break;
        }
    }

    let Some((canon_root, rel_path)) = matched_root else {
        return Err((
            ErrorCode::Forbidden,
            format!(
                "Docker volume mountpoint `{}` escapes configured AGENT_ALLOWED_VOLUME_ROOTS",
                raw_mount.display()
            ),
        ));
    };

    verify_rel_dir_components_nofollow(&canon_root, &rel_path)?;

    let verified_path = canon_root.join(&rel_path);
    validate_contained_path(
        &verified_path,
        allowed_volume_roots,
        "AGENT_ALLOWED_VOLUME_ROOTS",
    )
    .map_err(|err| (err.error_code(), err.to_string()))
}

fn strip_verbatim_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    path.to_path_buf()
}

#[cfg(unix)]
fn verify_rel_dir_components_nofollow(
    canon_root: &Path,
    rel_path: &Path,
) -> Result<(), (ErrorCode, String)> {
    use rustix::fs::{CWD, FileType, Mode, OFlags, fstat, openat};
    use std::path::Component;

    let mut cur_fd = openat(
        CWD,
        canon_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        (
            ErrorCode::Forbidden,
            format!(
                "allowed volume root `{}` could not be opened: {err}",
                canon_root.display()
            ),
        )
    })?;

    for comp in rel_path.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                let next_fd = openat(
                    &cur_fd,
                    seg,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|err| {
                    (
                        ErrorCode::Forbidden,
                        format!(
                            "Docker volume mountpoint component `{}` failed O_NOFOLLOW directory check: {err}",
                            seg.to_string_lossy()
                        ),
                    )
                })?;
                let st = fstat(&next_fd).map_err(|err| {
                    (
                        ErrorCode::InternalError,
                        format!("fstat failed on volume mount component: {err}"),
                    )
                })?;
                if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                    return Err((
                        ErrorCode::Forbidden,
                        "Docker volume mountpoint component is not a directory".to_owned(),
                    ));
                }
                cur_fd = next_fd;
            }
            _ => {
                return Err((
                    ErrorCode::Forbidden,
                    "invalid path component in Docker volume mountpoint".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_rel_dir_components_nofollow(
    canon_root: &Path,
    rel_path: &Path,
) -> Result<(), (ErrorCode, String)> {
    use std::path::Component;

    let mut cur = canon_root.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = std::fs::symlink_metadata(&cur).map_err(|err| {
                    if err.kind() == std::io::ErrorKind::NotFound {
                        (
                            ErrorCode::NotFound,
                            format!(
                                "Docker volume mountpoint `{}` does not exist",
                                cur.display()
                            ),
                        )
                    } else {
                        (
                            ErrorCode::Forbidden,
                            format!(
                                "failed to stat Docker volume mountpoint `{}`: {err}",
                                cur.display()
                            ),
                        )
                    }
                })?;
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err((
                        ErrorCode::Forbidden,
                        format!(
                            "Docker volume mountpoint `{}` must not traverse symlinks or non-directories",
                            cur.display()
                        ),
                    ));
                }
            }
            _ => {
                return Err((
                    ErrorCode::Forbidden,
                    "invalid path component in Docker volume mountpoint".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & 0x0400) != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn to_posix_mountpoint(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let stripped = raw.strip_prefix("//?/").unwrap_or(&raw);
    let posix = if stripped.starts_with('/') {
        stripped.to_owned()
    } else {
        format!("/{stripped}")
    };
    truncate_utf8_bytes(&posix, MAX_DOCKER_MOUNTPOINT_LEN)
}

/// Pure-Rust incremental decoder for Docker's 8-byte multiplexed log framing (`[stream, 0, 0, 0, len_be32]`),
/// gracefully falling back to raw stdout text when TTY/unframed streams are encountered.
pub(crate) struct DockerMuxLogDecoder {
    buf: Vec<u8>,
    raw_fallback: bool,
}

impl DockerMuxLogDecoder {
    pub(crate) fn new() -> Self {
        Self {
            buf: Vec::new(),
            raw_fallback: false,
        }
    }

    pub(crate) fn feed(&mut self, incoming: &[u8]) -> Result<Vec<(StreamFd, Vec<u8>)>, String> {
        if incoming.is_empty() {
            return Ok(Vec::new());
        }
        if self.raw_fallback {
            return Ok(vec![(StreamFd::Stdout, incoming.to_vec())]);
        }

        self.buf.extend_from_slice(incoming);
        let mut out = Vec::new();

        while self.buf.len() >= 8 {
            let stream_type = self.buf[0];
            let valid_header = stream_type <= 2 && self.buf[1..4] == [0, 0, 0];
            if !valid_header {
                self.raw_fallback = true;
                let remaining = std::mem::take(&mut self.buf);
                out.push((StreamFd::Stdout, remaining));
                break;
            }
            let payload_len =
                u32::from_be_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]) as usize;
            if payload_len > MAX_MUX_FRAME_PAYLOAD_BYTES {
                return Err(format!(
                    "docker log frame payload ({payload_len} bytes) exceeds 1 MiB safety cap"
                ));
            }
            if self.buf.len() < 8 + payload_len {
                break;
            }
            let payload = self.buf[8..8 + payload_len].to_vec();
            self.buf.drain(..8 + payload_len);
            match stream_type {
                1 => out.push((StreamFd::Stdout, payload)),
                2 => out.push((StreamFd::Stderr, payload)),
                _ => {} // Stdin (0) ignored.
            }
        }
        Ok(out)
    }

    /// Flushes any remaining `< 8`-byte or raw TTY output buffered at stream EOF.
    pub(crate) fn finish(&mut self) -> Option<(StreamFd, Vec<u8>)> {
        if self.buf.is_empty() {
            return None;
        }
        if self.raw_fallback || self.buf.len() < 8 {
            return Some((StreamFd::Stdout, std::mem::take(&mut self.buf)));
        }
        None
    }
}

enum HttpVerb {
    Get,
    Post,
}

async fn swarm_api_json(
    endpoint: SwarmApiEndpoint<'_>,
    verb: HttpVerb,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<(u16, Vec<u8>), String> {
    match endpoint {
        #[cfg(unix)]
        SwarmApiEndpoint::Unix(sock_path) => {
            unix_transport::docker_unix_json(sock_path, verb, path, body).await
        }
        #[cfg(any(test, feature = "test-support"))]
        SwarmApiEndpoint::Http(base_url) => {
            http_test_transport::docker_http_json(base_url, verb, path, body).await
        }
    }
}

enum SwarmLogByteStream {
    #[cfg(unix)]
    Unix(hyper::body::Incoming),
    #[cfg(any(test, feature = "test-support"))]
    Http(reqwest::Response),
}

impl SwarmLogByteStream {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, String> {
        match self {
            #[cfg(unix)]
            Self::Unix(incoming) => {
                use http_body_util::BodyExt;
                loop {
                    match incoming.frame().await {
                        Some(Ok(frame)) => {
                            if let Ok(data) = frame.into_data()
                                && !data.is_empty()
                            {
                                return Ok(Some(data.to_vec()));
                            }
                        }
                        Some(Err(err)) => {
                            return Err(format!("docker unix log stream read error: {err}"));
                        }
                        None => return Ok(None),
                    }
                }
            }
            #[cfg(any(test, feature = "test-support"))]
            Self::Http(resp) => match resp.chunk().await {
                Ok(Some(bytes)) => Ok(Some(bytes.to_vec())),
                Ok(None) => Ok(None),
                Err(err) => Err(format!("docker http log stream read error: {err}")),
            },
        }
    }
}

async fn open_swarm_log_byte_stream(
    endpoint: SwarmApiEndpoint<'_>,
    path: &str,
) -> Result<SwarmLogByteStream, (ErrorCode, String)> {
    match endpoint {
        #[cfg(unix)]
        SwarmApiEndpoint::Unix(sock_path) => {
            unix_transport::open_unix_log_stream(sock_path, path).await
        }
        #[cfg(any(test, feature = "test-support"))]
        SwarmApiEndpoint::Http(base_url) => {
            http_test_transport::open_http_log_stream(base_url, path).await
        }
    }
}

fn swarm_unavailable() -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::AgentUnreachable,
        message: "RUNTIME_UNAVAILABLE: Docker Swarm is not active on this node".to_owned(),
    }
}

fn http_status_err(status: u16, body: &[u8]) -> AgentResponse {
    let (code, message) = http_status_tuple(status, body);
    AgentResponse::Error { code, message }
}

fn http_status_tuple(status: u16, body: &[u8]) -> (ErrorCode, String) {
    let raw = String::from_utf8_lossy(body);
    let scrubbed = truncate_utf8_bytes(&InStreamRedactor::redact_str(&raw), 1_024);
    let code = match status {
        404 => ErrorCode::NotFound,
        400 => ErrorCode::InvalidInput,
        409 => ErrorCode::Conflict,
        _ => ErrorCode::AgentUnreachable,
    };
    (
        code,
        format!("docker engine HTTP {status}: {}", scrubbed.trim()),
    )
}

#[cfg(unix)]
mod unix_transport {
    use std::path::Path;

    use common::ErrorCode;
    use http_body_util::{BodyExt, Full, Limited};
    use hyper::body::Bytes;
    use hyper::{Method, Request};
    use hyper_util::rt::TokioIo;
    use tokio::net::UnixStream;

    use super::{
        HttpVerb, MAX_DOCKER_JSON_BODY_BYTES, MAX_SWARM_LOG_HTTP_ERR_BYTES, SwarmLogByteStream,
        http_status_tuple,
    };
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    pub(super) async fn docker_unix_json(
        sock_path: &Path,
        verb: HttpVerb,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), String> {
        let method = match verb {
            HttpVerb::Get => Method::GET,
            HttpVerb::Post => Method::POST,
        };
        let fut = async {
            let stream = UnixStream::connect(sock_path)
                .await
                .map_err(|e| format!("RUNTIME_UNAVAILABLE: {e}"))?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
                .await
                .map_err(|e| format!("docker unix handshake failed: {e}"))?;
            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "docker unix HTTP connection closed");
                }
            });
            let bytes = Bytes::from(body.unwrap_or_default());
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header("Host", "docker")
                .header("Content-Type", "application/json")
                .body(Full::new(bytes))
                .map_err(|e| format!("docker request build error: {e}"))?;
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| format!("docker unix request failed: {e}"))?;
            let status = resp.status().as_u16();
            let collected = Limited::new(resp.into_body(), MAX_DOCKER_JSON_BODY_BYTES)
                .collect()
                .await
                .map_err(|e| format!("docker unix body read failed or exceeded 4 MiB cap: {e}"))?;
            Ok::<_, String>((status, collected.to_bytes().to_vec()))
        };
        tokio::time::timeout(DOCKER_TIMEOUT, fut)
            .await
            .map_err(|_| "docker unix request timed out".to_owned())?
    }

    pub(super) async fn open_unix_log_stream(
        sock_path: &Path,
        path: &str,
    ) -> Result<SwarmLogByteStream, (ErrorCode, String)> {
        let fut = async {
            let stream = UnixStream::connect(sock_path).await.map_err(|e| {
                (
                    ErrorCode::AgentUnreachable,
                    format!("RUNTIME_UNAVAILABLE: {e}"),
                )
            })?;
            let io = TokioIo::new(stream);
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake(io)
                    .await
                    .map_err(|e| {
                        (
                            ErrorCode::AgentUnreachable,
                            format!("docker unix handshake failed: {e}"),
                        )
                    })?;
            tokio::spawn(async move {
                if let Err(err) = conn.await {
                    tracing::debug!(error = %err, "docker unix log stream closed");
                }
            });
            let req = Request::builder()
                .method(Method::GET)
                .uri(path)
                .header("Host", "docker")
                .body(Full::new(Bytes::new()))
                .map_err(|e| {
                    (
                        ErrorCode::InternalError,
                        format!("docker log request build error: {e}"),
                    )
                })?;
            let resp = sender.send_request(req).await.map_err(|e| {
                (
                    ErrorCode::AgentUnreachable,
                    format!("docker unix log request failed: {e}"),
                )
            })?;
            let status = resp.status().as_u16();
            if !(200..=299).contains(&status) {
                let mut err_buf = Vec::new();
                let mut body = resp.into_body();
                while let Some(Ok(frame)) = body.frame().await {
                    if let Ok(data) = frame.into_data() {
                        let take = MAX_SWARM_LOG_HTTP_ERR_BYTES.saturating_sub(err_buf.len());
                        err_buf.extend_from_slice(&data[..take.min(data.len())]);
                        if err_buf.len() >= MAX_SWARM_LOG_HTTP_ERR_BYTES {
                            break;
                        }
                    }
                }
                return Err(http_status_tuple(status, &err_buf));
            }
            Ok(SwarmLogByteStream::Unix(resp.into_body()))
        };
        tokio::time::timeout(DOCKER_TIMEOUT, fut)
            .await
            .map_err(|_| {
                (
                    ErrorCode::UpstreamTimeout,
                    "docker swarm service log connect timed out".to_owned(),
                )
            })?
    }
}

#[cfg(any(test, feature = "test-support"))]
mod http_test_transport {
    use common::ErrorCode;

    use super::{HttpVerb, MAX_DOCKER_JSON_BODY_BYTES, SwarmLogByteStream, http_status_tuple};
    use crate::docker_ops::unix::DOCKER_TIMEOUT;

    pub(super) async fn docker_http_json(
        base_url: &str,
        verb: HttpVerb,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, Vec<u8>), String> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(DOCKER_TIMEOUT)
            .build()
            .map_err(|e| format!("http test client build failed: {e}"))?;
        let url = format!("{}{path}", base_url.trim_end_matches('/'));
        let req = match verb {
            HttpVerb::Get => client.get(url),
            HttpVerb::Post => client
                .post(url)
                .header("Content-Type", "application/json")
                .body(body.unwrap_or_default()),
        };
        let mut resp = req
            .send()
            .await
            .map_err(|e| format!("docker test HTTP request failed: {e}"))?;
        let status = resp.status().as_u16();
        let mut bytes = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| format!("docker test HTTP body read failed: {e}"))?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_DOCKER_JSON_BODY_BYTES {
                return Err("docker test HTTP response exceeded 4 MiB cap".to_owned());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok((status, bytes))
    }

    pub(super) async fn open_http_log_stream(
        base_url: &str,
        path: &str,
    ) -> Result<SwarmLogByteStream, (ErrorCode, String)> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(DOCKER_TIMEOUT)
            .build()
            .map_err(|e| {
                (
                    ErrorCode::InternalError,
                    format!("http client build failed: {e}"),
                )
            })?;
        let url = format!("{}{path}", base_url.trim_end_matches('/'));
        let resp = tokio::time::timeout(DOCKER_TIMEOUT, client.get(url).send())
            .await
            .map_err(|_| {
                (
                    ErrorCode::UpstreamTimeout,
                    "docker swarm service log connect timed out".to_owned(),
                )
            })?
            .map_err(|e| {
                (
                    ErrorCode::AgentUnreachable,
                    format!("docker test HTTP log connect failed: {e}"),
                )
            })?;
        let status = resp.status().as_u16();
        if !(200..=299).contains(&status) {
            let err_bytes = resp.bytes().await.unwrap_or_default();
            return Err(http_status_tuple(status, &err_bytes));
        }
        Ok(SwarmLogByteStream::Http(resp))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn decodes_split_8byte_docker_multiplexed_frames() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 5]);
        frame.extend_from_slice(b"hello");
        frame.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 3]);
        frame.extend_from_slice(b"err");

        let mut dec = DockerMuxLogDecoder::new();
        let p1 = dec.feed(&frame[..6]).unwrap();
        assert!(p1.is_empty());
        let p2 = dec.feed(&frame[6..15]).unwrap();
        assert_eq!(p2, vec![(StreamFd::Stdout, b"hello".to_vec())]);
        let p3 = dec.feed(&frame[15..]).unwrap();
        assert_eq!(p3, vec![(StreamFd::Stderr, b"err".to_vec())]);
        assert!(dec.finish().is_none());

        let mut short_tty = DockerMuxLogDecoder::new();
        assert!(short_tty.feed(b"ok!\n").unwrap().is_empty());
        assert_eq!(
            short_tty.finish(),
            Some((StreamFd::Stdout, b"ok!\n".to_vec()))
        );
    }
}
