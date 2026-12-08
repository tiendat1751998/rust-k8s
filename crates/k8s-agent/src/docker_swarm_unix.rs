//! Unix-only Docker Swarm operations over `bollard` + configured Unix socket HTTP.

use std::collections::BTreeMap;
use std::path::Path;

use bollard::Docker;
use bollard::models::{Node, NodeSpecAvailabilityEnum, ServiceSpecMode, ServiceSpecModeReplicated};
use bollard::service::{InspectServiceOptions, ListServicesOptions, UpdateServiceOptions};
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, SwarmNodeSummary, SwarmServiceInspect,
    SwarmServiceSummary,
};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

use crate::docker_ops::unix::{DOCKER_TIMEOUT, map_bollard_err, timeout_err};
use crate::docker_ops::{DockerRuntimeFlags, scrub_docker_env};

pub(super) async fn list_swarm_services(
    docker: &Docker,
    flags: &DockerRuntimeFlags,
) -> AgentResponse {
    let (docker_available, swarm_active) = flags.snapshot();
    if !swarm_active {
        return AgentResponse::SwarmServicesList {
            docker_available,
            swarm_active: false,
            services: Vec::new(),
        };
    }
    let fut = docker.list_services(None::<ListServicesOptions<String>>);
    match tokio::time::timeout(DOCKER_TIMEOUT, fut).await {
        Ok(Ok(list)) => {
            let services = list
                .into_iter()
                .take(200)
                .map(|svc| {
                    let spec = svc.spec.unwrap_or_default();
                    let (mode, desired) = extract_service_mode(spec.mode.as_ref());
                    let image = spec
                        .task_template
                        .and_then(|t| t.container_spec)
                        .and_then(|c| c.image)
                        .unwrap_or_default();
                    SwarmServiceSummary {
                        id: svc.id.unwrap_or_default(),
                        name: spec.name.unwrap_or_default(),
                        image,
                        mode,
                        replicas_desired: desired,
                        replicas_running: svc.service_status.and_then(|st| st.running_tasks),
                        version_index: svc.version.and_then(|v| v.index),
                        labels: spec
                            .labels
                            .unwrap_or_default()
                            .into_iter()
                            .collect::<BTreeMap<_, _>>(),
                    }
                })
                .collect();
            AgentResponse::SwarmServicesList {
                docker_available,
                swarm_active,
                services,
            }
        }
        Ok(Err(err)) => map_bollard_err("list_swarm_services", err),
        Err(_) => timeout_err("list_swarm_services"),
    }
}

pub(super) async fn inspect_swarm_service(docker: &Docker, service_id: &str) -> AgentResponse {
    let fut = docker.inspect_service(service_id, None::<InspectServiceOptions>);
    match tokio::time::timeout(DOCKER_TIMEOUT, fut).await {
        Ok(Ok(svc)) => {
            let spec = svc.spec.unwrap_or_default();
            let (mode, desired) = extract_service_mode(spec.mode.as_ref());
            let cspec = spec.task_template.and_then(|t| t.container_spec);
            let image = cspec
                .as_ref()
                .and_then(|c| c.image.clone())
                .unwrap_or_default();
            let env = scrub_docker_env(&cspec.and_then(|c| c.env).unwrap_or_default());
            let ports = svc
                .endpoint
                .and_then(|ep| ep.ports)
                .unwrap_or_default()
                .into_iter()
                .map(|p| {
                    format!(
                        "{}:{}",
                        p.published_port.unwrap_or(0),
                        p.target_port.unwrap_or(0)
                    )
                })
                .collect();
            AgentResponse::SwarmServiceInspect(SwarmServiceInspect {
                id: svc.id.unwrap_or_else(|| service_id.to_owned()),
                name: spec.name.unwrap_or_default(),
                image,
                mode,
                replicas_desired: desired,
                version_index: svc.version.and_then(|v| v.index),
                env,
                ports,
                labels: spec
                    .labels
                    .unwrap_or_default()
                    .into_iter()
                    .collect::<BTreeMap<_, _>>(),
            })
        }
        Ok(Err(err)) => map_bollard_err("inspect_swarm_service", err),
        Err(_) => timeout_err("inspect_swarm_service"),
    }
}

pub(super) async fn scale_swarm_service(
    docker: &Docker,
    flags: &DockerRuntimeFlags,
    service_id: &str,
    replicas: u16,
) -> AgentResponse {
    if !flags.snapshot().1 {
        return AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: Docker Swarm is not active on this node".to_owned(),
        };
    }
    let svc = match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.inspect_service(service_id, None::<InspectServiceOptions>),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => return map_bollard_err("inspect_service_for_scale", err),
        Err(_) => return timeout_err("scale_swarm_service"),
    };

    let Some(version) = svc.version.and_then(|v| v.index) else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "Swarm service missing version index".to_owned(),
        };
    };
    let mut spec = svc.spec.unwrap_or_default();
    spec.mode = Some(ServiceSpecMode {
        replicated: Some(ServiceSpecModeReplicated {
            replicas: Some(i64::from(replicas)),
        }),
        ..Default::default()
    });
    let opts = UpdateServiceOptions {
        version,
        ..Default::default()
    };
    match tokio::time::timeout(
        DOCKER_TIMEOUT,
        docker.update_service(service_id, spec, opts, None),
    )
    .await
    {
        Ok(Ok(_)) => AgentResponse::CommandOk {
            message: Some(format!(
                "scaled service {service_id} to {replicas} replicas"
            )),
            detail: Some(serde_json::json!({ "service_id": service_id, "replicas": replicas })),
        },
        Ok(Err(err)) => map_bollard_err("scale_swarm_service", err),
        Err(_) => timeout_err("scale_swarm_service"),
    }
}

pub(super) async fn list_swarm_nodes(
    docker: &Docker,
    sock_path: &Path,
    flags: &DockerRuntimeFlags,
) -> AgentResponse {
    let (docker_available, swarm_active) = flags.snapshot();
    if !swarm_active {
        return AgentResponse::SwarmNodesList {
            docker_available,
            swarm_active: false,
            nodes: Vec::new(),
        };
    }
    let path = format!("/v{}/nodes", docker.client_version());
    match docker_unix_request(sock_path, Method::GET, &path, None).await {
        Ok((200..=299, body)) => match serde_json::from_slice::<Vec<Node>>(&body) {
            Ok(raw_nodes) => {
                let nodes = raw_nodes
                    .into_iter()
                    .take(200)
                    .map(|n| SwarmNodeSummary {
                        id: n.id.unwrap_or_default(),
                        hostname: n
                            .description
                            .as_ref()
                            .and_then(|d| d.hostname.clone())
                            .unwrap_or_default(),
                        role: n
                            .spec
                            .as_ref()
                            .and_then(|s| s.role.as_ref().map(|r| r.to_string()))
                            .unwrap_or_else(|| "worker".into()),
                        availability: n
                            .spec
                            .as_ref()
                            .and_then(|s| s.availability.as_ref().map(|a| a.to_string()))
                            .unwrap_or_else(|| "active".into()),
                        state: n
                            .status
                            .as_ref()
                            .and_then(|s| s.state.as_ref().map(|st| st.to_string()))
                            .unwrap_or_else(|| "unknown".into()),
                        addr: n.status.and_then(|s| s.addr),
                        engine_version: n
                            .description
                            .and_then(|d| d.engine)
                            .and_then(|e| e.engine_version),
                        is_leader: n.manager_status.and_then(|m| m.leader).unwrap_or(false),
                    })
                    .collect();
                AgentResponse::SwarmNodesList {
                    docker_available,
                    swarm_active,
                    nodes,
                }
            }
            Err(err) => AgentResponse::Error {
                code: ErrorCode::InternalError,
                message: format!("invalid Swarm nodes payload: {err}"),
            },
        },
        Ok((status, msg)) => http_status_err(status, &msg),
        Err(err) => AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: err,
        },
    }
}

pub(super) async fn drain_node(
    docker: &Docker,
    sock_path: &Path,
    flags: &DockerRuntimeFlags,
    target_node: &str,
) -> AgentResponse {
    if !flags.snapshot().1 {
        return AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: "RUNTIME_UNAVAILABLE: Docker Swarm is not active on this node".to_owned(),
        };
    }
    let api_ver = docker.client_version();
    let get_path = format!("/v{api_ver}/nodes/{target_node}");
    let node: Node = match docker_unix_request(sock_path, Method::GET, &get_path, None).await {
        Ok((200..=299, body)) => match serde_json::from_slice(&body) {
            Ok(n) => n,
            Err(err) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: format!("invalid Swarm node inspect payload: {err}"),
                };
            }
        },
        Ok((status, msg)) => return http_status_err(status, &msg),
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
    spec.availability = Some(NodeSpecAvailabilityEnum::DRAIN);
    let Ok(payload) = serde_json::to_vec(&spec) else {
        return AgentResponse::Error {
            code: ErrorCode::InternalError,
            message: "failed to encode Swarm node spec".to_owned(),
        };
    };
    let post_path = format!("/v{api_ver}/nodes/{node_id}/update?version={version}");
    match docker_unix_request(sock_path, Method::POST, &post_path, Some(payload)).await {
        Ok((200..=299, _)) => AgentResponse::CommandOk {
            message: Some(format!("Swarm node {node_id} set to DRAIN")),
            detail: Some(serde_json::json!({ "node_id": node_id, "availability": "drain" })),
        },
        Ok((status, msg)) => http_status_err(status, &msg),
        Err(err) => AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            message: err,
        },
    }
}

fn extract_service_mode(mode: Option<&ServiceSpecMode>) -> (String, Option<u64>) {
    match mode {
        Some(m) if m.global.is_some() => ("global".into(), None),
        Some(m) => {
            let reps = m
                .replicated
                .as_ref()
                .and_then(|r| r.replicas)
                .and_then(|v| u64::try_from(v).ok());
            ("replicated".into(), reps)
        }
        None => ("replicated".into(), None),
    }
}

fn http_status_err(status: u16, body: &[u8]) -> AgentResponse {
    let raw = String::from_utf8_lossy(body);
    let scrubbed = InStreamRedactor::redact_str(&raw);
    let code = match status {
        404 => ErrorCode::NotFound,
        400 => ErrorCode::InvalidInput,
        _ => ErrorCode::AgentUnreachable,
    };
    AgentResponse::Error {
        code,
        message: format!("docker engine HTTP {status}: {}", scrubbed.trim()),
    }
}

async fn docker_unix_request(
    sock_path: &Path,
    method: Method,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<(u16, Vec<u8>), String> {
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
        let collected = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("docker unix body read failed: {e}"))?;
        Ok::<_, String>((status, collected.to_bytes().to_vec()))
    };

    tokio::time::timeout(DOCKER_TIMEOUT, fut)
        .await
        .map_err(|_| "docker unix request timed out".to_owned())?
}
