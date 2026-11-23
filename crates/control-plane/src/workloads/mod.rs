//! Workloads REST & streaming router (`/api/v1/workloads/docker/*`, `/api/v1/workloads/swarm/*`).

pub mod docker;
pub mod docker_exec;

use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use common::NodeId;
use serde::Deserialize;

use crate::AppState;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::{middleware::RequestId, ok_json};

use docker::DockerWorkloadsAdapter;

#[derive(Debug, Deserialize)]
pub struct NodeFilterQuery {
    pub node_id: Option<NodeId>,
    pub all: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct NodeTargetQuery {
    pub node_id: Option<NodeId>,
}

#[derive(Debug, Deserialize)]
pub struct ScaleSwarmRequest {
    pub replicas: i64,
    pub node_id: Option<NodeId>,
}

async fn list_docker_containers(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .list_containers(ws.workspace_id, query.node_id, query.all.unwrap_or(true))
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn inspect_docker_container(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Path(container_id): Path<String>,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .inspect_container(ws.workspace_id, query.node_id, &container_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn restart_docker_container(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Path(container_id): Path<String>,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .restart_container(ws.workspace_id, query.node_id, &container_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn list_swarm_services(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .list_swarm_services(ws.workspace_id, query.node_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn inspect_swarm_service(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Path(service_id): Path<String>,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .inspect_swarm_service(ws.workspace_id, query.node_id, &service_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn scale_swarm_service(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Path(service_id): Path<String>,
    Json(body): Json<ScaleSwarmRequest>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Operator)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .scale_swarm_service(ws.workspace_id, body.node_id, &service_id, body.replicas)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn list_swarm_nodes(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    ws.require(WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .list_swarm_nodes(ws.workspace_id, query.node_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

/// Timeout-protected REST routes for Docker Standalone & Docker Swarm orchestration (`T008`).
pub fn rest_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/workloads/docker/containers",
            get(list_docker_containers),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}",
            get(inspect_docker_container),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/restart",
            post(restart_docker_container),
        )
        .route("/api/v1/workloads/swarm/services", get(list_swarm_services))
        .route(
            "/api/v1/workloads/swarm/services/{id}",
            get(inspect_swarm_service),
        )
        .route(
            "/api/v1/workloads/swarm/services/{id}/scale",
            post(scale_swarm_service),
        )
        .route("/api/v1/workloads/swarm/nodes", get(list_swarm_nodes))
}

/// Timeout-exempt long-lived WebSocket route for Docker container interactive exec (`15m` idle timeout).
pub fn stream_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/workloads/docker/containers/{id}/exec",
        get(docker::exec_container_ws),
    )
}
