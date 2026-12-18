//! Workloads REST & streaming router (`/api/v1/workloads/*`, `/api/v1/hosts/{id}/drain`).

pub mod cicd_registries;
pub mod compose_env;
pub mod compose_spec;
mod compose_store;
pub mod compose_stream;
pub mod compose_studio;
pub mod docker;
pub mod docker_container_ops;
pub mod docker_containers;
pub mod docker_exec;
pub mod docker_resources;
pub mod k8s;
pub mod k8s_client;
pub mod k8s_client_relay;
pub mod k8s_client_tls;
pub mod k8s_configmaps;
pub mod k8s_drain;
mod k8s_exec_relay;
pub mod k8s_explorer;
pub mod k8s_explorer_details;
pub mod k8s_helm;
pub mod k8s_helm_archive;
pub mod k8s_helm_install;
pub mod k8s_helm_repos;
pub mod k8s_lifecycle;
pub mod k8s_ops;
pub mod k8s_pod_logs;
pub mod k8s_pool;
pub(crate) mod k8s_pss;
pub mod k8s_rbac;
pub(crate) mod k8s_secret_validation;
pub mod k8s_secrets;
pub mod k8s_streams;
pub mod k8s_topology;
pub mod k8s_workload_logs;
pub mod k8s_yaml_editor;
pub mod rbac_scope;
pub mod registries;
pub mod stacks;
pub mod swarm_ops;
pub mod unified;
pub mod yaml_subset;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use common::{Capability, NodeId};
use serde::Deserialize;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::error::AppError;
use crate::http::{middleware::RequestId, ok_json};

use docker::DockerWorkloadsAdapter;
use k8s_streams::pod_logs_sse;
use unified::{
    apply_k8s_workload, diff_k8s_workload, drain_host, exec_unified_ws, inspect_unified_workload,
    list_unified_workloads, restart_unified_workload, rollback_k8s_workload,
    scale_unified_workload,
};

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
#[serde(deny_unknown_fields)]
pub struct ScaleSwarmRequest {
    pub replicas: i64,
    #[serde(default)]
    pub node_id: Option<NodeId>,
}

async fn list_docker_containers(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeFilterQuery>,
) -> Result<impl IntoResponse, AppError> {
    if let Some(nid) = query.node_id {
        policy
            .require_node_lookup(&state, Capability::DockerRead, nid, WorkspaceRole::Viewer)
            .await?;
    } else {
        policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    }
    let allowed = policy
        .resolve_allowed_nodes(
            &state,
            Capability::DockerRead,
            WorkspaceRole::Viewer,
            query.node_id,
        )
        .await?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .list_containers(
            ws.workspace_id,
            query.node_id,
            query.all.unwrap_or(true),
            allowed.as_ref(),
        )
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn inspect_docker_container(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(container_id): Path<String>,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let target_node = rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let data = adapter
        .inspect_container(ws.workspace_id, Some(target_node), &container_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn restart_docker_container(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(container_id): Path<String>,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let target_node = rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        query.node_id,
    )
    .await?;
    let data = adapter
        .restart_container(ws.workspace_id, Some(target_node), &container_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn list_swarm_services(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    if let Some(nid) = query.node_id {
        policy
            .require_node_lookup(&state, Capability::DockerRead, nid, WorkspaceRole::Viewer)
            .await?;
    } else {
        policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    }
    let allowed = policy
        .resolve_allowed_nodes(
            &state,
            Capability::DockerRead,
            WorkspaceRole::Viewer,
            query.node_id,
        )
        .await?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .list_swarm_services(ws.workspace_id, query.node_id, allowed.as_ref())
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn inspect_swarm_service(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(service_id): Path<String>,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let target_node = rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerRead,
        WorkspaceRole::Viewer,
        query.node_id,
    )
    .await?;
    let data = adapter
        .inspect_swarm_service(ws.workspace_id, Some(target_node), &service_id)
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn scale_swarm_service(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(service_id): Path<String>,
    Json(body): Json<ScaleSwarmRequest>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::DockerWrite, WorkspaceRole::Operator)?;
    if !(0..=500).contains(&body.replicas) {
        return Err(AppError::new(
            common::ErrorCode::InvalidInput,
            "swarm service replicas must be between 0 and 500",
        ));
    }
    let adapter = DockerWorkloadsAdapter::new(state.clone());
    let target_node = rbac_scope::resolve_scoped_single_docker_node_with_policy(
        &adapter,
        &state,
        &policy,
        Capability::DockerWrite,
        WorkspaceRole::Operator,
        body.node_id,
    )
    .await?;
    let data = adapter
        .scale_swarm_service(
            ws.workspace_id,
            Some(target_node),
            &service_id,
            body.replicas,
        )
        .await?;
    Ok(ok_json(&req_id, data))
}

async fn list_swarm_nodes(
    State(state): State<AppState>,
    req_id: RequestId,
    _auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Query(query): Query<NodeTargetQuery>,
) -> Result<impl IntoResponse, AppError> {
    if let Some(nid) = query.node_id {
        policy
            .require_node_lookup(&state, Capability::DockerRead, nid, WorkspaceRole::Viewer)
            .await?;
    } else {
        policy.require_any_scope(Capability::DockerRead, WorkspaceRole::Viewer)?;
    }
    let allowed = policy
        .resolve_allowed_nodes(
            &state,
            Capability::DockerRead,
            WorkspaceRole::Viewer,
            query.node_id,
        )
        .await?;
    let adapter = DockerWorkloadsAdapter::new(state);
    let data = adapter
        .list_swarm_nodes(ws.workspace_id, query.node_id, allowed.as_ref())
        .await?;
    Ok(ok_json(&req_id, data))
}

/// Timeout-protected REST routes for unified Kubernetes + Docker/Swarm orchestration & host drain.
pub fn rest_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/workloads", get(list_unified_workloads))
        .route(
            "/api/v1/workloads/{runtime}/{id}",
            get(inspect_unified_workload),
        )
        .route(
            "/api/v1/workloads/{runtime}/{id}/scale",
            post(scale_unified_workload),
        )
        .route(
            "/api/v1/workloads/{runtime}/{id}/restart",
            post(restart_unified_workload),
        )
        .route(
            "/api/v1/workloads/k8s/{id}/rollback",
            post(rollback_k8s_workload),
        )
        .route(
            "/api/v1/workloads/k8s/diff",
            post(diff_k8s_workload).layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/resources",
            get(k8s_explorer::list_k8s_explorer_resources),
        )
        .route(
            "/api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}",
            get(k8s_explorer_details::get_k8s_explorer_detail)
                .delete(k8s_explorer::delete_k8s_explorer_resource),
        )
        .route(
            "/api/v1/workloads/k8s/explorer/{kind}/{namespace}/{name}",
            get(k8s_explorer_details::get_k8s_explorer_detail),
        )
        .route(
            "/api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}/yaml",
            get(k8s_yaml_editor::get_k8s_resource_yaml),
        )
        .route(
            "/api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}/dry-run-diff",
            post(k8s_yaml_editor::dry_run_diff_k8s_resource_yaml)
                .layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/secrets",
            get(k8s_secrets::list_k8s_secrets)
                .post(k8s_secrets::create_k8s_secret)
                .layer(DefaultBodyLimit::max(1536 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/secrets/{namespace}/{name}/reveal",
            post(k8s_secrets::reveal_k8s_secret),
        )
        .route(
            "/api/v1/workloads/k8s/secrets/{namespace}/{name}",
            axum::routing::put(k8s_secrets::update_k8s_secret)
                .layer(DefaultBodyLimit::max(1536 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/{ns}/configmaps",
            get(k8s_configmaps::list_k8s_configmaps),
        )
        .route(
            "/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/{ns}/configmaps/{name}",
            axum::routing::put(k8s_configmaps::update_k8s_configmap)
                .layer(DefaultBodyLimit::max(1536 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/scale",
            post(k8s_lifecycle::scale_k8s_workload_handler),
        )
        .route(
            "/api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/restart",
            post(k8s_lifecycle::restart_k8s_workload_handler),
        )
        .route(
            "/api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/revisions",
            get(k8s_lifecycle::list_k8s_workload_revisions_handler),
        )
        .route(
            "/api/v1/workloads/k8s/workloads/{kind}/{namespace}/{name}/rollback",
            post(k8s_lifecycle::rollback_k8s_workload_handler),
        )
        .route(
            "/api/v1/workloads/k8s/cronjobs/{namespace}/{name}/trigger",
            post(k8s_lifecycle::trigger_k8s_cronjob_handler),
        )
        .route(
            "/api/v1/workloads/k8s/events",
            get(k8s_explorer::list_k8s_explorer_events),
        )
        .route(
            "/api/v1/workloads/k8s/nodes/{name}/cordon",
            post(k8s_explorer::cordon_k8s_node),
        )
        .route(
            "/api/v1/workloads/k8s/nodes/{name}/uncordon",
            post(k8s_explorer::uncordon_k8s_node),
        )
        .route(
            "/api/v1/workloads/k8s/topology",
            get(k8s_topology::get_k8s_topology),
        )
        .route("/api/v1/workloads/k8s/rbac", get(k8s_rbac::get_k8s_rbac))
        .route(
            "/api/v1/workloads/k8s/rbac/check",
            post(k8s_rbac::check_k8s_rbac_sar),
        )
        .route(
            "/api/v1/workloads/helm/repos",
            get(k8s_helm_repos::list_helm_repos).post(k8s_helm_repos::create_helm_repo),
        )
        .route(
            "/api/v1/workloads/helm/repos/{id}",
            axum::routing::put(k8s_helm_repos::update_helm_repo)
                .delete(k8s_helm_repos::delete_helm_repo),
        )
        .route(
            "/api/v1/workloads/helm/repos/{id}/charts",
            get(k8s_helm_repos::list_helm_repo_charts),
        )
        .route(
            "/api/v1/workloads/helm/repos/{id}/charts/{chart}/{version}",
            get(k8s_helm_repos::inspect_helm_repo_chart),
        )
        .route(
            "/api/v1/workloads/helm/releases",
            get(k8s_helm::list_helm_releases),
        )
        .route(
            "/api/v1/workloads/helm/releases/{namespace}/{name}",
            get(k8s_helm::inspect_helm_release),
        )
        .route(
            "/api/v1/workloads/helm/releases/{namespace}/{name}/diff",
            post(k8s_helm::diff_helm_release),
        )
        .route(
            "/api/v1/workloads/docker/containers",
            get(list_docker_containers),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}",
            get(inspect_docker_container).delete(docker_containers::remove_docker_container),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/start",
            post(docker_containers::start_docker_container),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/pause",
            post(docker_containers::pause_docker_container),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/unpause",
            post(docker_containers::unpause_docker_container),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/stats",
            get(docker_containers::get_docker_container_stats),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/logs",
            get(docker_containers::get_docker_container_logs),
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
            "/api/v1/workloads/swarm/services/{id}/tasks",
            get(swarm_ops::list_swarm_service_tasks),
        )
        .route(
            "/api/v1/workloads/swarm/services/{id}/update",
            post(swarm_ops::update_swarm_service).layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/v1/workloads/swarm/services/{id}/scale",
            post(scale_swarm_service),
        )
        .route("/api/v1/workloads/swarm/nodes", get(list_swarm_nodes))
        .route(
            "/api/v1/workloads/swarm/nodes/{swarm_node_id}/availability",
            post(swarm_ops::set_swarm_node_availability),
        )
        .route(
            "/api/v1/workloads/registries",
            get(registries::list_registries).post(registries::create_registry),
        )
        .route(
            "/api/v1/workloads/registries/{id}",
            axum::routing::put(registries::update_registry).delete(registries::delete_registry),
        )
        .route(
            "/api/v1/cicd/registries/sources",
            get(cicd_registries::list_registry_sources),
        )
        .route(
            "/api/v1/cicd/registries/catalog",
            post(cicd_registries::inspect_registry_catalog),
        )
        .route(
            "/api/v1/cicd/registries/tags",
            post(cicd_registries::inspect_registry_tags),
        )
        .route(
            "/api/v1/cicd/registries/manifest",
            post(cicd_registries::inspect_registry_manifest),
        )
        .route("/api/v1/workloads/docker/stacks", get(stacks::list_stacks))
        .route(
            "/api/v1/workloads/docker/stacks/preview",
            post(stacks::preview_stack).layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/stacks/{id}",
            get(stacks::get_stack),
        )
        .route(
            "/api/v1/workloads/docker/stacks/{id}/deploy-log",
            get(compose_studio::get_compose_deploy_log),
        )
        .route(
            "/api/v1/workloads/docker/volumes",
            get(docker_resources::list_volumes).post(docker_resources::create_volume),
        )
        .route(
            "/api/v1/workloads/docker/volumes/prune",
            post(docker_resources::prune_volumes),
        )
        .route(
            "/api/v1/workloads/docker/volumes/{name}",
            axum::routing::delete(docker_resources::remove_volume),
        )
        .route(
            "/api/v1/workloads/docker/volumes/{name}/usage",
            get(docker_resources::get_volume_usage),
        )
        .route(
            "/api/v1/workloads/docker/networks",
            get(docker_resources::list_networks).post(docker_resources::create_network),
        )
        .route(
            "/api/v1/workloads/docker/networks/prune",
            post(docker_resources::prune_networks),
        )
        .route(
            "/api/v1/workloads/docker/networks/{id}",
            axum::routing::delete(docker_resources::remove_network),
        )
        .route(
            "/api/v1/workloads/docker/networks/{id_or_name}/detail",
            get(docker_resources::get_network_detail),
        )
        .route(
            "/api/v1/workloads/docker/images",
            get(docker_resources::list_images),
        )
        .route(
            "/api/v1/workloads/docker/images/prune",
            post(docker_resources::prune_images),
        )
        .route(
            "/api/v1/workloads/docker/images/{image_id}",
            axum::routing::delete(docker_resources::remove_image),
        )
}

/// Long-running (`300s`-timeout) Kubernetes apply, Helm lifecycle, Docker Compose stack deploy/reconcile, and image pull routes.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/workloads/k8s/apply",
            post(apply_k8s_workload).layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/resources/{kind}/{namespace}/{name}/apply",
            post(k8s_yaml_editor::apply_k8s_resource_yaml).layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/k8s/nodes/{name}/drain",
            post(k8s_drain::drain_k8s_node_handler),
        )
        .route("/api/v1/hosts/{id}/drain", post(drain_host))
        .route(
            "/api/v1/workloads/helm/repos/{id}/sync",
            post(k8s_helm_repos::sync_helm_repo),
        )
        .route(
            "/api/v1/workloads/helm/releases/install",
            post(k8s_helm_install::install_helm_release).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v1/workloads/helm/releases/{namespace}/{name}/upgrade",
            post(k8s_helm_install::upgrade_helm_release).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v1/workloads/helm/releases/{namespace}/{name}/rollback",
            post(k8s_helm::rollback_helm_release),
        )
        .route(
            "/api/v1/workloads/helm/releases/{namespace}/{name}",
            axum::routing::delete(k8s_helm::uninstall_helm_release),
        )
        .route(
            "/api/v1/workloads/docker/stacks",
            post(stacks::deploy_stack).layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/stacks/{id}",
            axum::routing::delete(stacks::delete_stack),
        )
        .route(
            "/api/v1/workloads/docker/stacks/{id}/reconcile",
            post(stacks::reconcile_stack).layer(DefaultBodyLimit::max(384 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/stacks/compose",
            post(compose_studio::upsert_compose_stack).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/stacks/{id}/compose/{action}",
            post(compose_studio::run_compose_stack_action).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/containers",
            post(docker_container_ops::create_docker_container)
                .layer(DefaultBodyLimit::max(128 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/recreate",
            post(docker_container_ops::recreate_docker_container)
                .layer(DefaultBodyLimit::max(64 * 1024)),
        )
        .route(
            "/api/v1/workloads/docker/images/pull",
            post(docker_resources::pull_image),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/stop",
            post(docker_containers::stop_docker_container),
        )
}

/// Timeout-exempt streaming routes for Pod/Docker SSE logs, Docker pull/compose streams, and Exec WS.
pub fn stream_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/workloads/k8s/pods/{ns}/{pod}/logs",
            get(pod_logs_sse),
        )
        .route(
            "/api/v1/workloads/k8s/workloads/{kind}/{ns}/{name}/logs",
            get(k8s_workload_logs::stream_k8s_workload_logs),
        )
        .route(
            "/api/v1/workloads/{runtime}/{id}/exec",
            get(exec_unified_ws),
        )
        .route(
            "/api/v1/workloads/docker/containers/{id}/exec",
            get(docker::exec_container_ws),
        )
        .route(
            "/api/v1/workloads/docker/containers/{container_id}/logs/stream",
            get(docker_containers::stream_docker_container_logs),
        )
        .route(
            "/api/v1/workloads/swarm/services/{id}/logs/stream",
            get(swarm_ops::stream_swarm_service_logs),
        )
        .route(
            "/api/v1/workloads/docker/images/pull/stream",
            post(docker_resources::pull_image_stream),
        )
        .route(
            "/api/v1/workloads/docker/compose/{id}/stream",
            post(compose_stream::stream_compose_action),
        )
        .route(
            "/api/v1/workloads/docker/stacks/{id}/compose/{action}/stream",
            post(compose_stream::stream_compose_stack_action),
        )
}
