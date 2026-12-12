//! Live runtime container inspection (`GET /api/v1/deploy/apps/{id}/runtime`) for Git-to-Deploy apps.

#![forbid(unsafe_code)]

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, Capability, DEPLOY_IMAGE_PREFIX, DeploySlot,
    DockerContainerSummary, ErrorCode, InStreamRedactor, NodeId,
};
use serde::Serialize;
use uuid::Uuid;

use crate::AppState;
use crate::auth::WorkspaceRole;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::spec::load_deploy_app_for_member;

#[derive(Debug, Clone, Serialize)]
pub struct DeployAppRuntimeDto {
    pub app_id: Uuid,
    pub slug: String,
    pub node_id: Option<NodeId>,
    pub public_domain: Option<String>,
    pub active_slot: Option<DeploySlot>,
    pub active_upstream_port: Option<u16>,
    pub nginx_vhost_filename: Option<String>,
    pub checked_at: DateTime<Utc>,
    pub containers: Vec<DockerContainerSummary>,
}

fn container_matches_app_slug(c: &DockerContainerSummary, slug: &str) -> bool {
    let base_name = format!("{DEPLOY_IMAGE_PREFIX}{slug}");
    let blue_name = format!("{base_name}-blue");
    let green_name = format!("{base_name}-green");
    if c.labels
        .get("com.k8sagents.git_deploy.slug")
        .is_some_and(|v| v == slug)
    {
        return true;
    }
    if c.labels
        .get("com.docker.compose.project")
        .is_some_and(|v| v == &base_name)
    {
        return true;
    }
    c.names.iter().any(|raw| {
        let name = raw.trim_start_matches('/');
        name == base_name || name == blue_name || name == green_name
    })
}

/// `GET /api/v1/deploy/apps/{id}/runtime` (`viewer+`, workspace-scoped).
/// Queries live containers on the target node and filters down to containers owned by this app's slug.
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, app_id = %id))]
pub async fn inspect_deploy_app_runtime(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::DeployRead, WorkspaceRole::Viewer)?;
    let (app, _effective_cluster) = load_deploy_app_for_member(
        &state,
        &ctx,
        id,
        Capability::DeployRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let nginx_vhost_filename: Option<String> = {
        let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
        let active_vhost: Option<String> = if let Some(rel_id) = app.active_release_id {
            sqlx::query_scalar(
                "SELECT nginx_vhost_filename FROM deploy_releases \
                 WHERE id = $1 AND app_id = $2 AND workspace_id = $3",
            )
            .bind(rel_id)
            .bind(id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .flatten()
        } else {
            None
        };
        let resolved = if active_vhost.is_some() {
            active_vhost
        } else {
            sqlx::query_scalar(
                "SELECT nginx_vhost_filename FROM deploy_releases \
                 WHERE app_id = $1 AND workspace_id = $2 AND nginx_vhost_filename IS NOT NULL \
                 ORDER BY release_number DESC LIMIT 1",
            )
            .bind(id)
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .flatten()
        };
        tx.commit().await?;
        resolved
    };

    let containers = match app.node_id {
        Some(node_id) => {
            let resp = state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    ctx.ws.workspace_id,
                    node_id,
                    AgentCommand::ListContainers { all: true },
                    state.config.timings.host_ops_rpc_timeout(),
                )
                .await?;
            match resp {
                AgentResponse::ContainersList { containers, .. } => containers
                    .into_iter()
                    .filter(|c| container_matches_app_slug(c, &app.slug))
                    .collect(),
                AgentResponse::Error { code, message } => {
                    return Err(AppError::new(code, InStreamRedactor::redact_str(&message)));
                }
                other => {
                    tracing::warn!(
                        workspace_id = %ctx.ws.workspace_id,
                        app_id = %id,
                        %node_id,
                        response = ?other,
                        "unexpected agent response for ListContainers"
                    );
                    return Err(AppError::new(
                        ErrorCode::AgentUnreachable,
                        "unexpected agent response for ListContainers",
                    ));
                }
            }
        }
        None => Vec::new(),
    };

    Ok(ok_json(
        &ctx.req_id,
        DeployAppRuntimeDto {
            app_id: app.id,
            slug: app.slug,
            node_id: app.node_id,
            public_domain: app.public_domain,
            active_slot: app.active_slot,
            active_upstream_port: app.active_upstream_port,
            nginx_vhost_filename,
            checked_at: Utc::now(),
            containers,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn mk_container(name: &str, labels: &[(&str, &str)]) -> DockerContainerSummary {
        DockerContainerSummary {
            id: "cid-1".to_owned(),
            names: vec![format!("/{name}")],
            image: "k8sagents-app-web:abc".to_owned(),
            state: "running".to_owned(),
            status: "Up 2m".to_owned(),
            created_at: None,
            ports: vec![],
            labels: labels
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn runtime_filter_matches_direct_blue_green_and_compose_containers_only() {
        let direct = mk_container("k8sagents-app-api", &[]);
        let blue = mk_container("k8sagents-app-api-blue", &[]);
        let green = mk_container("k8sagents-app-api-green", &[]);
        let labeled = mk_container("custom-worker", &[("com.k8sagents.git_deploy.slug", "api")]);
        let compose = mk_container(
            "k8sagents-app-api_web_1",
            &[("com.docker.compose.project", "k8sagents-app-api")],
        );
        let prefix_collision = mk_container("k8sagents-app-api-worker-blue", &[]);
        let unrelated = mk_container("k8sagents-app-api2-blue", &[]);
        let other = mk_container("postgres", &[]);

        assert!(container_matches_app_slug(&direct, "api"));
        assert!(container_matches_app_slug(&blue, "api"));
        assert!(container_matches_app_slug(&green, "api"));
        assert!(container_matches_app_slug(&labeled, "api"));
        assert!(container_matches_app_slug(&compose, "api"));
        assert!(
            !container_matches_app_slug(&prefix_collision, "api"),
            "slug 'api' must NOT collide with 'api-worker'"
        );
        assert!(!container_matches_app_slug(&unrelated, "api"));
        assert!(!container_matches_app_slug(&other, "api"));
    }
}
