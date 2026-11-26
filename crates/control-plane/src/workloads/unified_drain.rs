//! Host drain (`POST /api/v1/hosts/{id}/drain`) and unified K8s/Docker Exec WS dispatch.

use axum::extract::ws::WebSocketUpgrade;
use axum::extract::ws::rejection::WebSocketUpgradeRejection;
use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use common::{ClusterId, ErrorCode, NodeId};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{ACTION_HOST_DRAIN, canonical_payload_sha256, consume_four_eyes_if_enabled};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::RuntimeKind;
use crate::inventory::pty_proxy::PtyAuditMeta;
#[cfg(any(test, feature = "test-support"))]
use crate::terminal_relay::OptionalWorkspaceContext;
use crate::workloads::docker::{DockerWorkloadsAdapter, ExecContainerWsQuery, exec_container_ws};
#[cfg(any(test, feature = "test-support"))]
use crate::workloads::k8s::OptionalK8sOverride;
use crate::workloads::k8s::{DrainOutcomeDto, drain_k8s_node};
use crate::workloads::k8s_streams::{K8sExecWsQuery, exec_k8s_ws};
use crate::workloads::rbac_scope::{check_docker_node_scope, load_member_rbac_scope};
use crate::workloads::unified::{
    RequestAuditCtx, UnifiedExecWsQuery, audit_if_pg, require_k8s_client,
};

/// `POST /api/v1/hosts/{id}/drain` (`operator+` + `StepUpVerified` + optional 4-Eyes) — K8s/Swarm drain.
#[tracing::instrument(skip(state, ctx, headers), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn drain_host(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Operator)?;
    let node_id: NodeId = raw_id.parse()?;
    let target_binding = node_id.to_string();
    StepUpVerified::peek_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        ctx.auth.user_id,
        ctx.ws.workspace_id,
        Some((ACTION_HOST_DRAIN, &target_binding)),
    )
    .await?;

    let scope = load_member_rbac_scope(&state, ctx.ws.workspace_id, &ctx.auth).await?;
    if scope.allowed_namespaces.is_some() {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "namespace-scoped members cannot drain cluster nodes",
        ));
    }

    #[cfg(any(test, feature = "test-support"))]
    let (runtime_kind, hostname, cluster_id) = if let Some(mem) = state.tunnel_hub.in_memory_store()
    {
        let rec = mem
            .get(node_id)
            .filter(|n| n.workspace_id == ctx.ws.workspace_id)
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "host not found in workspace"))?;
        (rec.runtime_kind, rec.hostname, rec.cluster_id)
    } else {
        lookup_drain_node_pg(&state, ctx.ws.workspace_id, node_id).await?
    };
    #[cfg(not(any(test, feature = "test-support")))]
    let (runtime_kind, hostname, cluster_id) =
        lookup_drain_node_pg(&state, ctx.ws.workspace_id, node_id).await?;

    check_docker_node_scope(&state, ctx.ws.workspace_id, &ctx.auth, node_id).await?;
    if !matches!(
        runtime_kind,
        RuntimeKind::Kubernetes | RuntimeKind::DockerSwarm
    ) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "host drain is only supported for kubernetes and docker_swarm hosts",
        ));
    }

    let _step_up = StepUpVerified::consume_for_action_from_headers(
        &state.ephemeral_tokens,
        &headers,
        ctx.auth.user_id,
        ctx.ws.workspace_id,
        Some((ACTION_HOST_DRAIN, &target_binding)),
    )
    .await?;
    let drain_payload = canonical_payload_sha256(&json!({ "node_id": node_id }));
    consume_four_eyes_if_enabled(
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &headers,
        ACTION_HOST_DRAIN,
        &node_id.to_string(),
        &drain_payload,
        true,
    )
    .await?;

    let outcome = match runtime_kind {
        RuntimeKind::Kubernetes => {
            let client = require_k8s_client(
                &state,
                ctx.ws.workspace_id,
                cluster_id,
                #[cfg(any(test, feature = "test-support"))]
                ctx.k8s_ov.as_ref(),
            )
            .await?;
            drain_k8s_node(&client, node_id, &hostname).await?
        }
        RuntimeKind::DockerSwarm => {
            DockerWorkloadsAdapter::new(state.clone())
                .drain_swarm_node(ctx.ws.workspace_id, node_id)
                .await?;
            DrainOutcomeDto {
                node_id,
                hostname: hostname.clone(),
                runtime_kind,
                cordoned: true,
                evicted_pods: 0,
                skipped_pods: 0,
            }
        }
        RuntimeKind::Docker | RuntimeKind::BareMetal => {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "host drain is only supported for kubernetes and docker_swarm hosts",
            ));
        }
    };

    audit_if_pg(
        &state,
        &ctx,
        true,
        "host.drained",
        &node_id.to_string(),
        json!({ "runtime_kind": runtime_kind.as_str(), "hostname": hostname }),
    )
    .await?;
    Ok(ok_json(&ctx.req_id, outcome))
}

async fn lookup_drain_node_pg(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    node_id: NodeId,
) -> Result<(RuntimeKind, String, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row = sqlx::query(
        "SELECT runtime_kind, hostname, cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2",
    )
    .bind(node_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(row) = row else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "host not found in workspace",
        ));
    };
    let rk: RuntimeKind = row.try_get::<String, _>("runtime_kind")?.parse()?;
    let host: String = row.try_get("hostname")?;
    let cid: Option<Uuid> = row.try_get("cluster_id")?;
    Ok((rk, host, cid.map(ClusterId::from_uuid)))
}

/// `GET /api/v1/workloads/{runtime}/{id}/exec` (`operator+`, `WsScope::Exec`) — Unified K8s/Docker Exec WS.
#[allow(clippy::too_many_arguments)]
pub async fn exec_unified_ws(
    State(state): State<AppState>,
    meta: PtyAuditMeta,
    Path((runtime, id)): Path<(String, String)>,
    Query(query): Query<UnifiedExecWsQuery>,
    headers: HeaderMap,
    #[cfg(any(test, feature = "test-support"))]
    OptionalWorkspaceContext(ext_ws): OptionalWorkspaceContext,
    #[cfg(any(test, feature = "test-support"))] OptionalK8sOverride(k8s_ov): OptionalK8sOverride,
    ws: Result<WebSocketUpgrade, WebSocketUpgradeRejection>,
) -> Result<Response, AppError> {
    match runtime.trim().to_ascii_lowercase().as_str() {
        "k8s" => {
            let kq = K8sExecWsQuery {
                ticket: query.ticket,
                workspace_id: query.workspace_id,
                cluster_id: query.cluster_id,
                namespace: query.namespace,
                container: query.container,
                cmd: query.cmd,
            };
            exec_k8s_ws(
                state,
                meta,
                id,
                kq,
                headers,
                #[cfg(any(test, feature = "test-support"))]
                ext_ws,
                #[cfg(any(test, feature = "test-support"))]
                k8s_ov,
                ws,
            )
            .await
        }
        "docker" => {
            let dq = ExecContainerWsQuery {
                ticket: query.ticket,
                workspace_id: query.workspace_id,
                node_id: query.node_id,
                cmd: query.cmd,
                cols: query.cols,
                rows: query.rows,
            };
            exec_container_ws(
                State(state),
                meta,
                Path(id),
                Query(dq),
                headers,
                #[cfg(any(test, feature = "test-support"))]
                OptionalWorkspaceContext(ext_ws),
                ws,
            )
            .await
        }
        other => Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("exec is not supported for runtime '{other}'"),
        )),
    }
}
