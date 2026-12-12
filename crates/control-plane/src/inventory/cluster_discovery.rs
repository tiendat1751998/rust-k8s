//! Zero-secret Kubernetes cluster auto-discovery endpoint (`GET /api/v1/hosts/{id}/k8s-discovery`).

use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, InStreamRedactor, InspectK8sClusterDiscoveryRequest,
    NodeId,
};
use serde_json::json;

use crate::AppState;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::host_inspector::{
    load_workspace_node_hostname, record_host_inspection_audit,
};
use crate::workloads::docker_exec::{map_agent_err, unexpected_resp_err};
use crate::workloads::rbac_scope::RequestAuditCtx;

/// `GET /api/v1/hosts/{id}/k8s-discovery` (`operator+`) — Discovers API endpoint & public CA cert (zero secrets).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_host_k8s_discovery(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::K8sRead,
            node_id,
            WorkspaceRole::Operator,
        )
        .await?;

    let hostname = load_workspace_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;
    let cmd =
        AgentCommand::InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest::default());
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.host_ops_rpc_timeout(),
        )
        .await?;

    let mut snapshot = match resp {
        AgentResponse::K8sClusterDiscovery(snap) => snap,
        AgentResponse::Error { code, message } => {
            return Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };
    snapshot.redact_in_place();
    snapshot.validate()?;

    record_host_inspection_audit(
        &state,
        &ctx,
        node_id,
        "host.k8s_discovery.inspected",
        json!({
            "hostname": hostname,
            "kubeconfig_found": snapshot.kubeconfig_found,
            "apiserver_port_listening": snapshot.apiserver_port_listening,
            "has_ca_cert": snapshot.ca_cert_pem.is_some(),
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, snapshot))
}
