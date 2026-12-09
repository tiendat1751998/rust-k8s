//! Host APT package inspection, index refresh, and bounded upgrade REST handlers (`/api/v1/hosts/{id}/packages*`).
//!
//! Long-running `refresh` and `upgrade` mutations acquire a per-host PG16 `ephemeral_tokens` CAS lease
//! (`sysops_apt_lease:{ws}:{node}`) and execute inside a cancel-safe `tokio::spawn` task so HTTP client
//! disconnects never orphan the lease or omit completion/failure audits.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, ErrorCode, HostPackagesOpResult, InStreamRedactor,
    ListHostPackagesRequest, NodeId, RefreshAptIndexRequest, UpgradeHostPackagesRequest,
};
use serde_json::{Value, json};

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_PACKAGES_MUTATE;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{
    AuditContextOwned, LeasedSysOpsSpec, SysOpsLeaseKind, begin_leased_sysops_mutation,
    load_node_hostname, map_sysops_agent_err, record_sysops_audit, release_sysops_lease_with_warn,
};

struct AptOpSpec {
    cmd: AgentCommand,
    approval_payload: Value,
    start_action: &'static str,
    ok_action: &'static str,
    err_action: &'static str,
    start_meta: Value,
}

/// `GET /api/v1/hosts/{id}/packages` (`viewer+` + RLS node verification, `rest_router`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_host_packages(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_node_hostname(&state, ctx.ws.workspace_id, node_id).await?;

    let cmd = AgentCommand::ListHostPackages(ListHostPackagesRequest {});
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.sysops_fast_rpc_timeout,
        )
        .await?;

    match resp {
        AgentResponse::HostPackagesSnapshot(snap) => Ok(ok_json(&ctx.req_id, snap)),
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/packages/refresh` (`admin`, `long_ops_router`, PG `sysops_apt_lease`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn refresh_apt_index(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;

    execute_leased_apt_op(
        &state,
        &ctx,
        node_id,
        AptOpSpec {
            cmd: AgentCommand::RefreshAptIndex(RefreshAptIndexRequest {}),
            approval_payload: json!({ "op": "refresh", "node_id": node_id }),
            start_action: "host.packages.refresh_started",
            ok_action: "host.packages.refreshed",
            err_action: "host.packages.refresh_failed",
            start_meta: json!({ "op": "refresh" }),
        },
    )
    .await
}

/// `POST /api/v1/hosts/{id}/packages/upgrade` (`admin`, `long_ops_router`, PG `sysops_apt_lease`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn upgrade_host_packages(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<UpgradeHostPackagesRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.ws.require(WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;

    let approval_payload = json!({
        "op": "upgrade",
        "node_id": node_id,
        "mode": req.mode,
        "packages": &req.packages,
    });
    let start_meta = json!({
        "op": "upgrade",
        "mode": req.mode,
        "package_count": req.packages.len(),
    });
    let cmd = AgentCommand::UpgradeHostPackages(req);
    cmd.validate()?;

    execute_leased_apt_op(
        &state,
        &ctx,
        node_id,
        AptOpSpec {
            cmd,
            approval_payload,
            start_action: "host.packages.upgrade_started",
            ok_action: "host.packages.upgraded",
            err_action: "host.packages.upgrade_failed",
            start_meta,
        },
    )
    .await
}

async fn execute_leased_apt_op(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    spec: AptOpSpec,
) -> Result<Response, AppError> {
    let lease = begin_leased_sysops_mutation(
        state,
        ctx,
        LeasedSysOpsSpec {
            node_id,
            lease_kind: SysOpsLeaseKind::Apt,
            action_const: ACTION_HOST_PACKAGES_MUTATE,
            approval_payload: &spec.approval_payload,
            start_audit_action: spec.start_action,
            start_metadata: spec.start_meta.clone(),
        },
    )
    .await?;

    let AptOpSpec {
        cmd,
        ok_action,
        err_action,
        start_meta,
        ..
    } = spec;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(ctx);
    let req_id = ctx.req_id.clone();

    let handle = tokio::spawn(async move {
        let outcome: Result<HostPackagesOpResult, AppError> = async {
            let rpc_res = spawn_state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    audit_ctx.workspace_id,
                    node_id,
                    cmd,
                    spawn_state.config.timings.sysops_apt_rpc_timeout,
                )
                .await;

            let mapped = match rpc_res {
                Ok(AgentResponse::HostPackagesOpResult(op)) => Ok(op),
                Ok(AgentResponse::Error { code, message }) => {
                    Err(map_sysops_agent_err(code, &message))
                }
                Ok(other) => Err(unexpected_resp_err(other)),
                Err(err) => Err(err),
            };

            match mapped {
                Ok(op) => {
                    record_sysops_audit(
                        &spawn_state,
                        audit_ctx,
                        node_id,
                        lease.step_up_used,
                        ok_action,
                        json!({
                            "hostname": lease.hostname,
                            "mode": op.mode,
                            "upgraded_count": op.upgraded_packages.len(),
                            "exit_code": op.exit_code,
                            "duration_ms": op.duration_ms,
                            "reboot_required": op.reboot_required,
                            "total_upgradable_after": op.snapshot.total_upgradable,
                            "governance_mode": lease.governance_mode.as_str(),
                        }),
                    )
                    .await?;
                    Ok(op)
                }
                Err(err) => {
                    if let Err(audit_err) = record_sysops_audit(
                        &spawn_state,
                        audit_ctx,
                        node_id,
                        lease.step_up_used,
                        err_action,
                        json!({
                            "hostname": lease.hostname,
                            "request": start_meta,
                            "error_code": err.code(),
                            "error": InStreamRedactor::redact_str(err.message()),
                            "governance_mode": lease.governance_mode.as_str(),
                        }),
                    )
                    .await
                    {
                        tracing::warn!(error = ?audit_err, %node_id, action = err_action, "failed recording apt failure audit");
                    }
                    Err(err)
                }
            }
        }
        .await;

        release_sysops_lease_with_warn(&spawn_state.pool, &lease.lease_key, lease.lease_owner)
            .await;
        outcome.map(|op| ok_json(&req_id, op).into_response())
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("apt package operation task interrupted: {err}"),
        )
    })?
}
