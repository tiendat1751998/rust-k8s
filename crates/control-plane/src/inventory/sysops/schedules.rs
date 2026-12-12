//! Host systemd timers and managed `/etc/cron.d/k8sagents-<slug>` REST handlers (`/api/v1/hosts/{id}/schedules*`).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, DeleteManagedCronJobRequest, ErrorCode,
    InStreamRedactor, ListHostSchedulesRequest, NodeId, UpsertManagedCronJobRequest, sha256_hex,
    validate_managed_cron_slug,
};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_CRON_MUTATE;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{
    AuditContextOwned, authorize_sysops_mutation, load_authorized_sysops_node,
    map_sysops_agent_err, record_sysops_audit,
};

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertCronHttpRequest {
    pub schedule: String,
    pub user: String,
    pub command: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub comment: Option<String>,
}

/// `GET /api/v1/hosts/{id}/schedules` (`viewer+` + RLS node verification).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_host_schedules(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    let cmd = AgentCommand::ListHostSchedules(ListHostSchedulesRequest {});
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
        AgentResponse::HostSchedulesSnapshot(snap) => Ok(ok_json(&ctx.req_id, snap)),
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `PUT /api/v1/hosts/{id}/schedules/cron/{slug}` (`admin` + Step-Up + mandatory 4-Eyes / Solo parity).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, slug = %slug))]
pub async fn upsert_managed_cron(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, slug)): Path<(String, String)>,
    payload: Result<Json<UpsertCronHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    validate_managed_cron_slug(&slug)?;
    let body = map_json_rejection(payload)?;

    let command_sha256 = sha256_hex(body.command.as_bytes());
    let rpc_req = UpsertManagedCronJobRequest {
        slug: slug.clone(),
        schedule: body.schedule,
        user: body.user,
        command: body.command,
        enabled: body.enabled,
        comment: body.comment,
    };
    rpc_req.validate()?;

    let authz = authorize_sysops_mutation(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_CRON_MUTATE,
        &json!({
            "op": "upsert",
            "node_id": node_id,
            "slug": &rpc_req.slug,
            "schedule": &rpc_req.schedule,
            "user": &rpc_req.user,
            "command_sha256": &command_sha256,
            "enabled": rpc_req.enabled,
            "comment": &rpc_req.comment,
        }),
    )
    .await?;

    let schedule_audit = rpc_req.schedule.clone();
    let user_audit = rpc_req.user.clone();
    let enabled_audit = rpc_req.enabled;
    let cmd = AgentCommand::UpsertManagedCronJob(rpc_req);
    cmd.validate()?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();

    let handle = tokio::spawn(async move {
        let rpc_res = spawn_state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                audit_ctx.workspace_id,
                node_id,
                cmd,
                spawn_state.config.timings.sysops_fast_rpc_timeout,
            )
            .await;

        let mapped = match rpc_res {
            Ok(AgentResponse::ManagedCronJobDto(job)) => Ok(job),
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok(job) => {
                // Never log raw cron command text into audit_events; store sha256 + metadata only.
                record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.cron.upserted",
                    json!({
                        "hostname": authz.hostname,
                        "slug": job.slug,
                        "file_path": job.file_path,
                        "schedule": job.schedule,
                        "user": job.user,
                        "enabled": job.enabled,
                        "file_sha256": job.sha256,
                        "command_sha256": command_sha256,
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await?;
                Ok(ok_json(&req_id, job))
            }
            Err(err) => {
                if let Err(audit_err) = record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.cron.upsert_failed",
                    json!({
                        "hostname": authz.hostname,
                        "slug": slug,
                        "schedule": schedule_audit,
                        "user": user_audit,
                        "enabled": enabled_audit,
                        "command_sha256": command_sha256,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, "failed recording host.cron.upsert_failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("cron upsert task interrupted: {err}"),
        )
    })?
}

/// `DELETE /api/v1/hosts/{id}/schedules/cron/{slug}` (`admin` + Step-Up + mandatory 4-Eyes / Solo parity).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, slug = %slug))]
pub async fn delete_managed_cron(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, slug)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    validate_managed_cron_slug(&slug)?;

    let rpc_req = DeleteManagedCronJobRequest { slug: slug.clone() };
    rpc_req.validate()?;
    let cmd = AgentCommand::DeleteManagedCronJob(rpc_req);
    cmd.validate()?;

    let authz = authorize_sysops_mutation(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_CRON_MUTATE,
        &json!({
            "op": "delete",
            "node_id": node_id,
            "slug": &slug,
        }),
    )
    .await?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();

    let handle = tokio::spawn(async move {
        let rpc_res = spawn_state
            .tunnel_hub
            .dispatch_rpc_in_workspace(
                audit_ctx.workspace_id,
                node_id,
                cmd,
                spawn_state.config.timings.sysops_fast_rpc_timeout,
            )
            .await;

        let mapped = match rpc_res {
            Ok(AgentResponse::CommandOk { message, detail }) => Ok((message, detail)),
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok((message, detail)) => {
                record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.cron.deleted",
                    json!({
                        "hostname": authz.hostname,
                        "slug": slug,
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await?;
                Ok(ok_json(
                    &req_id,
                    json!({
                        "slug": slug,
                        "deleted": true,
                        "message": message,
                        "detail": detail,
                    }),
                ))
            }
            Err(err) => {
                if let Err(audit_err) = record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.cron.delete_failed",
                    json!({
                        "hostname": authz.hostname,
                        "slug": slug,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, "failed recording host.cron.delete_failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("cron delete task interrupted: {err}"),
        )
    })?
}
