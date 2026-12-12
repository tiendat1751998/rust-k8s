//! Host Nginx live inspection, vhost apply/delete, `422` test-failure mapping, and PG16 lease coordination.

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, ApplyHostNginxVhostRequest, Capability,
    DeleteHostNginxVhostRequest, ErrorCode, HostNginxVhostDeleted, InStreamRedactor,
    InspectHostNginxRequest, NginxConfigTestFailed, NginxVhostLayout, NodeId,
    ReadHostNginxVhostRequest, sha256_hex, validate_nginx_vhost_for_layout, validate_sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_NGINX_MUTATE;
use crate::auth::PolicyResource;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::nginx_revisions::{NginxApplyPlan, execute_leased_nginx_apply};
pub use super::nginx_revisions::{
    NginxVhostApplyResponse, get_host_nginx_revision, list_host_nginx_revisions,
    rollback_host_nginx_revision,
};
use super::nginx_store::commit_deleted_revisions;
pub use super::nginx_store::{
    NginxRevisionDetailDto, NginxRevisionSummaryDto, NginxStoredRevisionKind,
};
use super::{
    AcquiredSysOpsLease, AuditContextOwned, LeasedSysOpsSpec, SysOpsLeaseKind,
    begin_leased_sysops_mutation, load_sysops_node_or_forbidden, map_query_rejection,
    map_sysops_agent_err, record_sysops_audit, release_sysops_lease_with_warn,
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteNginxVhostQuery {
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NginxVhostDeleteResponse {
    pub revision_id: Uuid,
    pub revision_num: i32,
    pub snapshot_revision_id: Option<Uuid>,
    pub deleted: HostNginxVhostDeleted,
}

pub(crate) async fn handle_nginx_test_failed(
    state: &AppState,
    audit_ctx: AuditContextOwned,
    node_id: NodeId,
    lease: &AcquiredSysOpsLease,
    failed: NginxConfigTestFailed,
) -> AppError {
    let scrubbed_stderr = InStreamRedactor::redact_str(&failed.stderr);
    let scrubbed_restore = failed
        .restore_error
        .as_deref()
        .map(InStreamRedactor::redact_str);
    let (action, code, msg) = if failed.rolled_back {
        (
            "host.nginx.test_failed_restored",
            ErrorCode::UnprocessableEntity,
            "nginx configuration test failed; previous configuration was restored",
        )
    } else {
        tracing::error!(
            workspace_id = %audit_ctx.workspace_id, %node_id, vhost_name = %failed.name,
            layout = %failed.layout, exit_code = failed.exit_code, restore_error = ?scrubbed_restore,
            "CRITICAL: nginx -t failed AND automatic rollback failed on host"
        );
        (
            "host.nginx.rollback_failed",
            ErrorCode::InternalError,
            "nginx configuration test failed and automatic rollback failed; manual host intervention required",
        )
    };
    let meta = json!({
        "hostname": lease.hostname, "vhost_name": failed.name, "layout": failed.layout,
        "exit_code": failed.exit_code, "rolled_back": failed.rolled_back,
        "restore_error": scrubbed_restore, "governance_mode": lease.governance_mode.as_str(),
    });
    if let Err(err) =
        record_sysops_audit(state, audit_ctx, node_id, lease.step_up_used, action, meta).await
    {
        tracing::warn!(error = ?err, %node_id, action, "failed recording nginx test-failed audit");
    }
    let mut details = json!({
        "name": failed.name, "layout": failed.layout, "path": failed.path,
        "exit_code": failed.exit_code, "nginx_test_stderr": scrubbed_stderr,
        "rolled_back": failed.rolled_back,
    });
    if !failed.rolled_back
        && let Some(obj) = details.as_object_mut()
    {
        obj.insert("restore_error".into(), json!(scrubbed_restore));
    }
    AppError::new(code, msg).with_details(details)
}

pub(crate) struct LeasedNginxCtx<'a> {
    pub st: &'a AppState,
    pub audit: AuditContextOwned,
    pub node_id: NodeId,
    pub lease: &'a AcquiredSysOpsLease,
    pub req_id: &'a crate::http::middleware::RequestId,
}

pub(crate) async fn finalize_leased_nginx<T: Serialize>(
    ctx: LeasedNginxCtx<'_>,
    test_failed_audited: bool,
    err_action: &str,
    mut err_extra: Value,
    outcome: Result<T, AppError>,
) -> Result<Response, AppError> {
    if let Err(ref err) = outcome
        && !test_failed_audited
    {
        if let Some(obj) = err_extra.as_object_mut() {
            obj.insert("hostname".into(), json!(ctx.lease.hostname));
            obj.insert("error_code".into(), json!(err.code()));
            obj.insert(
                "error".into(),
                json!(InStreamRedactor::redact_str(err.message())),
            );
            obj.insert(
                "governance_mode".into(),
                json!(ctx.lease.governance_mode.as_str()),
            );
        }
        if let Err(audit_err) = record_sysops_audit(
            ctx.st,
            ctx.audit,
            ctx.node_id,
            ctx.lease.step_up_used,
            err_action,
            err_extra,
        )
        .await
        {
            tracing::warn!(error = ?audit_err, node_id = %ctx.node_id, action = err_action, "failed recording nginx failure audit");
        }
    }
    release_sysops_lease_with_warn(&ctx.st.pool, &ctx.lease.lease_key, ctx.lease.lease_owner).await;
    outcome.map(|resp| ok_json(ctx.req_id, resp).into_response())
}

pub(crate) async fn join_nginx_task<R>(
    op: &str,
    handle: tokio::task::JoinHandle<Result<R, AppError>>,
) -> Result<R, AppError> {
    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("nginx {op} task interrupted: {err}"),
        )
    })?
}

/// `GET /api/v1/hosts/{id}/nginx` (`viewer+` + RLS node verification).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_host_nginx(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxRead,
        WorkspaceRole::Viewer,
    )
    .await?;
    ctx.policy.require_nginx_list(node_id, cluster_id)?;
    let cmd = AgentCommand::InspectHostNginx(InspectHostNginxRequest {});
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.sysops_fast_rpc_timeout,
        )
        .await?
    {
        AgentResponse::HostNginxSnapshot(mut snap) => {
            snap.vhosts.retain(|v| {
                ctx.policy.allows(
                    Capability::NginxRead,
                    PolicyResource::NginxVhost {
                        node_id,
                        cluster_id,
                        vhost: Some(&v.name),
                    },
                    WorkspaceRole::Viewer,
                )
            });
            Ok(ok_json(&ctx.req_id, snap))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

async fn dispatch_read_vhost(
    state: &AppState,
    ws: common::WorkspaceId,
    node_id: NodeId,
    name: String,
    layout: NginxVhostLayout,
) -> Result<common::HostNginxVhostContent, AppError> {
    let cmd = AgentCommand::ReadHostNginxVhost(ReadHostNginxVhostRequest {
        name,
        layout: Some(layout),
    });
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ws,
            node_id,
            cmd,
            state.config.timings.sysops_fast_rpc_timeout,
        )
        .await?
    {
        AgentResponse::HostNginxVhostContent(content) => Ok(content),
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `GET /api/v1/hosts/{id}/nginx/vhosts/{layout}/{name}` (`admin` + RLS node verification).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, layout = %raw_layout, vhost = %name))]
pub async fn read_host_nginx_vhost(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, raw_layout, name)): Path<(String, String, String)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxRead, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let layout: NginxVhostLayout = raw_layout.parse()?;
    validate_nginx_vhost_for_layout(&name, Some(layout))?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxRead,
        WorkspaceRole::Admin,
    )
    .await?;
    ctx.policy.require_nginx_vhost(
        Capability::NginxRead,
        node_id,
        cluster_id,
        &name,
        WorkspaceRole::Admin,
    )?;
    let content = dispatch_read_vhost(&state, ctx.ws.workspace_id, node_id, name, layout).await?;
    Ok(ok_json(&ctx.req_id, content))
}

/// `PUT /api/v1/hosts/{id}/nginx/vhosts` (`nginx:write` / `admin`, `long_ops_router`, `512 KiB` body cap, PG `sysops_nginx_lease`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn apply_host_nginx_vhost(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<ApplyHostNginxVhostRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    ctx.policy.require_nginx_vhost(
        Capability::NginxWrite,
        node_id,
        cluster_id,
        &req.name,
        WorkspaceRole::Admin,
    )?;
    let approval_payload = json!({
        "op": "apply", "node_id": node_id, "name": &req.name, "layout": req.layout,
        "enabled": req.enabled, "content_sha256": sha256_hex(req.content.as_bytes()),
        "expected_sha256": &req.expected_sha256,
    });
    execute_leased_nginx_apply(
        &state,
        &ctx,
        node_id,
        NginxApplyPlan {
            req,
            approval_payload,
            stored_kind: NginxStoredRevisionKind::Apply,
            restored_from: None,
            start_action: "host.nginx.apply_started",
            ok_action: "host.nginx.applied",
            err_action: "host.nginx.apply_failed",
        },
    )
    .await
}

/// `DELETE /api/v1/hosts/{id}/nginx/vhosts/{layout}/{name}` (`admin`, `long_ops_router`, PG `sysops_nginx_lease`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, layout = %raw_layout, vhost = %name))]
pub async fn delete_host_nginx_vhost(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, raw_layout, name)): Path<(String, String, String)>,
    query: Result<Query<DeleteNginxVhostQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let layout: NginxVhostLayout = raw_layout.parse()?;
    validate_nginx_vhost_for_layout(&name, Some(layout))?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    ctx.policy.require_nginx_vhost(
        Capability::NginxWrite,
        node_id,
        cluster_id,
        &name,
        WorkspaceRole::Admin,
    )?;
    let query = map_query_rejection(query)?;
    if let Some(ref sha) = query.expected_sha256 {
        validate_sha256_hex(sha)?;
    }
    let approval_payload = json!({
        "op": "delete", "node_id": node_id, "name": &name, "layout": layout,
        "expected_sha256": &query.expected_sha256,
    });
    let lease = begin_leased_sysops_mutation(
        &state,
        &ctx,
        LeasedSysOpsSpec {
            node_id,
            lease_kind: SysOpsLeaseKind::Nginx,
            action_const: ACTION_HOST_NGINX_MUTATE,
            approval_payload: &approval_payload,
            start_audit_action: "host.nginx.delete_started",
            start_metadata: json!({ "vhost_name": &name, "layout": layout }),
        },
    )
    .await?;

    let (st, audit_ctx, req_id) = (
        state.clone(),
        AuditContextOwned::from(&ctx),
        ctx.req_id.clone(),
    );
    let expected_sha = query.expected_sha256;
    let handle = tokio::spawn(async move {
        let mut test_failed_audited = false;
        let outcome: Result<NginxVhostDeleteResponse, AppError> = async {
            let pre_read =
                dispatch_read_vhost(&st, audit_ctx.workspace_id, node_id, name.clone(), layout)
                    .await?;
            if let Some(ref want) = expected_sha
                && !pre_read.sha256.eq_ignore_ascii_case(want)
            {
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    format!("nginx vhost `{name}` modified concurrently (sha256 mismatch)"),
                ));
            }
            let del_cmd = AgentCommand::DeleteHostNginxVhost(DeleteHostNginxVhostRequest {
                name: name.clone(),
                layout: Some(layout),
                expected_sha256: Some(pre_read.sha256.clone()),
            });
            let deleted = match st
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    audit_ctx.workspace_id,
                    node_id,
                    del_cmd,
                    st.config.timings.sysops_nginx_rpc_timeout,
                )
                .await?
            {
                AgentResponse::HostNginxVhostDeleted(d) => d,
                AgentResponse::NginxConfigTestFailed(failed) => {
                    test_failed_audited = true;
                    return Err(
                        handle_nginx_test_failed(&st, audit_ctx, node_id, &lease, failed).await,
                    );
                }
                AgentResponse::Error { code, message } => {
                    return Err(map_sysops_agent_err(code, &message));
                }
                other => return Err(unexpected_resp_err(other)),
            };
            let (revision_id, revision_num, snapshot_revision_id) =
                commit_deleted_revisions(&st, audit_ctx, node_id, &lease, &pre_read, &deleted)
                    .await?;
            Ok(NginxVhostDeleteResponse {
                revision_id,
                revision_num,
                snapshot_revision_id,
                deleted,
            })
        }
        .await;
        finalize_leased_nginx(
            LeasedNginxCtx {
                st: &st,
                audit: audit_ctx,
                node_id,
                lease: &lease,
                req_id: &req_id,
            },
            test_failed_audited,
            "host.nginx.delete_failed",
            json!({ "vhost_name": name, "layout": layout }),
            outcome,
        )
        .await
    });
    join_nginx_task("delete", handle).await
}
