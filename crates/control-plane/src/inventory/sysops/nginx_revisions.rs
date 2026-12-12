//! Host Nginx revision history, 1-click rollback HTTP endpoints, and shared leased-apply executor.

use axum::body::Bytes;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, ApplyHostNginxVhostRequest, Capability, ErrorCode,
    HostNginxVhostApplied, NginxVhostLayout, NodeId, clamp_limit, validate_nginx_vhost_name,
    validate_sha256_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::AppState;
use crate::approvals::ACTION_HOST_NGINX_MUTATE;
use crate::auth::PolicyResource;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::nginx::{
    LeasedNginxCtx, finalize_leased_nginx, handle_nginx_test_failed, join_nginx_task,
};
use super::nginx_store::{
    AppliedRevisionCommit, NginxStoredRevisionKind, commit_applied_revision,
    list_revision_summaries, load_revision_detail,
};
use super::{
    AuditContextOwned, LeasedSysOpsSpec, SysOpsLeaseKind, begin_leased_sysops_mutation,
    load_sysops_node_or_forbidden, map_query_rejection, map_sysops_agent_err,
};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListNginxRevisionsQuery {
    #[serde(default)]
    pub vhost_name: Option<String>,
    #[serde(default)]
    pub layout: Option<NginxVhostLayout>,
    #[serde(default)]
    pub limit: Option<u16>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackNginxRevisionRequest {
    #[serde(default)]
    pub expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NginxVhostApplyResponse {
    pub revision_id: Uuid,
    pub revision_num: i32,
    pub revision_change_kind: NginxStoredRevisionKind,
    pub restored_from_revision_id: Option<Uuid>,
    pub applied: HostNginxVhostApplied,
}

pub(crate) struct NginxApplyPlan {
    pub req: ApplyHostNginxVhostRequest,
    pub approval_payload: Value,
    pub stored_kind: NginxStoredRevisionKind,
    pub restored_from: Option<Uuid>,
    pub start_action: &'static str,
    pub ok_action: &'static str,
    pub err_action: &'static str,
}

/// `GET /api/v1/hosts/{id}/nginx/revisions` (`viewer+` + RLS; omits `content_utf8`, bounded `limit <= 100`).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn list_host_nginx_revisions(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<ListNginxRevisionsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let query = map_query_rejection(query)?;
    if let Some(ref vhost) = query.vhost_name {
        validate_nginx_vhost_name(vhost)?;
    }
    let limit = i64::from(clamp_limit(query.limit)?);
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxRead,
        WorkspaceRole::Viewer,
    )
    .await?;
    if let Some(ref vhost) = query.vhost_name {
        ctx.policy.require_nginx_vhost(
            Capability::NginxRead,
            node_id,
            cluster_id,
            vhost,
            WorkspaceRole::Viewer,
        )?;
    } else {
        ctx.policy.require_nginx_list(node_id, cluster_id)?;
    }
    let mut items = list_revision_summaries(
        &state,
        ctx.ws.workspace_id,
        node_id,
        query.vhost_name.as_deref(),
        query.layout,
        limit,
    )
    .await?;
    items.retain(|r| {
        ctx.policy.allows(
            Capability::NginxRead,
            PolicyResource::NginxVhost {
                node_id,
                cluster_id,
                vhost: Some(&r.header.vhost_name),
            },
            WorkspaceRole::Viewer,
        )
    });
    Ok(ok_json(&ctx.req_id, items))
}

/// `GET /api/v1/hosts/{id}/nginx/revisions/{rev_id}` (`nginx:read` / `admin` + RLS; includes raw `content_utf8`).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, rev_id = %raw_rev_id))]
pub async fn get_host_nginx_revision(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, raw_rev_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxRead, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let rev_id = Uuid::parse_str(raw_rev_id.trim())
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid revision id UUID"))?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxRead,
        WorkspaceRole::Admin,
    )
    .await?;
    ctx.policy.require_nginx_node_entry(
        Capability::NginxRead,
        node_id,
        cluster_id,
        WorkspaceRole::Admin,
    )?;
    let rev = match load_revision_detail(&state, ctx.ws.workspace_id, node_id, rev_id).await {
        Ok(rev) => rev,
        Err(err)
            if err.code() == ErrorCode::NotFound
                && !ctx.policy.allows(
                    Capability::NginxRead,
                    PolicyResource::Node {
                        node_id,
                        cluster_id,
                    },
                    WorkspaceRole::Admin,
                ) =>
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for requested nginx revision",
            ));
        }
        Err(err) => return Err(err),
    };
    ctx.policy.require_nginx_vhost(
        Capability::NginxRead,
        node_id,
        cluster_id,
        &rev.header.vhost_name,
        WorkspaceRole::Admin,
    )?;
    Ok(ok_json(&ctx.req_id, rev))
}

/// `POST /api/v1/hosts/{id}/nginx/revisions/{rev_id}/rollback` (`nginx:write` / `admin`, `long_ops_router`, PG `sysops_nginx_lease`).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, rev_id = %raw_rev_id))]
pub async fn rollback_host_nginx_revision(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, raw_rev_id)): Path<(String, String)>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let rev_id = Uuid::parse_str(raw_rev_id.trim())
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "invalid revision id UUID"))?;
    let opts: RollbackNginxRevisionRequest =
        if raw_body.is_empty() || raw_body.iter().all(u8::is_ascii_whitespace) {
            RollbackNginxRevisionRequest::default()
        } else {
            serde_json::from_slice(&raw_body).map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid rollback request payload: {err}"),
                )
            })?
        };
    if let Some(ref sha) = opts.expected_sha256 {
        validate_sha256_hex(sha)?;
    }

    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    ctx.policy.require_nginx_node_entry(
        Capability::NginxWrite,
        node_id,
        cluster_id,
        WorkspaceRole::Admin,
    )?;
    let rev = match load_revision_detail(&state, ctx.ws.workspace_id, node_id, rev_id).await {
        Ok(rev) => rev,
        Err(err)
            if err.code() == ErrorCode::NotFound
                && !ctx.policy.allows(
                    Capability::NginxWrite,
                    PolicyResource::Node {
                        node_id,
                        cluster_id,
                    },
                    WorkspaceRole::Admin,
                ) =>
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "insufficient permissions for requested nginx revision",
            ));
        }
        Err(err) => return Err(err),
    };
    ctx.policy.require_nginx_vhost(
        Capability::NginxWrite,
        node_id,
        cluster_id,
        &rev.header.vhost_name,
        WorkspaceRole::Admin,
    )?;
    if rev.header.change_kind == NginxStoredRevisionKind::Delete || rev.content_utf8.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cannot roll back to a delete tombstone or empty nginx revision",
        ));
    }

    let req = ApplyHostNginxVhostRequest {
        name: rev.header.vhost_name.clone(),
        layout: Some(rev.header.layout),
        content: rev.content_utf8,
        enabled: rev.header.enabled,
        expected_sha256: opts.expected_sha256,
    };
    req.validate()?;
    let approval_payload = json!({
        "op": "rollback",
        "node_id": node_id,
        "revision_id": rev_id,
        "vhost_name": &rev.header.vhost_name,
        "layout": rev.header.layout,
        "content_sha256": &rev.header.content_sha256,
    });
    execute_leased_nginx_apply(
        &state,
        &ctx,
        node_id,
        NginxApplyPlan {
            req,
            approval_payload,
            stored_kind: NginxStoredRevisionKind::Rollback,
            restored_from: Some(rev_id),
            start_action: "host.nginx.rollback_started",
            ok_action: "host.nginx.rolled_back",
            err_action: "host.nginx.rollback_apply_failed",
        },
    )
    .await
}

pub(crate) async fn execute_leased_nginx_apply(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_id: NodeId,
    plan: NginxApplyPlan,
) -> Result<Response, AppError> {
    let (vhost_for_audit, content_to_store) = (plan.req.name.clone(), plan.req.content.clone());
    let lease = begin_leased_sysops_mutation(
        state,
        ctx,
        LeasedSysOpsSpec {
            node_id,
            lease_kind: SysOpsLeaseKind::Nginx,
            action_const: ACTION_HOST_NGINX_MUTATE,
            approval_payload: &plan.approval_payload,
            start_audit_action: plan.start_action,
            start_metadata: json!({
                "vhost_name": &plan.req.name, "layout": plan.req.layout,
                "enabled": plan.req.enabled, "restored_from_revision_id": plan.restored_from,
            }),
        },
    )
    .await?;

    let (st, audit_ctx, req_id) = (
        state.clone(),
        AuditContextOwned::from(ctx),
        ctx.req_id.clone(),
    );
    let NginxApplyPlan {
        req,
        stored_kind,
        restored_from,
        ok_action,
        err_action,
        ..
    } = plan;
    let handle = tokio::spawn(async move {
        let mut test_failed_audited = false;
        let outcome: Result<NginxVhostApplyResponse, AppError> = async {
            let applied = match st
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    audit_ctx.workspace_id,
                    node_id,
                    AgentCommand::ApplyHostNginxVhost(req),
                    st.config.timings.sysops_nginx_rpc_timeout,
                )
                .await?
            {
                AgentResponse::HostNginxVhostApplied(a) => a,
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
            let (revision_id, revision_num) = commit_applied_revision(
                &st,
                AppliedRevisionCommit {
                    audit: audit_ctx,
                    node: node_id,
                    lease: &lease,
                    kind: stored_kind,
                    restored_from,
                    ok_action,
                    content: &content_to_store,
                    applied: &applied,
                },
            )
            .await?;
            Ok(NginxVhostApplyResponse {
                revision_id,
                revision_num,
                revision_change_kind: stored_kind,
                restored_from_revision_id: restored_from,
                applied,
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
            err_action,
            json!({
                "vhost_name": vhost_for_audit, "restored_from_revision_id": restored_from
            }),
            outcome,
        )
        .await
    });
    join_nginx_task("apply", handle).await
}
