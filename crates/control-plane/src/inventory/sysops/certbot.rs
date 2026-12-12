//! Structured Nginx Reverse Proxy Wizard (`preview`, `apply`) and Fail-Closed Certbot TLS Issuance
//! (`/api/v1/hosts/{id}/nginx/wizard/{preview,apply}`, `/api/v1/hosts/{id}/nginx/certbot`).

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Response};
use common::{
    AgentCommand, AgentResponse, ApplyHostNginxVhostRequest, Capability, InStreamRedactor,
    IssueNginxTlsCertRequest, IssueNginxTlsCertResult, NginxReverseProxySpec, NodeId, sha256_hex,
};
use serde::Serialize;
use serde_json::json;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_NGINX_MUTATE;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::nginx::{LeasedNginxCtx, finalize_leased_nginx, join_nginx_task};
use super::nginx_revisions::{NginxApplyPlan, execute_leased_nginx_apply};
use super::nginx_store::NginxStoredRevisionKind;
use super::{
    AuditContextOwned, LeasedSysOpsSpec, SysOpsLeaseKind, begin_leased_sysops_mutation,
    load_authorized_sysops_node, load_sysops_node_or_forbidden, map_sysops_agent_err,
    record_sysops_audit,
};

#[derive(Debug, Clone, Serialize)]
pub struct NginxWizardPreviewResponse {
    pub vhost_filename: String,
    pub content: String,
    pub sha256: String,
}

/// `POST /api/v1/hosts/{id}/nginx/wizard/preview` (`viewer+` + RLS node verification).
/// Validates [`NginxReverseProxySpec`] and renders a guaranteed SEC-P0-1 AST-compliant vhost preview.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn preview_nginx_wizard(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<NginxReverseProxySpec>, JsonRejection>,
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
    let spec = map_json_rejection(payload)?;
    ctx.policy.require_nginx_vhost(
        Capability::NginxRead,
        node_id,
        cluster_id,
        &spec.vhost_filename,
        WorkspaceRole::Viewer,
    )?;
    let content = spec.render_nginx_vhost()?;
    let sha256 = sha256_hex(content.as_bytes());
    Ok(ok_json(
        &ctx.req_id,
        NginxWizardPreviewResponse {
            vhost_filename: spec.vhost_filename,
            content,
            sha256,
        },
    ))
}

/// `POST /api/v1/hosts/{id}/nginx/wizard/apply` (`admin` + Step-Up + 4-Eyes + PG `sysops_nginx_lease`).
/// Renders [`NginxReverseProxySpec`] and applies via the exact same leased/audited pipeline as `apply_host_nginx_vhost`.
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn apply_nginx_wizard(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<NginxReverseProxySpec>, JsonRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    let spec = map_json_rejection(payload)?;
    ctx.policy.require_nginx_vhost(
        Capability::NginxWrite,
        node_id,
        cluster_id,
        &spec.vhost_filename,
        WorkspaceRole::Admin,
    )?;
    let content = spec.render_nginx_vhost()?;
    let content_sha256 = sha256_hex(content.as_bytes());
    let req = ApplyHostNginxVhostRequest {
        name: spec.vhost_filename.clone(),
        layout: None,
        content,
        enabled: true,
        expected_sha256: None,
    };
    req.validate()?;
    let approval_payload = json!({
        "op": "wizard_apply",
        "node_id": node_id,
        "name": &spec.vhost_filename,
        "server_names": &spec.server_names,
        "upstream_url": &spec.upstream_url,
        "enable_tls": spec.enable_tls,
        "content_sha256": &content_sha256,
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
            start_action: "host.nginx.wizard_apply_started",
            ok_action: "host.nginx.wizard_applied",
            err_action: "host.nginx.wizard_apply_failed",
        },
    )
    .await
}

/// `POST /api/v1/hosts/{id}/nginx/certbot` (`admin` + Step-Up + 4-Eyes + PG `sysops_nginx_lease`).
/// Dispatches fail-closed `AgentCommand::IssueNginxTlsCert` (guarded by `AGENT_ALLOW_CERTBOT` on edge host).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn issue_nginx_tls_cert(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<IssueNginxTlsCertRequest>, JsonRejection>,
) -> Result<Response, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxWrite, WorkspaceRole::Admin)?;
    let node_id: NodeId = raw_id.parse()?;
    let _ = load_authorized_sysops_node(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxWrite,
        WorkspaceRole::Admin,
    )
    .await?;
    let req = map_json_rejection(payload)?;
    req.validate()?;

    let approval_payload = json!({
        "op": "certbot_issue",
        "node_id": node_id,
        "domain": &req.domain,
        "email": &req.email,
        "staging": req.staging,
    });
    let lease = begin_leased_sysops_mutation(
        &state,
        &ctx,
        LeasedSysOpsSpec {
            node_id,
            lease_kind: SysOpsLeaseKind::Nginx,
            action_const: ACTION_HOST_NGINX_MUTATE,
            approval_payload: &approval_payload,
            start_audit_action: "host.nginx.certbot_started",
            start_metadata: json!({
                "domain": &req.domain,
                "staging": req.staging,
            }),
        },
    )
    .await?;

    let (st, audit_ctx, req_id) = (
        state.clone(),
        AuditContextOwned::from(&ctx),
        ctx.req_id.clone(),
    );
    let domain_for_audit = req.domain.clone();
    let staging_for_audit = req.staging;

    let handle = tokio::spawn(async move {
        let cmd = AgentCommand::IssueNginxTlsCert(req);
        let outcome: Result<IssueNginxTlsCertResult, AppError> = async {
            cmd.validate()?;
            let issued = match st
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    audit_ctx.workspace_id,
                    node_id,
                    cmd,
                    st.config.timings.sysops_nginx_rpc_timeout,
                )
                .await?
            {
                AgentResponse::IssueNginxTlsCert(mut res) => {
                    res.validate()?;
                    res.output = InStreamRedactor::redact_str(&res.output);
                    res
                }
                AgentResponse::Error { code, message } => {
                    return Err(map_sysops_agent_err(code, &message));
                }
                other => return Err(unexpected_resp_err(other)),
            };
            record_sysops_audit(
                &st,
                audit_ctx,
                node_id,
                lease.step_up_used,
                "host.nginx.certbot_issued",
                json!({
                    "hostname": lease.hostname,
                    "domain": &issued.domain,
                    "cert_path": &issued.cert_path,
                    "key_path": &issued.key_path,
                    "renewed": issued.renewed,
                    "staging": staging_for_audit,
                    "governance_mode": lease.governance_mode.as_str(),
                }),
            )
            .await?;
            Ok(issued)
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
            false,
            "host.nginx.certbot_failed",
            json!({
                "domain": domain_for_audit,
                "staging": staging_for_audit,
            }),
            outcome,
        )
        .await
    });

    join_nginx_task("certbot", handle).await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn nginx_wizard_spec_renders_valid_vhost_and_rejects_injection() {
        let ok_spec = NginxReverseProxySpec {
            vhost_filename: "api.example.com.conf".to_owned(),
            server_names: vec!["api.example.com".to_owned()],
            upstream_url: "http://127.0.0.1:3001".to_owned(),
            enable_websocket: true,
            client_max_body_size_mb: 32,
            force_https_redirect: false,
            enable_tls: false,
            ssl_cert_path: None,
            ssl_key_path: None,
            extra_security_headers: true,
            rate_limit_rps: Some(50),
        };
        let rendered = ok_spec.render_nginx_vhost().unwrap();
        assert!(rendered.contains("server_name api.example.com;"));
        assert!(rendered.contains("proxy_pass http://127.0.0.1:3001;"));
        assert!(rendered.contains("Upgrade $http_upgrade"));

        let sensitive_port = NginxReverseProxySpec {
            upstream_url: "http://127.0.0.1:8080".to_owned(),
            ..ok_spec.clone()
        };
        assert!(sensitive_port.render_nginx_vhost().is_err());

        let bad_spec = NginxReverseProxySpec {
            vhost_filename: "../escape.conf".to_owned(),
            ..ok_spec
        };
        assert!(bad_spec.render_nginx_vhost().is_err());
    }
}
