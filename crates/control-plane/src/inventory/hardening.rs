//! Governed Host Security Hardening REST handler (`POST /api/v1/hosts/{id}/security-hardening`).
//!
//! Enforces `sysops:write` + Workspace Admin + Step-Up + mandatory 4-Eyes (`v20_host_security_hardening_apply`),
//! commits pre-execution audit inside a short TX, and dispatches `AgentCommand::ApplyHostSecurityHardening`
//! over the Ed25519-signed agent tunnel.

#![forbid(unsafe_code)]

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, ErrorCode, HostSecurityHardeningRequest,
    InStreamRedactor, NodeId,
};
use serde_json::json;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_SECURITY_HARDENING, FourEyesGate, GovernedMutationSpec, GovernedMutationTx,
    build_host_security_hardening_approval_payload,
};
use crate::auth::rbac::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

/// `POST /api/v1/hosts/{id}/security-hardening` (`admin` + `sysops:write` + Step-Up + 4-Eyes `v20`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn apply_host_security_hardening(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<HostSecurityHardeningRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    ctx.policy
        .require_node_lookup(
            &state,
            Capability::SysopsWrite,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    ctx.policy.require_workspace_admin()?;
    let req = map_json_rejection(payload)?;
    req.validate()?;

    let canonical_payload = build_host_security_hardening_approval_payload(node_id, &req);
    let node_target = node_id.to_string();

    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: ACTION_HOST_SECURITY_HARDENING,
            target_binding: &node_target,
            four_eyes: FourEyesGate::mandatory_json(&canonical_payload),
        },
    )
    .await?;

    let hostname: Option<String> =
        sqlx::query_scalar("SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(ctx.ws.workspace_id.as_uuid())
            .fetch_optional(&mut **gov.tx_mut())
            .await?;
    let Some(hostname) = hostname else {
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    };

    let step_up_used = gov
        .commit_with_audit(
            "host.security_hardening.started",
            "node",
            &node_target,
            json!({
                "hostname": hostname,
                "dry_run": req.dry_run,
                "close_docker_tcp_2375": req.close_docker_tcp_2375,
                "restrict_redis_6379_to_local_and_lan": req.restrict_redis_6379_to_local_and_lan,
                "ensure_lan_safe_host_firewall": req.ensure_lan_safe_host_firewall,
                "lock_down_exposed_internal_services": req.lock_down_exposed_internal_services,
                "restrict_k8s_control_ports_to_lan": req.restrict_k8s_control_ports_to_lan,
                "throttle_ssh_port_22_bruteforce": req.throttle_ssh_port_22_bruteforce,
            }),
        )
        .await?;

    let cmd = AgentCommand::ApplyHostSecurityHardening(req);
    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.k8s_rescue_remediate_timeout,
        )
        .await?;

    let report = match resp {
        AgentResponse::HostSecurityHardeningResult(mut report) => {
            report.validate()?;
            report.redact_in_place();
            report
        }
        AgentResponse::Error { code, message } => {
            return Err(AppError::new(code, InStreamRedactor::redact_str(&message)));
        }
        other => return Err(unexpected_resp_err(other)),
    };

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up_used,
            action: "host.security_hardening.applied",
            target_type: "node",
            target_id: &node_target,
            metadata: json!({
                "hostname": hostname,
                "dry_run": report.dry_run,
                "docker_tcp_2375_closed": report.docker_tcp_2375_closed,
                "redis_6379_restricted": report.redis_6379_restricted,
                "firewall_safe_active": report.firewall_safe_active,
                "internal_services_locked_down": report.internal_services_locked_down,
                "k8s_control_ports_restricted": report.k8s_control_ports_restricted,
                "ssh_port_22_throttled": report.ssh_port_22_throttled,
                "policy_persisted": report.policy_persisted,
                "steps_count": report.steps.len(),
                "preserved_ports": report.preserved_ports,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, report))
}
