//! Host firewall inspection and UFW rule mutation REST handlers (`/api/v1/hosts/{id}/firewall*`).

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AddFirewallRuleRequest, AgentCommand, AgentResponse, Capability, DeleteFirewallRuleRequest,
    ErrorCode, InStreamRedactor, InspectHostFirewallRequest, NodeId,
};
use serde::Deserialize;
use serde_json::json;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::ACTION_HOST_FIREWALL_MUTATE;
use crate::auth::rbac::WorkspaceRole;
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{
    AuditContextOwned, authorize_sysops_mutation, load_authorized_sysops_node, map_query_rejection,
    map_sysops_agent_err, record_sysops_audit,
};

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteFirewallRuleQuery {
    #[serde(default)]
    pub expected_rule_fingerprint: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteFirewallRuleBody {
    pub expected_rule_fingerprint: String,
}

fn parse_rule_number(raw: &str) -> Result<u32, AppError> {
    let num = raw.trim().parse::<u32>().map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            "firewall rule number must be a positive integer",
        )
    })?;
    if num == 0 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "firewall rule number must be >= 1",
        ));
    }
    Ok(num)
}

fn resolve_delete_fingerprint(
    query_fp: Option<String>,
    raw_body: &[u8],
) -> Result<String, AppError> {
    let q = query_fp
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let b = if raw_body.is_empty() || raw_body.iter().all(u8::is_ascii_whitespace) {
        None
    } else {
        let parsed: DeleteFirewallRuleBody = serde_json::from_slice(raw_body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid delete firewall rule body: {err}"),
            )
        })?;
        Some(parsed.expected_rule_fingerprint.trim().to_owned())
    };
    match (q, b) {
        (Some(qf), Some(bf)) if !qf.eq_ignore_ascii_case(&bf) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_rule_fingerprint query parameter and JSON body disagree",
        )),
        (Some(fp), _) | (None, Some(fp)) => Ok(fp),
        (None, None) => Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_rule_fingerprint is required to delete a firewall rule",
        )),
    }
}

/// `GET /api/v1/hosts/{id}/firewall` (`viewer+` + RLS node verification).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_host_firewall(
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

    let cmd = AgentCommand::InspectHostFirewall(InspectHostFirewallRequest {});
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
        AgentResponse::HostFirewallSnapshot(snap) => Ok(ok_json(&ctx.req_id, snap)),
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/firewall/rules` (`admin` + Step-Up + mandatory 4-Eyes / Solo parity).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn add_firewall_rule(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<AddFirewallRuleRequest>, JsonRejection>,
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
    let req = map_json_rejection(payload)?;
    req.validate()?;

    let authz = authorize_sysops_mutation(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_FIREWALL_MUTATE,
        &json!({
            "op": "add",
            "node_id": node_id,
            "action": req.action,
            "direction": req.direction,
            "protocol": req.protocol,
            "port_spec": &req.port_spec,
            "from_cidr": &req.from_cidr,
            "comment": &req.comment,
        }),
    )
    .await?;

    let audit_meta_base = json!({
        "hostname": &authz.hostname,
        "action": req.action,
        "direction": req.direction,
        "protocol": req.protocol,
        "port_spec": &req.port_spec,
        "from_cidr": &req.from_cidr,
        "governance_mode": authz.governance_mode.as_str(),
    });
    let cmd = AgentCommand::AddFirewallRule(req);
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
            Ok(AgentResponse::FirewallRuleMutated(mutated)) => Ok(mutated),
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok(mutated) => {
                record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.firewall.rule_added",
                    json!({
                        "request": audit_meta_base,
                        "backend": mutated.backend,
                        "summary": mutated.summary,
                    }),
                )
                .await?;
                Ok(ok_json(&req_id, mutated))
            }
            Err(err) => {
                if let Err(audit_err) = record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.firewall.rule_add_failed",
                    json!({
                        "request": audit_meta_base,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, "failed recording host.firewall.rule_add_failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("firewall add task interrupted: {err}"),
        )
    })?
}

/// `DELETE /api/v1/hosts/{id}/firewall/rules/{number}?expected_rule_fingerprint=<64-hex>` (`admin` + Step-Up + 4-Eyes).
#[tracing::instrument(skip(state, ctx, query, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id, rule_number = %raw_num))]
pub async fn delete_firewall_rule(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path((raw_id, raw_num)): Path<(String, String)>,
    query: Result<Query<DeleteFirewallRuleQuery>, QueryRejection>,
    raw_body: Bytes,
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
    let rule_number = parse_rule_number(&raw_num)?;
    let query = map_query_rejection(query)?;
    let expected_rule_fingerprint =
        resolve_delete_fingerprint(query.expected_rule_fingerprint, &raw_body)?;

    let rpc_req = DeleteFirewallRuleRequest {
        rule_number,
        expected_rule_fingerprint: expected_rule_fingerprint.clone(),
    };
    rpc_req.validate()?;
    let cmd = AgentCommand::DeleteFirewallRule(rpc_req);
    cmd.validate()?;

    let authz = authorize_sysops_mutation(
        &state,
        &ctx,
        node_id,
        ACTION_HOST_FIREWALL_MUTATE,
        &json!({
            "op": "delete",
            "node_id": node_id,
            "rule_number": rule_number,
            "expected_rule_fingerprint": &expected_rule_fingerprint,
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
            Ok(AgentResponse::FirewallRuleMutated(mutated)) => Ok(mutated),
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        match mapped {
            Ok(mutated) => {
                record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.firewall.rule_deleted",
                    json!({
                        "hostname": authz.hostname,
                        "rule_number": rule_number,
                        "expected_rule_fingerprint": expected_rule_fingerprint,
                        "backend": mutated.backend,
                        "summary": mutated.summary,
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await?;
                Ok(ok_json(&req_id, mutated))
            }
            Err(err) => {
                if let Err(audit_err) = record_sysops_audit(
                    &spawn_state,
                    audit_ctx,
                    node_id,
                    authz.step_up_used,
                    "host.firewall.rule_delete_failed",
                    json!({
                        "hostname": authz.hostname,
                        "rule_number": rule_number,
                        "expected_rule_fingerprint": expected_rule_fingerprint,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                        "governance_mode": authz.governance_mode.as_str(),
                    }),
                )
                .await
                {
                    tracing::warn!(error = ?audit_err, %node_id, rule_number, "failed recording host.firewall.rule_delete_failed audit");
                }
                Err(err)
            }
        }
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("firewall delete task interrupted: {err}"),
        )
    })?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn firewall_delete_param_helpers_validate_rule_num_and_fingerprint_precedence() {
        assert_eq!(parse_rule_number("3").unwrap(), 3);
        assert_eq!(
            parse_rule_number("0").unwrap_err().code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            parse_rule_number("x").unwrap_err().code(),
            ErrorCode::InvalidInput
        );

        let fp = "a".repeat(64);
        assert_eq!(
            resolve_delete_fingerprint(Some(fp.clone()), b"").unwrap(),
            fp
        );
        let body = serde_json::to_vec(&json!({ "expected_rule_fingerprint": fp })).unwrap();
        assert_eq!(resolve_delete_fingerprint(None, &body).unwrap(), fp);
        assert_eq!(
            resolve_delete_fingerprint(Some("b".repeat(64)), &body)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput
        );
        assert_eq!(
            resolve_delete_fingerprint(None, b"").unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }
}
