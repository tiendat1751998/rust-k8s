//! Stage 8 M8.4 Nginx Domain Traffic Center control-plane REST handlers with strict per-vhost IAM filtering.

use std::collections::BTreeSet;

use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, Capability, ClusterId, DEFAULT_NGINX_LOGS_LIMIT,
    DEFAULT_NGINX_TRAFFIC_WINDOW_SECS, GrantEffect, InspectHostNginxTrafficRequest, NginxLogKind,
    NginxStatusClass, NodeId, QueryHostNginxLogsRequest, ResourceKind,
    recompute_nginx_traffic_summary, validate_nginx_vhost_name,
};
use serde::Deserialize;

use crate::AppState;
use crate::auth::rbac::WorkspaceRole;
use crate::auth::{PolicyEngine, PolicyResource};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

use super::{load_sysops_node_or_forbidden, map_query_rejection, map_sysops_agent_err};

const fn default_window_secs() -> u32 {
    DEFAULT_NGINX_TRAFFIC_WINDOW_SECS
}

const fn default_probe_upstreams() -> bool {
    true
}

const fn default_logs_limit() -> u16 {
    DEFAULT_NGINX_LOGS_LIMIT
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InspectNginxTrafficQuery {
    #[serde(default = "default_window_secs")]
    pub window_secs: u32,
    #[serde(default = "default_probe_upstreams")]
    pub probe_upstreams: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryNginxLogsQuery {
    #[serde(default)]
    pub vhost: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
    #[serde(default)]
    pub log_kind: NginxLogKind,
    #[serde(default)]
    pub status_class: NginxStatusClass,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default = "default_logs_limit")]
    pub limit: u16,
}

fn non_empty_trimmed(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_owned())
        }
    })
}

/// `GET /api/v1/hosts/{id}/nginx/traffic?window_secs=300&probe_upstreams=true`
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn inspect_host_nginx_traffic(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    raw_query: Result<Query<InspectNginxTrafficQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let q = map_query_rejection(raw_query)?;
    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxRead,
        WorkspaceRole::Viewer,
    )
    .await?;
    ctx.policy.require_nginx_list(node_id, cluster_id)?;

    let allowed_vhosts = allowed_nginx_vhosts_for_node(&ctx.policy, node_id, cluster_id);
    let denied_vhosts = denied_nginx_vhosts_for_node(&ctx.policy, node_id);
    let req = InspectHostNginxTrafficRequest {
        window_secs: q.window_secs,
        probe_upstreams: q.probe_upstreams,
        allowed_vhosts,
        denied_vhosts,
    };
    req.validate()?;

    let cmd = AgentCommand::InspectHostNginxTraffic(req);
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.sysops_nginx_rpc_timeout,
        )
        .await?
    {
        AgentResponse::HostNginxTraffic(mut snap) => {
            let orig_vhosts = snap.vhosts.len();
            let orig_had_unmatched = snap.default_unmatched.is_some();
            snap.vhosts.retain(|vh| {
                ctx.policy.allows(
                    Capability::NginxRead,
                    PolicyResource::NginxVhost {
                        node_id,
                        cluster_id,
                        vhost: Some(&vh.vhost_name),
                    },
                    WorkspaceRole::Viewer,
                )
            });
            if !allows_nginx_unmatched_logs(&ctx.policy, node_id, cluster_id) {
                snap.default_unmatched = None;
            }
            if snap.vhosts.len() != orig_vhosts
                || (orig_had_unmatched && snap.default_unmatched.is_none())
            {
                let kept_requests: u64 = snap
                    .vhosts
                    .iter()
                    .map(|v| v.requests_total)
                    .sum::<u64>()
                    .saturating_add(
                        snap.default_unmatched
                            .as_ref()
                            .map_or(0, |u| u.requests_total),
                    );
                snap.lines_parsed = snap.lines_parsed.min(kept_requests);
            }
            snap.summary = recompute_nginx_traffic_summary(
                &snap.vhosts,
                snap.default_unmatched.as_ref(),
                snap.window_secs,
            );
            Ok(ok_json(&ctx.req_id, *snap))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `GET /api/v1/hosts/{id}/nginx/traffic/logs?vhost=&domain=&log_kind=access&status_class=all&search=&limit=100`
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn query_host_nginx_logs(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    raw_query: Result<Query<QueryNginxLogsQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::NginxRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let q = map_query_rejection(raw_query)?;
    let vhost_filter = non_empty_trimmed(q.vhost);
    let domain_filter = non_empty_trimmed(q.domain);
    let search_filter = non_empty_trimmed(q.search);

    let (_, cluster_id) = load_sysops_node_or_forbidden(
        &state,
        &ctx.policy,
        node_id,
        Capability::NginxRead,
        WorkspaceRole::Viewer,
    )
    .await?;

    if let Some(ref vh) = vhost_filter {
        ctx.policy.require_nginx_vhost(
            Capability::NginxRead,
            node_id,
            cluster_id,
            vh,
            WorkspaceRole::Viewer,
        )?;
    } else {
        ctx.policy.require_nginx_list(node_id, cluster_id)?;
    }

    let allowed_vhosts = allowed_nginx_vhosts_for_node(&ctx.policy, node_id, cluster_id);
    let denied_vhosts = denied_nginx_vhosts_for_node(&ctx.policy, node_id);
    let req = QueryHostNginxLogsRequest {
        vhost: vhost_filter,
        domain: domain_filter,
        log_kind: q.log_kind,
        status_class: q.status_class,
        search: search_filter,
        limit: q.limit,
        allowed_vhosts,
        denied_vhosts,
    };
    req.validate()?;

    let allows_unmatched = allows_nginx_unmatched_logs(&ctx.policy, node_id, cluster_id);
    let cmd = AgentCommand::QueryHostNginxLogs(req);
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            cmd,
            state.config.timings.sysops_nginx_rpc_timeout,
        )
        .await?
    {
        AgentResponse::HostNginxLogs(mut res) => {
            res.entries
                .retain(|entry| match entry.vhost_name.as_deref() {
                    Some(vn) => ctx.policy.allows(
                        Capability::NginxRead,
                        PolicyResource::NginxVhost {
                            node_id,
                            cluster_id,
                            vhost: Some(vn),
                        },
                        WorkspaceRole::Viewer,
                    ),
                    None => allows_unmatched,
                });
            Ok(ok_json(&ctx.req_id, *res))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// True ONLY when the caller holds wildcard/node-level `NginxRead` on `node_id` with NO
/// per-vhost `Deny(NginxRead, NginxVhost, ...)` grant that could leak denied traffic via unmatched logs.
fn allows_nginx_unmatched_logs(
    policy: &PolicyEngine,
    node_id: NodeId,
    cluster_id: Option<ClusterId>,
) -> bool {
    let node_target = PolicyResource::NginxVhost {
        node_id,
        cluster_id,
        vhost: None,
    };
    if !policy.allows(Capability::NginxRead, node_target, WorkspaceRole::Viewer) {
        return false;
    }
    if policy.is_workspace_admin() {
        return true;
    }
    let perms = policy.effective_permissions_dto();
    let prefix = format!("{node_id}:");
    let has_vhost_deny = perms.grants.iter().any(|g| {
        g.effect == GrantEffect::Deny
            && g.capability == Capability::NginxRead
            && g.resource_kind == ResourceKind::NginxVhost
            && g.resource_id
                .as_deref()
                .is_none_or(|rid| rid.starts_with(&prefix))
    });
    !has_vhost_deny
}

/// Returns `Some(allowed_vhosts)` when the caller only holds explicit per-vhost `NginxRead`
/// grants on `node_id` (pushdown to agent), or `None` when wildcard/node-level access applies.
fn allowed_nginx_vhosts_for_node(
    policy: &PolicyEngine,
    node_id: NodeId,
    cluster_id: Option<ClusterId>,
) -> Option<Vec<String>> {
    let node_target = PolicyResource::NginxVhost {
        node_id,
        cluster_id,
        vhost: None,
    };
    if policy.allows(Capability::NginxRead, node_target, WorkspaceRole::Viewer) {
        return None;
    }
    let perms = policy.effective_permissions_dto();
    let prefix = format!("{node_id}:");
    let mut allowed = BTreeSet::new();
    for g in &perms.grants {
        if g.effect == GrantEffect::Allow
            && g.capability == Capability::NginxRead
            && g.resource_kind == ResourceKind::NginxVhost
            && let Some(rid) = g.resource_id.as_deref()
            && let Some(vhost) = rid.strip_prefix(&prefix)
            && !vhost.is_empty()
            && policy.allows(
                Capability::NginxRead,
                PolicyResource::NginxVhost {
                    node_id,
                    cluster_id,
                    vhost: Some(vhost),
                },
                WorkspaceRole::Viewer,
            )
        {
            allowed.insert(vhost.to_owned());
        }
    }
    Some(allowed.into_iter().collect())
}

/// Returns `Some(denied_vhosts)` when the caller has explicit per-vhost `Deny(NginxRead, NginxVhost)`
/// grants on `node_id` so the edge agent avoids opening denied vhost logs or probing their upstreams.
fn denied_nginx_vhosts_for_node(policy: &PolicyEngine, node_id: NodeId) -> Option<Vec<String>> {
    if policy.is_workspace_admin() {
        return None;
    }
    let perms = policy.effective_permissions_dto();
    let prefix = format!("{node_id}:");
    let mut denied = BTreeSet::new();
    for g in &perms.grants {
        if g.effect == GrantEffect::Deny
            && g.capability == Capability::NginxRead
            && g.resource_kind == ResourceKind::NginxVhost
            && let Some(rid) = g.resource_id.as_deref()
            && let Some(vhost) = rid.strip_prefix(&prefix)
            && !vhost.is_empty()
            && validate_nginx_vhost_name(vhost).is_ok()
        {
            denied.insert(vhost.to_owned());
        }
    }
    if denied.is_empty() {
        None
    } else {
        Some(denied.into_iter().collect())
    }
}
