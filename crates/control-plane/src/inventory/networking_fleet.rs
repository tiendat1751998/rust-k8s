//! Stage 12 Fleet Networking Overview & Multi-Node Mesh Probe REST handlers
//! (`/api/v1/networking/overview`, `/api/v1/networking/mesh-probe`).
//!
//! Enforces strict per-node & per-vhost (`PolicyResource::NginxVhost`, `LES-028`) IAM pushdown,
//! bounded `Semaphore(8)` fan-out over `<= 32` online nodes (`<= 16` mesh probe pairs),
//! partial-failure isolation via `warnings[]`, and secret/query scrubbing on audit trails.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Query, State};
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, Capability, DEFAULT_NET_PROBE_TIMEOUT_MS, ErrorCode, GrantEffect,
    InStreamRedactor, InspectHostNginxTrafficRequest, NetProbeHttpMethod, NetProbeKind,
    NetProbeRequest, NetProbeResult, NginxVhostTrafficDto, NodeDiscoveredCapabilities, NodeId,
    ResourceKind, TcpSocketState, TcpSocketSummary, round_2dp, validate_nginx_vhost_name,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use url::Url;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::auth::{PolicyEngine, PolicyResource, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::NodeStatus;
use crate::inventory::diagnostics::sanitize_net_probe_target_for_audit;
use crate::inventory::sysops::{map_query_rejection, map_sysops_agent_err};
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

const FLEET_NETWORKING_FANOUT_CONCURRENCY: usize = 8;
const MAX_FLEET_NETWORKING_NODES: usize = 32;
const MAX_FLEET_NETWORKING_CANDIDATES: i64 = 200;
const MIN_FLEET_NETWORKING_WINDOW_SECS: u32 = 300;
const DEFAULT_FLEET_NETWORKING_WINDOW_SECS: u32 = 900;
const MAX_FLEET_NETWORKING_WINDOW_SECS: u32 = 3_600;
const MAX_MESH_PROBE_PAIRS: usize = 16;

/// Query parameters for `GET /api/v1/networking/overview`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetNetworkingOverviewQuery {
    #[serde(default)]
    pub window_secs: Option<u32>,
}

/// Per-node networking, Nginx vhost traffic, socket summary, and firewall posture snapshot.
#[derive(Debug, Clone, Serialize)]
pub struct FleetNodeNetworkingDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub status: NodeStatus,
    pub vhosts: Vec<NginxVhostTrafficDto>,
    pub total_rps: f64,
    pub error_5xx_rate_pct: f64,
    pub total_bytes_sent: u64,
    pub min_ssl_expiry_days: Option<i64>,
    pub socket_summary: Option<TcpSocketSummary>,
    pub ufw_active: bool,
    pub hardening_policy_persisted: bool,
    pub listening_tcp_ports: Vec<u16>,
}

/// Fleet-wide networking overview response returned by `GET /api/v1/networking/overview`.
#[derive(Debug, Clone, Serialize)]
pub struct FleetNetworkingOverviewDto {
    pub window_secs: u32,
    pub nodes: Vec<FleetNodeNetworkingDto>,
    pub total_vhosts: u32,
    pub total_rps: f64,
    pub avg_5xx_rate_pct: f64,
    pub total_established_sockets: u64,
    pub total_listening_sockets: u64,
    pub warnings: Vec<String>,
    pub collected_at: DateTime<Utc>,
}

/// Single source-node probe specification inside `POST /api/v1/networking/mesh-probe`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshProbePairSpec {
    pub source_node_id: NodeId,
    pub probe_kind: NetProbeKind,
    pub target: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
    #[serde(default)]
    pub allow_private_targets: bool,
}

/// Request payload for `POST /api/v1/networking/mesh-probe`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshProbeBatchRequest {
    pub probes: Vec<MeshProbePairSpec>,
}

/// Per-probe outcome returned inside [`MeshProbeBatchResponse`].
#[derive(Debug, Clone, Serialize)]
pub struct MeshProbePairResultDto {
    pub source_node_id: NodeId,
    pub source_hostname: String,
    pub probe_kind: NetProbeKind,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<NetProbeResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Batch response returned by `POST /api/v1/networking/mesh-probe`.
#[derive(Debug, Clone, Serialize)]
pub struct MeshProbeBatchResponse {
    pub results: Vec<MeshProbePairResultDto>,
    pub warnings: Vec<String>,
}

struct PermittedOverviewNode {
    node_id: NodeId,
    cluster_id: Option<common::ClusterId>,
    hostname: String,
    status: NodeStatus,
    discovered: NodeDiscoveredCapabilities,
    can_nginx: bool,
    can_sockets: bool,
}

struct NodeOverviewOutcome {
    dto: FleetNodeNetworkingDto,
    total_requests: u64,
    total_5xx: u64,
    warnings: Vec<String>,
}

fn validate_net_probe_http_url_port(req: &NetProbeRequest) -> Result<(), AppError> {
    if req.probe_kind == NetProbeKind::Http
        && let Ok(parsed) = Url::parse(&req.target)
        && parsed.port() == Some(0)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "http net probe URL port must be between 1 and 65535",
        ));
    }
    Ok(())
}

fn allowed_nginx_vhosts_for_node(
    policy: &PolicyEngine,
    node_id: NodeId,
    cluster_id: Option<common::ClusterId>,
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

fn derive_discovered_listening_ports(
    cap: &NodeDiscoveredCapabilities,
    vhosts: &[NginxVhostTrafficDto],
) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for &p in &cap.unprotected_internal_service_ports {
        if p > 0 {
            ports.insert(p);
        }
    }
    for &p in &cap.unprotected_k8s_control_ports {
        if p > 0 {
            ports.insert(p);
        }
    }
    if cap.unauth_docker_tcp_2375 {
        ports.insert(2375);
    }
    if cap.local_registry_5000 {
        ports.insert(5000);
    }
    if cap.postgres_listening {
        ports.insert(5432);
    }
    if cap.redis_listening {
        ports.insert(6379);
    }
    if cap.k8s_apiserver_healthy {
        ports.insert(6443);
    }
    if cap.exposed_tmp_http_8765 {
        ports.insert(8765);
    }
    if cap.nginx_active {
        ports.insert(80);
        if vhosts
            .iter()
            .any(|v| !v.ssl_certs.is_empty() || v.min_cert_days_remaining.is_some())
        {
            ports.insert(443);
        }
    }
    ports.into_iter().collect()
}

/// `GET /api/v1/networking/overview?window_secs=900` (`viewer+`, `nginx:read | hosts:read | sysops:read`).
#[tracing::instrument(skip(state, ctx, raw_query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn get_fleet_networking_overview(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    raw_query: Result<Query<FleetNetworkingOverviewQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::NginxRead, WorkspaceRole::Viewer),
        (Capability::HostsRead, WorkspaceRole::Viewer),
        (Capability::SysopsRead, WorkspaceRole::Viewer),
    ])?;
    let q = map_query_rejection(raw_query)?;
    let window_secs = q
        .window_secs
        .unwrap_or(DEFAULT_FLEET_NETWORKING_WINDOW_SECS)
        .clamp(
            MIN_FLEET_NETWORKING_WINDOW_SECS,
            MAX_FLEET_NETWORKING_WINDOW_SECS,
        );

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, cluster_id, hostname, status, discovered_capabilities \
         FROM nodes \
         WHERE workspace_id = $1 AND status = $2 \
         ORDER BY hostname ASC, id ASC \
         LIMIT $3",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(NodeStatus::Online.as_str())
    .bind(MAX_FLEET_NETWORKING_CANDIDATES)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut warnings: Vec<String> = Vec::new();
    let mut permitted: Vec<PermittedOverviewNode> = Vec::new();
    for row in rows {
        let node_id = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
        let cluster_id = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(common::ClusterId::from_uuid);
        let hostname: String = row.try_get("hostname")?;
        let status: NodeStatus = row.try_get::<String, _>("status")?.parse()?;
        let raw_cap: sqlx::types::Json<serde_json::Value> =
            row.try_get("discovered_capabilities")?;
        let discovered: NodeDiscoveredCapabilities =
            serde_json::from_value(raw_cap.0).unwrap_or_default();

        let can_nginx = ctx.policy.require_nginx_list(node_id, cluster_id).is_ok();
        let node_res = PolicyResource::Node {
            node_id,
            cluster_id,
        };
        let can_sockets = ctx
            .policy
            .allows(Capability::HostsRead, node_res, WorkspaceRole::Viewer)
            || ctx
                .policy
                .allows(Capability::SysopsRead, node_res, WorkspaceRole::Viewer);

        if can_nginx || can_sockets {
            permitted.push(PermittedOverviewNode {
                node_id,
                cluster_id,
                hostname,
                status,
                discovered,
                can_nginx,
                can_sockets,
            });
        }
    }

    if permitted.len() > MAX_FLEET_NETWORKING_NODES {
        warnings.push(format!(
            "fleet networking overview capped at {MAX_FLEET_NETWORKING_NODES} online nodes ({} permitted)",
            permitted.len()
        ));
        permitted.truncate(MAX_FLEET_NETWORKING_NODES);
    }

    let sem = Arc::new(Semaphore::new(FLEET_NETWORKING_FANOUT_CONCURRENCY));
    let rpc_timeout = state
        .config
        .timings
        .sysops_fast_rpc_timeout
        .min(state.config.timings.host_ops_rpc_timeout());
    let mut join_set: JoinSet<NodeOverviewOutcome> = JoinSet::new();

    for node in permitted {
        let sem = Arc::clone(&sem);
        let state = state.clone();
        let policy = ctx.policy.clone();
        let ws_id = ctx.ws.workspace_id;
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return NodeOverviewOutcome {
                    dto: FleetNodeNetworkingDto {
                        node_id: node.node_id,
                        hostname: node.hostname.clone(),
                        status: node.status,
                        vhosts: Vec::new(),
                        total_rps: 0.0,
                        error_5xx_rate_pct: 0.0,
                        total_bytes_sent: 0,
                        min_ssl_expiry_days: None,
                        socket_summary: None,
                        ufw_active: node.discovered.ufw_active,
                        hardening_policy_persisted: node.discovered.hardening_policy_persisted,
                        listening_tcp_ports: derive_discovered_listening_ports(
                            &node.discovered,
                            &[],
                        ),
                    },
                    total_requests: 0,
                    total_5xx: 0,
                    warnings: vec![format!("{}: concurrency limiter closed", node.hostname)],
                };
            };

            let nginx_fut = async {
                if !node.can_nginx {
                    return Ok(None);
                }
                let allowed_vhosts =
                    allowed_nginx_vhosts_for_node(&policy, node.node_id, node.cluster_id);
                let denied_vhosts = denied_nginx_vhosts_for_node(&policy, node.node_id);
                let req = InspectHostNginxTrafficRequest {
                    window_secs,
                    probe_upstreams: true,
                    allowed_vhosts,
                    denied_vhosts,
                };
                if let Err(err) = req.validate() {
                    return Err(AppError::from(err));
                }
                let resp = state
                    .tunnel_hub
                    .dispatch_rpc_in_workspace(
                        ws_id,
                        node.node_id,
                        AgentCommand::InspectHostNginxTraffic(req),
                        rpc_timeout,
                    )
                    .await?;
                match resp {
                    AgentResponse::HostNginxTraffic(mut snap) => {
                        // CRITICAL PER-VHOST IAM PUSHDOWN (LES-028): enforce policy strictly on CP side too.
                        snap.vhosts.retain(|v| {
                            policy.allows(
                                Capability::NginxRead,
                                PolicyResource::NginxVhost {
                                    node_id: node.node_id,
                                    cluster_id: node.cluster_id,
                                    vhost: Some(&v.vhost_name),
                                },
                                WorkspaceRole::Viewer,
                            )
                        });
                        Ok(Some(snap.vhosts))
                    }
                    AgentResponse::Error { code, message } => {
                        Err(map_sysops_agent_err(code, &message))
                    }
                    other => Err(unexpected_resp_err(other)),
                }
            };

            let sock_fut = async {
                if !node.can_sockets {
                    return Ok(None);
                }
                let resp = state
                    .tunnel_hub
                    .dispatch_rpc_in_workspace(
                        ws_id,
                        node.node_id,
                        AgentCommand::InspectTcpSocketSummary,
                        rpc_timeout,
                    )
                    .await?;
                match resp {
                    AgentResponse::TcpSocketSummary(summary) => {
                        summary.validate()?;
                        Ok(Some(summary))
                    }
                    AgentResponse::Error { code, message } => {
                        Err(map_sysops_agent_err(code, &message))
                    }
                    other => Err(unexpected_resp_err(other)),
                }
            };

            let (nginx_res, sock_res) = tokio::join!(nginx_fut, sock_fut);
            let mut node_warnings = Vec::new();
            let vhosts = match nginx_res {
                Ok(Some(v)) => v,
                Ok(None) => Vec::new(),
                Err(err) => {
                    node_warnings.push(format!(
                        "{}: nginx traffic inspection unavailable: {}",
                        node.hostname,
                        InStreamRedactor::redact_str(err.message())
                    ));
                    Vec::new()
                }
            };
            let socket_summary = match sock_res {
                Ok(s) => s,
                Err(err) => {
                    node_warnings.push(format!(
                        "{}: TCP socket inspection unavailable: {}",
                        node.hostname,
                        InStreamRedactor::redact_str(err.message())
                    ));
                    None
                }
            };

            let total_requests: u64 = vhosts
                .iter()
                .fold(0u64, |acc, v| acc.saturating_add(v.requests_total));
            let total_5xx: u64 = vhosts
                .iter()
                .fold(0u64, |acc, v| acc.saturating_add(v.count_5xx));
            let total_bytes_sent: u64 = vhosts
                .iter()
                .fold(0u64, |acc, v| acc.saturating_add(v.bytes_sent_total));
            let total_rps = round_2dp(vhosts.iter().map(|v| v.rps).sum::<f64>());
            let error_5xx_rate_pct = if total_requests > 0 {
                round_2dp((total_5xx as f64 / total_requests as f64) * 100.0)
            } else {
                0.0
            };
            let min_ssl_expiry_days = vhosts
                .iter()
                .filter_map(|v| v.min_cert_days_remaining)
                .min();
            let listening_tcp_ports = derive_discovered_listening_ports(&node.discovered, &vhosts);

            NodeOverviewOutcome {
                dto: FleetNodeNetworkingDto {
                    node_id: node.node_id,
                    hostname: node.hostname,
                    status: node.status,
                    vhosts,
                    total_rps,
                    error_5xx_rate_pct,
                    total_bytes_sent,
                    min_ssl_expiry_days,
                    socket_summary,
                    ufw_active: node.discovered.ufw_active,
                    hardening_policy_persisted: node.discovered.hardening_policy_persisted,
                    listening_tcp_ports,
                },
                total_requests,
                total_5xx,
                warnings: node_warnings,
            }
        });
    }

    let mut nodes: Vec<FleetNodeNetworkingDto> = Vec::new();
    let mut fleet_requests: u64 = 0;
    let mut fleet_5xx: u64 = 0;
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(outcome) => {
                fleet_requests = fleet_requests.saturating_add(outcome.total_requests);
                fleet_5xx = fleet_5xx.saturating_add(outcome.total_5xx);
                warnings.extend(outcome.warnings);
                nodes.push(outcome.dto);
            }
            Err(err) => {
                warnings.push(format!("fleet networking worker interrupted: {err}"));
            }
        }
    }

    nodes.sort_by(|a, b| {
        a.hostname
            .cmp(&b.hostname)
            .then_with(|| a.node_id.cmp(&b.node_id))
    });

    let total_vhosts = nodes
        .iter()
        .fold(0u32, |acc, n| acc.saturating_add(n.vhosts.len() as u32));
    let total_rps = round_2dp(nodes.iter().map(|n| n.total_rps).sum::<f64>());
    let avg_5xx_rate_pct = if fleet_requests > 0 {
        round_2dp((fleet_5xx as f64 / fleet_requests as f64) * 100.0)
    } else {
        0.0
    };
    let total_established_sockets: u64 = nodes.iter().fold(0u64, |acc, n| {
        acc.saturating_add(u64::from(
            n.socket_summary
                .as_ref()
                .and_then(|s| s.states.get(&TcpSocketState::Established))
                .copied()
                .unwrap_or(0),
        ))
    });
    let total_listening_sockets: u64 = nodes.iter().fold(0u64, |acc, n| {
        acc.saturating_add(u64::from(
            n.socket_summary
                .as_ref()
                .and_then(|s| s.states.get(&TcpSocketState::Listen))
                .copied()
                .unwrap_or(0),
        ))
    });

    Ok(ok_json(
        &ctx.req_id,
        FleetNetworkingOverviewDto {
            window_secs,
            nodes,
            total_vhosts,
            total_rps,
            avg_5xx_rate_pct,
            total_established_sockets,
            total_listening_sockets,
            warnings,
            collected_at: Utc::now(),
        },
    ))
}

/// `POST /api/v1/networking/mesh-probe` (`operator+`, `hosts:read | sysops:read` on EVERY `source_node_id`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn run_fleet_mesh_probe(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<MeshProbeBatchRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::HostsRead, WorkspaceRole::Operator),
        (Capability::SysopsRead, WorkspaceRole::Operator),
    ])?;
    let req = map_json_rejection(payload)?;
    if req.probes.is_empty() || req.probes.len() > MAX_MESH_PROBE_PAIRS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("probes must contain 1..={MAX_MESH_PROBE_PAIRS} entries"),
        ));
    }

    // Pre-flight validate EVERY probe specification before touching DB or tunnels.
    let mut validated_reqs: Vec<NetProbeRequest> = Vec::with_capacity(req.probes.len());
    let mut unique_nodes: Vec<Uuid> = Vec::with_capacity(req.probes.len());
    let mut seen_nodes: BTreeSet<Uuid> = BTreeSet::new();
    for spec in &req.probes {
        let net_req = NetProbeRequest {
            probe_kind: spec.probe_kind,
            target: spec.target.clone(),
            port: spec.port,
            http_method: (spec.probe_kind == NetProbeKind::Http).then_some(NetProbeHttpMethod::Get),
            timeout_ms: spec.timeout_ms.unwrap_or(DEFAULT_NET_PROBE_TIMEOUT_MS),
            allow_private_targets: spec.allow_private_targets,
        };
        net_req.validate()?;
        validate_net_probe_http_url_port(&net_req)?;
        validated_reqs.push(net_req);
        if seen_nodes.insert(spec.source_node_id.as_uuid()) {
            unique_nodes.push(spec.source_node_id.as_uuid());
        }
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, hostname, cluster_id FROM nodes WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(unique_nodes.as_slice())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut node_meta: HashMap<NodeId, (String, Option<common::ClusterId>)> =
        HashMap::with_capacity(rows.len());
    for row in rows {
        let nid = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
        let hostname: String = row.try_get("hostname")?;
        let cid = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(common::ClusterId::from_uuid);
        node_meta.insert(nid, (hostname, cid));
    }

    let has_ws_probe_access = ctx.policy.allows(
        Capability::HostsRead,
        PolicyResource::Workspace,
        WorkspaceRole::Operator,
    ) || ctx.policy.allows(
        Capability::SysopsRead,
        PolicyResource::Workspace,
        WorkspaceRole::Operator,
    );

    // Pre-flight PolicyEngine authorization on EVERY source_node_id BEFORE any RPC dispatch.
    for spec in &req.probes {
        let Some((_, cluster_id)) = node_meta.get(&spec.source_node_id) else {
            if !has_ws_probe_access {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "insufficient permissions to run mesh probes on one or more requested nodes",
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "one or more source_node_ids were not found in workspace",
            ));
        };
        let target = PolicyResource::Node {
            node_id: spec.source_node_id,
            cluster_id: *cluster_id,
        };
        let allowed = ctx
            .policy
            .allows(Capability::HostsRead, target, WorkspaceRole::Operator)
            || ctx
                .policy
                .allows(Capability::SysopsRead, target, WorkspaceRole::Operator);
        if !allowed {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                format!(
                    "missing hosts:read or sysops:read capability on source node {}",
                    spec.source_node_id
                ),
            ));
        }
    }

    let sem = Arc::new(Semaphore::new(FLEET_NETWORKING_FANOUT_CONCURRENCY));
    let rpc_timeout = state.config.timings.host_ops_rpc_timeout();
    let mut join_set: JoinSet<(usize, MeshProbePairResultDto, Option<String>)> = JoinSet::new();

    for (idx, (spec, net_req)) in req.probes.into_iter().zip(validated_reqs).enumerate() {
        let sem = Arc::clone(&sem);
        let state = state.clone();
        let ws_id = ctx.ws.workspace_id;
        let hostname = node_meta
            .get(&spec.source_node_id)
            .map(|(h, _)| h.clone())
            .unwrap_or_default();

        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                let err_msg = "mesh probe concurrency limiter closed".to_owned();
                return (
                    idx,
                    MeshProbePairResultDto {
                        source_node_id: spec.source_node_id,
                        source_hostname: hostname.clone(),
                        probe_kind: spec.probe_kind,
                        target: spec.target,
                        port: spec.port,
                        ok: false,
                        result: None,
                        error: Some(err_msg.clone()),
                    },
                    Some(format!("{hostname}: {err_msg}")),
                );
            };

            let rpc_res = state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    ws_id,
                    spec.source_node_id,
                    AgentCommand::RunNodeNetProbe(net_req),
                    rpc_timeout,
                )
                .await;

            let mapped = match rpc_res {
                Ok(AgentResponse::NodeNetProbeResult(mut res)) => match res.validate() {
                    Ok(()) => {
                        if let Some(ref mut snippet) = res.body_snippet {
                            *snippet = InStreamRedactor::redact_str(snippet);
                        }
                        if let Some(ref mut err_msg) = res.error {
                            *err_msg = InStreamRedactor::redact_str(err_msg);
                        }
                        Ok(res)
                    }
                    Err(err) => Err(AppError::from(err)),
                },
                Ok(AgentResponse::Error { code, message }) => {
                    Err(map_sysops_agent_err(code, &message))
                }
                Ok(other) => Err(unexpected_resp_err(other)),
                Err(err) => Err(err),
            };

            match mapped {
                Ok(res) => {
                    let ok = res.ok;
                    let probe_err = res.error.clone();
                    (
                        idx,
                        MeshProbePairResultDto {
                            source_node_id: spec.source_node_id,
                            source_hostname: hostname,
                            probe_kind: spec.probe_kind,
                            target: spec.target,
                            port: spec.port,
                            ok,
                            result: Some(res),
                            error: probe_err,
                        },
                        None,
                    )
                }
                Err(err) => {
                    let scrubbed = InStreamRedactor::redact_str(err.message());
                    let warn = format!("{hostname}: mesh probe failed: {scrubbed}");
                    (
                        idx,
                        MeshProbePairResultDto {
                            source_node_id: spec.source_node_id,
                            source_hostname: hostname,
                            probe_kind: spec.probe_kind,
                            target: spec.target,
                            port: spec.port,
                            ok: false,
                            result: None,
                            error: Some(scrubbed),
                        },
                        Some(warn),
                    )
                }
            }
        });
    }

    let mut indexed_results: Vec<(usize, MeshProbePairResultDto)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, res, warn)) => {
                if let Some(w) = warn {
                    warnings.push(w);
                }
                indexed_results.push((idx, res));
            }
            Err(err) => {
                warnings.push(format!("mesh probe worker interrupted: {err}"));
            }
        }
    }
    indexed_results.sort_by_key(|(idx, _)| *idx);
    let results: Vec<MeshProbePairResultDto> =
        indexed_results.into_iter().map(|(_, r)| r).collect();

    let audit_probes: Vec<serde_json::Value> = results
        .iter()
        .map(|r| {
            json!({
                "source_node_id": r.source_node_id,
                "source_hostname": r.source_hostname,
                "probe_kind": r.probe_kind,
                "target": sanitize_net_probe_target_for_audit(r.probe_kind, &r.target),
                "port": r.port,
                "ok": r.ok,
                "latency_ms": r.result.as_ref().map(|x| x.latency_ms),
                "http_status": r.result.as_ref().and_then(|x| x.http_status),
            })
        })
        .collect();
    let succeeded_count = results.iter().filter(|r| r.ok).count();
    let failed_count = results.len().saturating_sub(succeeded_count);

    let mut audit_tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    record_audit_event(
        &mut audit_tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "networking.mesh_probe.executed",
            target_type: "workspace",
            target_id: &ctx.ws.workspace_id.to_string(),
            metadata: json!({
                "probe_count": results.len(),
                "succeeded_count": succeeded_count,
                "failed_count": failed_count,
                "warnings_count": warnings.len(),
                "probes": audit_probes,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    audit_tx.commit().await?;

    Ok(ok_json(
        &ctx.req_id,
        MeshProbeBatchResponse { results, warnings },
    ))
}
