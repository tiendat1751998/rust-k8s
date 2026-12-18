//! Stage 12 DevSecOps Center REST handlers (`/api/v1/secops/overview` & `/api/v1/hosts/{id}/secops/*`).
//!
//! Stateless HA control-plane orchestration with bounded `Semaphore(8)` fan-out across online nodes
//! and Kubernetes clusters, fail-closed control-plane anti-lockout pre-flight strictly BEFORE
//! consuming Step-Up / `v22` 4-Eyes governance tokens, PG16 `sysops_firewall_lease` RAII serialization,
//! Ed25519-signed agent tunnel RPCs, and 2-TX hash-chained audit logging.

#![forbid(unsafe_code)]

pub mod k8s_posture;

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, Capability, ClusterId, DEFAULT_INTRUSION_MAX_OFFENDERS,
    DEFAULT_INTRUSION_WINDOW_SECS, ErrorCode, HostSecOpsPostureSnapshot, InStreamRedactor,
    InspectAuthIntrusionRadarRequest, IpBanAction, MutateHostIpBanlistRequest, NodeId,
    ScanHostSecOpsPostureRequest, SecOpsCheckFindingDto, SecOpsSeverity, WorkspaceId,
    is_non_bannable_special_ip, normalize_ip_addr, secops_grade_for_score,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_IP_BANLIST_MUTATE, FourEyesGate, GovernedMutationSpec, GovernedMutationTx,
    build_host_ip_banlist_approval_payload,
};
use crate::auth::{AuthUser, PolicyEngine, PolicyResource, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::NodeStatus;
use crate::inventory::clusters::ClusterStatus;
use crate::inventory::sysops::{AuditContextOwned, map_query_rejection, map_sysops_agent_err};
use crate::workloads::docker_exec::unexpected_resp_err;
use crate::workloads::rbac_scope::RequestAuditCtx;

pub use k8s_posture::SecOpsK8sClusterFindingDto;

use k8s_posture::{K8sClusterScanTarget, inspect_k8s_cluster_secops};

const MAX_OVERVIEW_NODES: usize = 32;
const MAX_OVERVIEW_CLUSTERS: usize = 8;
const OVERVIEW_FANOUT_CONCURRENCY: usize = 8;
const MAX_BAN_IP_INPUT_LEN: usize = 64;
const FIREWALL_LEASE_PREFIX: &str = "sysops_firewall_lease";

const NODE_METADATA_IP_SCALAR_KEYS: &[&str] = &[
    "ip_address",
    "ip",
    "host_ip",
    "primary_ip",
    "lan_ip",
    "private_ip",
    "public_ip",
    "peer_ip",
];
const NODE_METADATA_IP_ARRAY_KEYS: &[&str] = &["ip_addresses", "ips", "addresses"];

/// Read-only DevSecOps routes mounted under `/api/v1`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/secops/overview", get(get_secops_overview))
        .route(
            "/api/v1/hosts/{id}/secops/posture",
            get(get_host_secops_posture),
        )
        .route(
            "/api/v1/hosts/{id}/secops/intrusion-radar",
            get(get_host_intrusion_radar),
        )
}

/// Governed DevSecOps mutation routes mounted under `/api/v1` long-ops router.
pub fn long_ops_router() -> Router<AppState> {
    Router::new().route(
        "/api/v1/hosts/{id}/secops/ip-banlist",
        post(mutate_host_ip_banlist),
    )
}

/// Per-node summary included inside [`SecOpsOverviewDto`].
#[derive(Debug, Clone, Serialize)]
pub struct SecOpsNodeSummaryDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub status: NodeStatus,
    pub score: Option<u8>,
    pub grade: Option<String>,
    pub hardening_persisted: Option<bool>,
    pub active_ip_bans: Option<u32>,
    pub security_upgradable: Option<u32>,
    pub reboot_required: Option<bool>,
    pub privileged_containers: Vec<String>,
    pub cis_checks: Vec<SecOpsCheckFindingDto>,
}

/// Fleet-wide DevSecOps overview returned by `GET /api/v1/secops/overview`.
#[derive(Debug, Clone, Serialize)]
pub struct SecOpsOverviewDto {
    pub score: u8,
    pub grade: String,
    pub nodes: Vec<SecOpsNodeSummaryDto>,
    pub k8s_findings: Vec<SecOpsK8sClusterFindingDto>,
    pub open_critical_incidents: i64,
    pub drifted_baselines: i64,
    pub expiring_certs: i64,
    pub warnings: Vec<String>,
    pub scanned_at: DateTime<Utc>,
}

/// Query parameters for `GET /api/v1/hosts/{id}/secops/intrusion-radar`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntrusionRadarQuery {
    #[serde(default)]
    pub window_secs: Option<u32>,
    #[serde(default)]
    pub max_offenders: Option<u16>,
}

/// Request payload for `POST /api/v1/hosts/{id}/secops/ip-banlist`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutateHostIpBanlistHttpRequest {
    pub action: IpBanAction,
    pub ip: String,
    #[serde(default)]
    pub ttl_secs: Option<u32>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
struct OverviewNodeTarget {
    node_id: NodeId,
    hostname: String,
    status: NodeStatus,
}

enum FanoutOutcome {
    Node {
        summary: SecOpsNodeSummaryDto,
        warning: Option<String>,
    },
    Cluster {
        finding: Option<SecOpsK8sClusterFindingDto>,
        warnings: Vec<String>,
    },
}

/// RAII fenced lease guard ensuring `sysops_firewall_lease` is released on drop or panic.
struct FirewallLeaseGuard {
    pool: PgPool,
    key: String,
    owner_id: Uuid,
    armed: bool,
}

impl FirewallLeaseGuard {
    fn new(pool: PgPool, key: String, owner_id: Uuid) -> Self {
        Self {
            pool,
            key,
            owner_id,
            armed: true,
        }
    }

    async fn release(mut self) {
        self.armed = false;
        if let Err(err) = release_lease_async(&self.pool, &self.key, self.owner_id).await {
            tracing::warn!(
                error = ?err,
                lease_key = %self.key,
                "failed releasing sysops_firewall_lease"
            );
        }
    }
}

impl Drop for FirewallLeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        self.armed = false;
        let pool = self.pool.clone();
        let key = self.key.clone();
        let owner_id = self.owner_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) = release_lease_async(&pool, &key, owner_id).await {
                    tracing::warn!(
                        error = ?err,
                        lease_key = %key,
                        "drop fallback failed releasing sysops_firewall_lease"
                    );
                }
            });
        }
    }
}

fn policy_allows_overview_cluster(policy: &PolicyEngine, cluster_id: ClusterId) -> bool {
    if policy.allows(
        Capability::K8sRead,
        PolicyResource::Cluster {
            cluster_id: Some(cluster_id),
            namespace: None,
        },
        WorkspaceRole::Viewer,
    ) || policy.allows(
        Capability::K8sRead,
        PolicyResource::K8sClusterScoped {
            cluster_id: Some(cluster_id),
        },
        WorkspaceRole::Viewer,
    ) {
        return true;
    }
    policy.allowed_namespaces().is_some_and(|namespaces| {
        namespaces.iter().any(|ns| {
            policy.allows(
                Capability::K8sRead,
                PolicyResource::Cluster {
                    cluster_id: Some(cluster_id),
                    namespace: Some(ns),
                },
                WorkspaceRole::Viewer,
            )
        })
    })
}

/// Computes deterministic fleet SecOps score (`0..=100`) from scanned node scores, K8s findings,
/// open critical incidents, drifted baselines, and expiring certificates.
pub fn compute_fleet_secops_score(
    nodes: &[SecOpsNodeSummaryDto],
    k8s_findings: &[SecOpsK8sClusterFindingDto],
    open_critical_incidents: i64,
    drifted_baselines: i64,
    expiring_certs: i64,
) -> u8 {
    let mut score_sum: u64 = 0;
    let mut scanned_count: u64 = 0;
    for node in nodes {
        if let Some(s) = node.score {
            score_sum = score_sum.saturating_add(u64::from(s.min(100)));
            scanned_count = scanned_count.saturating_add(1);
        }
    }
    let base: u8 = score_sum
        .checked_div(scanned_count)
        .map_or(100, |avg| u8::try_from(avg.min(100)).unwrap_or(100));

    let mut k8s_crit: u32 = 0;
    let mut k8s_warn: u32 = 0;
    for cluster in k8s_findings {
        for finding in &cluster.findings {
            match finding.severity {
                SecOpsSeverity::Critical => k8s_crit = k8s_crit.saturating_add(1),
                SecOpsSeverity::Warning => k8s_warn = k8s_warn.saturating_add(1),
                SecOpsSeverity::Pass | SecOpsSeverity::Info => {}
            }
        }
    }

    let crit_inc_pen = u8::try_from(open_critical_incidents.clamp(0, 3) * 10).unwrap_or(30);
    let drift_pen = u8::try_from(drifted_baselines.clamp(0, 4) * 5).unwrap_or(20);
    let cert_pen = u8::try_from(expiring_certs.clamp(0, 4) * 4).unwrap_or(16);
    let k8s_crit_pen = u8::try_from(k8s_crit.min(3) * 8).unwrap_or(24);
    let k8s_warn_pen = u8::try_from(k8s_warn.min(4) * 3).unwrap_or(12);

    base.saturating_sub(crit_inc_pen)
        .saturating_sub(drift_pen)
        .saturating_sub(cert_pen)
        .saturating_sub(k8s_crit_pen)
        .saturating_sub(k8s_warn_pen)
}

/// `GET /api/v1/secops/overview` (`viewer+` with any of `HostsRead | SysopsRead | AlertsRead | K8sRead`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_secops_overview(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    let can_hosts = policy
        .require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)
        .is_ok();
    let can_sysops = policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)
        .is_ok();
    let can_alerts = policy
        .require_any_scope(Capability::AlertsRead, WorkspaceRole::Viewer)
        .is_ok();
    let can_k8s = policy
        .require_any_scope(Capability::K8sRead, WorkspaceRole::Viewer)
        .is_ok();
    let can_read_nodes = can_hosts || can_sysops;

    if !can_read_nodes && !can_alerts && !can_k8s {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "missing required capability (hosts:read, sysops:read, alerts:read, or k8s:read) for SecOps overview",
        ));
    }

    let cert_warn_days = i32::from(state.config.cert_radar.warn_days);
    let (node_targets, cluster_targets, open_critical_incidents, drifted_baselines, expiring_certs) = {
        let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;

        let mut permitted_nodes = Vec::new();
        if can_read_nodes {
            let rows = sqlx::query(
                "SELECT id, hostname, cluster_id, status FROM nodes \
                 WHERE workspace_id = $1 \
                 ORDER BY (status = 'online') DESC, hostname ASC \
                 LIMIT 200",
            )
            .bind(ws.workspace_id.as_uuid())
            .fetch_all(&mut *tx)
            .await?;

            for row in rows {
                let node_id = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
                let cluster_id = row
                    .try_get::<Option<Uuid>, _>("cluster_id")?
                    .map(ClusterId::from_uuid);
                let res = PolicyResource::Node {
                    node_id,
                    cluster_id,
                };
                if !policy.allows(Capability::HostsRead, res, WorkspaceRole::Viewer)
                    && !policy.allows(Capability::SysopsRead, res, WorkspaceRole::Viewer)
                {
                    continue;
                }
                let hostname: String = row.try_get("hostname")?;
                let status: NodeStatus = row.try_get::<String, _>("status")?.parse()?;
                permitted_nodes.push(OverviewNodeTarget {
                    node_id,
                    hostname,
                    status,
                });
                if permitted_nodes.len() >= MAX_OVERVIEW_NODES {
                    break;
                }
            }
        }

        let mut permitted_clusters = Vec::new();
        if can_k8s {
            let rows = sqlx::query(
                "SELECT id, name, status FROM clusters \
                 WHERE workspace_id = $1 AND kind = 'kubernetes' \
                 ORDER BY (status = 'healthy') DESC, name ASC \
                 LIMIT 64",
            )
            .bind(ws.workspace_id.as_uuid())
            .fetch_all(&mut *tx)
            .await?;

            for row in rows {
                let cluster_id = ClusterId::from_uuid(row.try_get::<Uuid, _>("id")?);
                if !policy_allows_overview_cluster(&policy, cluster_id) {
                    continue;
                }
                let cluster_name: String = row.try_get("name")?;
                let status: ClusterStatus = row.try_get::<String, _>("status")?.parse()?;
                permitted_clusters.push(K8sClusterScanTarget {
                    cluster_id,
                    cluster_name,
                    status,
                });
                if permitted_clusters.len() >= MAX_OVERVIEW_CLUSTERS {
                    break;
                }
            }
        }

        let open_crit: i64 = if can_alerts || can_read_nodes {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM incidents \
                 WHERE workspace_id = $1 AND status <> 'resolved' AND severity = 'critical'",
            )
            .bind(ws.workspace_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };

        let drifted: i64 = if can_read_nodes || can_k8s {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM config_drift_baselines \
                 WHERE workspace_id = $1 AND drift_status = 'drifted'",
            )
            .bind(ws.workspace_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };

        let expiring: i64 = if can_alerts || can_read_nodes {
            sqlx::query_scalar(
                "SELECT \
                    (SELECT COUNT(*) FROM node_certificates \
                     WHERE workspace_id = $1 AND revoked_at IS NULL \
                       AND not_after <= now() + make_interval(days => $2)) \
                  + (SELECT COUNT(*) FROM cert_radar_endpoints \
                     WHERE workspace_id = $1 \
                       AND (status IN ('warning', 'critical') \
                            OR (days_remaining IS NOT NULL AND days_remaining <= $2)))",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(cert_warn_days)
            .fetch_one(&mut *tx)
            .await?
        } else {
            0
        };

        tx.commit().await?;
        (
            permitted_nodes,
            permitted_clusters,
            open_crit,
            drifted,
            expiring,
        )
    };

    let semaphore = Arc::new(Semaphore::new(OVERVIEW_FANOUT_CONCURRENCY));
    let rpc_timeout = state.config.timings.sysops_fast_rpc_timeout;
    let mut join_set: JoinSet<FanoutOutcome> = JoinSet::new();
    let mut nodes = Vec::with_capacity(node_targets.len());
    let mut warnings = Vec::new();

    for target in node_targets {
        if target.status == NodeStatus::Offline {
            warnings.push(format!(
                "host '{}' is offline; live posture scan skipped",
                target.hostname
            ));
            nodes.push(offline_node_summary(target));
            continue;
        }
        let sem = Arc::clone(&semaphore);
        let st = state.clone();
        let ws_id = ws.workspace_id;
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return FanoutOutcome::Node {
                    warning: Some(format!(
                        "host '{}' posture scan aborted: concurrency limiter closed",
                        target.hostname
                    )),
                    summary: offline_node_summary(target),
                };
            };
            let rpc_res = st
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    ws_id,
                    target.node_id,
                    AgentCommand::ScanHostSecOpsPosture(ScanHostSecOpsPostureRequest {}),
                    rpc_timeout,
                )
                .await;
            match parse_posture_rpc_response(rpc_res) {
                Ok(snap) => FanoutOutcome::Node {
                    summary: SecOpsNodeSummaryDto {
                        node_id: target.node_id,
                        hostname: target.hostname,
                        status: target.status,
                        score: Some(snap.score),
                        grade: Some(snap.grade),
                        hardening_persisted: Some(snap.hardening_persisted),
                        active_ip_bans: Some(snap.active_ip_bans),
                        security_upgradable: Some(snap.security_upgradable),
                        reboot_required: Some(snap.reboot_required),
                        privileged_containers: snap.privileged_containers,
                        cis_checks: snap.cis_checks,
                    },
                    warning: None,
                },
                Err(err) => FanoutOutcome::Node {
                    warning: Some(format!(
                        "host '{}' posture scan failed: {}",
                        target.hostname,
                        InStreamRedactor::redact_str(err.message())
                    )),
                    summary: offline_node_summary(target),
                },
            }
        });
    }

    for cluster_target in cluster_targets {
        let sem = Arc::clone(&semaphore);
        let st = state.clone();
        let pol = policy.clone();
        let ws_id = ws.workspace_id;
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return FanoutOutcome::Cluster {
                    finding: None,
                    warnings: vec![format!(
                        "cluster '{}' SecOps scan aborted: concurrency limiter closed",
                        cluster_target.cluster_name
                    )],
                };
            };
            let outcome =
                inspect_k8s_cluster_secops(&st, ws_id, &pol, cluster_target, rpc_timeout).await;
            FanoutOutcome::Cluster {
                finding: outcome.finding,
                warnings: outcome.warnings,
            }
        });
    }

    let mut k8s_findings = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(FanoutOutcome::Node { summary, warning }) => {
                nodes.push(summary);
                if let Some(w) = warning {
                    warnings.push(w);
                }
            }
            Ok(FanoutOutcome::Cluster {
                finding,
                warnings: mut cw,
            }) => {
                if let Some(f) = finding {
                    k8s_findings.push(f);
                }
                warnings.append(&mut cw);
            }
            Err(join_err) => {
                warnings.push(format!("secops fan-out worker interrupted: {join_err}"));
            }
        }
    }

    nodes.sort_by(|a, b| a.hostname.cmp(&b.hostname).then(a.node_id.cmp(&b.node_id)));
    k8s_findings.sort_by(|a, b| {
        a.cluster_name
            .cmp(&b.cluster_name)
            .then(a.cluster_id.cmp(&b.cluster_id))
    });
    warnings.sort();

    let score = compute_fleet_secops_score(
        &nodes,
        &k8s_findings,
        open_critical_incidents,
        drifted_baselines,
        expiring_certs,
    );

    Ok(ok_json(
        &req_id,
        SecOpsOverviewDto {
            score,
            grade: secops_grade_for_score(score).to_owned(),
            nodes,
            k8s_findings,
            open_critical_incidents,
            drifted_baselines,
            expiring_certs,
            warnings,
            scanned_at: Utc::now(),
        },
    ))
}

/// `GET /api/v1/hosts/{id}/secops/posture` (`viewer+`, `HostsRead | SysopsRead` on node).
#[tracing::instrument(skip(state, ctx), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn get_host_secops_posture(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    if ctx
        .policy
        .require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)
        .is_err()
        && ctx
            .policy
            .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)
            .is_err()
    {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "missing required capability (hosts:read or sysops:read) for host posture scan",
        ));
    }
    let node_id: NodeId = raw_id.parse()?;
    let (_hostname, cluster_id) =
        load_workspace_node_meta(&state, ctx.ws.workspace_id, node_id).await?;
    let res = PolicyResource::Node {
        node_id,
        cluster_id,
    };
    if !ctx
        .policy
        .allows(Capability::HostsRead, res, WorkspaceRole::Viewer)
        && !ctx
            .policy
            .allows(Capability::SysopsRead, res, WorkspaceRole::Viewer)
    {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "host SecOps posture requires hosts:read or sysops:read on this node",
        ));
    }

    let rpc_res = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::ScanHostSecOpsPosture(ScanHostSecOpsPostureRequest {}),
            state.config.timings.sysops_fast_rpc_timeout,
        )
        .await;
    let snap = parse_posture_rpc_response(rpc_res)?;
    Ok(ok_json(&ctx.req_id, snap))
}

/// `GET /api/v1/hosts/{id}/secops/intrusion-radar` (`viewer+`, `SysopsRead` on node).
#[tracing::instrument(skip(state, ctx, query), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn get_host_intrusion_radar(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    query: Result<Query<IntrusionRadarQuery>, QueryRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsRead, WorkspaceRole::Viewer)?;
    let node_id: NodeId = raw_id.parse()?;
    let (_hostname, cluster_id) =
        load_workspace_node_meta(&state, ctx.ws.workspace_id, node_id).await?;
    ctx.policy.require_node(
        Capability::SysopsRead,
        node_id,
        cluster_id,
        WorkspaceRole::Viewer,
    )?;

    let q = map_query_rejection(query)?;
    let rpc_req = InspectAuthIntrusionRadarRequest {
        window_secs: q.window_secs.unwrap_or(DEFAULT_INTRUSION_WINDOW_SECS),
        max_offenders: q.max_offenders.unwrap_or(DEFAULT_INTRUSION_MAX_OFFENDERS),
    };
    rpc_req.validate()?;

    let resp = state
        .tunnel_hub
        .dispatch_rpc_in_workspace(
            ctx.ws.workspace_id,
            node_id,
            AgentCommand::InspectAuthIntrusionRadar(rpc_req),
            state.config.timings.sysops_fast_rpc_timeout,
        )
        .await?;

    match resp {
        AgentResponse::AuthIntrusionRadar(snap) => {
            snap.validate()?;
            Ok(ok_json(&ctx.req_id, snap))
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

/// `POST /api/v1/hosts/{id}/secops/ip-banlist` (`admin` + `sysops:write` + anti-lockout pre-flight
/// + `sysops_firewall_lease` + Step-Up + mandatory `v22` 4-Eyes + 2-TX audit).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn mutate_host_ip_banlist(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<MutateHostIpBanlistHttpRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::SysopsWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let node_id: NodeId = raw_id.parse()?;
    let (_hostname_preflight, cluster_id) =
        load_workspace_node_meta(&state, ctx.ws.workspace_id, node_id).await?;
    ctx.policy.require_node(
        Capability::SysopsWrite,
        node_id,
        cluster_id,
        WorkspaceRole::Admin,
    )?;

    let body = map_json_rejection(payload)?;
    let normalized_ip = parse_banlist_ip_input(&body.ip)?;
    let clean_reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let caller_ip = ctx.ip_addr.map(normalize_ip_addr);

    // Control-Plane Anti-Lockout Pre-Flight: MUST fail closed strictly BEFORE acquiring lease
    // or consuming Step-Up / 4-Eyes tokens!
    if body.action == IpBanAction::Ban {
        if is_non_bannable_special_ip(normalized_ip) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("cannot ban protected special-use IP {normalized_ip}"),
            ));
        }
        if caller_ip == Some(normalized_ip) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cannot ban the requesting operator IP",
            ));
        }
        let fleet_ips = load_workspace_fleet_ips(&state, ctx.ws.workspace_id).await?;
        if fleet_ips.contains(&normalized_ip) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "cannot ban a managed fleet node IP",
            ));
        }
    }

    let rpc_req = MutateHostIpBanlistRequest {
        action: body.action,
        ip: normalized_ip,
        ttl_secs: body.ttl_secs,
        reason: clean_reason.clone(),
        caller_ip,
    };
    rpc_req.validate()?;

    let lease_key = format!("{FIREWALL_LEASE_PREFIX}:{}:{node_id}", ctx.ws.workspace_id);
    let lease_owner = Uuid::new_v4();
    let acquired = try_acquire_lease_async(
        &state.pool,
        &lease_key,
        lease_owner,
        state.config.timings.sysops_nginx_lease_ttl,
    )
    .await?;
    if !acquired {
        return Err(AppError::new(
            ErrorCode::Conflict,
            "another firewall or IP banlist mutation is currently in progress for this host",
        ));
    }
    let lease_guard = FirewallLeaseGuard::new(state.pool.clone(), lease_key, lease_owner);

    let canonical_payload = build_host_ip_banlist_approval_payload(
        node_id,
        body.action,
        normalized_ip,
        body.ttl_secs,
        clean_reason.as_deref(),
    );
    let node_target = node_id.to_string();

    let tx1_res: Result<(String, bool), AppError> = async {
        let mut gov = GovernedMutationTx::begin(
            &state,
            &ctx,
            GovernedMutationSpec {
                action: ACTION_HOST_IP_BANLIST_MUTATE,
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
            return Err(AppError::new(ErrorCode::NotFound, "node not found"));
        };

        let step_up_used = gov
            .commit_with_audit(
                "host.secops.ip_banlist.started",
                "node",
                &node_target,
                json!({
                    "hostname": hostname,
                    "action": body.action,
                    "ip": normalized_ip.to_string(),
                    "ttl_secs": body.ttl_secs,
                    "reason": clean_reason,
                }),
            )
            .await?;
        Ok((hostname, step_up_used))
    }
    .await;

    let (hostname, step_up_used) = match tx1_res {
        Ok(pair) => pair,
        Err(err) => {
            lease_guard.release().await;
            return Err(err);
        }
    };

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();
    let cmd = AgentCommand::MutateHostIpBanlist(rpc_req);
    let action_val = body.action;
    let ttl_val = body.ttl_secs;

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
            Ok(AgentResponse::HostIpBanlistMutated(mutated)) => {
                mutated.validate().map(|()| mutated).map_err(AppError::from)
            }
            Ok(AgentResponse::Error { code, message }) => Err(map_sysops_agent_err(code, &message)),
            Ok(other) => Err(unexpected_resp_err(other)),
            Err(err) => Err(err),
        };

        let out = match mapped {
            Ok(mutated) => {
                let audit_res = record_secops_audit(
                    &spawn_state,
                    audit_ctx,
                    &node_target,
                    step_up_used,
                    "host.secops.ip_banlist.completed",
                    json!({
                        "hostname": hostname,
                        "action": action_val,
                        "ip": normalized_ip.to_string(),
                        "ttl_secs": ttl_val,
                        "chain_synced": mutated.chain_synced,
                        "persisted": mutated.persisted,
                        "active_bans_count": mutated.active_bans.len(),
                    }),
                )
                .await;
                audit_res.map(|()| ok_json(&req_id, mutated))
            }
            Err(err) => {
                if let Err(audit_err) = record_secops_audit(
                    &spawn_state,
                    audit_ctx,
                    &node_target,
                    step_up_used,
                    "host.secops.ip_banlist.failed",
                    json!({
                        "hostname": hostname,
                        "action": action_val,
                        "ip": normalized_ip.to_string(),
                        "ttl_secs": ttl_val,
                        "error_code": err.code(),
                        "error": InStreamRedactor::redact_str(err.message()),
                    }),
                )
                .await
                {
                    tracing::warn!(
                        error = ?audit_err,
                        %node_id,
                        "failed recording host.secops.ip_banlist.failed audit"
                    );
                }
                Err(err)
            }
        };

        lease_guard.release().await;
        out
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("IP banlist mutation task interrupted: {err}"),
        )
    })?
}

fn offline_node_summary(target: OverviewNodeTarget) -> SecOpsNodeSummaryDto {
    SecOpsNodeSummaryDto {
        node_id: target.node_id,
        hostname: target.hostname,
        status: target.status,
        score: None,
        grade: None,
        hardening_persisted: None,
        active_ip_bans: None,
        security_upgradable: None,
        reboot_required: None,
        privileged_containers: Vec::new(),
        cis_checks: Vec::new(),
    }
}

fn parse_posture_rpc_response(
    rpc_res: Result<AgentResponse, AppError>,
) -> Result<HostSecOpsPostureSnapshot, AppError> {
    match rpc_res? {
        AgentResponse::HostSecOpsPosture(mut snap) => {
            snap.validate()?;
            snap.redact_in_place();
            Ok(*snap)
        }
        AgentResponse::Error { code, message } => Err(map_sysops_agent_err(code, &message)),
        other => Err(unexpected_resp_err(other)),
    }
}

fn parse_banlist_ip_input(raw: &str) -> Result<IpAddr, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_BAN_IP_INPUT_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "ip must be a valid IPv4 or IPv6 address",
        ));
    }
    let parsed: IpAddr = trimmed.parse().map_err(|_| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid IP address '{trimmed}'"),
        )
    })?;
    Ok(normalize_ip_addr(parsed))
}

async fn load_workspace_node_meta(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(String, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let row =
        sqlx::query("SELECT hostname, cluster_id FROM nodes WHERE id = $1 AND workspace_id = $2")
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::NotFound, "node not found"))?;
    tx.commit().await?;
    let hostname: String = row.try_get("hostname")?;
    let cluster_id = row
        .try_get::<Option<Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid);
    Ok((hostname, cluster_id))
}

async fn load_workspace_fleet_ips(
    state: &AppState,
    workspace_id: WorkspaceId,
) -> Result<HashSet<IpAddr>, AppError> {
    let mut ips = HashSet::new();
    if let Some(cp_url) = state.config.public_control_plane_url.as_deref() {
        extract_url_host_ip(cp_url, &mut ips);
    }

    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let node_rows = sqlx::query("SELECT hostname, metadata FROM nodes WHERE workspace_id = $1")
        .bind(workspace_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;
    for row in node_rows {
        let hostname: String = row.try_get("hostname")?;
        if let Ok(ip) = hostname.trim().parse::<IpAddr>() {
            ips.insert(normalize_ip_addr(ip));
        }
        let metadata: Value = row.try_get("metadata")?;
        extract_metadata_ips(&metadata, &mut ips);
    }

    let endpoints: Vec<String> = sqlx::query_scalar(
        "SELECT api_endpoint FROM clusters \
         WHERE workspace_id = $1 AND api_endpoint IS NOT NULL",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    for ep in endpoints {
        extract_url_host_ip(&ep, &mut ips);
    }
    Ok(ips)
}

fn extract_metadata_ips(metadata: &Value, out: &mut HashSet<IpAddr>) {
    let Some(obj) = metadata.as_object() else {
        return;
    };
    for key in NODE_METADATA_IP_SCALAR_KEYS {
        if let Some(raw) = obj.get(*key).and_then(Value::as_str)
            && let Ok(ip) = raw.trim().parse::<IpAddr>()
        {
            out.insert(normalize_ip_addr(ip));
        }
    }
    for key in NODE_METADATA_IP_ARRAY_KEYS {
        if let Some(arr) = obj.get(*key).and_then(Value::as_array) {
            for item in arr {
                if let Some(raw) = item.as_str()
                    && let Ok(ip) = raw.trim().parse::<IpAddr>()
                {
                    out.insert(normalize_ip_addr(ip));
                }
            }
        }
    }
}

fn extract_url_host_ip(raw_url: &str, out: &mut HashSet<IpAddr>) {
    let Ok(parsed) = url::Url::parse(raw_url.trim()) else {
        return;
    };
    let Some(host) = parsed.host_str() else {
        return;
    };
    let clean = host.trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        out.insert(normalize_ip_addr(ip));
    }
}

async fn record_secops_audit(
    state: &AppState,
    audit_ctx: AuditContextOwned,
    target_id: &str,
    step_up: bool,
    action: &str,
    metadata: Value,
) -> Result<(), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, audit_ctx.workspace_id).await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: audit_ctx.workspace_id,
            actor_user_id: Some(audit_ctx.actor_user_id),
            request_id: audit_ctx.request_id,
            step_up,
            action,
            target_type: "node",
            target_id,
            metadata,
            ip_addr: audit_ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use common::SecOpsCategory;

    use super::*;

    #[test]
    fn fleet_secops_score_is_deterministic_and_bounded() {
        let n1 = SecOpsNodeSummaryDto {
            node_id: NodeId::new_v4(),
            hostname: "node-1".to_owned(),
            status: NodeStatus::Online,
            score: Some(90),
            grade: Some("A".to_owned()),
            hardening_persisted: Some(true),
            active_ip_bans: Some(0),
            security_upgradable: Some(0),
            reboot_required: Some(false),
            privileged_containers: Vec::new(),
            cis_checks: Vec::new(),
        };
        let n2 = SecOpsNodeSummaryDto {
            node_id: NodeId::new_v4(),
            hostname: "node-2".to_owned(),
            status: NodeStatus::Offline,
            score: None,
            grade: None,
            hardening_persisted: None,
            active_ip_bans: None,
            security_upgradable: None,
            reboot_required: None,
            privileged_containers: Vec::new(),
            cis_checks: Vec::new(),
        };
        let kf = SecOpsK8sClusterFindingDto {
            cluster_id: ClusterId::new_v4(),
            cluster_name: "prod".to_owned(),
            status: ClusterStatus::Healthy,
            privileged_pods_count: 1,
            pods_missing_limits_count: 1,
            dangerous_rbac_bindings_count: 0,
            findings: vec![
                SecOpsCheckFindingDto {
                    check_id: "k8s.pss.privileged_pods".to_owned(),
                    category: SecOpsCategory::KubernetesPss,
                    severity: SecOpsSeverity::Critical,
                    title: "priv".to_owned(),
                    detail: "d".to_owned(),
                    remediation_hint: "h".to_owned(),
                },
                SecOpsCheckFindingDto {
                    check_id: "k8s.pss.missing_resource_limits".to_owned(),
                    category: SecOpsCategory::KubernetesPss,
                    severity: SecOpsSeverity::Warning,
                    title: "lim".to_owned(),
                    detail: "d".to_owned(),
                    remediation_hint: "h".to_owned(),
                },
            ],
        };

        // Base = 90 (offline node excluded from average), penalties:
        // 1 crit incident (10) + 1 drift (5) + 2 certs (8) + 1 k8s crit (8) + 1 k8s warn (3) = 34
        let score = compute_fleet_secops_score(&[n1.clone(), n2], &[kf], 1, 1, 2);
        assert_eq!(score, 56);
        assert_eq!(secops_grade_for_score(score), "F");

        // Zero penalties with 0 scanned nodes defaults to 100
        assert_eq!(compute_fleet_secops_score(&[], &[], 0, 0, 0), 100);
        // Capped incident (30) + drift (20) + cert (16) penalties = 66 => 34
        assert_eq!(compute_fleet_secops_score(&[], &[], 99, 99, 99), 34);
        // Combined with low scanned node score clamps cleanly to 0 without underflow
        let low_node = SecOpsNodeSummaryDto {
            score: Some(20),
            grade: Some("F".to_owned()),
            ..n1
        };
        assert_eq!(compute_fleet_secops_score(&[low_node], &[], 99, 99, 99), 0);
    }

    #[test]
    fn metadata_and_url_ip_extraction_normalizes_ipv4_mapped_v6() {
        let mut ips = HashSet::new();
        extract_metadata_ips(
            &json!({
                "ip_address": "::ffff:198.51.100.10",
                "ips": ["203.0.113.11", "not-an-ip"]
            }),
            &mut ips,
        );
        extract_url_host_ip("https://198.51.100.20:6443", &mut ips);
        extract_url_host_ip("https://[2001:db8::5]:6443", &mut ips);

        assert!(ips.contains(&"198.51.100.10".parse::<IpAddr>().unwrap()));
        assert!(ips.contains(&"203.0.113.11".parse::<IpAddr>().unwrap()));
        assert!(ips.contains(&"198.51.100.20".parse::<IpAddr>().unwrap()));
        assert!(ips.contains(&"2001:db8::5".parse::<IpAddr>().unwrap()));
        assert_eq!(ips.len(), 4);
    }
}
