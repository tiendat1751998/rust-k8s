//! Stage 10 Zero-SSH Fleet Auto-Discovery feed (`GET /api/v1/hosts/discoveries`)
//! and 1-Click Idempotent Onboarding (`POST /api/v1/hosts/{id}/onboard-discovered`).

#![forbid(unsafe_code)]

use std::collections::HashSet;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{Capability, ClusterId, DbEngine, ErrorCode, NodeDiscoveredCapabilities, NodeId};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_CLUSTER_MUTATE, FourEyesGate, GovernedMutationSpec, GovernedMutationTx,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::db::begin_workspace_tx;
use crate::db_ops::parse_db_engine_db;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::clusters::ClusterKind;
use crate::inventory::{ClusterAuthMode, ClusterConnectionMode, RuntimeKind};
use crate::workloads::rbac_scope::RequestAuditCtx;

const MAX_DISCOVERY_NODES: i64 = 500;
const MAX_DISCOVERY_CLUSTERS: i64 = 500;
const MAX_DISCOVERY_DB_CONNS: i64 = 500;
const MAX_ONBOARD_WORKER_NODES: usize = 64;
const MAX_CLUSTER_NAME_LEN: usize = 128;

/// Closed discovery finding kind enum emitted by `GET /api/v1/hosts/discoveries`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryItemKind {
    K8sEtcdCorrupt,
    #[serde(rename = "unauth_docker_tcp_2375")]
    UnauthDockerTcp2375,
    #[serde(rename = "unprotected_redis_6379")]
    UnprotectedRedis6379,
    #[serde(rename = "exposed_tmp_http_8765")]
    ExposedTmpHttp8765,
    UnprotectedInternalServices,
    UnprotectedK8sControlPorts,
    #[serde(rename = "ssh_port_22_unthrottled")]
    SshPort22Unthrottled,
    K8sClusterReadyToOnboard,
    SwarmManagerActive,
    LocalPostgresDetected,
    LocalRedisDetected,
}

/// Closed severity tier for ordering discovery findings (`Critical` first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoverySeverity {
    Critical,
    Warning,
    Info,
}

/// Actionable discovery item computed by comparing `nodes.discovered_capabilities` against
/// already-onboarded `clusters` and `db_connections` in the active workspace.
#[derive(Debug, Clone, Serialize)]
pub struct HostDiscoveryItemDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub kind: DiscoveryItemKind,
    pub severity: DiscoverySeverity,
    pub title: String,
    pub summary: String,
    pub recommended_action: String,
    pub already_onboarded: bool,
    pub hardening_policy_persisted: bool,
}

/// Closed target enum for `POST /api/v1/hosts/{id}/onboard-discovered`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnboardDiscoveredTarget {
    K8sHostLocal,
    DockerSwarm,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardDiscoveredRequest {
    pub target: OnboardDiscoveredTarget,
    #[serde(default)]
    pub cluster_name: Option<String>,
    #[serde(default)]
    pub worker_node_ids: Vec<NodeId>,
}

#[derive(Debug, Serialize)]
pub struct OnboardDiscoveredResponse {
    pub cluster_id: ClusterId,
    pub cluster_name: String,
    pub kind: ClusterKind,
    pub connection_mode: ClusterConnectionMode,
    pub auth_mode: ClusterAuthMode,
    pub relay_node_id: Option<NodeId>,
    pub created: bool,
    pub bound_node_ids: Vec<NodeId>,
}

fn validate_optional_cluster_name(raw: Option<&str>) -> Result<Option<String>, AppError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if s.chars().count() > MAX_CLUSTER_NAME_LEN || s.chars().any(char::is_control) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "cluster_name must be 1..=128 printable characters",
        ));
    }
    Ok(Some(s.to_owned()))
}

fn map_cluster_unique_err(err: sqlx::Error) -> AppError {
    if let sqlx::Error::Database(ref db_err) = err
        && db_err.code().as_deref() == Some("23505")
    {
        return AppError::new(
            ErrorCode::Conflict,
            "a cluster with this name already exists in the workspace",
        );
    }
    AppError::from(err)
}

fn normalize_worker_node_ids(
    target: OnboardDiscoveredTarget,
    master_node_id: NodeId,
    raw: &[NodeId],
) -> Result<Vec<NodeId>, AppError> {
    if raw.len() > MAX_ONBOARD_WORKER_NODES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("worker_node_ids accepts at most {MAX_ONBOARD_WORKER_NODES} entries"),
        ));
    }
    if target == OnboardDiscoveredTarget::DockerSwarm && !raw.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "worker_node_ids is only supported for k8s_host_local onboarding",
        ));
    }
    let mut ids: Vec<NodeId> = raw
        .iter()
        .copied()
        .filter(|id| *id != master_node_id)
        .collect();
    ids.sort_unstable();
    ids.dedup();
    Ok(ids)
}

/// `GET /api/v1/hosts/discoveries` (`hosts:read`) — Aggregates workspace-wide Zero-SSH discovery findings.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_host_discoveries(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let node_rows = sqlx::query(
        "SELECT id, cluster_id, hostname, discovered_capabilities \
         FROM nodes \
         WHERE workspace_id = $1 \
         ORDER BY hostname ASC, id ASC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_DISCOVERY_NODES)
    .fetch_all(&mut *tx)
    .await?;

    let cluster_rows = sqlx::query(
        "SELECT id, kind, relay_node_id \
         FROM clusters \
         WHERE workspace_id = $1 \
         ORDER BY id ASC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_DISCOVERY_CLUSTERS)
    .fetch_all(&mut *tx)
    .await?;

    let db_rows = sqlx::query(
        "SELECT node_id, db_engine \
         FROM db_connections \
         WHERE workspace_id = $1 \
         ORDER BY id ASC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_DISCOVERY_DB_CONNS)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut k8s_cluster_ids: HashSet<Uuid> = HashSet::new();
    let mut k8s_relay_nodes: HashSet<Uuid> = HashSet::new();
    let mut swarm_cluster_ids: HashSet<Uuid> = HashSet::new();
    for row in cluster_rows {
        let cid: Uuid = row.try_get("id")?;
        let kind: ClusterKind = row.try_get::<String, _>("kind")?.parse()?;
        let relay: Option<Uuid> = row.try_get("relay_node_id")?;
        match kind {
            ClusterKind::Kubernetes => {
                k8s_cluster_ids.insert(cid);
                if let Some(rn) = relay {
                    k8s_relay_nodes.insert(rn);
                }
            }
            ClusterKind::DockerSwarm => {
                swarm_cluster_ids.insert(cid);
            }
        }
    }

    let mut pg_conn_nodes: HashSet<Uuid> = HashSet::new();
    let mut redis_conn_nodes: HashSet<Uuid> = HashSet::new();
    for row in db_rows {
        let nid: Uuid = row.try_get("node_id")?;
        let engine = parse_db_engine_db(&row.try_get::<String, _>("db_engine")?)?;
        match engine {
            DbEngine::Postgres => {
                pg_conn_nodes.insert(nid);
            }
            DbEngine::Redis => {
                redis_conn_nodes.insert(nid);
            }
        }
    }

    let mut items: Vec<HostDiscoveryItemDto> = Vec::new();
    for row in node_rows {
        let node_uuid: Uuid = row.try_get("id")?;
        let node_id = NodeId::from_uuid(node_uuid);
        let cluster_uuid: Option<Uuid> = row.try_get("cluster_id")?;
        let cluster_id = cluster_uuid.map(ClusterId::from_uuid);
        if !policy.allows(
            Capability::HostsRead,
            PolicyResource::Node {
                node_id,
                cluster_id,
            },
            WorkspaceRole::Viewer,
        ) {
            continue;
        }
        let hostname: String = row.try_get("hostname")?;
        let raw_cap: sqlx::types::Json<serde_json::Value> =
            row.try_get("discovered_capabilities")?;
        let cap: NodeDiscoveredCapabilities = serde_json::from_value(raw_cap.0).unwrap_or_default();

        let policy_persisted = cap.hardening_policy_persisted;
        if cap.etcd_corrupt_detected {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::K8sEtcdCorrupt,
                severity: DiscoverySeverity::Critical,
                title: format!("Corrupt Kubernetes etcd detected on {hostname}"),
                summary: "Control-plane agent detected etcd data corruption or crashlooping; API server requires 2-tier recovery.".to_owned(),
                recommended_action: "repair_etcd_data_dir".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.unauth_docker_tcp_2375 {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::UnauthDockerTcp2375,
                severity: DiscoverySeverity::Critical,
                title: format!("Unauthenticated Docker TCP :2375 exposed on {hostname}"),
                summary:
                    "Docker daemon is listening on plaintext TCP port 2375 without TLS mutual auth."
                        .to_owned(),
                recommended_action: "apply_host_security_hardening".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.unprotected_redis_6379 {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::UnprotectedRedis6379,
                severity: DiscoverySeverity::Critical,
                title: format!("Unprotected Redis :6379 reachable beyond localhost on {hostname}"),
                summary: "Redis port 6379 appears exposed without LAN firewall restriction."
                    .to_owned(),
                recommended_action: "apply_host_security_hardening".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.exposed_tmp_http_8765 {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::ExposedTmpHttp8765,
                severity: DiscoverySeverity::Critical,
                title: format!("Exposed temporary HTTP port :8765 on {hostname}"),
                summary:
                    "Unprotected TCP port 8765 is listening on non-loopback interfaces; lock down to localhost."
                        .to_owned(),
                recommended_action: "apply_host_security_hardening".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if !cap.unprotected_internal_service_ports.is_empty() {
            let ports_csv = cap
                .unprotected_internal_service_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::UnprotectedInternalServices,
                severity: DiscoverySeverity::Critical,
                title: format!("Unprotected internal service ports on {hostname}"),
                summary: format!(
                    "Internal database/registry/broker ports ({ports_csv}) are exposed without LAN firewall restriction."
                ),
                recommended_action: "apply_host_security_hardening".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if !cap.unprotected_k8s_control_ports.is_empty() {
            let ports_csv = cap
                .unprotected_k8s_control_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::UnprotectedK8sControlPorts,
                severity: DiscoverySeverity::Critical,
                title: format!("Unprotected Kubernetes control-plane ports on {hostname}"),
                summary: format!(
                    "Kubernetes etcd/kubelet/control-plane ports ({ports_csv}) are exposed without LAN firewall restriction."
                ),
                recommended_action: "apply_host_security_hardening".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.ssh_port_22_unthrottled {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::SshPort22Unthrottled,
                severity: DiscoverySeverity::Warning,
                title: format!("Unthrottled SSH port :22 on {hostname}"),
                summary: "SSH port 22 is exposed without host-level hashlimit/UFW brute-force rate limiting.".to_owned(),
                recommended_action: "apply_host_security_hardening".to_owned(),
                already_onboarded: false,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.k8s_control_plane && cap.kubeconfig_present {
            let onboarded = k8s_relay_nodes.contains(&node_uuid)
                || cluster_uuid.is_some_and(|cid| k8s_cluster_ids.contains(&cid));
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::K8sClusterReadyToOnboard,
                severity: DiscoverySeverity::Info,
                title: format!("Kubernetes control-plane ready on {hostname}"),
                summary: "Host has local admin kubeconfig and can be onboarded over the agent tunnel without SSH or manual kubeconfig upload.".to_owned(),
                recommended_action: "onboard_k8s_host_local".to_owned(),
                already_onboarded: onboarded,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.docker_swarm_manager {
            let onboarded = cluster_uuid.is_some_and(|cid| swarm_cluster_ids.contains(&cid));
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::SwarmManagerActive,
                severity: DiscoverySeverity::Info,
                title: format!("Docker Swarm manager active on {hostname}"),
                summary: "Active Docker Swarm manager detected; link to a workspace Swarm cluster for fleet service operations.".to_owned(),
                recommended_action: "onboard_docker_swarm".to_owned(),
                already_onboarded: onboarded,
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.postgres_listening {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::LocalPostgresDetected,
                severity: DiscoverySeverity::Info,
                title: format!("Local PostgreSQL listener detected on {hostname}"),
                summary: "PostgreSQL service detected on port 5432; register a saved DB connection backed by Vault secrets.".to_owned(),
                recommended_action: "register_postgres_connection".to_owned(),
                already_onboarded: pg_conn_nodes.contains(&node_uuid),
                hardening_policy_persisted: policy_persisted,
            });
        }
        if cap.redis_listening {
            items.push(HostDiscoveryItemDto {
                node_id,
                hostname: hostname.clone(),
                kind: DiscoveryItemKind::LocalRedisDetected,
                severity: DiscoverySeverity::Info,
                title: format!("Local Redis listener detected on {hostname}"),
                summary: "Redis service detected on port 6379; register a saved DB connection for Deep Studio browsing.".to_owned(),
                recommended_action: "register_redis_connection".to_owned(),
                already_onboarded: redis_conn_nodes.contains(&node_uuid),
                hardening_policy_persisted: policy_persisted,
            });
        }
    }

    items.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.hostname.cmp(&b.hostname))
            .then_with(|| a.kind.cmp(&b.kind))
    });

    Ok(ok_json(&req_id, items))
}

/// `POST /api/v1/hosts/{id}/onboard-discovered` (`admin` + `hosts:write` + workload write + Step-Up).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node_id = %raw_id))]
pub async fn onboard_discovered_host(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_id): Path<String>,
    payload: Result<Json<OnboardDiscoveredRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    let req = map_json_rejection(payload)?;
    let custom_name = validate_optional_cluster_name(req.cluster_name.as_deref())?;
    let worker_node_ids = normalize_worker_node_ids(req.target, node_id, &req.worker_node_ids)?;

    let mut precheck_nodes = Vec::with_capacity(1 + worker_node_ids.len());
    precheck_nodes.push(node_id);
    precheck_nodes.extend_from_slice(&worker_node_ids);
    let cluster_map = ctx
        .policy
        .lookup_node_clusters(&state, &precheck_nodes)
        .await?;
    for nid in precheck_nodes {
        ctx.policy.require_node(
            Capability::HostsWrite,
            nid,
            cluster_map.get(&nid).copied().flatten(),
            WorkspaceRole::Admin,
        )?;
    }
    let workload_cap = match req.target {
        OnboardDiscoveredTarget::K8sHostLocal => Capability::K8sWrite,
        OnboardDiscoveredTarget::DockerSwarm => Capability::DockerWrite,
    };
    ctx.policy
        .require_workspace(workload_cap, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;

    let node_target = node_id.to_string();
    let canonical_payload = json!({
        "node_id": node_id,
        "target": req.target,
        "cluster_name": custom_name,
        "worker_node_ids": worker_node_ids,
    });
    let mut gov = GovernedMutationTx::begin(
        &state,
        &ctx,
        GovernedMutationSpec {
            action: ACTION_CLUSTER_MUTATE,
            target_binding: &node_target,
            four_eyes: FourEyesGate::workspace_policy_json(&canonical_payload),
        },
    )
    .await?;

    // Lock primary + all requested worker nodes together in deterministic UUID order (prevents AB-BA deadlocks).
    let mut lock_uuids = Vec::with_capacity(1 + worker_node_ids.len());
    lock_uuids.push(node_id.as_uuid());
    lock_uuids.extend(worker_node_ids.iter().map(|w| w.as_uuid()));
    lock_uuids.sort_unstable();
    lock_uuids.dedup();

    let locked_rows = sqlx::query(
        "SELECT id, hostname, cluster_id \
         FROM nodes \
         WHERE workspace_id = $1 AND id = ANY($2) \
         ORDER BY id ASC \
         FOR UPDATE",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(&lock_uuids)
    .fetch_all(&mut **gov.tx_mut())
    .await?;

    let mut primary_info: Option<(String, Option<Uuid>)> = None;
    let mut locked_workers: Vec<(Uuid, Option<Uuid>)> = Vec::with_capacity(worker_node_ids.len());
    for row in locked_rows {
        let rid: Uuid = row.try_get("id")?;
        let cid: Option<Uuid> = row.try_get("cluster_id")?;
        if rid == node_id.as_uuid() {
            primary_info = Some((row.try_get("hostname")?, cid));
        } else {
            locked_workers.push((rid, cid));
        }
    }
    let Some((hostname, existing_node_cluster)) = primary_info else {
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    };
    ctx.policy.require_node(
        Capability::HostsWrite,
        node_id,
        existing_node_cluster.map(ClusterId::from_uuid),
        WorkspaceRole::Admin,
    )?;

    let resp = match req.target {
        OnboardDiscoveredTarget::K8sHostLocal => {
            onboard_k8s_host_local_in_tx(
                gov.tx_mut(),
                K8sOnboardArgs {
                    policy: &ctx.policy,
                    workspace_id: ctx.ws.workspace_id,
                    node_id,
                    hostname: &hostname,
                    custom_name: custom_name.as_deref(),
                    worker_node_ids: &worker_node_ids,
                    locked_workers: &locked_workers,
                },
            )
            .await?
        }
        OnboardDiscoveredTarget::DockerSwarm => {
            onboard_docker_swarm_in_tx(
                gov.tx_mut(),
                ctx.ws.workspace_id,
                node_id,
                &hostname,
                existing_node_cluster,
                custom_name.as_deref(),
            )
            .await?
        }
    };

    gov.commit_with_audit(
        "cluster.onboarded_zero_ssh",
        "cluster",
        &resp.cluster_id.to_string(),
        json!({
            "target": req.target,
            "cluster_name": resp.cluster_name,
            "kind": resp.kind,
            "auth_mode": resp.auth_mode,
            "connection_mode": resp.connection_mode,
            "relay_node_id": resp.relay_node_id,
            "created": resp.created,
            "bound_node_ids": resp.bound_node_ids,
        }),
    )
    .await?;

    Ok(ok_json(&ctx.req_id, resp))
}

struct K8sOnboardArgs<'a> {
    policy: &'a PolicyEngine,
    workspace_id: common::WorkspaceId,
    node_id: NodeId,
    hostname: &'a str,
    custom_name: Option<&'a str>,
    worker_node_ids: &'a [NodeId],
    locked_workers: &'a [(Uuid, Option<Uuid>)],
}

async fn onboard_k8s_host_local_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    args: K8sOnboardArgs<'_>,
) -> Result<OnboardDiscoveredResponse, AppError> {
    let K8sOnboardArgs {
        policy,
        workspace_id,
        node_id,
        hostname,
        custom_name,
        worker_node_ids,
        locked_workers,
    } = args;
    let existing = sqlx::query(
        "SELECT id, name \
         FROM clusters \
         WHERE workspace_id = $1 AND kind = 'kubernetes' AND relay_node_id = $2 \
         ORDER BY created_at ASC \
         LIMIT 1",
    )
    .bind(workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_optional(&mut **tx)
    .await?;

    let (cluster_uuid, cluster_name, created) = if let Some(row) = existing {
        (
            row.try_get::<Uuid, _>("id")?,
            row.try_get::<String, _>("name")?,
            false,
        )
    } else {
        let base_name = custom_name
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{hostname}-k8s"));
        let name_taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM clusters WHERE workspace_id = $1 AND name = $2)",
        )
        .bind(workspace_id.as_uuid())
        .bind(&base_name)
        .fetch_one(&mut **tx)
        .await?;
        let final_name = if name_taken {
            if custom_name.is_some() {
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    "a cluster with this name already exists in the workspace",
                ));
            }
            let suffix = &node_id.to_string()[..8];
            format!("{hostname}-k8s-{suffix}")
        } else {
            base_name
        };

        let inserted_id: Uuid = sqlx::query_scalar(
            "INSERT INTO clusters \
             (workspace_id, name, kind, connection_mode, auth_mode, relay_node_id, status) \
             VALUES ($1, $2, 'kubernetes', 'agent_tunnel', 'host_local_kubeconfig', $3, 'unknown') \
             RETURNING id",
        )
        .bind(workspace_id.as_uuid())
        .bind(&final_name)
        .bind(node_id.as_uuid())
        .fetch_one(&mut **tx)
        .await
        .map_err(map_cluster_unique_err)?;
        (inserted_id, final_name, true)
    };

    sqlx::query(
        "UPDATE nodes \
         SET cluster_id = $1, runtime_kind = $3, updated_at = now() \
         WHERE id = $2 AND workspace_id = $4",
    )
    .bind(cluster_uuid)
    .bind(node_id.as_uuid())
    .bind(RuntimeKind::Kubernetes.as_str())
    .bind(workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;

    let mut bound_node_ids = Vec::with_capacity(1 + worker_node_ids.len());
    bound_node_ids.push(node_id);

    if !worker_node_ids.is_empty() {
        let req_uuids: Vec<Uuid> = worker_node_ids.iter().map(|n| n.as_uuid()).collect();
        if locked_workers.len() != req_uuids.len() {
            return Err(AppError::new(
                ErrorCode::NotFound,
                "one or more worker_node_ids were not found in this workspace",
            ));
        }
        for &(wid, existing_cid) in locked_workers {
            policy.require_node(
                Capability::HostsWrite,
                NodeId::from_uuid(wid),
                existing_cid.map(ClusterId::from_uuid),
                WorkspaceRole::Admin,
            )?;
            if let Some(cid) = existing_cid
                && cid != cluster_uuid
            {
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    format!("worker node {wid} is already bound to another cluster"),
                ));
            }
        }

        let updated_workers: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE nodes \
             SET cluster_id = $1, runtime_kind = $3, updated_at = now() \
             WHERE workspace_id = $2 \
               AND id = ANY($4) \
               AND (cluster_id IS NULL OR cluster_id = $1) \
             RETURNING id",
        )
        .bind(cluster_uuid)
        .bind(workspace_id.as_uuid())
        .bind(RuntimeKind::Kubernetes.as_str())
        .bind(&req_uuids)
        .fetch_all(&mut **tx)
        .await?;

        let mut sorted_workers: Vec<NodeId> =
            updated_workers.into_iter().map(NodeId::from_uuid).collect();
        sorted_workers.sort_unstable();
        bound_node_ids.extend(sorted_workers);
    }

    Ok(OnboardDiscoveredResponse {
        cluster_id: ClusterId::from_uuid(cluster_uuid),
        cluster_name,
        kind: ClusterKind::Kubernetes,
        connection_mode: ClusterConnectionMode::AgentTunnel,
        auth_mode: ClusterAuthMode::HostLocalKubeconfig,
        relay_node_id: Some(node_id),
        created,
        bound_node_ids,
    })
}

async fn onboard_docker_swarm_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: common::WorkspaceId,
    node_id: NodeId,
    hostname: &str,
    existing_node_cluster: Option<Uuid>,
    custom_name: Option<&str>,
) -> Result<OnboardDiscoveredResponse, AppError> {
    let existing = if let Some(cid) = existing_node_cluster {
        sqlx::query(
            "SELECT id, name FROM clusters \
             WHERE id = $1 AND workspace_id = $2 AND kind = 'docker_swarm'",
        )
        .bind(cid)
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?
    } else {
        None
    };

    let (cluster_uuid, cluster_name, created) = if let Some(row) = existing {
        (
            row.try_get::<Uuid, _>("id")?,
            row.try_get::<String, _>("name")?,
            false,
        )
    } else {
        let base_name = custom_name
            .map(str::to_owned)
            .unwrap_or_else(|| format!("{hostname}-swarm"));
        let name_taken: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM clusters WHERE workspace_id = $1 AND name = $2)",
        )
        .bind(workspace_id.as_uuid())
        .bind(&base_name)
        .fetch_one(&mut **tx)
        .await?;
        let final_name = if name_taken {
            if custom_name.is_some() {
                return Err(AppError::new(
                    ErrorCode::Conflict,
                    "a cluster with this name already exists in the workspace",
                ));
            }
            let suffix = &node_id.to_string()[..8];
            format!("{hostname}-swarm-{suffix}")
        } else {
            base_name
        };

        let inserted_id: Uuid = sqlx::query_scalar(
            "INSERT INTO clusters \
             (workspace_id, name, kind, connection_mode, auth_mode, status) \
             VALUES ($1, $2, 'docker_swarm', 'direct', 'kubeconfig', 'unknown') \
             RETURNING id",
        )
        .bind(workspace_id.as_uuid())
        .bind(&final_name)
        .fetch_one(&mut **tx)
        .await
        .map_err(map_cluster_unique_err)?;
        (inserted_id, final_name, true)
    };

    sqlx::query(
        "UPDATE nodes \
         SET cluster_id = $1, runtime_kind = $3, updated_at = now() \
         WHERE id = $2 AND workspace_id = $4",
    )
    .bind(cluster_uuid)
    .bind(node_id.as_uuid())
    .bind(RuntimeKind::DockerSwarm.as_str())
    .bind(workspace_id.as_uuid())
    .execute(&mut **tx)
    .await?;

    Ok(OnboardDiscoveredResponse {
        cluster_id: ClusterId::from_uuid(cluster_uuid),
        cluster_name,
        kind: ClusterKind::DockerSwarm,
        connection_mode: ClusterConnectionMode::Direct,
        auth_mode: ClusterAuthMode::Kubeconfig,
        relay_node_id: None,
        created,
        bound_node_ids: vec![node_id],
    })
}
