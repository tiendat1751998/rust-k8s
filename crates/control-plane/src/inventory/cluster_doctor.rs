//! Multi-Node Kubernetes Cluster Doctor (`POST /api/v1/hosts/cluster-doctor`)
//! — bounded parallel `InspectK8sNodeHealth` fan-out, optional `:6443` enrichment,
//! cross-node correlation, and ordered guided runbook synthesis.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::State;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::k8s_rescue::{
    InspectK8sNodeHealthRequest, K8sCertHealthStatus, K8sFindingCode, K8sFindingSeverity,
    K8sNodeHealthSnapshot, K8sRemediationAction,
};
use common::{
    AgentCommand, AgentResponse, Capability, ClusterId, ErrorCode, InStreamRedactor, NodeId,
};
use http::Method;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::AppState;
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::rbac::WorkspaceRole;
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::docker::DEFAULT_RPC_TIMEOUT;
use crate::workloads::docker_exec::{map_agent_err, unexpected_resp_err};
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::k8s_client::K8S_RPC_TIMEOUT;
use crate::workloads::rbac_scope::RequestAuditCtx;

pub const MAX_CLUSTER_DOCTOR_NODES: usize = 32;
const CLUSTER_DOCTOR_CONCURRENCY: usize = 8;
const MAX_ENRICHMENT_ITEMS: usize = 25;
const PKI_DRIFT_SPREAD_DAYS_THRESHOLD: i64 = 30;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterDoctorRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub node_ids: Option<Vec<NodeId>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClusterDoctorFindingCode {
    ControlPlaneApiUnreachable,
    EtcdQuorumRisk,
    PkiExpiryDrift,
    SwapActive,
    DiskPressure,
    ControlPlaneServiceInactive,
    CniOrCoreDnsUnhealthy,
    NodeUnreachable,
    ClusterHealthy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunbookStepKind {
    PreCheck,
    GuardedAction,
    PostCheck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterDoctorFindingDto {
    pub code: ClusterDoctorFindingCode,
    pub severity: K8sFindingSeverity,
    pub title: String,
    pub detail: String,
    pub affected_nodes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidedRunbookStepDto {
    pub step_order: u16,
    pub step_kind: RunbookStepKind,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_node_id: Option<NodeId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation_action: Option<K8sRemediationAction>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub systemd_unit: Option<String>,
    pub requires_step_up: bool,
    pub requires_four_eyes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidedRunbookDto {
    pub summary: String,
    pub steps: Vec<GuidedRunbookStepDto>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClusterDoctorNodeReport {
    pub node_id: NodeId,
    pub hostname: String,
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<K8sNodeHealthSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterApiPlaneSummary {
    pub cluster_id: ClusterId,
    pub api_plane_reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub not_ready_nodes: Vec<String>,
    #[serde(default)]
    pub unhealthy_pods: Vec<String>,
    #[serde(default)]
    pub warning_events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClusterDoctorReportDto {
    pub checked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    pub total_nodes: usize,
    pub reachable_nodes: usize,
    pub unreachable_nodes: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_plane: Option<ClusterApiPlaneSummary>,
    pub nodes: Vec<ClusterDoctorNodeReport>,
    pub findings: Vec<ClusterDoctorFindingDto>,
    pub runbook: GuidedRunbookDto,
}

#[derive(Debug, Clone)]
struct TargetNodeRow {
    node_id: NodeId,
    hostname: String,
    cluster_id: Option<ClusterId>,
}

/// `POST /api/v1/hosts/cluster-doctor` (`viewer+`, mounted on `long_ops_router`).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn run_cluster_doctor(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy.require_any_of_scopes(&[
        (Capability::K8sRead, WorkspaceRole::Viewer),
        (Capability::SysopsRead, WorkspaceRole::Viewer),
    ])?;
    let req: ClusterDoctorRequest =
        if raw_body.is_empty() || raw_body.iter().all(|b| b.is_ascii_whitespace()) {
            ClusterDoctorRequest::default()
        } else {
            serde_json::from_slice(&raw_body).map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid cluster doctor request: {err}"),
                )
            })?
        };

    if let Some(cid) = req.cluster_id {
        let cluster_target = PolicyResource::Cluster {
            cluster_id: Some(cid),
            namespace: None,
        };
        if !ctx
            .policy
            .allows(Capability::K8sRead, cluster_target, WorkspaceRole::Viewer)
            && !ctx.policy.allows(
                Capability::SysopsRead,
                cluster_target,
                WorkspaceRole::Viewer,
            )
        {
            return Err(AppError::new(
                ErrorCode::Forbidden,
                "cluster is outside caller IAM policy scope",
            ));
        }
    }

    let (mut targets, resolved_cluster_id) =
        load_doctor_targets_and_cluster(&state, ctx.ws.workspace_id, &req, &ctx.policy).await?;
    targets.retain(|t| {
        let target = PolicyResource::Node {
            node_id: t.node_id,
            cluster_id: t.cluster_id,
        };
        ctx.policy
            .allows(Capability::K8sRead, target, WorkspaceRole::Viewer)
            || ctx
                .policy
                .allows(Capability::SysopsRead, target, WorkspaceRole::Viewer)
    });

    let sem = Arc::new(Semaphore::new(CLUSTER_DOCTOR_CONCURRENCY));
    let mut join_set: JoinSet<(usize, ClusterDoctorNodeReport)> = JoinSet::new();
    for (idx, target) in targets.iter().cloned().enumerate() {
        let permit_sem = Arc::clone(&sem);
        let hub = Arc::clone(&state.tunnel_hub);
        let ws_id = ctx.ws.workspace_id;
        join_set.spawn(async move {
            let _permit = match permit_sem.acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    return (
                        idx,
                        ClusterDoctorNodeReport {
                            node_id: target.node_id,
                            hostname: target.hostname,
                            reachable: false,
                            error: Some("doctor concurrency limiter closed".to_owned()),
                            snapshot: None,
                        },
                    );
                }
            };
            let cmd = AgentCommand::InspectK8sNodeHealth(InspectK8sNodeHealthRequest::default());
            let rpc_res = hub
                .dispatch_rpc_in_workspace(ws_id, target.node_id, cmd, DEFAULT_RPC_TIMEOUT)
                .await;
            let report = match rpc_res {
                Ok(AgentResponse::K8sNodeHealth(mut snap)) => {
                    snap.redact_in_place();
                    match snap.validate() {
                        Ok(()) => ClusterDoctorNodeReport {
                            node_id: target.node_id,
                            hostname: target.hostname,
                            reachable: true,
                            error: None,
                            snapshot: Some(snap),
                        },
                        Err(err) => ClusterDoctorNodeReport {
                            node_id: target.node_id,
                            hostname: target.hostname,
                            reachable: false,
                            error: Some(InStreamRedactor::redact_str(&err.to_string())),
                            snapshot: None,
                        },
                    }
                }
                Ok(AgentResponse::Error { code, message }) => {
                    let mapped = map_agent_err(code, &InStreamRedactor::redact_str(&message));
                    ClusterDoctorNodeReport {
                        node_id: target.node_id,
                        hostname: target.hostname,
                        reachable: false,
                        error: Some(InStreamRedactor::redact_str(mapped.message())),
                        snapshot: None,
                    }
                }
                Ok(other) => {
                    let mapped = unexpected_resp_err(other);
                    ClusterDoctorNodeReport {
                        node_id: target.node_id,
                        hostname: target.hostname,
                        reachable: false,
                        error: Some(InStreamRedactor::redact_str(mapped.message())),
                        snapshot: None,
                    }
                }
                Err(err) => ClusterDoctorNodeReport {
                    node_id: target.node_id,
                    hostname: target.hostname,
                    reachable: false,
                    error: Some(InStreamRedactor::redact_str(err.message())),
                    snapshot: None,
                },
            };
            (idx, report)
        });
    }

    let enriched_cluster_id = resolved_cluster_id.filter(|cid| {
        ctx.policy.allows(
            Capability::K8sRead,
            PolicyResource::Cluster {
                cluster_id: Some(*cid),
                namespace: None,
            },
            WorkspaceRole::Viewer,
        )
    });
    let api_plane_fut = async {
        match enriched_cluster_id {
            Some(cid) => {
                Some(enrich_api_plane(&state, ctx.ws.workspace_id, cid, &ctx.policy).await)
            }
            None => None,
        }
    };

    let (ordered_reports, api_plane) = tokio::join!(
        async {
            let mut results: Vec<Option<ClusterDoctorNodeReport>> = vec![None; targets.len()];
            while let Some(joined) = join_set.join_next().await {
                if let Ok((idx, rep)) = joined
                    && let Some(slot) = results.get_mut(idx)
                {
                    *slot = Some(rep);
                }
            }
            let mut out = Vec::with_capacity(targets.len());
            for (idx, maybe_rep) in results.into_iter().enumerate() {
                if let Some(rep) = maybe_rep {
                    out.push(rep);
                } else if let Some(t) = targets.get(idx) {
                    out.push(ClusterDoctorNodeReport {
                        node_id: t.node_id,
                        hostname: t.hostname.clone(),
                        reachable: false,
                        error: Some("node inspection task terminated unexpectedly".to_owned()),
                        snapshot: None,
                    });
                }
            }
            out
        },
        api_plane_fut
    );

    let report =
        correlate_cluster_doctor(Utc::now(), enriched_cluster_id, ordered_reports, api_plane);

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let finding_codes: Vec<ClusterDoctorFindingCode> =
        report.findings.iter().map(|f| f.code).collect();
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: false,
            action: "host.cluster_doctor.inspected",
            target_type: "workspace",
            target_id: &ctx.ws.workspace_id.to_string(),
            metadata: json!({
                "cluster_id": report.cluster_id,
                "total_nodes": report.total_nodes,
                "reachable_nodes": report.reachable_nodes,
                "unreachable_nodes": report.unreachable_nodes,
                "finding_codes": finding_codes,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    Ok(ok_json(&ctx.req_id, report))
}

async fn load_doctor_targets_and_cluster(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    req: &ClusterDoctorRequest,
    policy: &PolicyEngine,
) -> Result<(Vec<TargetNodeRow>, Option<ClusterId>), AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;

    if let Some(cid) = req.cluster_id {
        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT id FROM clusters WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes'",
        )
        .bind(cid.as_uuid())
        .bind(workspace_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        if exists.is_none() {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::NotFound,
                "Kubernetes cluster not found in workspace",
            ));
        }
    }

    let targets: Vec<TargetNodeRow> = if let Some(ref raw_ids) = req.node_ids {
        if raw_ids.is_empty() || raw_ids.len() > MAX_CLUSTER_DOCTOR_NODES {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                format!("node_ids must contain 1..={MAX_CLUSTER_DOCTOR_NODES} node identifiers"),
            ));
        }
        let mut deduped = Vec::with_capacity(raw_ids.len());
        let mut seen = BTreeSet::new();
        for id in raw_ids {
            if seen.insert(*id) {
                deduped.push(id.as_uuid());
            }
        }
        let rows = sqlx::query(
            "SELECT id, hostname, cluster_id FROM nodes \
             WHERE workspace_id = $1 AND id = ANY($2) \
             ORDER BY hostname ASC, id ASC",
        )
        .bind(workspace_id.as_uuid())
        .bind(deduped.as_slice())
        .fetch_all(&mut *tx)
        .await?;

        if rows.len() != deduped.len() {
            tx.rollback().await?;
            return Err(AppError::new(
                ErrorCode::NotFound,
                "one or more requested nodes were not found in workspace",
            ));
        }
        let mapped = rows
            .into_iter()
            .map(map_target_row)
            .collect::<Result<Vec<_>, _>>()?;
        for t in &mapped {
            let target = PolicyResource::Node {
                node_id: t.node_id,
                cluster_id: t.cluster_id,
            };
            if !policy.allows(Capability::K8sRead, target, WorkspaceRole::Viewer)
                && !policy.allows(Capability::SysopsRead, target, WorkspaceRole::Viewer)
            {
                tx.rollback().await?;
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    "node is outside caller IAM policy scope",
                ));
            }
        }
        mapped
    } else if let Some(cid) = req.cluster_id {
        let bound_rows = sqlx::query(
            "SELECT id, hostname, cluster_id FROM nodes \
             WHERE workspace_id = $1 AND cluster_id = $2 \
             ORDER BY hostname ASC, id ASC LIMIT $3",
        )
        .bind(workspace_id.as_uuid())
        .bind(cid.as_uuid())
        .bind(MAX_CLUSTER_DOCTOR_NODES as i64)
        .fetch_all(&mut *tx)
        .await?;

        let rows = if bound_rows.is_empty()
            && !policy.is_custom_policy_only()
            && policy.allowed_cluster_ids().is_none()
        {
            sqlx::query(
                "SELECT id, hostname, cluster_id FROM nodes \
                 WHERE workspace_id = $1 AND runtime_kind = 'kubernetes' \
                 ORDER BY hostname ASC, id ASC LIMIT $2",
            )
            .bind(workspace_id.as_uuid())
            .bind(MAX_CLUSTER_DOCTOR_NODES as i64)
            .fetch_all(&mut *tx)
            .await?
        } else {
            bound_rows
        };
        rows.into_iter()
            .map(map_target_row)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        let rows = sqlx::query(
            "SELECT id, hostname, cluster_id FROM nodes \
             WHERE workspace_id = $1 AND runtime_kind = 'kubernetes' \
             ORDER BY hostname ASC, id ASC LIMIT $2",
        )
        .bind(workspace_id.as_uuid())
        .bind(MAX_CLUSTER_DOCTOR_NODES as i64)
        .fetch_all(&mut *tx)
        .await?;
        rows.into_iter()
            .map(map_target_row)
            .collect::<Result<Vec<_>, _>>()?
    };

    let resolved_cluster_id = match req
        .cluster_id
        .or_else(|| targets.iter().find_map(|t| t.cluster_id))
    {
        Some(cid) => Some(cid),
        None => {
            let candidate_ids: Vec<Uuid> = sqlx::query_scalar(
                "SELECT id FROM clusters WHERE workspace_id = $1 AND kind = 'kubernetes' \
                 ORDER BY (status = 'healthy') DESC, created_at ASC LIMIT 32",
            )
            .bind(workspace_id.as_uuid())
            .fetch_all(&mut *tx)
            .await?;
            candidate_ids
                .into_iter()
                .map(ClusterId::from_uuid)
                .find(|cid| {
                    policy.allows(
                        Capability::K8sRead,
                        PolicyResource::Cluster {
                            cluster_id: Some(*cid),
                            namespace: None,
                        },
                        WorkspaceRole::Viewer,
                    )
                })
        }
    };

    tx.commit().await?;
    Ok((targets, resolved_cluster_id))
}

fn map_target_row(row: sqlx::postgres::PgRow) -> Result<TargetNodeRow, AppError> {
    let id: Uuid = row.try_get("id")?;
    let hostname: String = row.try_get("hostname")?;
    let cluster_id: Option<Uuid> = row.try_get("cluster_id")?;
    Ok(TargetNodeRow {
        node_id: NodeId::from_uuid(id),
        hostname,
        cluster_id: cluster_id.map(ClusterId::from_uuid),
    })
}

async fn enrich_api_plane(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    cluster_id: ClusterId,
    policy: &PolicyEngine,
) -> ClusterApiPlaneSummary {
    let client = match resolve_workspace_k8s_client_pg(state, workspace_id, Some(cluster_id)).await
    {
        Ok(Some(c)) => c.with_timeouts(K8S_RPC_TIMEOUT, K8S_RPC_TIMEOUT),
        Ok(None) => {
            return ClusterApiPlaneSummary {
                cluster_id,
                api_plane_reachable: false,
                error: Some("cluster configuration unavailable".to_owned()),
                not_ready_nodes: Vec::new(),
                unhealthy_pods: Vec::new(),
                warning_events: Vec::new(),
            };
        }
        Err(err) => {
            return ClusterApiPlaneSummary {
                cluster_id,
                api_plane_reachable: false,
                error: Some(InStreamRedactor::redact_str(err.message())),
                not_ready_nodes: Vec::new(),
                unhealthy_pods: Vec::new(),
                warning_events: Vec::new(),
            };
        }
    };

    let fetch = tokio::time::timeout(K8S_RPC_TIMEOUT, async {
        let (nodes_res, pods_res, events_res) = tokio::join!(
            client.request_json(Method::GET, "/api/v1/nodes?limit=200", None, None),
            client.request_json(Method::GET, "/api/v1/pods?limit=500", None, None),
            client.request_json(Method::GET, "/api/v1/events?limit=200", None, None),
        );
        (nodes_res, pods_res, events_res)
    })
    .await;

    let Ok((nodes_res, pods_res, events_res)) = fetch else {
        return ClusterApiPlaneSummary {
            cluster_id,
            api_plane_reachable: false,
            error: Some("Kubernetes API enrichment timed out".to_owned()),
            not_ready_nodes: Vec::new(),
            unhealthy_pods: Vec::new(),
            warning_events: Vec::new(),
        };
    };

    let nodes_val = match nodes_res {
        Ok((st, val)) if st.is_success() => val,
        Ok((st, _)) => {
            return ClusterApiPlaneSummary {
                cluster_id,
                api_plane_reachable: false,
                error: Some(format!("Kubernetes API returned HTTP {}", st.as_u16())),
                not_ready_nodes: Vec::new(),
                unhealthy_pods: Vec::new(),
                warning_events: Vec::new(),
            };
        }
        Err(err) => {
            return ClusterApiPlaneSummary {
                cluster_id,
                api_plane_reachable: false,
                error: Some(InStreamRedactor::redact_str(err.message())),
                not_ready_nodes: Vec::new(),
                unhealthy_pods: Vec::new(),
                warning_events: Vec::new(),
            };
        }
    };

    let not_ready_nodes = if policy.allows(
        Capability::K8sRead,
        PolicyResource::K8sClusterScoped {
            cluster_id: Some(cluster_id),
        },
        WorkspaceRole::Viewer,
    ) {
        extract_not_ready_nodes(&nodes_val)
    } else {
        Vec::new()
    };
    let unhealthy_pods = match pods_res {
        Ok((st, val)) if st.is_success() => extract_unhealthy_pods(&val, cluster_id, policy),
        _ => Vec::new(),
    };
    let warning_events = match events_res {
        Ok((st, val)) if st.is_success() => extract_warning_events(&val, cluster_id, policy),
        _ => Vec::new(),
    };

    ClusterApiPlaneSummary {
        cluster_id,
        api_plane_reachable: true,
        error: None,
        not_ready_nodes,
        unhealthy_pods,
        warning_events,
    }
}

fn extract_not_ready_nodes(nodes_val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(items) = nodes_val.get("items").and_then(Value::as_array) else {
        return out;
    };
    for node in items {
        let ready = node
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .is_some_and(|conds| {
                conds.iter().any(|c| {
                    c.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("Ready"))
                        && c.get("status")
                            .and_then(Value::as_str)
                            .is_some_and(|s| s.eq_ignore_ascii_case("True"))
                })
            });
        if !ready
            && let Some(name) = node.pointer("/metadata/name").and_then(Value::as_str)
            && out.len() < MAX_ENRICHMENT_ITEMS
        {
            out.push(name.to_owned());
        }
    }
    out
}

fn namespace_allowed(raw_ns: Option<&str>, cluster_id: ClusterId, policy: &PolicyEngine) -> bool {
    raw_ns.is_some_and(|ns| {
        policy.allows(
            Capability::K8sRead,
            PolicyResource::Cluster {
                cluster_id: Some(cluster_id),
                namespace: Some(ns),
            },
            WorkspaceRole::Viewer,
        )
    })
}

fn extract_unhealthy_pods(
    pods_val: &Value,
    cluster_id: ClusterId,
    policy: &PolicyEngine,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(items) = pods_val.get("items").and_then(Value::as_array) else {
        return out;
    };
    for pod in items {
        let raw_ns = pod.pointer("/metadata/namespace").and_then(Value::as_str);
        if !namespace_allowed(raw_ns, cluster_id, policy) {
            continue;
        }
        let phase = pod
            .pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        if phase.eq_ignore_ascii_case("Succeeded") {
            continue;
        }
        let containers_ready = pod
            .pointer("/status/containerStatuses")
            .and_then(Value::as_array)
            .is_none_or(|cs| {
                !cs.is_empty()
                    && cs
                        .iter()
                        .all(|c| c.get("ready").and_then(Value::as_bool) == Some(true))
            });
        let healthy = phase.eq_ignore_ascii_case("Running") && containers_ready;
        if !healthy && out.len() < MAX_ENRICHMENT_ITEMS {
            let ns = raw_ns.unwrap_or("default");
            let name = pod
                .pointer("/metadata/name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            out.push(format!("{ns}/{name} ({phase})"));
        }
    }
    out
}

fn extract_warning_events(
    events_val: &Value,
    cluster_id: ClusterId,
    policy: &PolicyEngine,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(items) = events_val.get("items").and_then(Value::as_array) else {
        return out;
    };
    for ev in items {
        let raw_ns = ev.pointer("/metadata/namespace").and_then(Value::as_str);
        if !namespace_allowed(raw_ns, cluster_id, policy) {
            continue;
        }
        let is_warning = ev
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.eq_ignore_ascii_case("Warning"));
        if !is_warning {
            continue;
        }
        if out.len() >= MAX_ENRICHMENT_ITEMS {
            break;
        }
        let reason = ev
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("Warning");
        let obj = ev
            .pointer("/involvedObject/name")
            .and_then(Value::as_str)
            .unwrap_or("cluster");
        let msg = ev
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let clean = InStreamRedactor::redact_str(&format!("{reason} ({obj}): {msg}"));
        out.push(clean);
    }
    out
}

fn is_cni_or_coredns_name(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("coredns")
        || lower.contains("calico")
        || lower.contains("flannel")
        || lower.contains("cilium")
        || lower.contains("weave")
        || lower.contains("kube-proxy")
}

/// Pure deterministic cross-node correlator producing typed findings and an ordered guided runbook.
pub fn correlate_cluster_doctor(
    checked_at: DateTime<Utc>,
    cluster_id: Option<ClusterId>,
    nodes: Vec<ClusterDoctorNodeReport>,
    api_plane: Option<ClusterApiPlaneSummary>,
) -> ClusterDoctorReportDto {
    let total_nodes = nodes.len();
    let reachable_nodes = nodes.iter().filter(|n| n.reachable).count();
    let unreachable_nodes = total_nodes.saturating_sub(reachable_nodes);

    let mut findings: Vec<ClusterDoctorFindingDto> = Vec::new();
    let mut pre_checks: Vec<GuidedRunbookStepDto> = Vec::new();
    let mut guarded_actions: Vec<GuidedRunbookStepDto> = Vec::new();

    // 1. Offline / unreachable nodes.
    let offline: Vec<&ClusterDoctorNodeReport> = nodes.iter().filter(|n| !n.reachable).collect();
    if !offline.is_empty() {
        let affected: Vec<String> = offline.iter().map(|n| n.hostname.clone()).collect();
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::NodeUnreachable,
            severity: K8sFindingSeverity::Critical,
            title: format!("{} node(s) unreachable over agent tunnel", offline.len()),
            detail: offline
                .iter()
                .map(|n| {
                    format!(
                        "{}: {}",
                        n.hostname,
                        n.error.as_deref().unwrap_or("tunnel disconnected")
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
            affected_nodes: affected,
        });
        for n in &offline {
            pre_checks.push(GuidedRunbookStepDto {
                step_order: 0,
                step_kind: RunbookStepKind::PreCheck,
                title: format!("Verify host connectivity for {}", n.hostname),
                description: "Confirm the host is powered on, network routing to control-plane is healthy, and k8s-agent is connected.".to_owned(),
                target_node_id: Some(n.node_id),
                target_hostname: Some(n.hostname.clone()),
                remediation_action: None,
                systemd_unit: None,
                requires_step_up: false,
                requires_four_eyes: false,
            });
        }
    }

    // 2. Control-plane API (:6443) unreachable.
    let mut api_down_nodes: Vec<String> = Vec::new();
    for n in &nodes {
        let Some(ref snap) = n.snapshot else {
            continue;
        };
        let port_6443_down = snap.ports.iter().any(|p| p.port == 6443 && !p.listening);
        if port_6443_down {
            api_down_nodes.push(n.hostname.clone());
        }
    }
    let api_plane_failed = api_plane.as_ref().is_some_and(|p| !p.api_plane_reachable);
    if !api_down_nodes.is_empty() || api_plane_failed {
        let mut detail_parts = Vec::new();
        if !api_down_nodes.is_empty() {
            detail_parts.push(format!(
                "TCP :6443 not listening on {}",
                api_down_nodes.join(", ")
            ));
        }
        if let Some(ref ap) = api_plane
            && !ap.api_plane_reachable
        {
            detail_parts.push(format!(
                "Control-plane :6443 probe failed: {}",
                ap.error.as_deref().unwrap_or("unreachable")
            ));
        }
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::ControlPlaneApiUnreachable,
            severity: K8sFindingSeverity::Critical,
            title: "Kubernetes API Server (:6443) is unreachable".to_owned(),
            detail: detail_parts.join("; "),
            affected_nodes: api_down_nodes.clone(),
        });
        for n in nodes
            .iter()
            .filter(|n| api_down_nodes.contains(&n.hostname))
        {
            pre_checks.push(GuidedRunbookStepDto {
                step_order: 0,
                step_kind: RunbookStepKind::PreCheck,
                title: format!("Inspect kubelet & apiserver journals on {}", n.hostname),
                description: "Review recent kubelet.service journal output and static pod manifests before restarting control-plane components.".to_owned(),
                target_node_id: Some(n.node_id),
                target_hostname: Some(n.hostname.clone()),
                remediation_action: None,
                systemd_unit: Some("kubelet.service".to_owned()),
                requires_step_up: false,
                requires_four_eyes: false,
            });
        }
    }

    // 3. etcd quorum risk.
    let mut etcd_problem_nodes: Vec<(NodeId, String)> = Vec::new();
    let mut saw_any_etcd_node = false;
    for n in &nodes {
        let Some(ref snap) = n.snapshot else {
            continue;
        };
        let has_etcd_svc = snap
            .services
            .iter()
            .any(|s| s.installed && s.unit.to_ascii_lowercase().starts_with("etcd"));
        let has_etcd_port = snap.ports.iter().any(|p| p.port == 2379);
        let has_etcd_pod = snap
            .static_pods
            .iter()
            .any(|c| c.name.to_ascii_lowercase().contains("etcd"));
        if has_etcd_svc || has_etcd_port || has_etcd_pod {
            saw_any_etcd_node = true;
        }
        let etcd_down = snap
            .findings
            .iter()
            .any(|f| f.code == K8sFindingCode::EtcdInactive)
            || snap.services.iter().any(|s| {
                s.installed
                    && s.unit.to_ascii_lowercase().starts_with("etcd")
                    && !s.active_state.eq_ignore_ascii_case("active")
            })
            || snap.ports.iter().any(|p| p.port == 2379 && !p.listening)
            || snap.static_pods.iter().any(|c| {
                c.name.to_ascii_lowercase().contains("etcd")
                    && !c.state.eq_ignore_ascii_case("running")
                    && !c.state.eq_ignore_ascii_case("container_running")
            });
        if etcd_down {
            etcd_problem_nodes.push((n.node_id, n.hostname.clone()));
        }
    }
    if !etcd_problem_nodes.is_empty() || (saw_any_etcd_node && unreachable_nodes > 0) {
        let mut affected: Vec<String> = etcd_problem_nodes.iter().map(|(_, h)| h.clone()).collect();
        for o in &offline {
            if !affected.contains(&o.hostname) {
                affected.push(o.hostname.clone());
            }
        }
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::EtcdQuorumRisk,
            severity: K8sFindingSeverity::Critical,
            title: "etcd quorum risk detected across cluster nodes".to_owned(),
            detail: format!(
                "{} etcd failure(s) and {} unreachable node(s) threaten Raft majority quorum",
                etcd_problem_nodes.len(),
                unreachable_nodes
            ),
            affected_nodes: affected,
        });
    }

    // 4. PKI expiry & cross-node drift.
    let mut pki_affected: BTreeSet<String> = BTreeSet::new();
    let mut pki_critical = false;
    let mut cert_min_max_days: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut pki_renew_targets: Vec<(NodeId, String)> = Vec::new();
    for n in &nodes {
        let Some(ref snap) = n.snapshot else {
            continue;
        };
        let mut node_needs_pki = false;
        for cert in &snap.pki_certs {
            match cert.status {
                K8sCertHealthStatus::Expired
                | K8sCertHealthStatus::Critical
                | K8sCertHealthStatus::Invalid => {
                    pki_critical = true;
                    node_needs_pki = true;
                    pki_affected.insert(n.hostname.clone());
                }
                K8sCertHealthStatus::ExpiringSoon => {
                    node_needs_pki = true;
                    pki_affected.insert(n.hostname.clone());
                }
                K8sCertHealthStatus::Ok => {}
            }
            if let Some(days) = cert.days_remaining {
                cert_min_max_days
                    .entry(cert.file_name.clone())
                    .and_modify(|(mn, mx)| {
                        *mn = (*mn).min(days);
                        *mx = (*mx).max(days);
                    })
                    .or_insert((days, days));
            }
        }
        if node_needs_pki {
            pki_renew_targets.push((n.node_id, n.hostname.clone()));
        }
    }
    let drift_certs: Vec<String> = cert_min_max_days
        .iter()
        .filter(|(_, (mn, mx))| mx.saturating_sub(*mn) > PKI_DRIFT_SPREAD_DAYS_THRESHOLD)
        .map(|(name, (mn, mx))| format!("{name} ({mn}d..{mx}d)"))
        .collect();
    if !pki_affected.is_empty() || !drift_certs.is_empty() {
        let mut affected: Vec<String> = pki_affected.into_iter().collect();
        if affected.is_empty() {
            affected = nodes
                .iter()
                .filter(|n| n.reachable)
                .map(|n| n.hostname.clone())
                .collect();
        }
        let detail = if drift_certs.is_empty() {
            "One or more Kubernetes PKI certificates are expired, invalid, or expiring soon"
                .to_owned()
        } else {
            format!(
                "Certificate expiry skew exceeds {PKI_DRIFT_SPREAD_DAYS_THRESHOLD} days across nodes: {}",
                drift_certs.join(", ")
            )
        };
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::PkiExpiryDrift,
            severity: if pki_critical {
                K8sFindingSeverity::Critical
            } else {
                K8sFindingSeverity::Warning
            },
            title: "Kubernetes PKI certificate expiry or cross-node drift".to_owned(),
            detail,
            affected_nodes: affected,
        });
    }

    // 5. Control-plane / runtime service inactive (kubelet, containerd).
    let mut kubelet_down: Vec<(NodeId, String)> = Vec::new();
    let mut containerd_down: Vec<(NodeId, String)> = Vec::new();
    for n in &nodes {
        let Some(ref snap) = n.snapshot else {
            continue;
        };
        let k_inactive = snap
            .findings
            .iter()
            .any(|f| f.code == K8sFindingCode::KubeletInactive)
            || snap.services.iter().any(|s| {
                s.unit.to_ascii_lowercase().starts_with("kubelet")
                    && !s.active_state.eq_ignore_ascii_case("active")
            });
        let c_inactive = snap
            .findings
            .iter()
            .any(|f| f.code == K8sFindingCode::ContainerdInactive)
            || snap.services.iter().any(|s| {
                s.unit.to_ascii_lowercase().starts_with("containerd")
                    && !s.active_state.eq_ignore_ascii_case("active")
            });
        if k_inactive {
            kubelet_down.push((n.node_id, n.hostname.clone()));
        }
        if c_inactive {
            containerd_down.push((n.node_id, n.hostname.clone()));
        }
    }
    if !kubelet_down.is_empty() || !containerd_down.is_empty() {
        let mut affected_set = BTreeSet::new();
        for (_, h) in kubelet_down.iter().chain(containerd_down.iter()) {
            affected_set.insert(h.clone());
        }
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::ControlPlaneServiceInactive,
            severity: K8sFindingSeverity::Critical,
            title: "Critical Kubernetes node daemon inactive".to_owned(),
            detail: format!(
                "containerd inactive on {} node(s), kubelet inactive on {} node(s)",
                containerd_down.len(),
                kubelet_down.len()
            ),
            affected_nodes: affected_set.into_iter().collect(),
        });
    }

    // 6. Swap active.
    let swap_nodes: Vec<(NodeId, String)> = nodes
        .iter()
        .filter(|n| n.snapshot.as_ref().is_some_and(|s| s.swap_active))
        .map(|n| (n.node_id, n.hostname.clone()))
        .collect();
    if !swap_nodes.is_empty() {
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::SwapActive,
            severity: K8sFindingSeverity::Warning,
            title: format!("Active Linux swap detected on {} node(s)", swap_nodes.len()),
            detail: "Kubernetes kubelet expects swap disabled unless explicitly configured; active swap can stall node startup.".to_owned(),
            affected_nodes: swap_nodes.iter().map(|(_, h)| h.clone()).collect(),
        });
    }

    // 7. Disk pressure.
    let disk_nodes: Vec<(NodeId, String)> = nodes
        .iter()
        .filter(|n| {
            n.snapshot
                .as_ref()
                .is_some_and(|s| s.disk_checks.iter().any(|d| d.pressure))
        })
        .map(|n| (n.node_id, n.hostname.clone()))
        .collect();
    if !disk_nodes.is_empty() {
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::DiskPressure,
            severity: K8sFindingSeverity::Critical,
            title: format!("Disk pressure detected on {} node(s)", disk_nodes.len()),
            detail:
                "Filesystem usage exceeded kubelet eviction threshold on container/kubelet volumes."
                    .to_owned(),
            affected_nodes: disk_nodes.iter().map(|(_, h)| h.clone()).collect(),
        });
    }

    // 8. CNI / CoreDNS / control-plane pods unhealthy.
    let mut cni_details: Vec<String> = Vec::new();
    let mut cni_affected: BTreeSet<String> = BTreeSet::new();
    if let Some(ref ap) = api_plane {
        for pod in &ap.unhealthy_pods {
            if is_cni_or_coredns_name(pod) {
                cni_details.push(pod.clone());
            }
        }
    }
    for n in &nodes {
        let Some(ref snap) = n.snapshot else {
            continue;
        };
        for c in &snap.static_pods {
            if is_cni_or_coredns_name(&c.name)
                && !c.state.eq_ignore_ascii_case("running")
                && !c.state.eq_ignore_ascii_case("container_running")
            {
                cni_details.push(format!("{}:{} ({})", n.hostname, c.name, c.state));
                cni_affected.insert(n.hostname.clone());
            }
        }
    }
    if !cni_details.is_empty() {
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::CniOrCoreDnsUnhealthy,
            severity: K8sFindingSeverity::Warning,
            title: "CNI networking or CoreDNS pods are unhealthy".to_owned(),
            detail: cni_details.join("; "),
            affected_nodes: cni_affected.into_iter().collect(),
        });
    }

    // Build ordered GuardedAction runbook steps in safe operational order:
    // Swap -> Disk Prune -> PKI Renew -> containerd -> etcd -> kubelet.
    for (nid, host) in &swap_nodes {
        let action = K8sRemediationAction::DisableSwap;
        guarded_actions.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::GuardedAction,
            title: format!("Disable swap on {host}"),
            description:
                "Execute swapoff -a via K8s Node Rescue to satisfy kubelet preflight invariants."
                    .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(action),
            systemd_unit: None,
            requires_step_up: true,
            requires_four_eyes: action.requires_four_eyes(),
        });
    }
    for (nid, host) in &disk_nodes {
        let action = K8sRemediationAction::PruneDeadContainers {
            include_unused_images: false,
        };
        guarded_actions.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::GuardedAction,
            title: format!("Prune dead CRI containers on {host}"),
            description:
                "Reclaim container runtime disk space to clear kubelet DiskPressure condition."
                    .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(action),
            systemd_unit: None,
            requires_step_up: true,
            requires_four_eyes: action.requires_four_eyes(),
        });
    }
    for (nid, host) in &pki_renew_targets {
        let dry_run = K8sRemediationAction::RenewKubeadmCerts { dry_run: true };
        pre_checks.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::PreCheck,
            title: format!("Check kubeadm cert expiration on {host}"),
            description:
                "Run non-mutating kubeadm certs check-expiration before renewing control-plane PKI."
                    .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(dry_run),
            systemd_unit: None,
            requires_step_up: true,
            requires_four_eyes: dry_run.requires_four_eyes(),
        });
        let renew = K8sRemediationAction::RenewKubeadmCerts { dry_run: false };
        guarded_actions.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::GuardedAction,
            title: format!("Renew kubeadm certificates on {host}"),
            description:
                "Renew control-plane X.509 certificates under Step-Up + 4-Eyes peer approval."
                    .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(renew),
            systemd_unit: None,
            requires_step_up: true,
            requires_four_eyes: renew.requires_four_eyes(),
        });
    }
    for (nid, host) in &containerd_down {
        let action = K8sRemediationAction::RestartContainerd;
        guarded_actions.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::GuardedAction,
            title: format!("Restart containerd on {host}"),
            description: "Restore container runtime before restarting kubelet or static pods."
                .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(action),
            systemd_unit: Some("containerd.service".to_owned()),
            requires_step_up: true,
            requires_four_eyes: action.requires_four_eyes(),
        });
    }
    for (nid, host) in &etcd_problem_nodes {
        let action = K8sRemediationAction::RestartEtcd;
        guarded_actions.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::GuardedAction,
            title: format!("Restart etcd on {host}"),
            description:
                "Restart failed etcd member under mandatory 4-Eyes approval to restore quorum."
                    .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(action),
            systemd_unit: Some("etcd.service".to_owned()),
            requires_step_up: true,
            requires_four_eyes: action.requires_four_eyes(),
        });
    }
    for (nid, host) in &kubelet_down {
        let action = K8sRemediationAction::RestartKubelet;
        guarded_actions.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::GuardedAction,
            title: format!("Restart kubelet on {host}"),
            description:
                "Restart kubelet.service to reconcile static control-plane pods and node heartbeat."
                    .to_owned(),
            target_node_id: Some(*nid),
            target_hostname: Some(host.clone()),
            remediation_action: Some(action),
            systemd_unit: Some("kubelet.service".to_owned()),
            requires_step_up: true,
            requires_four_eyes: action.requires_four_eyes(),
        });
    }

    // Healthy fallback when zero findings exist.
    if findings.is_empty() {
        findings.push(ClusterDoctorFindingDto {
            code: ClusterDoctorFindingCode::ClusterHealthy,
            severity: K8sFindingSeverity::Info,
            title: if total_nodes == 0 {
                "No Kubernetes nodes registered in workspace".to_owned()
            } else {
                format!("All {reachable_nodes}/{total_nodes} Kubernetes node(s) report healthy")
            },
            detail: "No control-plane API, etcd, PKI, swap, disk, or daemon faults detected."
                .to_owned(),
            affected_nodes: Vec::new(),
        });
    }

    let mut steps = Vec::with_capacity(pre_checks.len() + guarded_actions.len() + 1);
    steps.extend(pre_checks);
    steps.extend(guarded_actions);
    if !steps.is_empty() {
        steps.push(GuidedRunbookStepDto {
            step_order: 0,
            step_kind: RunbookStepKind::PostCheck,
            title: "Re-run Cluster Doctor & verify Kubernetes API readiness".to_owned(),
            description: "Confirm all nodes report Ready, TCP :6443 responds, and zero critical findings remain.".to_owned(),
            target_node_id: None,
            target_hostname: None,
            remediation_action: None,
            systemd_unit: None,
            requires_step_up: false,
            requires_four_eyes: false,
        });
    }
    for (i, step) in steps.iter_mut().enumerate() {
        step.step_order = u16::try_from(i + 1).unwrap_or(u16::MAX);
    }

    let summary = if findings
        .iter()
        .all(|f| f.code == ClusterDoctorFindingCode::ClusterHealthy)
    {
        "Cluster healthy — no remediation steps required.".to_owned()
    } else {
        format!(
            "Detected {} correlated finding(s) across {total_nodes} node(s); {} ordered runbook step(s) generated.",
            findings.len(),
            steps.len()
        )
    };

    ClusterDoctorReportDto {
        checked_at,
        cluster_id,
        total_nodes,
        reachable_nodes,
        unreachable_nodes,
        api_plane,
        nodes,
        findings,
        runbook: GuidedRunbookDto { summary, steps },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use common::k8s_rescue::{K8sDiskCheck, K8sPkiCertStatus, K8sPortProbe, K8sServiceStatus};

    use super::*;

    fn empty_snap() -> K8sNodeHealthSnapshot {
        K8sNodeHealthSnapshot {
            checked_at: Utc::now(),
            services: vec![
                K8sServiceStatus {
                    unit: "kubelet.service".to_owned(),
                    active_state: "active".to_owned(),
                    sub_state: "running".to_owned(),
                    installed: true,
                    detail: None,
                },
                K8sServiceStatus {
                    unit: "containerd.service".to_owned(),
                    active_state: "active".to_owned(),
                    sub_state: "running".to_owned(),
                    installed: true,
                    detail: None,
                },
            ],
            ports: vec![K8sPortProbe {
                port: 6443,
                label: "apiserver".to_owned(),
                listening: true,
                error: None,
            }],
            swap_active: false,
            swap_entries: Vec::new(),
            disk_checks: vec![K8sDiskCheck {
                path: "/var/lib/kubelet".to_owned(),
                total_bytes: 100,
                available_bytes: 70,
                used_pct: 30.0,
                pressure: false,
            }],
            static_pods: Vec::new(),
            static_pod_diagnostics: Vec::new(),
            etcd_corruption_detail: None,
            crictl_available: true,
            crictl_error: None,
            pki_certs: vec![K8sPkiCertStatus {
                file_name: "apiserver.crt".to_owned(),
                subject: "CN=kube-apiserver".to_owned(),
                not_after: None,
                days_remaining: Some(180),
                status: K8sCertHealthStatus::Ok,
            }],
            pki_dir_present: true,
            journal_tails: Vec::new(),
            findings: Vec::new(),
        }
    }

    #[test]
    fn correlates_offline_and_apiserver_down_into_ordered_runbook() {
        let mut down_snap = empty_snap();
        down_snap.ports[0].listening = false;
        down_snap.swap_active = true;
        down_snap.services[0].active_state = "failed".to_owned();

        let report = correlate_cluster_doctor(
            Utc::now(),
            None,
            vec![
                ClusterDoctorNodeReport {
                    node_id: NodeId::new_v4(),
                    hostname: "cp-1".to_owned(),
                    reachable: false,
                    error: Some("agent tunnel disconnected".to_owned()),
                    snapshot: None,
                },
                ClusterDoctorNodeReport {
                    node_id: NodeId::new_v4(),
                    hostname: "cp-2".to_owned(),
                    reachable: true,
                    error: None,
                    snapshot: Some(down_snap),
                },
            ],
            None,
        );

        assert_eq!(report.total_nodes, 2);
        assert_eq!(report.reachable_nodes, 1);
        assert_eq!(report.unreachable_nodes, 1);
        let codes: Vec<_> = report.findings.iter().map(|f| f.code).collect();
        assert!(codes.contains(&ClusterDoctorFindingCode::NodeUnreachable));
        assert!(codes.contains(&ClusterDoctorFindingCode::ControlPlaneApiUnreachable));
        assert!(codes.contains(&ClusterDoctorFindingCode::ControlPlaneServiceInactive));
        assert!(codes.contains(&ClusterDoctorFindingCode::SwapActive));
        assert!(!codes.contains(&ClusterDoctorFindingCode::ClusterHealthy));
        assert_eq!(
            report.runbook.steps.first().unwrap().step_kind,
            RunbookStepKind::PreCheck
        );
        assert_eq!(
            report.runbook.steps.last().unwrap().step_kind,
            RunbookStepKind::PostCheck
        );
        assert!(report.runbook.steps.iter().any(|s| {
            s.remediation_action == Some(K8sRemediationAction::RestartKubelet) && s.requires_step_up
        }));
    }

    #[test]
    fn healthy_nodes_emit_cluster_healthy_and_empty_runbook() {
        let report = correlate_cluster_doctor(
            Utc::now(),
            None,
            vec![ClusterDoctorNodeReport {
                node_id: NodeId::new_v4(),
                hostname: "cp-ok".to_owned(),
                reachable: true,
                error: None,
                snapshot: Some(empty_snap()),
            }],
            None,
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            report.findings[0].code,
            ClusterDoctorFindingCode::ClusterHealthy
        );
        assert!(report.runbook.steps.is_empty());
    }
}
