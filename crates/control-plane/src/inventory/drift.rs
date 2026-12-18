//! Stage 3 M5 Host & Cluster Configuration Baseline Drift Detection (`/api/v1/hosts/drift*`).

#![deny(unsafe_code)]

use std::time::Duration;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use axum::http::Method;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::redactor::InStreamRedactor;
use common::{
    AgentCommand, AgentResponse, Capability, CaptureHostBaselineRequest, ClusterId, ErrorCode,
    IncidentId, NodeId, WorkspaceId,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_DRIFT_ACCEPT, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::ha::event_bus::publish_system_event;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::workloads::k8s::resolve_workspace_k8s_client_pg;
use crate::workloads::rbac_scope::RequestAuditCtx;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const MAX_DRIFT_LIST: i64 = 100;
const MAX_DIFF_ITEMS: usize = 256;
const MAX_K8S_DRIFT_ITEMS: usize = 100;
const DRIFT_RPC_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftTargetKind {
    Node,
    Cluster,
}

impl DriftTargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Cluster => "cluster",
        }
    }

    pub fn parse_db(raw: &str) -> Option<Self> {
        match raw {
            "node" => Some(Self::Node),
            "cluster" => Some(Self::Cluster),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckDriftRequest {
    pub target_kind: DriftTargetKind,
    pub target_id: Uuid,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcceptDriftBaselineRequest {
    #[serde(default)]
    pub expected_observed_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftDiffEntry {
    pub path: String,
    pub expected: Value,
    pub actual: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct DriftBaselineDto {
    pub id: Uuid,
    pub workspace_id: WorkspaceId,
    pub target_kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<NodeId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cluster_id: Option<ClusterId>,
    pub target_name: String,
    pub baseline_sha256: String,
    pub baseline_json: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observed_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_observed_json: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_diff_json: Option<Value>,
    pub drift_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Computes sorted deterministic field-level differences between `expected` and `actual` JSON values.
pub fn compute_json_diffs(expected: &Value, actual: &Value) -> Vec<DriftDiffEntry> {
    let mut diffs = Vec::new();
    collect_diffs("", expected, actual, &mut diffs);
    diffs.sort_by(|a, b| a.path.cmp(&b.path));
    diffs
}

fn collect_diffs(path: &str, expected: &Value, actual: &Value, out: &mut Vec<DriftDiffEntry>) {
    if out.len() >= MAX_DIFF_ITEMS || expected == actual {
        return;
    }
    match (expected, actual) {
        (Value::Object(exp_map), Value::Object(act_map)) => {
            let mut keys: Vec<&String> = exp_map.keys().chain(act_map.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match (exp_map.get(k), act_map.get(k)) {
                    (Some(ev), Some(av)) => collect_diffs(&child_path, ev, av, out),
                    (Some(ev), None) => out.push(DriftDiffEntry {
                        path: child_path,
                        expected: ev.clone(),
                        actual: Value::Null,
                    }),
                    (None, Some(av)) => out.push(DriftDiffEntry {
                        path: child_path,
                        expected: Value::Null,
                        actual: av.clone(),
                    }),
                    (None, None) => {}
                }
                if out.len() >= MAX_DIFF_ITEMS {
                    return;
                }
            }
        }
        _ => {
            let display_path = if path.is_empty() {
                "$".to_owned()
            } else {
                path.to_owned()
            };
            out.push(DriftDiffEntry {
                path: display_path,
                expected: expected.clone(),
                actual: actual.clone(),
            });
        }
    }
}

struct CriticalHidsNotification {
    incident_id: IncidentId,
    title: String,
    summary: String,
    opened_at: DateTime<Utc>,
    raw_settings: Option<Value>,
}

fn is_critical_hids_drift_path(path: &str) -> bool {
    path == "fim_files"
        || path.starts_with("fim_files.")
        || path == "wildcard_listeners"
        || path.starts_with("wildcard_listeners.")
        || path == "privileged_containers"
        || path.starts_with("privileged_containers.")
}

fn canonical_sha256_value(val: &Value) -> Result<String, AppError> {
    let bytes = serde_json::to_vec(val)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode baseline JSON"))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

async fn capture_node_baseline(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_id: NodeId,
) -> Result<(Value, String), AppError> {
    let cmd = AgentCommand::CaptureHostBaseline(CaptureHostBaselineRequest {
        include_docker: true,
    });
    match state
        .tunnel_hub
        .dispatch_rpc_in_workspace(workspace_id, node_id, cmd, DRIFT_RPC_TIMEOUT)
        .await?
    {
        AgentResponse::HostBaseline(snap) => {
            let val = snap.canonical_json_value().map_err(AppError::from)?;
            let sha = snap.canonical_sha256_hex().map_err(AppError::from)?;
            Ok((val, sha))
        }
        AgentResponse::Error { code, message } => {
            Err(AppError::new(code, InStreamRedactor::redact_str(&message)))
        }
        _ => Err(AppError::new(
            ErrorCode::InternalError,
            "unexpected agent response for CaptureHostBaseline",
        )),
    }
}

async fn capture_cluster_baseline(
    state: &AppState,
    workspace_id: WorkspaceId,
    cluster_id: ClusterId,
) -> Result<(Value, String), AppError> {
    let client = resolve_workspace_k8s_client_pg(state, workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "Kubernetes cluster not found in workspace",
            )
        })?;

    let (ver_st, ver_val) = client
        .request_json(Method::GET, "/version", None, None)
        .await?;
    if !ver_st.is_success() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!("cluster /version returned HTTP {}", ver_st.as_u16()),
        ));
    }
    let git_version = ver_val
        .get("gitVersion")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    let (ns_st, ns_val) = client
        .request_json(
            Method::GET,
            &format!("/api/v1/namespaces?limit={MAX_K8S_DRIFT_ITEMS}"),
            None,
            None,
        )
        .await?;
    if !ns_st.is_success() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!(
                "cluster /api/v1/namespaces returned HTTP {}",
                ns_st.as_u16()
            ),
        ));
    }
    let mut namespaces: Vec<String> = ns_val
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(Value::as_str)
                        .map(str::to_owned)
                })
                .collect()
        })
        .unwrap_or_default();
    namespaces.sort();

    let (nd_st, nd_val) = client
        .request_json(
            Method::GET,
            &format!("/api/v1/nodes?limit={MAX_K8S_DRIFT_ITEMS}"),
            None,
            None,
        )
        .await?;
    if !nd_st.is_success() {
        return Err(AppError::new(
            ErrorCode::AgentUnreachable,
            format!("cluster /api/v1/nodes returned HTTP {}", nd_st.as_u16()),
        ));
    }
    let mut nodes: Vec<(String, String, String)> = nd_val
        .get("items")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let name = item
                        .get("metadata")
                        .and_then(|m| m.get("name"))
                        .and_then(Value::as_str)?
                        .to_owned();
                    let info = item.get("status").and_then(|s| s.get("nodeInfo"));
                    let kubelet = info
                        .and_then(|i| i.get("kubeletVersion"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let os_img = info
                        .and_then(|i| i.get("osImage"))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    Some((name, kubelet, os_img))
                })
                .collect()
        })
        .unwrap_or_default();
    nodes.sort_by(|a, b| a.0.cmp(&b.0));

    let node_vals: Vec<Value> = nodes
        .into_iter()
        .map(|(name, kubelet_version, os_image)| {
            json!({
                "kubelet_version": kubelet_version,
                "name": name,
                "os_image": os_image,
            })
        })
        .collect();

    let canonical = json!({
        "git_version": git_version,
        "namespaces": namespaces,
        "nodes": node_vals,
    });
    let sha = canonical_sha256_value(&canonical)?;
    Ok((canonical, sha))
}

fn map_drift_row(
    row: &sqlx::postgres::PgRow,
    target_name: String,
) -> Result<DriftBaselineDto, AppError> {
    Ok(DriftBaselineDto {
        id: row.try_get("id")?,
        workspace_id: WorkspaceId::from_uuid(row.try_get("workspace_id")?),
        target_kind: row.try_get("target_kind")?,
        node_id: row
            .try_get::<Option<Uuid>, _>("node_id")?
            .map(NodeId::from_uuid),
        cluster_id: row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(ClusterId::from_uuid),
        target_name,
        baseline_sha256: row.try_get("baseline_sha256")?,
        baseline_json: row.try_get("baseline_json")?,
        last_observed_sha256: row.try_get("last_observed_sha256")?,
        last_observed_json: row.try_get("last_observed_json")?,
        last_diff_json: row.try_get("last_diff_json")?,
        drift_status: row.try_get("drift_status")?,
        last_error: row.try_get("last_error")?,
        checked_at: row.try_get("checked_at")?,
        approved_by: row.try_get("approved_by")?,
        created_at: row.try_get("created_at")?,
        updated_at: row.try_get("updated_at")?,
    })
}

async fn resolve_drift_incident_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    fingerprint: &str,
) -> Result<Vec<IncidentId>, AppError> {
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE incidents SET status = 'resolved', resolved_at = now() \
         WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved' \
         RETURNING id",
    )
    .bind(workspace_id.as_uuid())
    .bind(fingerprint)
    .fetch_all(&mut **tx)
    .await?;
    Ok(ids.into_iter().map(IncidentId::from_uuid).collect())
}

/// `GET /api/v1/hosts/drift` (`viewer+`) — Lists baseline drift records in the workspace.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn list_drift_baselines(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsRead, WorkspaceRole::Viewer)?;
    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT d.id, d.workspace_id, d.target_kind, d.node_id, d.cluster_id, \
                n.cluster_id AS node_cluster_id, \
                d.baseline_sha256, d.baseline_json, d.last_observed_sha256, \
                d.last_observed_json, d.last_diff_json, d.drift_status, d.last_error, \
                d.checked_at, d.approved_by, d.created_at, d.updated_at, \
                COALESCE(n.hostname, c.name, d.id::text) AS target_name \
         FROM config_drift_baselines d \
         LEFT JOIN nodes n ON n.id = d.node_id AND n.workspace_id = d.workspace_id \
         LEFT JOIN clusters c ON c.id = d.cluster_id AND c.workspace_id = d.workspace_id \
         WHERE d.workspace_id = $1 \
         ORDER BY d.updated_at DESC \
         LIMIT $2",
    )
    .bind(ws.workspace_id.as_uuid())
    .bind(MAX_DRIFT_LIST)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let name: String = row.try_get("target_name")?;
        let dto = map_drift_row(row, name)?;
        let node_cluster = row
            .try_get::<Option<Uuid>, _>("node_cluster_id")?
            .map(ClusterId::from_uuid);
        let allowed = match DriftTargetKind::parse_db(&dto.target_kind) {
            Some(DriftTargetKind::Node) => dto.node_id.is_some_and(|nid| {
                policy.allows(
                    Capability::HostsRead,
                    PolicyResource::Node {
                        node_id: nid,
                        cluster_id: node_cluster,
                    },
                    WorkspaceRole::Viewer,
                )
            }),
            Some(DriftTargetKind::Cluster) => policy.allows(
                Capability::HostsRead,
                PolicyResource::Cluster {
                    cluster_id: dto.cluster_id,
                    namespace: None,
                },
                WorkspaceRole::Viewer,
            ),
            None => false,
        };
        if allowed {
            out.push(dto);
        }
    }
    Ok(ok_json(&req_id, json!({ "items": out })))
}

/// `POST /api/v1/hosts/drift/check` (`operator+`) — Captures host or cluster config baseline and detects drift.
#[tracing::instrument(skip(state, payload_res), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn check_drift(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    payload_res: Result<Json<CheckDriftRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_any_scope(Capability::HostsWrite, WorkspaceRole::Operator)?;
    let payload = map_json_rejection(payload_res)?;
    match payload.target_kind {
        DriftTargetKind::Node => {
            policy
                .require_node_lookup(
                    &state,
                    Capability::HostsWrite,
                    NodeId::from_uuid(payload.target_id),
                    WorkspaceRole::Operator,
                )
                .await?;
        }
        DriftTargetKind::Cluster => {
            policy.require_cluster(
                Capability::HostsWrite,
                Some(ClusterId::from_uuid(payload.target_id)),
                None,
                WorkspaceRole::Operator,
            )?;
        }
    }

    // Short TX 1: verify target belongs to workspace before any network/tunnel RPC.
    let mut tx1 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let target_name: Option<String> = match payload.target_kind {
        DriftTargetKind::Node => {
            sqlx::query_scalar("SELECT hostname FROM nodes WHERE id = $1 AND workspace_id = $2")
                .bind(payload.target_id)
                .bind(ws.workspace_id.as_uuid())
                .fetch_optional(&mut *tx1)
                .await?
        }
        DriftTargetKind::Cluster => sqlx::query_scalar(
            "SELECT name FROM clusters WHERE id = $1 AND workspace_id = $2 AND kind = 'kubernetes'",
        )
        .bind(payload.target_id)
        .bind(ws.workspace_id.as_uuid())
        .fetch_optional(&mut *tx1)
        .await?,
    };
    tx1.commit().await?;

    let Some(target_name) = target_name else {
        return Err(AppError::new(
            ErrorCode::NotFound,
            "drift check target not found in workspace",
        ));
    };

    let capture_res = match payload.target_kind {
        DriftTargetKind::Node => {
            capture_node_baseline(
                &state,
                ws.workspace_id,
                NodeId::from_uuid(payload.target_id),
            )
            .await
        }
        DriftTargetKind::Cluster => {
            capture_cluster_baseline(
                &state,
                ws.workspace_id,
                ClusterId::from_uuid(payload.target_id),
            )
            .await
        }
    };

    let now = Utc::now();
    let (observed_json, observed_sha) = match capture_res {
        Ok(pair) => pair,
        Err(err) => {
            let redacted = InStreamRedactor::redact_str(err.message());
            let mut err_tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
            sqlx::query(
                "UPDATE config_drift_baselines \
                 SET drift_status = 'error', last_error = $1, checked_at = $2, updated_at = now() \
                 WHERE workspace_id = $3 AND (node_id = $4 OR cluster_id = $4)",
            )
            .bind(&redacted)
            .bind(now)
            .bind(ws.workspace_id.as_uuid())
            .bind(payload.target_id)
            .execute(&mut *err_tx)
            .await?;
            err_tx.commit().await?;
            return Err(err);
        }
    };

    let mut tx2 = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = match payload.target_kind {
        DriftTargetKind::Node => {
            sqlx::query(
                "SELECT id, baseline_sha256, baseline_json FROM config_drift_baselines \
                 WHERE workspace_id = $1 AND node_id = $2 FOR UPDATE",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(payload.target_id)
            .fetch_optional(&mut *tx2)
            .await?
        }
        DriftTargetKind::Cluster => {
            sqlx::query(
                "SELECT id, baseline_sha256, baseline_json FROM config_drift_baselines \
                 WHERE workspace_id = $1 AND cluster_id = $2 FOR UPDATE",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(payload.target_id)
            .fetch_optional(&mut *tx2)
            .await?
        }
    };

    let fp = format!(
        "config-drift:{}:{}",
        payload.target_kind.as_str(),
        payload.target_id
    );
    let node_opt = (payload.target_kind == DriftTargetKind::Node)
        .then(|| NodeId::from_uuid(payload.target_id));
    let cluster_opt = (payload.target_kind == DriftTargetKind::Cluster)
        .then(|| ClusterId::from_uuid(payload.target_id));
    let mut post_events = Vec::new();
    let mut critical_hids_notify: Option<CriticalHidsNotification> = None;

    let saved_row = if let Some(ex) = existing {
        let base_id: Uuid = ex.try_get("id")?;
        let base_sha: String = ex.try_get("baseline_sha256")?;
        let base_json: Value = ex.try_get("baseline_json")?;
        let (status, diff_json) = if base_sha == observed_sha {
            for inc_id in resolve_drift_incident_in_tx(&mut tx2, ws.workspace_id, &fp).await? {
                post_events.push(SystemEvent::IncidentResolved {
                    workspace_id: ws.workspace_id,
                    incident_id: inc_id,
                });
            }
            ("in_sync", Value::Array(Vec::new()))
        } else {
            let diffs = compute_json_diffs(&base_json, &observed_json);
            let is_critical_hids = diffs.iter().any(|d| is_critical_hids_drift_path(&d.path));
            let severity_enum = if is_critical_hids {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let diff_val = serde_json::to_value(&diffs).unwrap_or_else(|_| json!([]));
            let inc_cand = IncidentId::new_v4();
            let title = if is_critical_hids {
                format!(
                    "Critical host integrity/exposure tamper detected on '{}' ({})",
                    target_name,
                    payload.target_kind.as_str()
                )
            } else {
                format!(
                    "Configuration drift detected on '{}' ({})",
                    target_name,
                    payload.target_kind.as_str()
                )
            };
            let summary = if is_critical_hids {
                format!(
                    "{} baseline difference(s) including FIM/wildcard-listener/privileged-container tamper ({})",
                    diffs.len(),
                    &observed_sha[..12]
                )
            } else {
                format!(
                    "{} configuration difference(s) detected against approved baseline ({})",
                    diffs.len(),
                    &observed_sha[..12]
                )
            };
            let prev_severity: Option<AlertSeverity> = sqlx::query_scalar::<_, String>(
                "SELECT severity FROM incidents \
                 WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved' \
                 LIMIT 1",
            )
            .bind(ws.workspace_id.as_uuid())
            .bind(&fp)
            .fetch_optional(&mut *tx2)
            .await?
            .and_then(|s| s.parse::<AlertSeverity>().ok());

            let inc_row = sqlx::query(
                "INSERT INTO incidents \
                 (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                 VALUES ($1, $2, NULL, $3, $4, $5, 'open', $6, $7, now()) \
                 ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' \
                 DO UPDATE SET \
                     severity = CASE WHEN EXCLUDED.severity = 'critical' THEN 'critical' ELSE incidents.severity END, \
                     title = EXCLUDED.title, \
                     summary = EXCLUDED.summary \
                 RETURNING id, opened_at, (xmax = 0) AS inserted",
            )
            .bind(inc_cand.as_uuid())
            .bind(ws.workspace_id.as_uuid())
            .bind(node_opt.map(|n| n.as_uuid()))
            .bind(&fp)
            .bind(severity_enum.as_str())
            .bind(&title)
            .bind(&summary)
            .fetch_one(&mut *tx2)
            .await?;
            let inc_id = IncidentId::from_uuid(inc_row.try_get("id")?);
            let opened_at: DateTime<Utc> = inc_row.try_get("opened_at")?;
            let inserted: bool = inc_row.try_get("inserted")?;
            let escalated_to_critical =
                is_critical_hids && prev_severity != Some(AlertSeverity::Critical);
            if inserted || escalated_to_critical {
                post_events.push(SystemEvent::IncidentFired(IncidentEventPayload {
                    workspace_id: ws.workspace_id,
                    incident_id: inc_id,
                    rule_id: None,
                    node_id: node_opt,
                    severity: severity_enum,
                    fingerprint: fp.clone(),
                }));
            }
            if is_critical_hids && (inserted || escalated_to_critical) {
                let in_cooldown =
                    crate::alerts::security_incidents::is_security_incident_in_cooldown_in_tx(
                        &mut tx2,
                        ws.workspace_id,
                        &fp,
                        inc_id,
                        state.config.auth.security_incident_notify_cooldown_secs,
                    )
                    .await?;
                if !in_cooldown {
                    let ws_settings_opt: Option<sqlx::types::Json<Value>> =
                        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                            .bind(ws.workspace_id.as_uuid())
                            .fetch_optional(&mut *tx2)
                            .await?;
                    critical_hids_notify = Some(CriticalHidsNotification {
                        incident_id: inc_id,
                        title,
                        summary,
                        opened_at,
                        raw_settings: Some(ws_settings_opt.map_or_else(|| json!({}), |j| j.0)),
                    });
                }
            }
            ("drifted", diff_val)
        };

        sqlx::query(
            "UPDATE config_drift_baselines \
             SET last_observed_sha256 = $1, last_observed_json = $2, last_diff_json = $3, \
                 drift_status = $4, last_error = NULL, checked_at = $5, updated_at = now() \
             WHERE id = $6 AND workspace_id = $7 \
             RETURNING id, workspace_id, target_kind, node_id, cluster_id, \
                       baseline_sha256, baseline_json, last_observed_sha256, \
                       last_observed_json, last_diff_json, drift_status, last_error, \
                       checked_at, approved_by, created_at, updated_at",
        )
        .bind(&observed_sha)
        .bind(&observed_json)
        .bind(&diff_json)
        .bind(status)
        .bind(now)
        .bind(base_id)
        .bind(ws.workspace_id.as_uuid())
        .fetch_one(&mut *tx2)
        .await?
    } else {
        let base_id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO config_drift_baselines \
             (id, workspace_id, target_kind, node_id, cluster_id, baseline_sha256, baseline_json, \
              last_observed_sha256, last_observed_json, last_diff_json, drift_status, checked_at, approved_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $6, $7, '[]'::jsonb, 'in_sync', $8, $9) \
             RETURNING id, workspace_id, target_kind, node_id, cluster_id, \
                       baseline_sha256, baseline_json, last_observed_sha256, \
                       last_observed_json, last_diff_json, drift_status, last_error, \
                       checked_at, approved_by, created_at, updated_at",
        )
        .bind(base_id)
        .bind(ws.workspace_id.as_uuid())
        .bind(payload.target_kind.as_str())
        .bind(node_opt.map(|n| n.as_uuid()))
        .bind(cluster_opt.map(|c| c.as_uuid()))
        .bind(&observed_sha)
        .bind(&observed_json)
        .bind(now)
        .bind(auth.user_id.as_uuid())
        .fetch_one(&mut *tx2)
        .await?
    };

    let dto = map_drift_row(&saved_row, target_name)?;
    record_audit_event(
        &mut tx2,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "drift.baseline.check",
            target_type: "config_drift_baseline",
            target_id: &dto.id.to_string(),
            metadata: json!({
                "target_kind": dto.target_kind,
                "drift_status": dto.drift_status,
                "observed_sha256": observed_sha,
            }),
            ip_addr,
        },
    )
    .await?;
    tx2.commit().await?;

    for ev in post_events {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            ev,
        )
        .await;
    }

    if let Some(notif) = critical_hids_notify {
        crate::alerts::security_incidents::dispatch_security_incident_notifications(
            &state,
            ws.workspace_id,
            notif.incident_id,
            node_opt,
            fp,
            crate::alerts::security_incidents::SecurityIncidentKind::HostFimOrExposureTamper,
            notif.title,
            notif.summary,
            Some(dto.target_name.clone()),
            notif.opened_at,
            notif.raw_settings,
        )
        .await;
    }

    Ok(ok_json(&req_id, dto))
}

/// `POST /api/v1/hosts/drift/{id}/accept` (`operator+`) — Promotes current observed state to approved baseline
/// enforcing `LES-012` Step-Up (`drift.accept_baseline`) + 4-Eyes (`ACTION_DRIFT_ACCEPT`) when enabled.
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, baseline_id = %id))]
pub async fn accept_drift_baseline(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(id): Path<Uuid>,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_workspace(Capability::HostsWrite, WorkspaceRole::Operator)?;
    let target_binding = id.to_string();

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DRIFT_ACCEPT, &target_binding)),
    )
    .await?;

    let payload: AcceptDriftBaselineRequest =
        if raw_body.is_empty() || raw_body.iter().all(|b| b.is_ascii_whitespace()) {
            AcceptDriftBaselineRequest::default()
        } else {
            serde_json::from_slice(&raw_body).map_err(|err| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    format!("invalid baseline accept payload: {err}"),
                )
            })?
        };
    if let Some(ref exp_sha) = payload.expected_observed_sha256
        && (exp_sha.len() != 64 || !exp_sha.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "expected_observed_sha256 must be a 64-character SHA-256 hex digest",
        ));
    }

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let row = sqlx::query(
        "SELECT d.target_kind, d.node_id, d.cluster_id, d.last_observed_sha256, d.last_observed_json, \
                COALESCE(n.hostname, c.name, d.id::text) AS target_name \
         FROM config_drift_baselines d \
         LEFT JOIN nodes n ON n.id = d.node_id AND n.workspace_id = d.workspace_id \
         LEFT JOIN clusters c ON c.id = d.cluster_id AND c.workspace_id = d.workspace_id \
         WHERE d.id = $1 AND d.workspace_id = $2 \
         FOR UPDATE OF d",
    )
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "configuration drift baseline not found",
        ));
    };

    let target_kind: String = row.try_get("target_kind")?;
    let node_id: Option<Uuid> = row.try_get("node_id")?;
    let cluster_id: Option<Uuid> = row.try_get("cluster_id")?;
    let target_name: String = row.try_get("target_name")?;
    let observed_sha: Option<String> = row.try_get("last_observed_sha256")?;
    let observed_json: Option<Value> = row.try_get("last_observed_json")?;
    let (Some(obs_sha), Some(obs_json)) = (observed_sha, observed_json) else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "no observed snapshot available to promote as baseline",
        ));
    };

    if let Some(ref expected_sha) = payload.expected_observed_sha256
        && !expected_sha.eq_ignore_ascii_case(&obs_sha)
    {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::Conflict,
            "observed drift snapshot changed since review; refresh drift diff before accepting",
        ));
    }

    let approval_sha = canonical_payload_sha256(&json!({
        "baseline_id": id,
        "observed_sha256": obs_sha,
    }));
    let approval_audit = match consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_DRIFT_ACCEPT,
        &target_binding,
        &approval_sha,
        peeked.used_totp,
    )
    .await
    {
        Ok(audit) => audit,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    let updated = sqlx::query(
        "UPDATE config_drift_baselines \
         SET baseline_sha256 = $1, baseline_json = $2, last_diff_json = '[]'::jsonb, \
             drift_status = 'in_sync', last_error = NULL, approved_by = $3, updated_at = now() \
         WHERE id = $4 AND workspace_id = $5 \
         RETURNING id, workspace_id, target_kind, node_id, cluster_id, \
                   baseline_sha256, baseline_json, last_observed_sha256, \
                   last_observed_json, last_diff_json, drift_status, last_error, \
                   checked_at, approved_by, created_at, updated_at",
    )
    .bind(&obs_sha)
    .bind(&obs_json)
    .bind(ctx.auth.user_id.as_uuid())
    .bind(id)
    .bind(ctx.ws.workspace_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    let target_uuid = node_id.or(cluster_id).unwrap_or(id);
    let fp = format!("config-drift:{target_kind}:{target_uuid}");
    let resolved_ids = resolve_drift_incident_in_tx(&mut tx, ctx.ws.workspace_id, &fp).await?;

    let step_up = match StepUpVerified::consume_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_DRIFT_ACCEPT, &target_binding)),
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            tx.rollback().await?;
            return Err(err);
        }
    };

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "drift.baseline.accept",
            target_type: "config_drift_baseline",
            target_id: &target_binding,
            metadata: json!({
                "target_kind": target_kind,
                "accepted_sha256": obs_sha,
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    if let Some(audit) = approval_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    for incident_id in resolved_ids {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            SystemEvent::IncidentResolved {
                workspace_id: ctx.ws.workspace_id,
                incident_id,
            },
        )
        .await;
    }

    Ok(ok_json(&ctx.req_id, map_drift_row(&updated, target_name)?))
}

/// `DELETE /api/v1/hosts/drift/{id}` (`operator+`) — Removes a baseline and auto-resolves open drift incident.
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, baseline_id = %id))]
pub async fn delete_drift_baseline(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
    Path(id): Path<Uuid>,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::HostsWrite, WorkspaceRole::Operator)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let row = sqlx::query(
        "DELETE FROM config_drift_baselines \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING target_kind, node_id, cluster_id",
    )
    .bind(id)
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(row) = row else {
        tx.rollback().await?;
        return Err(AppError::new(
            ErrorCode::NotFound,
            "configuration drift baseline not found",
        ));
    };

    let target_kind: String = row.try_get("target_kind")?;
    let node_id: Option<Uuid> = row.try_get("node_id")?;
    let cluster_id: Option<Uuid> = row.try_get("cluster_id")?;
    let target_uuid = node_id.or(cluster_id).unwrap_or(id);
    let fp = format!("config-drift:{target_kind}:{target_uuid}");
    let resolved_ids = resolve_drift_incident_in_tx(&mut tx, ws.workspace_id, &fp).await?;

    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: false,
            action: "drift.baseline.delete",
            target_type: "config_drift_baseline",
            target_id: &id.to_string(),
            metadata: json!({ "target_kind": target_kind, "target_id": target_uuid }),
            ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    for incident_id in resolved_ids {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            SystemEvent::IncidentResolved {
                workspace_id: ws.workspace_id,
                incident_id,
            },
        )
        .await;
    }

    Ok(ok_json(&req_id, json!({ "id": id, "deleted": true })))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::compute_json_diffs;

    #[test]
    fn compute_json_diffs_sorts_deterministically_and_handles_nested_and_missing_keys() {
        let baseline = json!({
            "kernel_release": "6.8.0",
            "sysctl": {
                "net.ipv4.ip_forward": "1",
                "fs.file-max": "2097152"
            },
            "systemd_units": {
                "docker.service": "active",
                "old.service": "active"
            }
        });
        let observed = json!({
            "kernel_release": "6.8.0",
            "sysctl": {
                "net.ipv4.ip_forward": "0",
                "fs.file-max": "2097152"
            },
            "systemd_units": {
                "docker.service": "active",
                "new.service": "active"
            }
        });
        let diffs = compute_json_diffs(&baseline, &observed);
        assert_eq!(diffs.len(), 3);
        assert_eq!(diffs[0].path, "sysctl.net.ipv4.ip_forward");
        assert_eq!(diffs[0].expected, json!("1"));
        assert_eq!(diffs[0].actual, json!("0"));
        assert_eq!(diffs[1].path, "systemd_units.new.service");
        assert_eq!(diffs[1].expected, json!(null));
        assert_eq!(diffs[1].actual, json!("active"));
        assert_eq!(diffs[2].path, "systemd_units.old.service");
        assert_eq!(diffs[2].expected, json!("active"));
        assert_eq!(diffs[2].actual, json!(null));
    }
}
