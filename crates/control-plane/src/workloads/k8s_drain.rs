//! PDB-Respecting Kubernetes Node Drain with PG16 Distributed Lease & RAII Drop Guard.

use std::net::IpAddr;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::response::IntoResponse;
use common::{Capability, ClusterId, ErrorCode, InStreamRedactor, NodeId, UserId, WorkspaceId};
use http::{Method, StatusCode};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::AppState;
use crate::alerts::maintenance_windows::{
    MaintenanceScopeKind, MaintenanceSourceKind, begin_auto_maintenance_window,
    end_auto_maintenance_window,
};
use crate::approvals::{ACTION_HOST_DRAIN, canonical_payload_sha256};
use crate::auth::policy::{PolicyEngine, PolicyResource};
use crate::auth::{StepUpVerified, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::{release_lease_async, try_acquire_lease_async};
use crate::error::AppError;
use crate::http::ok_json;
use crate::workloads::k8s::{resolve_workspace_k8s_client_pg, validate_k8s_ident};
use crate::workloads::k8s_client::K8sClient;
use crate::workloads::k8s_ops::map_k8s_http_status;
use crate::workloads::rbac_scope::{
    RequestAuditCtx, consume_governance_gates_in_tx, resolve_effective_k8s_cluster_id,
};

pub const MAX_K8S_DRAIN_PODS: usize = 500;
const MIN_DRAIN_TIMEOUT_SECS: u64 = 15;
const MAX_DRAIN_TIMEOUT_SECS: u64 = 240;
const MAX_GRACE_PERIOD_SECS: u32 = 3_600;
const PDB_BACKOFF_SCHEDULE_MS: [u64; 4] = [500, 1_000, 2_000, 4_000];
const PDB_BACKOFF_JITTER_MS: u64 = 150;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct K8sDrainNodeRequest {
    #[serde(default)]
    pub cluster_id: Option<ClusterId>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub ignore_empty_dir: bool,
    #[serde(default)]
    pub force_delete_standalone: bool,
    #[serde(default)]
    pub grace_period_secs: Option<u32>,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DrainPodDisposition {
    Evict,
    Evicted,
    AlreadyGone,
    SkipDaemonset,
    SkipMirror,
    SkipCompleted,
    BlockedEmptyDir,
    BlockedStandalone,
    PdbBlocked,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PodPhaseKind {
    Completed,
    Active,
}

impl PodPhaseKind {
    fn from_k8s_str(raw: &str) -> Self {
        match raw {
            "Succeeded" | "Failed" => Self::Completed,
            _ => Self::Active,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sDrainPodResultDto {
    pub namespace: String,
    pub name: String,
    pub disposition: DrainPodDisposition,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sNodeDrainResponse {
    pub node_name: String,
    pub dry_run: bool,
    pub cordoned: bool,
    pub evicted_count: usize,
    pub skipped_count: usize,
    pub pdb_blocked_count: usize,
    pub failed_count: usize,
    pub timed_out: bool,
    pub pods: Vec<K8sDrainPodResultDto>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct DrainExecutionOpts {
    pub ignore_empty_dir: bool,
    pub force_delete_standalone: bool,
    pub grace_period_secs: Option<u32>,
    pub timeout_secs: u64,
}

#[derive(Clone, Copy)]
struct OwnedDrainAuditCtx {
    workspace_id: WorkspaceId,
    actor_user_id: UserId,
    request_id: Option<Uuid>,
    ip_addr: Option<IpAddr>,
    used_totp: bool,
}

/// RAII Drop guard releasing a `k8s_node_drain_lease` even on task cancellation or unwind.
pub(crate) struct K8sDrainLeaseGuard {
    pool: PgPool,
    lease_key: String,
    owner_id: Uuid,
    armed: bool,
}

impl K8sDrainLeaseGuard {
    pub(crate) fn new(pool: PgPool, lease_key: String, owner_id: Uuid) -> Self {
        Self {
            pool,
            lease_key,
            owner_id,
            armed: true,
        }
    }

    pub(crate) async fn release_now(mut self) {
        self.armed = false;
        release_drain_lease_with_warn(&self.pool, &self.lease_key, self.owner_id).await;
    }
}

impl Drop for K8sDrainLeaseGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let pool = self.pool.clone();
        let key = self.lease_key.clone();
        let owner = self.owner_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                release_drain_lease_with_warn(&pool, &key, owner).await;
            });
        }
    }
}

async fn release_drain_lease_with_warn(pool: &PgPool, key: &str, owner: Uuid) {
    if let Err(err) = release_lease_async(pool, key, owner).await {
        tracing::warn!(
            error = ?err,
            lease_key = %key,
            owner_id = %owner,
            "failed releasing k8s node drain lease"
        );
    }
}

pub(crate) fn k8s_drain_lease_key(
    ws: WorkspaceId,
    cluster_id: Option<ClusterId>,
    node_name: &str,
) -> String {
    let cluster_key = cluster_id.map_or_else(|| "default".to_owned(), |c| c.to_string());
    format!("k8s_node_drain_lease:{ws}:{cluster_key}:{node_name}")
}

#[derive(Debug, Clone)]
struct ClassifiedPod {
    namespace: String,
    name: String,
    disposition: DrainPodDisposition,
    reason: Option<String>,
}

fn classify_pod_for_drain(
    pod: &Value,
    node_name: &str,
    ignore_empty_dir: bool,
    force_delete_standalone: bool,
) -> Result<Option<ClassifiedPod>, AppError> {
    if pod.pointer("/spec/nodeName").and_then(Value::as_str) != Some(node_name) {
        return Ok(None);
    }
    let Some(raw_name) = pod.pointer("/metadata/name").and_then(Value::as_str) else {
        return Ok(None);
    };
    let name = validate_k8s_ident(raw_name, "pod name")?;
    let raw_ns = pod
        .pointer("/metadata/namespace")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let namespace = validate_k8s_ident(raw_ns, "pod namespace")?;

    let is_mirror = pod
        .pointer("/metadata/annotations/kubernetes.io~1config.mirror")
        .is_some();
    if is_mirror {
        return Ok(Some(ClassifiedPod {
            namespace,
            name,
            disposition: DrainPodDisposition::SkipMirror,
            reason: Some("static mirror pod".to_owned()),
        }));
    }

    let owner_refs = pod
        .pointer("/metadata/ownerReferences")
        .and_then(Value::as_array);
    let is_daemonset = owner_refs.is_some_and(|refs| {
        refs.iter()
            .any(|r| r.get("kind").and_then(Value::as_str) == Some("DaemonSet"))
    });
    if is_daemonset {
        return Ok(Some(ClassifiedPod {
            namespace,
            name,
            disposition: DrainPodDisposition::SkipDaemonset,
            reason: Some("DaemonSet-managed pod".to_owned()),
        }));
    }

    let phase = PodPhaseKind::from_k8s_str(
        pod.pointer("/status/phase")
            .and_then(Value::as_str)
            .unwrap_or_default(),
    );
    if phase == PodPhaseKind::Completed {
        return Ok(Some(ClassifiedPod {
            namespace,
            name,
            disposition: DrainPodDisposition::SkipCompleted,
            reason: Some("completed pod".to_owned()),
        }));
    }

    let has_empty_dir = pod
        .pointer("/spec/volumes")
        .and_then(Value::as_array)
        .is_some_and(|vols| vols.iter().any(|v| v.get("emptyDir").is_some()));
    if has_empty_dir && !ignore_empty_dir {
        return Ok(Some(ClassifiedPod {
            namespace,
            name,
            disposition: DrainPodDisposition::BlockedEmptyDir,
            reason: Some(
                "pod uses emptyDir local storage; set ignore_empty_dir=true to evict".to_owned(),
            ),
        }));
    }

    let is_standalone = owner_refs.is_none_or(Vec::is_empty);
    if is_standalone && !force_delete_standalone {
        return Ok(Some(ClassifiedPod {
            namespace,
            name,
            disposition: DrainPodDisposition::BlockedStandalone,
            reason: Some("unmanaged standalone pod without ownerReferences; set force_delete_standalone=true to evict".to_owned()),
        }));
    }

    Ok(Some(ClassifiedPod {
        namespace,
        name,
        disposition: DrainPodDisposition::Evict,
        reason: None,
    }))
}

async fn list_and_classify_node_pods(
    client: &K8sClient,
    node_name: &str,
    ignore_empty_dir: bool,
    force_delete_standalone: bool,
) -> Result<Vec<ClassifiedPod>, AppError> {
    let pods_path = format!(
        "/api/v1/pods?fieldSelector=spec.nodeName%3D{node_name}&limit={MAX_K8S_DRAIN_PODS}"
    );
    let (pst, pval) = client
        .request_json(Method::GET, &pods_path, None, None)
        .await?;
    if !pst.is_success() {
        return Err(map_k8s_http_status(pst, &pval, "list node pods"));
    }
    let mut classified = Vec::new();
    if let Some(items) = pval.get("items").and_then(Value::as_array) {
        for pod in items.iter().take(MAX_K8S_DRAIN_PODS) {
            if let Some(c) =
                classify_pod_for_drain(pod, node_name, ignore_empty_dir, force_delete_standalone)?
            {
                classified.push(c);
            }
        }
    }
    Ok(classified)
}

fn find_blockers(pods: &[ClassifiedPod]) -> Vec<Value> {
    pods.iter()
        .filter(|p| {
            matches!(
                p.disposition,
                DrainPodDisposition::BlockedEmptyDir | DrainPodDisposition::BlockedStandalone
            )
        })
        .map(|p| {
            json!({
                "namespace": p.namespace,
                "name": p.name,
                "disposition": p.disposition,
                "reason": p.reason,
            })
        })
        .collect()
}

fn build_dry_run_response(
    node_name: String,
    classified: Vec<ClassifiedPod>,
) -> K8sNodeDrainResponse {
    let mut skipped_count = 0usize;
    let mut pods = Vec::with_capacity(classified.len());
    for p in classified {
        if matches!(
            p.disposition,
            DrainPodDisposition::SkipDaemonset
                | DrainPodDisposition::SkipMirror
                | DrainPodDisposition::SkipCompleted
        ) {
            skipped_count += 1;
        }
        pods.push(K8sDrainPodResultDto {
            namespace: p.namespace,
            name: p.name,
            disposition: p.disposition,
            reason: p.reason,
            attempts: 0,
        });
    }
    K8sNodeDrainResponse {
        node_name,
        dry_run: true,
        cordoned: false,
        evicted_count: 0,
        skipped_count,
        pdb_blocked_count: 0,
        failed_count: 0,
        timed_out: false,
        pods,
    }
}

async fn execute_drain_loop(
    client: &K8sClient,
    node_name: &str,
    opts: DrainExecutionOpts,
) -> Result<K8sNodeDrainResponse, AppError> {
    let cordon_body = serde_json::to_vec(&json!({ "spec": { "unschedulable": true } }))
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encode cordon patch"))?;
    let (cst, cval) = client
        .request_json(
            Method::PATCH,
            &format!("/api/v1/nodes/{node_name}"),
            Some("application/strategic-merge-patch+json"),
            Some(cordon_body),
        )
        .await?;
    if !cst.is_success() {
        return Err(map_k8s_http_status(cst, &cval, "cordon node"));
    }

    let classified = list_and_classify_node_pods(
        client,
        node_name,
        opts.ignore_empty_dir,
        opts.force_delete_standalone,
    )
    .await?;

    let mut finished_pods: Vec<K8sDrainPodResultDto> = Vec::with_capacity(classified.len());
    let mut pending: Vec<(ClassifiedPod, u32)> = Vec::new();
    let mut skipped_count = 0usize;
    let mut evicted_count = 0usize;
    let mut failed_count = 0usize;

    for pod in classified {
        match pod.disposition {
            DrainPodDisposition::Evict => pending.push((pod, 0)),
            DrainPodDisposition::SkipDaemonset
            | DrainPodDisposition::SkipMirror
            | DrainPodDisposition::SkipCompleted => {
                skipped_count += 1;
                finished_pods.push(K8sDrainPodResultDto {
                    namespace: pod.namespace,
                    name: pod.name,
                    disposition: pod.disposition,
                    reason: pod.reason,
                    attempts: 0,
                });
            }
            other => {
                failed_count += 1;
                finished_pods.push(K8sDrainPodResultDto {
                    namespace: pod.namespace,
                    name: pod.name,
                    disposition: other,
                    reason: pod.reason,
                    attempts: 0,
                });
            }
        }
    }

    let deadline = Instant::now() + Duration::from_secs(opts.timeout_secs);
    let mut retry_round: usize = 0;
    let mut timed_out = false;

    while !pending.is_empty() {
        let mut next_pending: Vec<(ClassifiedPod, u32)> = Vec::new();
        for (pod, prev_attempts) in pending {
            let attempts = prev_attempts.saturating_add(1);
            let mut evict_payload = json!({
                "apiVersion": "policy/v1",
                "kind": "Eviction",
                "metadata": { "name": pod.name, "namespace": pod.namespace }
            });
            if let Some(grace) = opts.grace_period_secs
                && let Some(obj) = evict_payload.as_object_mut()
            {
                obj.insert(
                    "deleteOptions".to_owned(),
                    json!({ "gracePeriodSeconds": grace }),
                );
            }
            let evict_body = serde_json::to_vec(&evict_payload).map_err(|_| {
                AppError::new(ErrorCode::InternalError, "failed to encode eviction")
            })?;
            let path = format!(
                "/api/v1/namespaces/{}/pods/{}/eviction",
                pod.namespace, pod.name
            );
            let (est, eval) = client
                .request_json(
                    Method::POST,
                    &path,
                    Some("application/json"),
                    Some(evict_body),
                )
                .await?;

            if est.is_success() {
                evicted_count += 1;
                finished_pods.push(K8sDrainPodResultDto {
                    namespace: pod.namespace,
                    name: pod.name,
                    disposition: DrainPodDisposition::Evicted,
                    reason: None,
                    attempts,
                });
            } else if est == StatusCode::NOT_FOUND {
                evicted_count += 1;
                finished_pods.push(K8sDrainPodResultDto {
                    namespace: pod.namespace,
                    name: pod.name,
                    disposition: DrainPodDisposition::AlreadyGone,
                    reason: Some("pod already terminated".to_owned()),
                    attempts,
                });
            } else if est == StatusCode::TOO_MANY_REQUESTS {
                next_pending.push((pod, attempts));
            } else {
                failed_count += 1;
                let msg = eval
                    .get("message")
                    .and_then(Value::as_str)
                    .map(InStreamRedactor::redact_str)
                    .unwrap_or_else(|| format!("eviction returned HTTP {}", est.as_u16()));
                finished_pods.push(K8sDrainPodResultDto {
                    namespace: pod.namespace,
                    name: pod.name,
                    disposition: DrainPodDisposition::Failed,
                    reason: Some(msg),
                    attempts,
                });
            }
        }

        if next_pending.is_empty() {
            pending = next_pending;
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            timed_out = true;
            pending = next_pending;
            break;
        }
        let base_ms = PDB_BACKOFF_SCHEDULE_MS[retry_round.min(PDB_BACKOFF_SCHEDULE_MS.len() - 1)];
        let jitter_ms = rand::thread_rng().gen_range(0..=PDB_BACKOFF_JITTER_MS);
        let sleep_dur = Duration::from_millis(base_ms + jitter_ms).min(deadline - now);
        tokio::time::sleep(sleep_dur).await;
        retry_round = retry_round.saturating_add(1);
        pending = next_pending;
    }

    let pdb_blocked_count = pending.len();
    for (pod, attempts) in pending {
        finished_pods.push(K8sDrainPodResultDto {
            namespace: pod.namespace,
            name: pod.name,
            disposition: DrainPodDisposition::PdbBlocked,
            reason: Some("eviction blocked by PodDisruptionBudget until drain timeout".to_owned()),
            attempts,
        });
    }

    Ok(K8sNodeDrainResponse {
        node_name: node_name.to_owned(),
        dry_run: false,
        cordoned: true,
        evicted_count,
        skipped_count,
        pdb_blocked_count,
        failed_count,
        timed_out,
        pods: finished_pods,
    })
}

/// Looks up the registered workspace Kubernetes `nodes.id` matching `k8s_node_name`
/// (`runtime_kind = 'kubernetes'`, exact `cluster_id` prioritized via `DESC NULLS LAST`)
/// and verifies caller authorization on `PolicyResource::Node` before returning `Some`.
pub(crate) async fn lookup_k8s_node_row_id(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    cluster_id: Option<ClusterId>,
    k8s_node_name: &str,
    policy: &PolicyEngine,
    cap: Capability,
    min_role: WorkspaceRole,
) -> Result<Option<NodeId>, AppError> {
    let trimmed = k8s_node_name.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let matched = if let Some(cid) = cluster_id {
        sqlx::query(
            "SELECT id, cluster_id FROM nodes \
             WHERE workspace_id = $1 \
               AND runtime_kind = 'kubernetes' \
               AND lower(hostname) = lower($2) \
               AND (cluster_id = $3 OR cluster_id IS NULL) \
             ORDER BY (cluster_id = $3) DESC NULLS LAST, created_at ASC \
             LIMIT 1",
        )
        .bind(workspace_id.as_uuid())
        .bind(trimmed)
        .bind(cid.as_uuid())
        .fetch_optional(&mut *tx)
        .await?
    } else {
        sqlx::query(
            "SELECT id, cluster_id FROM nodes \
             WHERE workspace_id = $1 \
               AND runtime_kind = 'kubernetes' \
               AND lower(hostname) = lower($2) \
             ORDER BY created_at ASC LIMIT 1",
        )
        .bind(workspace_id.as_uuid())
        .bind(trimmed)
        .fetch_optional(&mut *tx)
        .await?
    };
    tx.commit().await?;
    let Some(row) = matched else {
        return Ok(None);
    };
    let node_id = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
    let matched_cid = row
        .try_get::<Option<Uuid>, _>("cluster_id")?
        .map(ClusterId::from_uuid);
    if !policy.allows(
        cap,
        PolicyResource::Node {
            node_id,
            cluster_id: matched_cid,
        },
        min_role,
    ) {
        return Ok(None);
    }
    Ok(Some(node_id))
}

async fn open_k8s_auto_drain_window(
    state: &AppState,
    workspace_id: WorkspaceId,
    node_row_id: NodeId,
    k8s_node_name: &str,
    actor_id: Option<UserId>,
) -> Result<Uuid, AppError> {
    let duration_secs =
        i32::try_from(state.config.auto_maintenance_drain_duration.as_secs()).unwrap_or(i32::MAX);
    begin_auto_maintenance_window(
        &state.pool,
        workspace_id,
        MaintenanceScopeKind::Node,
        Some(node_row_id.as_uuid()),
        MaintenanceSourceKind::AutoDrain,
        &format!("Auto-drain K8s node {k8s_node_name}"),
        &format!(
            "Automatic maintenance window during Kubernetes node drain (node={k8s_node_name})"
        ),
        duration_secs,
        actor_id,
    )
    .await
}

async fn cancel_k8s_auto_drain_window_in_pool(pool: &PgPool, workspace_id: WorkspaceId, wid: Uuid) {
    if let Err(err) = end_auto_maintenance_window(pool, workspace_id, wid).await {
        tracing::warn!(
            workspace_id = %workspace_id,
            window_id = %wid,
            error = ?err,
            "failed cancelling auto_drain maintenance window after K8s drain failure"
        );
    }
}

/// Shared leased drain executor used by both `POST /api/v1/workloads/k8s/nodes/{name}/drain` and legacy `POST /api/v1/hosts/{id}/drain`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_k8s_node_drain_leased(
    state: &AppState,
    workspace_id: WorkspaceId,
    cluster_id: Option<ClusterId>,
    client: K8sClient,
    node_name: String,
    opts: DrainExecutionOpts,
    auto_drain_node: Option<(NodeId, Option<UserId>)>,
) -> Result<K8sNodeDrainResponse, AppError> {
    let node_name = validate_k8s_ident(&node_name, "node name")?;
    let lease_key = k8s_drain_lease_key(workspace_id, cluster_id, &node_name);
    let lease_owner = Uuid::new_v4();
    let acquired = try_acquire_lease_async(
        &state.pool,
        &lease_key,
        lease_owner,
        state.config.timings.k8s_node_drain_lease_ttl,
    )
    .await?;
    if !acquired {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("Kubernetes node '{node_name}' drain is already in progress"),
        ));
    }
    let guard = K8sDrainLeaseGuard::new(state.pool.clone(), lease_key, lease_owner);
    let auto_window = match auto_drain_node {
        Some((nid, actor_id)) => {
            match open_k8s_auto_drain_window(state, workspace_id, nid, &node_name, actor_id).await {
                Ok(wid) => Some((state.pool.clone(), workspace_id, wid)),
                Err(err) => {
                    guard.release_now().await;
                    return Err(err);
                }
            }
        }
        None => None,
    };
    spawn_guarded_drain(client, node_name, opts, guard, None, auto_window).await
}

async fn spawn_guarded_drain(
    client: K8sClient,
    node_name: String,
    opts: DrainExecutionOpts,
    guard: K8sDrainLeaseGuard,
    audit: Option<(AppState, ClusterId, OwnedDrainAuditCtx)>,
    auto_window: Option<(PgPool, WorkspaceId, Uuid)>,
) -> Result<K8sNodeDrainResponse, AppError> {
    let panic_cleanup_window = auto_window.clone();
    let handle = tokio::spawn(async move {
        let lease_guard = guard;
        let result = execute_drain_loop(&client, &node_name, opts).await;
        if result.is_err()
            && let Some((pool, ws_id, wid)) = auto_window
        {
            cancel_k8s_auto_drain_window_in_pool(&pool, ws_id, wid).await;
        }
        if let (Ok(resp), Some((st, cid, actx))) = (&result, audit) {
            let target_id = format!("{cid}:node:{node_name}");
            if let Ok(mut tx) = begin_workspace_tx(&st.pool, actx.workspace_id).await {
                if let Err(err) = record_audit_event(
                    &mut tx,
                    st.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: actx.workspace_id,
                        actor_user_id: Some(actx.actor_user_id),
                        request_id: actx.request_id,
                        step_up: actx.used_totp,
                        action: "k8s.node.drained",
                        target_type: "k8s_resource",
                        target_id: &target_id,
                        metadata: json!({
                            "cluster_id": cid,
                            "node": node_name,
                            "cordoned": resp.cordoned,
                            "evicted_count": resp.evicted_count,
                            "skipped_count": resp.skipped_count,
                            "pdb_blocked_count": resp.pdb_blocked_count,
                            "failed_count": resp.failed_count,
                            "timed_out": resp.timed_out,
                        }),
                        ip_addr: actx.ip_addr,
                    },
                )
                .await
                {
                    tracing::warn!(error = ?err, "failed recording k8s.node.drained audit event");
                } else if let Err(err) = tx.commit().await {
                    tracing::warn!(error = ?err, "failed committing k8s.node.drained audit tx");
                }
            }
        }
        lease_guard.release_now().await;
        result
    });

    match handle.await {
        Ok(res) => res,
        Err(err) => {
            if let Some((pool, ws_id, wid)) = panic_cleanup_window {
                cancel_k8s_auto_drain_window_in_pool(&pool, ws_id, wid).await;
            }
            tracing::error!(error = ?err, "k8s node drain task aborted unexpectedly");
            Err(AppError::new(
                ErrorCode::InternalError,
                "Kubernetes node drain task terminated unexpectedly",
            ))
        }
    }
}

/// `POST /api/v1/workloads/k8s/nodes/{name}/drain` (`long_ops_router` `300s`, `admin` + cluster-wide scope + PG lease).
#[tracing::instrument(skip(state, ctx, raw_body), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id, node = %raw_name))]
pub async fn drain_k8s_node_handler(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    Path(raw_name): Path<String>,
    raw_body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    ctx.policy
        .require_any_scope(Capability::K8sWrite, WorkspaceRole::Admin)?;
    ctx.policy.require_workspace_admin()?;
    let node_name = validate_k8s_ident(&raw_name, "node name")?;
    let req: K8sDrainNodeRequest = if raw_body.iter().all(|b| b.is_ascii_whitespace()) {
        K8sDrainNodeRequest::default()
    } else {
        serde_json::from_slice(&raw_body).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid node drain JSON body: {err}"),
            )
        })?
    };

    if let Some(grace) = req.grace_period_secs
        && grace > MAX_GRACE_PERIOD_SECS
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("grace_period_secs must be between 0 and {MAX_GRACE_PERIOD_SECS}"),
        ));
    }
    let timeout_secs = req.timeout_secs.unwrap_or_else(|| {
        state
            .config
            .timings
            .k8s_node_drain_default_timeout
            .as_secs()
    });
    if !(MIN_DRAIN_TIMEOUT_SECS..=MAX_DRAIN_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "timeout_secs must be between {MIN_DRAIN_TIMEOUT_SECS} and {MAX_DRAIN_TIMEOUT_SECS}"
            ),
        ));
    }

    let cluster_id = resolve_effective_k8s_cluster_id(&state, ctx.ws.workspace_id, req.cluster_id)
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?;
    ctx.policy.require_k8s_cluster_scoped(
        Capability::K8sWrite,
        Some(cluster_id),
        WorkspaceRole::Admin,
    )?;
    let client = resolve_workspace_k8s_client_pg(&state, ctx.ws.workspace_id, Some(cluster_id))
        .await?
        .ok_or_else(|| {
            AppError::new(
                ErrorCode::NotFound,
                "no Kubernetes cluster configured in workspace",
            )
        })?
        .with_mutation_timeout();

    if req.dry_run {
        let classified = list_and_classify_node_pods(
            &client,
            &node_name,
            req.ignore_empty_dir,
            req.force_delete_standalone,
        )
        .await?;
        return Ok(ok_json(
            &ctx.req_id,
            build_dry_run_response(node_name, classified),
        ));
    }

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_DRAIN, &node_name)),
    )
    .await?;

    let lease_key = k8s_drain_lease_key(ctx.ws.workspace_id, Some(cluster_id), &node_name);
    let lease_owner = Uuid::new_v4();
    let acquired = try_acquire_lease_async(
        &state.pool,
        &lease_key,
        lease_owner,
        state.config.timings.k8s_node_drain_lease_ttl,
    )
    .await?;
    if !acquired {
        return Err(AppError::new(
            ErrorCode::Conflict,
            format!("Kubernetes node '{node_name}' drain is already in progress"),
        ));
    }
    let guard = K8sDrainLeaseGuard::new(state.pool.clone(), lease_key, lease_owner);

    // Check emptyDir / standalone blockers BEFORE consuming Step-Up/4-Eyes or cordoning.
    let pre_classified = match list_and_classify_node_pods(
        &client,
        &node_name,
        req.ignore_empty_dir,
        req.force_delete_standalone,
    )
    .await
    {
        Ok(pods) => pods,
        Err(err) => {
            guard.release_now().await;
            return Err(err);
        }
    };
    let blockers = find_blockers(&pre_classified);
    if !blockers.is_empty() {
        guard.release_now().await;
        return Err(AppError::new(
            ErrorCode::UnprocessableEntity,
            format!(
                "drain blocked by {} pod(s) with local emptyDir or standalone ownership",
                blockers.len()
            ),
        )
        .with_details(json!({ "blocked_pods": blockers })));
    }

    let approval_sha = canonical_payload_sha256(&json!({
        "action": "drain",
        "cluster_id": cluster_id,
        "node": node_name,
        "ignore_empty_dir": req.ignore_empty_dir,
        "force_delete_standalone": req.force_delete_standalone,
        "grace_period_secs": req.grace_period_secs,
        "timeout_secs": timeout_secs,
    }));
    let used_totp = match consume_governance_gates_in_tx(
        &state,
        &ctx,
        ACTION_HOST_DRAIN,
        &node_name,
        Some((ACTION_HOST_DRAIN, &approval_sha)),
        peeked.used_totp,
    )
    .await
    {
        Ok(u) => u,
        Err(err) => {
            guard.release_now().await;
            return Err(err);
        }
    };

    let matched_node_row_id = match lookup_k8s_node_row_id(
        &state.pool,
        ctx.ws.workspace_id,
        Some(cluster_id),
        &node_name,
        &ctx.policy,
        Capability::K8sWrite,
        WorkspaceRole::Admin,
    )
    .await
    {
        Ok(opt) => opt,
        Err(err) => {
            guard.release_now().await;
            return Err(err);
        }
    };
    let auto_window = match matched_node_row_id {
        Some(nid) => match open_k8s_auto_drain_window(
            &state,
            ctx.ws.workspace_id,
            nid,
            &node_name,
            Some(ctx.auth.user_id),
        )
        .await
        {
            Ok(wid) => Some((state.pool.clone(), ctx.ws.workspace_id, wid)),
            Err(err) => {
                guard.release_now().await;
                return Err(err);
            }
        },
        None => None,
    };

    let opts = DrainExecutionOpts {
        ignore_empty_dir: req.ignore_empty_dir,
        force_delete_standalone: req.force_delete_standalone,
        grace_period_secs: req.grace_period_secs,
        timeout_secs,
    };
    let audit_ctx = OwnedDrainAuditCtx {
        workspace_id: ctx.ws.workspace_id,
        actor_user_id: ctx.auth.user_id,
        request_id: ctx.req_id.as_uuid(),
        ip_addr: ctx.ip_addr,
        used_totp,
    };
    let resp = spawn_guarded_drain(
        client,
        node_name,
        opts,
        guard,
        Some((state.clone(), cluster_id, audit_ctx)),
        auto_window,
    )
    .await?;

    Ok(ok_json(&ctx.req_id, resp))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn classifies_daemonset_mirror_completed_emptydir_standalone_and_evictable_pods() {
        let ds = json!({
            "metadata": { "name": "ds-1", "namespace": "kube-system", "ownerReferences": [{ "kind": "DaemonSet" }] },
            "spec": { "nodeName": "w1" },
            "status": { "phase": "Running" }
        });
        assert_eq!(
            classify_pod_for_drain(&ds, "w1", false, false)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::SkipDaemonset
        );

        let mirror = json!({
            "metadata": { "name": "apiserver", "namespace": "kube-system", "annotations": { "kubernetes.io/config.mirror": "1" } },
            "spec": { "nodeName": "w1" },
            "status": { "phase": "Running" }
        });
        assert_eq!(
            classify_pod_for_drain(&mirror, "w1", false, false)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::SkipMirror
        );

        let completed = json!({
            "metadata": { "name": "job-1", "namespace": "default" },
            "spec": { "nodeName": "w1" },
            "status": { "phase": "Succeeded" }
        });
        assert_eq!(
            classify_pod_for_drain(&completed, "w1", false, false)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::SkipCompleted
        );

        let empty_dir = json!({
            "metadata": { "name": "cache-0", "namespace": "default", "ownerReferences": [{ "kind": "ReplicaSet" }] },
            "spec": { "nodeName": "w1", "volumes": [{ "name": "tmp", "emptyDir": {} }] },
            "status": { "phase": "Running" }
        });
        assert_eq!(
            classify_pod_for_drain(&empty_dir, "w1", false, false)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::BlockedEmptyDir
        );
        assert_eq!(
            classify_pod_for_drain(&empty_dir, "w1", true, false)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::Evict
        );

        let standalone = json!({
            "metadata": { "name": "solo-pod", "namespace": "default" },
            "spec": { "nodeName": "w1" },
            "status": { "phase": "Running" }
        });
        assert_eq!(
            classify_pod_for_drain(&standalone, "w1", false, false)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::BlockedStandalone
        );
        assert_eq!(
            classify_pod_for_drain(&standalone, "w1", false, true)
                .unwrap()
                .unwrap()
                .disposition,
            DrainPodDisposition::Evict
        );
    }
}
