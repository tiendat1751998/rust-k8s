//! Stage 12 Multi-Host Fleet SysOps REST handlers
//! (`/api/v1/sysops/fleet/systemd`, `/api/v1/sysops/fleet/packages`).
//!
//! Enforces strict pre-flight per-node IAM authorization across ALL target nodes BEFORE consuming
//! single-use Step-Up or 4-Eyes governance tokens, permanent anti-brick systemd & APT package
//! denylists (`403 FORBIDDEN`), bounded `Semaphore(8)` fan-out over `1..=32` deduped nodes,
//! per-node PG16 `ephemeral_tokens` CAS leases with RAII Drop release guards, and structured
//! `started`/`completed` cryptographic audit trails.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use axum::response::IntoResponse;
use common::{
    AgentCommand, AgentResponse, AptUpgradeMode, Capability, ErrorCode, GovernanceMode,
    HostPackagesOpResult, HostPackagesSnapshot, InStreamRedactor, ListHostPackagesRequest,
    MAX_APT_UPGRADE_PACKAGES, NodeId, RefreshAptIndexRequest, SystemdAction,
    UpgradeHostPackagesRequest, ValidatedUnitName, is_permanently_denied_systemd_unit,
    validate_debian_package_name,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::AppState;
use crate::alerts::rules::map_json_rejection;
use crate::approvals::{
    ACTION_HOST_PACKAGES_MUTATE, ACTION_HOST_SYSTEMD_STOP, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance,
    consume_mandatory_four_eyes_defer_audit_in_tx_with_governance,
};
use crate::auth::rbac::StepUpVerified;
use crate::auth::{PolicyResource, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::ephemeral::try_acquire_lease_async;
use crate::error::AppError;
use crate::http::ok_json;
use crate::inventory::k8s_rescue::{node_rescue_lease_key, release_lease_with_warn};
use crate::inventory::sysops::{
    AuditContextOwned, SysOpsLeaseKind, map_sysops_agent_err, release_sysops_lease_with_warn,
};
use crate::workloads::docker_exec::{map_agent_err, unexpected_resp_err};
use crate::workloads::rbac_scope::RequestAuditCtx;

pub const ACTION_HOST_FLEET_SYSTEMD_STEP_UP: &str = "host.fleet_systemd_op";
const MAX_FLEET_SYSOPS_NODES: usize = 32;
const MAX_RAW_NODE_IDS_LEN: usize = 128;
const FLEET_SYSOPS_FANOUT_CONCURRENCY: usize = 8;

const PERMANENT_APT_EXACT_DENYLIST: &[&str] = &["ssh"];
const PERMANENT_APT_PREFIX_DENYLIST: &[&str] = &[
    "k8s-agent",
    "k8s-control-plane",
    "openssh",
    "sshd",
    "systemd",
    "ufw",
    "iptables",
    "nftables",
    "dbus",
];

/// Returns `true` when `raw_pkg` (stripping optional `:arch` suffix) is permanently denied from remote APT mutation.
pub fn is_permanently_denied_apt_package(raw_pkg: &str) -> bool {
    let base = raw_pkg
        .split(':')
        .next()
        .unwrap_or(raw_pkg)
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    PERMANENT_APT_EXACT_DENYLIST.contains(&base.as_str())
        || PERMANENT_APT_PREFIX_DENYLIST
            .iter()
            .any(|prefix| base.starts_with(prefix))
}

/// Canonical `snake_case` wire string for [`SystemdAction`].
pub const fn systemd_action_str(action: SystemdAction) -> &'static str {
    match action {
        SystemdAction::Start => "start",
        SystemdAction::Stop => "stop",
        SystemdAction::Restart => "restart",
        SystemdAction::Status => "status",
    }
}

/// Deterministic Step-Up / 4-Eyes target binding for `POST /api/v1/sysops/fleet/systemd`.
pub fn fleet_systemd_target_binding(
    unit: &str,
    action: SystemdAction,
    node_ids: &[NodeId],
) -> String {
    let hash16 = sorted_nodes_sha256_prefix16(node_ids);
    format!("{}:{}:{hash16}", unit.trim(), systemd_action_str(action))
}

/// Deterministic Step-Up / 4-Eyes target binding for `POST /api/v1/sysops/fleet/packages`.
pub fn fleet_packages_target_binding(op_kind: &str, node_ids: &[NodeId]) -> String {
    let hash16 = sorted_nodes_sha256_prefix16(node_ids);
    format!("{}:{hash16}", op_kind.trim())
}

fn sorted_nodes_sha256_prefix16(node_ids: &[NodeId]) -> String {
    let mut sorted: Vec<String> = node_ids.iter().map(ToString::to_string).collect();
    sorted.sort();
    sorted.dedup();
    let full = hex::encode(Sha256::digest(sorted.join(",").as_bytes()));
    full[..16].to_owned()
}

/// Request payload for `POST /api/v1/sysops/fleet/systemd`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetSystemdRequest {
    pub node_ids: Vec<NodeId>,
    pub unit: String,
    pub action: SystemdAction,
}

/// Per-node outcome returned by `POST /api/v1/sysops/fleet/systemd`.
#[derive(Debug, Clone, Serialize)]
pub struct FleetSystemdNodeResultDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated response returned by `POST /api/v1/sysops/fleet/systemd`.
#[derive(Debug, Clone, Serialize)]
pub struct FleetSystemdResponse {
    pub unit: String,
    pub action: SystemdAction,
    pub total_nodes: usize,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub results: Vec<FleetSystemdNodeResultDto>,
    pub warnings: Vec<String>,
}

/// Tagged operation selector for `POST /api/v1/sysops/fleet/packages`.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum FleetPackagesOp {
    Inspect,
    RefreshIndex,
    UpgradeSecurity,
    UpgradeSelected { packages: Vec<String> },
}

impl FleetPackagesOp {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::RefreshIndex => "refresh_index",
            Self::UpgradeSecurity => "upgrade_security",
            Self::UpgradeSelected { .. } => "upgrade_selected",
        }
    }
}

/// Request payload for `POST /api/v1/sysops/fleet/packages`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetPackagesRequest {
    pub node_ids: Vec<NodeId>,
    pub op: FleetPackagesOp,
}

/// Per-node outcome returned by `POST /api/v1/sysops/fleet/packages`.
#[derive(Debug, Clone, Serialize)]
pub struct FleetPackagesNodeResultDto {
    pub node_id: NodeId,
    pub hostname: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<HostPackagesSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_result: Option<HostPackagesOpResult>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregated response returned by `POST /api/v1/sysops/fleet/packages`.
#[derive(Debug, Clone, Serialize)]
pub struct FleetPackagesResponse {
    pub op: String,
    pub total_nodes: usize,
    pub succeeded_count: usize,
    pub failed_count: usize,
    pub total_upgradable: u64,
    pub security_upgradable: u64,
    pub reboot_required_nodes: usize,
    pub results: Vec<FleetPackagesNodeResultDto>,
    pub warnings: Vec<String>,
}

struct NodeLeaseDropGuard {
    pool: sqlx::PgPool,
    lease_key: String,
    lease_owner: Uuid,
    is_apt: bool,
    released: bool,
}

impl NodeLeaseDropGuard {
    async fn release_now(mut self) {
        self.released = true;
        if self.is_apt {
            release_sysops_lease_with_warn(&self.pool, &self.lease_key, self.lease_owner).await;
        } else {
            release_lease_with_warn(&self.pool, &self.lease_key, self.lease_owner).await;
        }
    }
}

impl Drop for NodeLeaseDropGuard {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let pool = self.pool.clone();
        let lease_key = self.lease_key.clone();
        let lease_owner = self.lease_owner;
        let is_apt = self.is_apt;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if is_apt {
                    release_sysops_lease_with_warn(&pool, &lease_key, lease_owner).await;
                } else {
                    release_lease_with_warn(&pool, &lease_key, lease_owner).await;
                }
            });
        }
    }
}

fn dedup_fleet_nodes(raw: &[NodeId]) -> Result<Vec<NodeId>, AppError> {
    if raw.is_empty() || raw.len() > MAX_RAW_NODE_IDS_LEN {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("node_ids must contain 1..={MAX_FLEET_SYSOPS_NODES} unique hosts"),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut unique = Vec::with_capacity(raw.len().min(MAX_FLEET_SYSOPS_NODES));
    for &nid in raw {
        if seen.insert(nid.as_uuid()) {
            unique.push(nid);
        }
    }
    if unique.is_empty() || unique.len() > MAX_FLEET_SYSOPS_NODES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("node_ids must contain 1..={MAX_FLEET_SYSOPS_NODES} unique hosts"),
        ));
    }
    Ok(unique)
}

async fn resolve_and_authorize_fleet_nodes(
    state: &AppState,
    ctx: &RequestAuditCtx,
    node_ids: &[NodeId],
    cap: Capability,
    legacy_min_role: WorkspaceRole,
) -> Result<Vec<(NodeId, String)>, AppError> {
    ctx.policy.require_any_scope(cap, legacy_min_role)?;

    let uuids: Vec<Uuid> = node_ids.iter().map(|n| n.as_uuid()).collect();
    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT id, hostname, cluster_id FROM nodes WHERE workspace_id = $1 AND id = ANY($2)",
    )
    .bind(ctx.ws.workspace_id.as_uuid())
    .bind(uuids.as_slice())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut by_id: HashMap<NodeId, (String, Option<common::ClusterId>)> =
        HashMap::with_capacity(rows.len());
    for row in rows {
        let nid = NodeId::from_uuid(row.try_get::<Uuid, _>("id")?);
        let hostname: String = row.try_get("hostname")?;
        let cid = row
            .try_get::<Option<Uuid>, _>("cluster_id")?
            .map(common::ClusterId::from_uuid);
        by_id.insert(nid, (hostname, cid));
    }

    let has_ws_scope = ctx
        .policy
        .allows(cap, PolicyResource::Workspace, legacy_min_role);
    let mut authorized = Vec::with_capacity(node_ids.len());
    for &nid in node_ids {
        let Some((hostname, cluster_id)) = by_id.get(&nid) else {
            if !has_ws_scope {
                return Err(AppError::new(
                    ErrorCode::Forbidden,
                    format!(
                        "insufficient permissions for capability `{}` on requested fleet nodes",
                        cap.as_str()
                    ),
                ));
            }
            return Err(AppError::new(
                ErrorCode::NotFound,
                "one or more requested nodes were not found in workspace",
            ));
        };
        ctx.policy
            .require_node(cap, nid, *cluster_id, legacy_min_role)?;
        authorized.push((nid, hostname.clone()));
    }
    Ok(authorized)
}

fn scrub_json_value(val: Value) -> Value {
    match val {
        Value::String(s) => Value::String(InStreamRedactor::redact_str(&s)),
        Value::Array(arr) => Value::Array(arr.into_iter().map(scrub_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, scrub_json_value(v)))
                .collect(),
        ),
        other => other,
    }
}

async fn record_fleet_audit(
    state: &AppState,
    audit_ctx: AuditContextOwned,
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
            target_type: "workspace",
            target_id: &audit_ctx.workspace_id.to_string(),
            metadata,
            ip_addr: audit_ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// `POST /api/v1/sysops/fleet/systemd` (`long_ops_router`: `viewer+`/`sysops:read` for `status`;
/// `admin`/`sysops:write` + Step-Up + 4-Eyes for `start|restart|stop`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn fleet_systemd_op(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<FleetSystemdRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let node_ids = dedup_fleet_nodes(&req.node_ids)?;
    let unit = ValidatedUnitName::parse(&req.unit)?;
    if is_permanently_denied_systemd_unit(&unit) {
        return Err(AppError::new(
            ErrorCode::Forbidden,
            "systemd unit is permanently denied on the security denylist",
        ));
    }

    let action = req.action;
    if action == SystemdAction::Status {
        let targets = resolve_and_authorize_fleet_nodes(
            &state,
            &ctx,
            &node_ids,
            Capability::SysopsRead,
            WorkspaceRole::Viewer,
        )
        .await?;
        let resp = execute_fleet_systemd_fanout(
            &state,
            ctx.ws.workspace_id,
            targets,
            unit.clone(),
            action,
            false,
        )
        .await;
        record_fleet_audit(
            &state,
            AuditContextOwned::from(&ctx),
            false,
            "sysops.fleet_systemd.status",
            json!({
                "unit": unit.as_str(),
                "action": systemd_action_str(action),
                "total_nodes": resp.total_nodes,
                "succeeded_count": resp.succeeded_count,
                "failed_count": resp.failed_count,
            }),
        )
        .await?;
        return Ok(ok_json(&ctx.req_id, resp));
    }

    // Mutating action: pre-flight Admin + SysopsWrite on EVERY node BEFORE consuming governance tokens.
    let targets = resolve_and_authorize_fleet_nodes(
        &state,
        &ctx,
        &node_ids,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;

    let mut sorted_node_ids: Vec<String> = node_ids.iter().map(ToString::to_string).collect();
    sorted_node_ids.sort();
    let target_binding = fleet_systemd_target_binding(unit.as_str(), action, &node_ids);
    let approval_sha = canonical_payload_sha256(&json!({
        "op": "fleet_systemd",
        "unit": unit.as_str(),
        "action": systemd_action_str(action),
        "node_ids": sorted_node_ids,
    }));

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_FLEET_SYSTEMD_STEP_UP, &target_binding)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let four_eyes_audit = match action {
        SystemdAction::Stop => Some(
            consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                ACTION_HOST_SYSTEMD_STOP,
                &target_binding,
                &approval_sha,
                peeked.used_totp,
            )
            .await?,
        ),
        _ => {
            consume_four_eyes_defer_audit_in_tx_with_governance(
                &mut tx,
                &state,
                ctx.ws.workspace_id,
                ctx.auth.user_id,
                ctx.ws.role,
                ctx.auth.session_id.is_some(),
                ctx.req_id.as_uuid(),
                ctx.ip_addr,
                &ctx.headers,
                ACTION_HOST_SYSTEMD_STOP,
                &target_binding,
                &approval_sha,
                peeked.used_totp,
            )
            .await?
        }
    };

    let step_up = StepUpVerified::consume_with_governance_in_tx(
        &mut tx,
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_FLEET_SYSTEMD_STEP_UP, &target_binding)),
    )
    .await?;

    let governance_mode = four_eyes_audit
        .as_ref()
        .map(|a| a.governance_mode())
        .unwrap_or(GovernanceMode::SoloDevops);
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "sysops.fleet_systemd.started",
            target_type: "workspace",
            target_id: &ctx.ws.workspace_id.to_string(),
            metadata: json!({
                "unit": unit.as_str(),
                "action": systemd_action_str(action),
                "node_count": targets.len(),
                "node_ids": sorted_node_ids,
                "governance_mode": governance_mode.as_str(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();
    let unit_str = unit.as_str().to_owned();
    let step_up_used = step_up.used_totp;

    let handle = tokio::spawn(async move {
        let resp = execute_fleet_systemd_fanout(
            &spawn_state,
            audit_ctx.workspace_id,
            targets,
            unit,
            action,
            true,
        )
        .await;
        if let Err(err) = record_fleet_audit(
            &spawn_state,
            audit_ctx,
            step_up_used,
            "sysops.fleet_systemd.completed",
            json!({
                "unit": unit_str,
                "action": systemd_action_str(action),
                "total_nodes": resp.total_nodes,
                "succeeded_count": resp.succeeded_count,
                "failed_count": resp.failed_count,
                "warnings_count": resp.warnings.len(),
                "governance_mode": governance_mode.as_str(),
            }),
        )
        .await
        {
            tracing::warn!(error = ?err, "failed recording sysops.fleet_systemd.completed audit");
        }
        ok_json(&req_id, resp)
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("fleet systemd task interrupted: {err}"),
        )
    })
}

async fn execute_fleet_systemd_fanout(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    targets: Vec<(NodeId, String)>,
    unit: ValidatedUnitName,
    action: SystemdAction,
    acquire_lease: bool,
) -> FleetSystemdResponse {
    let sem = Arc::new(Semaphore::new(FLEET_SYSOPS_FANOUT_CONCURRENCY));
    let rpc_timeout = state.config.timings.sysops_fast_rpc_timeout;
    let lease_ttl = state.config.timings.k8s_rescue_lease_ttl;
    let mut join_set: JoinSet<(usize, FleetSystemdNodeResultDto, Option<String>)> = JoinSet::new();

    for (idx, (node_id, hostname)) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let state = state.clone();
        let unit = unit.clone();
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                let msg = "fleet systemd concurrency limiter closed".to_owned();
                return (
                    idx,
                    FleetSystemdNodeResultDto {
                        node_id,
                        hostname: hostname.clone(),
                        ok: false,
                        output: None,
                        detail: None,
                        error: Some(msg.clone()),
                    },
                    Some(format!("{hostname}: {msg}")),
                );
            };

            let lease_guard = if acquire_lease {
                let lease_key = node_rescue_lease_key(workspace_id, node_id);
                let lease_owner = Uuid::new_v4();
                match try_acquire_lease_async(&state.pool, &lease_key, lease_owner, lease_ttl).await
                {
                    Ok(true) => Some(NodeLeaseDropGuard {
                        pool: state.pool.clone(),
                        lease_key,
                        lease_owner,
                        is_apt: false,
                        released: false,
                    }),
                    Ok(false) => {
                        let msg = "another node rescue or systemd mutation is currently in progress for this host".to_owned();
                        return (
                            idx,
                            FleetSystemdNodeResultDto {
                                node_id,
                                hostname: hostname.clone(),
                                ok: false,
                                output: None,
                                detail: None,
                                error: Some(msg.clone()),
                            },
                            Some(format!("{hostname}: {msg}")),
                        );
                    }
                    Err(err) => {
                        let scrubbed = InStreamRedactor::redact_str(err.message());
                        return (
                            idx,
                            FleetSystemdNodeResultDto {
                                node_id,
                                hostname: hostname.clone(),
                                ok: false,
                                output: None,
                                detail: None,
                                error: Some(scrubbed.clone()),
                            },
                            Some(format!("{hostname}: lease acquisition failed: {scrubbed}")),
                        );
                    }
                }
            } else {
                None
            };

            // TunnelRpcSigner automatically embeds active NodeLeaseCapability::SystemdMutate
            // from PG16 `node_capability_leases` on each node when signing this RPC.
            let rpc_res = state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    workspace_id,
                    node_id,
                    AgentCommand::SystemdOp { unit, action },
                    rpc_timeout,
                )
                .await;

            if let Some(guard) = lease_guard {
                guard.release_now().await;
            }

            let mapped = match rpc_res {
                Ok(AgentResponse::CommandOk { message, detail }) => Ok((
                    InStreamRedactor::redact_str(message.as_deref().unwrap_or_default()),
                    detail.map(scrub_json_value),
                )),
                Ok(AgentResponse::Error { code, message }) => {
                    Err(map_agent_err(code, &InStreamRedactor::redact_str(&message)))
                }
                Ok(other) => Err(unexpected_resp_err(other)),
                Err(err) => Err(err),
            };

            match mapped {
                Ok((output, detail)) => (
                    idx,
                    FleetSystemdNodeResultDto {
                        node_id,
                        hostname,
                        ok: true,
                        output: Some(output),
                        detail,
                        error: None,
                    },
                    None,
                ),
                Err(err) => {
                    let scrubbed = InStreamRedactor::redact_str(err.message());
                    (
                        idx,
                        FleetSystemdNodeResultDto {
                            node_id,
                            hostname: hostname.clone(),
                            ok: false,
                            output: None,
                            detail: None,
                            error: Some(scrubbed.clone()),
                        },
                        Some(format!("{hostname}: systemd {action:?} failed: {scrubbed}")),
                    )
                }
            }
        });
    }

    let mut indexed = Vec::new();
    let mut warnings = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, res, warn)) => {
                if let Some(w) = warn {
                    warnings.push(w);
                }
                indexed.push((idx, res));
            }
            Err(err) => warnings.push(format!("fleet systemd worker interrupted: {err}")),
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    let results: Vec<FleetSystemdNodeResultDto> = indexed.into_iter().map(|(_, r)| r).collect();
    let succeeded_count = results.iter().filter(|r| r.ok).count();
    let failed_count = results.len().saturating_sub(succeeded_count);

    FleetSystemdResponse {
        unit: unit.as_str().to_owned(),
        action,
        total_nodes: results.len(),
        succeeded_count,
        failed_count,
        results,
        warnings,
    }
}

/// `POST /api/v1/sysops/fleet/packages` (`long_ops_router`: `viewer+`/`sysops:read` for `inspect`;
/// `admin`/`sysops:write` + Step-Up + mandatory 4-Eyes for `refresh_index|upgrade_security|upgrade_selected`).
#[tracing::instrument(skip(state, ctx, payload), fields(user_id = %ctx.auth.user_id, workspace_id = %ctx.ws.workspace_id))]
pub async fn fleet_packages_op(
    State(state): State<AppState>,
    ctx: RequestAuditCtx,
    payload: Result<Json<FleetPackagesRequest>, JsonRejection>,
) -> Result<impl IntoResponse, AppError> {
    let req = map_json_rejection(payload)?;
    let node_ids = dedup_fleet_nodes(&req.node_ids)?;
    let op_str = req.op.as_str();

    if matches!(req.op, FleetPackagesOp::Inspect) {
        let targets = resolve_and_authorize_fleet_nodes(
            &state,
            &ctx,
            &node_ids,
            Capability::SysopsRead,
            WorkspaceRole::Viewer,
        )
        .await?;
        let resp = execute_fleet_packages_inspect(&state, ctx.ws.workspace_id, targets).await;
        return Ok(ok_json(&ctx.req_id, resp));
    }

    // Validate package names & permanent anti-brick denylist BEFORE governance or RPC.
    let (cmd, normalized_pkgs): (AgentCommand, Vec<String>) = match &req.op {
        FleetPackagesOp::Inspect => {
            return Err(AppError::new(
                ErrorCode::InternalError,
                "unreachable inspect branch",
            ));
        }
        FleetPackagesOp::RefreshIndex => (
            AgentCommand::RefreshAptIndex(RefreshAptIndexRequest {}),
            Vec::new(),
        ),
        FleetPackagesOp::UpgradeSecurity => {
            let upg = UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SecurityOnly,
                packages: Vec::new(),
            };
            upg.validate()?;
            (AgentCommand::UpgradeHostPackages(upg), Vec::new())
        }
        FleetPackagesOp::UpgradeSelected { packages } => {
            if packages.is_empty() || packages.len() > MAX_APT_UPGRADE_PACKAGES {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    format!(
                        "upgrade_selected requires 1..={MAX_APT_UPGRADE_PACKAGES} package names"
                    ),
                ));
            }
            let mut seen = BTreeSet::new();
            let mut deduped = Vec::with_capacity(packages.len());
            for pkg in packages {
                validate_debian_package_name(pkg)?;
                if is_permanently_denied_apt_package(pkg) {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        format!(
                            "package `{pkg}` is permanently denied on the anti-brick security denylist"
                        ),
                    ));
                }
                if seen.insert(pkg.clone()) {
                    deduped.push(pkg.clone());
                }
            }
            let upg = UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SelectedPackages,
                packages: deduped.clone(),
            };
            upg.validate()?;
            (AgentCommand::UpgradeHostPackages(upg), deduped)
        }
    };
    cmd.validate()?;

    // Pre-flight Admin + SysopsWrite on EVERY node BEFORE consuming Step-Up or 4-Eyes tokens.
    let targets = resolve_and_authorize_fleet_nodes(
        &state,
        &ctx,
        &node_ids,
        Capability::SysopsWrite,
        WorkspaceRole::Admin,
    )
    .await?;

    let mut sorted_node_ids: Vec<String> = node_ids.iter().map(ToString::to_string).collect();
    sorted_node_ids.sort();
    let target_binding = fleet_packages_target_binding(op_str, &node_ids);
    let approval_sha = canonical_payload_sha256(&json!({
        "op": op_str,
        "node_ids": sorted_node_ids,
        "packages": normalized_pkgs,
    }));

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_PACKAGES_MUTATE, &target_binding)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ctx.ws.workspace_id).await?;
    let approval_audit = consume_mandatory_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        ctx.ws.workspace_id,
        ctx.auth.user_id,
        ctx.ws.role,
        ctx.auth.session_id.is_some(),
        ctx.req_id.as_uuid(),
        ctx.ip_addr,
        &ctx.headers,
        ACTION_HOST_PACKAGES_MUTATE,
        &target_binding,
        &approval_sha,
        peeked.used_totp,
    )
    .await?;

    let step_up = StepUpVerified::consume_with_governance_in_tx(
        &mut tx,
        &state,
        &ctx.headers,
        &ctx.auth,
        ctx.ws,
        Some((ACTION_HOST_PACKAGES_MUTATE, &target_binding)),
    )
    .await?;

    let governance_mode = approval_audit.governance_mode();
    approval_audit
        .record(&mut tx, state.audit_chain_key.as_bytes())
        .await?;
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ctx.ws.workspace_id,
            actor_user_id: Some(ctx.auth.user_id),
            request_id: ctx.req_id.as_uuid(),
            step_up: step_up.used_totp,
            action: "sysops.fleet_packages.started",
            target_type: "workspace",
            target_id: &ctx.ws.workspace_id.to_string(),
            metadata: json!({
                "op": op_str,
                "node_count": targets.len(),
                "node_ids": sorted_node_ids,
                "packages": normalized_pkgs,
                "governance_mode": governance_mode.as_str(),
            }),
            ip_addr: ctx.ip_addr,
        },
    )
    .await?;
    tx.commit().await?;

    let spawn_state = state.clone();
    let audit_ctx = AuditContextOwned::from(&ctx);
    let req_id = ctx.req_id.clone();
    let step_up_used = step_up.used_totp;

    let handle = tokio::spawn(async move {
        let resp = execute_fleet_packages_mutate(
            &spawn_state,
            audit_ctx.workspace_id,
            targets,
            op_str,
            cmd,
        )
        .await;
        if let Err(err) = record_fleet_audit(
            &spawn_state,
            audit_ctx,
            step_up_used,
            "sysops.fleet_packages.completed",
            json!({
                "op": op_str,
                "total_nodes": resp.total_nodes,
                "succeeded_count": resp.succeeded_count,
                "failed_count": resp.failed_count,
                "total_upgradable": resp.total_upgradable,
                "security_upgradable": resp.security_upgradable,
                "reboot_required_nodes": resp.reboot_required_nodes,
                "warnings_count": resp.warnings.len(),
                "governance_mode": governance_mode.as_str(),
            }),
        )
        .await
        {
            tracing::warn!(error = ?err, "failed recording sysops.fleet_packages.completed audit");
        }
        ok_json(&req_id, resp)
    });

    handle.await.map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("fleet packages task interrupted: {err}"),
        )
    })
}

async fn execute_fleet_packages_inspect(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    targets: Vec<(NodeId, String)>,
) -> FleetPackagesResponse {
    let sem = Arc::new(Semaphore::new(FLEET_SYSOPS_FANOUT_CONCURRENCY));
    let rpc_timeout = state.config.timings.sysops_fast_rpc_timeout;
    let mut join_set: JoinSet<(usize, FleetPackagesNodeResultDto, Option<String>)> = JoinSet::new();

    for (idx, (node_id, hostname)) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let state = state.clone();
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                let msg = "fleet packages concurrency limiter closed".to_owned();
                return (
                    idx,
                    FleetPackagesNodeResultDto {
                        node_id,
                        hostname: hostname.clone(),
                        ok: false,
                        snapshot: None,
                        op_result: None,
                        error: Some(msg.clone()),
                    },
                    Some(format!("{hostname}: {msg}")),
                );
            };
            let rpc_res = state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    workspace_id,
                    node_id,
                    AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
                    rpc_timeout,
                )
                .await;
            let mapped = match rpc_res {
                Ok(AgentResponse::HostPackagesSnapshot(snap)) => Ok(snap),
                Ok(AgentResponse::Error { code, message }) => {
                    Err(map_sysops_agent_err(code, &message))
                }
                Ok(other) => Err(unexpected_resp_err(other)),
                Err(err) => Err(err),
            };
            match mapped {
                Ok(snap) => (
                    idx,
                    FleetPackagesNodeResultDto {
                        node_id,
                        hostname,
                        ok: true,
                        snapshot: Some(snap),
                        op_result: None,
                        error: None,
                    },
                    None,
                ),
                Err(err) => {
                    let scrubbed = InStreamRedactor::redact_str(err.message());
                    (
                        idx,
                        FleetPackagesNodeResultDto {
                            node_id,
                            hostname: hostname.clone(),
                            ok: false,
                            snapshot: None,
                            op_result: None,
                            error: Some(scrubbed.clone()),
                        },
                        Some(format!("{hostname}: package inspect failed: {scrubbed}")),
                    )
                }
            }
        });
    }

    collect_fleet_packages_response("inspect", join_set).await
}

async fn execute_fleet_packages_mutate(
    state: &AppState,
    workspace_id: common::WorkspaceId,
    targets: Vec<(NodeId, String)>,
    op_str: &str,
    cmd: AgentCommand,
) -> FleetPackagesResponse {
    let sem = Arc::new(Semaphore::new(FLEET_SYSOPS_FANOUT_CONCURRENCY));
    let rpc_timeout = state.config.timings.sysops_apt_rpc_timeout;
    let lease_ttl = SysOpsLeaseKind::Apt.lease_ttl(state);
    let mut join_set: JoinSet<(usize, FleetPackagesNodeResultDto, Option<String>)> = JoinSet::new();

    for (idx, (node_id, hostname)) in targets.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let state = state.clone();
        let cmd = cmd.clone();
        let op_name = op_str.to_owned();
        join_set.spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                let msg = "fleet packages concurrency limiter closed".to_owned();
                return (
                    idx,
                    FleetPackagesNodeResultDto {
                        node_id,
                        hostname: hostname.clone(),
                        ok: false,
                        snapshot: None,
                        op_result: None,
                        error: Some(msg.clone()),
                    },
                    Some(format!("{hostname}: {msg}")),
                );
            };

            let lease_key = SysOpsLeaseKind::Apt.lease_key(workspace_id, node_id);
            let lease_owner = Uuid::new_v4();
            let lease_guard = match try_acquire_lease_async(
                &state.pool,
                &lease_key,
                lease_owner,
                lease_ttl,
            )
            .await
            {
                Ok(true) => NodeLeaseDropGuard {
                    pool: state.pool.clone(),
                    lease_key,
                    lease_owner,
                    is_apt: true,
                    released: false,
                },
                Ok(false) => {
                    let msg = SysOpsLeaseKind::Apt.busy_message().to_owned();
                    return (
                        idx,
                        FleetPackagesNodeResultDto {
                            node_id,
                            hostname: hostname.clone(),
                            ok: false,
                            snapshot: None,
                            op_result: None,
                            error: Some(msg.clone()),
                        },
                        Some(format!("{hostname}: {msg}")),
                    );
                }
                Err(err) => {
                    let scrubbed = InStreamRedactor::redact_str(err.message());
                    return (
                        idx,
                        FleetPackagesNodeResultDto {
                            node_id,
                            hostname: hostname.clone(),
                            ok: false,
                            snapshot: None,
                            op_result: None,
                            error: Some(scrubbed.clone()),
                        },
                        Some(format!(
                            "{hostname}: APT lease acquisition failed: {scrubbed}"
                        )),
                    );
                }
            };

            let rpc_res = state
                .tunnel_hub
                .dispatch_rpc_in_workspace(workspace_id, node_id, cmd, rpc_timeout)
                .await;

            lease_guard.release_now().await;

            let mapped = match rpc_res {
                Ok(AgentResponse::HostPackagesOpResult(op)) => Ok(op),
                Ok(AgentResponse::Error { code, message }) => {
                    Err(map_sysops_agent_err(code, &message))
                }
                Ok(other) => Err(unexpected_resp_err(other)),
                Err(err) => Err(err),
            };
            match mapped {
                Ok(mut op_res) => {
                    op_res.output = InStreamRedactor::redact_str(&op_res.output);
                    let snap = op_res.snapshot.clone();
                    (
                        idx,
                        FleetPackagesNodeResultDto {
                            node_id,
                            hostname,
                            ok: true,
                            snapshot: Some(snap),
                            op_result: Some(op_res),
                            error: None,
                        },
                        None,
                    )
                }
                Err(err) => {
                    let scrubbed = InStreamRedactor::redact_str(err.message());
                    (
                        idx,
                        FleetPackagesNodeResultDto {
                            node_id,
                            hostname: hostname.clone(),
                            ok: false,
                            snapshot: None,
                            op_result: None,
                            error: Some(scrubbed.clone()),
                        },
                        Some(format!("{hostname}: package {op_name} failed: {scrubbed}")),
                    )
                }
            }
        });
    }

    collect_fleet_packages_response(op_str, join_set).await
}

async fn collect_fleet_packages_response(
    op: &str,
    mut join_set: JoinSet<(usize, FleetPackagesNodeResultDto, Option<String>)>,
) -> FleetPackagesResponse {
    let mut indexed = Vec::new();
    let mut warnings = Vec::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((idx, res, warn)) => {
                if let Some(w) = warn {
                    warnings.push(w);
                }
                indexed.push((idx, res));
            }
            Err(err) => warnings.push(format!("fleet packages worker interrupted: {err}")),
        }
    }
    indexed.sort_by_key(|(idx, _)| *idx);
    let results: Vec<FleetPackagesNodeResultDto> = indexed.into_iter().map(|(_, r)| r).collect();
    let succeeded_count = results.iter().filter(|r| r.ok).count();
    let failed_count = results.len().saturating_sub(succeeded_count);
    let total_upgradable = results.iter().fold(0u64, |acc, r| {
        acc.saturating_add(u64::from(
            r.snapshot.as_ref().map_or(0, |s| s.total_upgradable),
        ))
    });
    let security_upgradable = results.iter().fold(0u64, |acc, r| {
        acc.saturating_add(u64::from(
            r.snapshot.as_ref().map_or(0, |s| s.security_upgradable),
        ))
    });
    let reboot_required_nodes = results
        .iter()
        .filter(|r| r.snapshot.as_ref().is_some_and(|s| s.reboot_required))
        .count();

    FleetPackagesResponse {
        op: op.to_owned(),
        total_nodes: results.len(),
        succeeded_count,
        failed_count,
        total_upgradable,
        security_upgradable,
        reboot_required_nodes,
        results,
        warnings,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn anti_brick_apt_denylist_blocks_ssh_agent_and_firewall_packages() {
        for blocked in [
            "ssh",
            "openssh-server",
            "openssh-client:amd64",
            "sshd-custom",
            "k8s-agent",
            "k8s-agent:arm64",
            "k8s-control-plane",
            "systemd",
            "systemd-sysv",
            "ufw",
            "iptables",
            "nftables",
            "dbus",
        ] {
            assert!(
                is_permanently_denied_apt_package(blocked),
                "expected denied: {blocked}"
            );
        }
        for allowed in [
            "openssl",
            "curl",
            "nginx",
            "libssl3t64:amd64",
            "ca-certificates",
        ] {
            assert!(
                !is_permanently_denied_apt_package(allowed),
                "expected allowed: {allowed}"
            );
        }
    }

    #[test]
    fn fleet_target_bindings_are_order_independent_and_bounded() {
        let a = NodeId::new_v4();
        let b = NodeId::new_v4();
        assert_eq!(
            fleet_systemd_target_binding("nginx.service", SystemdAction::Restart, &[a, b]),
            fleet_systemd_target_binding("nginx.service", SystemdAction::Restart, &[b, a, a]),
        );
        assert_ne!(
            fleet_systemd_target_binding("nginx.service", SystemdAction::Restart, &[a]),
            fleet_systemd_target_binding("nginx.service", SystemdAction::Stop, &[a]),
        );
        assert_eq!(
            fleet_packages_target_binding("upgrade_selected", &[a, b]),
            fleet_packages_target_binding("upgrade_selected", &[b, a]),
        );
    }
}
