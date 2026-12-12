//! `PATCH /api/v1/hosts/{id}/shell-approval` — Admin + bound Step-Up + optional 4-Eyes gate for Host PTY approval.

use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use common::{Capability, ErrorCode, GovernanceMode, NodeId, UserId, WorkspaceId};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::AppState;
use crate::approvals::{
    ACTION_HOST_SHELL_APPROVAL, canonical_payload_sha256,
    consume_four_eyes_defer_audit_in_tx_with_governance, load_workspace_governance_mode_in_tx,
};
use crate::auth::policy::PolicyEngine;
use crate::auth::profile::ClientIp;
use crate::auth::rbac::{AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole};
use crate::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;
use crate::inventory::JobStreamKind;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateHostShellApprovalRequest {
    pub approved: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HostShellApprovalResponse {
    pub node_id: NodeId,
    pub host_shell_approved: bool,
    pub host_shell_enabled: bool,
}

/// `PATCH /api/v1/hosts/{id}/shell-approval` (`admin` + `host.shell_approval` Step-Up + 4-Eyes when enabled).
#[tracing::instrument(skip(state, headers, payload), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id, host_id = %raw_id))]
pub async fn update_host_shell_approval(
    State(state): State<AppState>,
    req_id: RequestId,
    ClientIp(ip_addr): ClientIp,
    (auth, ws, policy): (AuthUser, WorkspaceContext, PolicyEngine),
    headers: HeaderMap,
    Path(raw_id): Path<String>,
    Json(payload): Json<UpdateHostShellApprovalRequest>,
) -> Result<impl IntoResponse, AppError> {
    let node_id: NodeId = raw_id.parse()?;
    policy
        .require_node_lookup(
            &state,
            Capability::HostShellPty,
            node_id,
            WorkspaceRole::Admin,
        )
        .await?;
    let node_target = node_id.to_string();

    if let Some(ref reason) = payload.reason {
        let r = reason.trim();
        if r.len() > 256 || r.chars().any(char::is_control) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "reason must be <= 256 printable characters",
            ));
        }
    }

    let peeked = StepUpVerified::peek_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.shell_approval", &node_target)),
    )
    .await?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let existing = sqlx::query(
        "SELECT host_shell_enabled FROM nodes WHERE id = $1 AND workspace_id = $2 FOR UPDATE",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    if existing.is_none() {
        tx.rollback().await?;
        return Err(AppError::new(ErrorCode::NotFound, "host not found"));
    }

    let payload_sha = canonical_payload_sha256(&serde_json::json!({
        "node_id": node_id,
        "approved": payload.approved,
    }));
    let four_eyes_audit = consume_four_eyes_defer_audit_in_tx_with_governance(
        &mut tx,
        &state,
        ws.workspace_id,
        auth.user_id,
        ws.role,
        auth.session_id.is_some(),
        req_id.as_uuid(),
        ip_addr,
        &headers,
        ACTION_HOST_SHELL_APPROVAL,
        &node_target,
        &payload_sha,
        peeked.used_totp,
    )
    .await?;

    let step_up = StepUpVerified::consume_with_governance(
        &state,
        &headers,
        &auth,
        ws,
        Some(("host.shell_approval", &node_target)),
    )
    .await?;

    let governance_mode = load_workspace_governance_mode_in_tx(&mut tx, ws.workspace_id).await?;
    let updated = sqlx::query(
        "UPDATE nodes SET host_shell_approved = $3, updated_at = now() \
         WHERE id = $1 AND workspace_id = $2 \
         RETURNING host_shell_enabled, host_shell_approved",
    )
    .bind(node_id.as_uuid())
    .bind(ws.workspace_id.as_uuid())
    .bind(payload.approved)
    .fetch_one(&mut *tx)
    .await?;

    let agent_enabled: bool = updated.try_get("host_shell_enabled")?;
    let approved: bool = updated.try_get("host_shell_approved")?;
    let action = if approved {
        "host.shell.approved"
    } else {
        "host.shell.revoked"
    };
    record_audit_event(
        &mut tx,
        state.audit_chain_key.as_bytes(),
        AuditEventInsert {
            workspace_id: ws.workspace_id,
            actor_user_id: Some(auth.user_id),
            request_id: req_id.as_uuid(),
            step_up: step_up.used_totp,
            action,
            target_type: "node",
            target_id: &node_target,
            metadata: serde_json::json!({
                "approved": approved,
                "agent_reported_enabled": agent_enabled,
                "governance_mode": governance_mode.as_str(),
                "reason": payload.reason.as_deref().map(str::trim),
            }),
            ip_addr,
        },
    )
    .await?;
    if let Some(audit) = four_eyes_audit {
        audit
            .record(&mut tx, state.audit_chain_key.as_bytes())
            .await?;
    }
    tx.commit().await?;

    state
        .tunnel_hub
        .set_host_shell_approved(ws.workspace_id, node_id, approved);
    if !approved {
        state.active_ws.cancel_host_ptys(ws.workspace_id, node_id);
        let mesh_secret = state
            .config
            .ha
            .internal_mesh_shared_secret
            .as_ref()
            .map(|s| s.expose_secret().as_bytes());
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            mesh_secret,
            state.config.ha.is_cluster(),
            crate::SystemEvent::HostShellRevoked {
                workspace_id: ws.workspace_id,
                node_id,
            },
        )
        .await;
    }

    Ok(ok_json(
        &req_id,
        HostShellApprovalResponse {
            node_id,
            host_shell_approved: approved,
            host_shell_enabled: agent_enabled
                && (approved || governance_mode == GovernanceMode::SoloDevops),
        },
    ))
}

/// Spawns a replica-local listener cancelling live WS/PTY sessions and agent tunnels across
/// all revocation `SystemEvent`s, plus full PG16 reconciliation on `RecvError::Lagged`.
pub fn spawn_ws_revocation_listener(
    state: AppState,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let mut rx = state.event_tx.subscribe();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = shutdown.cancelled() => break,
                msg = rx.recv() => {
                    match msg {
                        Ok(crate::SystemEvent::HostShellRevoked { workspace_id, node_id }) => {
                            state.tunnel_hub.set_host_shell_approved(workspace_id, node_id, false);
                            let cancelled = state.active_ws.cancel_host_ptys(workspace_id, node_id);
                            if cancelled > 0 {
                                tracing::info!(workspace_id = %workspace_id, node_id = %node_id, cancelled, "cancelled live host PTY sessions after shell revocation");
                            }
                        }
                        Ok(crate::SystemEvent::WsStreamRevoked { workspace_id, stream_id, actor_user_id }) => {
                            if let Ok(Some(_)) = state.active_ws.cancel_stream(workspace_id, stream_id, actor_user_id, true) {
                                tracing::info!(workspace_id = %workspace_id, %stream_id, "cancelled live WS stream after revocation event");
                            }
                        }
                        Ok(crate::SystemEvent::AuthSessionRevoked { user_id, session_id }) => {
                            let cancelled = state.active_ws.cancel_session(user_id, session_id);
                            if cancelled > 0 {
                                tracing::info!(%user_id, ?session_id, cancelled, "cancelled live WS streams after auth session revocation");
                            }
                        }
                        Ok(crate::SystemEvent::UserWorkspaceAccessRevoked { workspace_id, user_id }) => {
                            let cancelled = state.active_ws.cancel_user_workspace(workspace_id, user_id);
                            if cancelled > 0 {
                                tracing::info!(%workspace_id, %user_id, cancelled, "cancelled live WS streams after workspace access revocation");
                            }
                        }
                        Ok(crate::SystemEvent::AgentCertRevoked { workspace_id, node_id }) => {
                            if state.tunnel_hub.fence_local_node_if_generation_lte(workspace_id, node_id, i64::MAX).await {
                                tracing::info!(%workspace_id, %node_id, "fenced local agent tunnel after cert revocation event");
                            }
                        }
                        Ok(crate::SystemEvent::AgentPrevTokenRevoked {
                            workspace_id,
                            node_id,
                            revoked_token_digest,
                        }) => {
                            if state
                                .tunnel_hub
                                .fence_local_node_if_bearer_digest(
                                    workspace_id,
                                    node_id,
                                    i64::MAX,
                                    &revoked_token_digest,
                                )
                                .await
                            {
                                tracing::info!(%workspace_id, %node_id, "fenced local agent tunnel after previous token revocation event");
                            }
                        }
                        Ok(crate::SystemEvent::CancelJobStream { workspace_id, job_id }) => {
                            let cancelled = state.active_job_streams.cancel(workspace_id, job_id);
                            if cancelled > 0 {
                                tracing::info!(%workspace_id, %job_id, cancelled, "cancelled local active job stream(s) after HA CancelJobStream event");
                            }
                        }
                        Ok(_) => {}
                        Err(RecvError::Lagged(skipped)) => {
                            tracing::warn!(skipped, "WS revocation listener lagged on SystemEvent broadcast; reconciling active streams against PG16");
                            if let Err(err) = reconcile_active_ws_after_lag(&state).await {
                                tracing::warn!(error = ?err, "WS revocation lag reconciliation failed");
                            }
                        }
                        Err(RecvError::Closed) => break,
                    }
                }
            }
        }
    })
}

/// Backward-compatible alias starting [`spawn_ws_revocation_listener`].
pub fn spawn_host_shell_revocation_listener(
    state: AppState,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    spawn_ws_revocation_listener(state, shutdown)
}

/// Reconciles active WS/SSE sessions, Host PTYs, and background job streams against PG16 after
/// a `SystemEvent` broadcast lag so missed revocation/cancellation events never leave live streams.
pub async fn reconcile_active_ws_after_lag(state: &AppState) -> Result<(), AppError> {
    let entries = state.active_ws.active_entries_snapshot();
    if !entries.is_empty() {
        let mut sid_users: HashMap<Uuid, UserId> = HashMap::new();
        let mut user_ids_set: HashSet<Uuid> = HashSet::new();
        let mut ws_user_pairs: HashSet<(WorkspaceId, UserId)> = HashSet::new();
        for entry in &entries {
            if let Some(sid) = entry.session_id {
                sid_users.insert(sid, entry.user_id);
            }
            user_ids_set.insert(entry.user_id.as_uuid());
            ws_user_pairs.insert((entry.workspace_id, entry.user_id));
        }

        if !sid_users.is_empty() {
            let sid_list: Vec<Uuid> = sid_users.keys().copied().collect();
            let active_sids: HashSet<Uuid> = sqlx::query_scalar::<_, Uuid>(
                "SELECT id FROM auth_sessions \
                 WHERE id = ANY($1) AND revoked_at IS NULL AND expires_at > now()",
            )
            .bind(&sid_list)
            .fetch_all(&state.pool)
            .await?
            .into_iter()
            .collect();
            for (sid, uid) in sid_users {
                if !active_sids.contains(&sid) {
                    state.active_ws.cancel_session(uid, Some(sid));
                }
            }
        }

        let user_id_list: Vec<Uuid> = user_ids_set.into_iter().collect();
        let superadmins: HashSet<Uuid> = sqlx::query_scalar::<_, Uuid>(
            "SELECT id FROM users WHERE id = ANY($1) AND is_active = true AND is_superadmin = true",
        )
        .bind(&user_id_list)
        .fetch_all(&state.pool)
        .await?
        .into_iter()
        .collect();

        let member_rows = sqlx::query(
            "SELECT wm.workspace_id, wm.user_id \
             FROM workspace_members wm \
             JOIN users u ON u.id = wm.user_id \
             WHERE wm.user_id = ANY($1) AND u.is_active = true",
        )
        .bind(&user_id_list)
        .fetch_all(&state.pool)
        .await?;
        let mut member_pairs: HashSet<(WorkspaceId, UserId)> = HashSet::new();
        for row in member_rows {
            let ws_id = WorkspaceId::from_uuid(row.try_get::<Uuid, _>("workspace_id")?);
            let uid = UserId::from_uuid(row.try_get::<Uuid, _>("user_id")?);
            member_pairs.insert((ws_id, uid));
        }

        for (ws_id, uid) in ws_user_pairs {
            if !superadmins.contains(&uid.as_uuid()) && !member_pairs.contains(&(ws_id, uid)) {
                state.active_ws.cancel_user_workspace(ws_id, uid);
            }
        }

        for entry in &entries {
            if let Some((ref scope, api_key_max_role)) = entry.policy_scope {
                let is_sa = superadmins.contains(&entry.user_id.as_uuid());
                let still_allowed = crate::ws_registry::check_ws_policy_scope(
                    &state.pool,
                    entry.workspace_id,
                    entry.user_id,
                    is_sa,
                    scope,
                    api_key_max_role,
                )
                .await
                .unwrap_or(false);
                if !still_allowed {
                    state
                        .active_ws
                        .cancel_stream_force(entry.workspace_id, entry.stream_id);
                }
            }
        }
    }

    for (ws_id, node_id) in state.active_ws.active_host_pty_pairs() {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let allowed: Option<bool> = sqlx::query_scalar(
            "SELECT (n.host_shell_enabled AND (n.host_shell_approved OR w.governance_mode = 'solo_devops')) \
             FROM nodes n \
             JOIN workspaces w ON w.id = n.workspace_id \
             WHERE n.id = $1 AND n.workspace_id = $2",
        )
        .bind(node_id.as_uuid())
        .bind(ws_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        if allowed != Some(true) {
            state
                .tunnel_hub
                .set_host_shell_approved(ws_id, node_id, false);
            state.active_ws.cancel_host_ptys(ws_id, node_id);
        }
    }

    for (ws_id, job_id, kind) in state.active_job_streams.active_snapshot() {
        let mut tx = begin_workspace_tx(&state.pool, ws_id).await?;
        let cancelled = match kind {
            JobStreamKind::DeployRelease { app_id } => {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS( \
                       SELECT 1 FROM deploy_releases \
                       WHERE id = $1 AND app_id = $2 AND workspace_id = $3 \
                         AND status = 'cancelled' \
                     )",
                )
                .bind(job_id)
                .bind(app_id)
                .bind(ws_id.as_uuid())
                .fetch_one(&mut *tx)
                .await?
            }
            JobStreamKind::ScriptTarget { run_id } => {
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS( \
                       SELECT 1 FROM script_run_targets t \
                       JOIN script_runs r ON r.id = t.run_id AND r.workspace_id = t.workspace_id \
                       WHERE t.id = $1 AND t.workspace_id = $2 AND r.id = $3 \
                         AND (t.status = 'cancelled' OR r.status = 'cancelled') \
                     )",
                )
                .bind(job_id)
                .bind(ws_id.as_uuid())
                .bind(run_id)
                .fetch_one(&mut *tx)
                .await?
            }
        };
        tx.commit().await?;
        if cancelled {
            state.active_job_streams.cancel(ws_id, job_id);
        }
    }

    Ok(())
}
