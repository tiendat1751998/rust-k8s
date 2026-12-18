//! Stage 11 real-time Critical Security Incident recording, cooldown dedup, and post-TX fan-out.
//!
//! Emits deduplicated `severity = 'critical'`, `rule_id = NULL` incidents on high-severity
//! defense-in-depth events (account lockout, refresh token reuse, refresh User-Agent mismatch,
//! host FIM/exposure tamper) and dispatches notifications across all configured workspace channels
//! strictly AFTER DB transaction commit under a bounded semaphore (`Semaphore(4)`) and `5s` timeout.

#![forbid(unsafe_code)]

use std::sync::Arc;

use chrono::{DateTime, Utc};
use common::{IncidentId, NodeId, UserId, WorkspaceId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::Row;
use uuid::Uuid;

use crate::alerts::notifiers::{
    IncidentRichMeta, NotifierClient, build_incident_notifications_with_meta,
};
use crate::config::SECURITY_INCIDENT_DISPATCH_TIMEOUT;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const MAX_USER_ALERT_WORKSPACES: i64 = 16;

/// Closed discriminator enum for real-time Stage 11 security incidents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityIncidentKind {
    AuthLoginLockedOut,
    AuthRefreshReuseDetected,
    AuthRefreshUaMismatch,
    HostFimOrExposureTamper,
}

impl SecurityIncidentKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthLoginLockedOut => "auth_login_locked_out",
            Self::AuthRefreshReuseDetected => "auth_refresh_reuse_detected",
            Self::AuthRefreshUaMismatch => "auth_refresh_ua_mismatch",
            Self::HostFimOrExposureTamper => "host_fim_or_exposure_tamper",
        }
    }

    pub const fn metric_label(self) -> &'static str {
        match self {
            Self::AuthLoginLockedOut => "security.auth.lockout",
            Self::AuthRefreshReuseDetected => "security.auth.refresh_reuse",
            Self::AuthRefreshUaMismatch => "security.auth.refresh_ua_mismatch",
            Self::HostFimOrExposureTamper => "security.host.fim_or_exposure",
        }
    }
}

/// Parameters for creating/updating a workspace-scoped Critical Security Incident.
pub struct SecurityIncidentRecordInput<'a> {
    pub workspace_id: WorkspaceId,
    pub kind: SecurityIncidentKind,
    pub node_id: Option<NodeId>,
    pub fingerprint: String,
    pub title: String,
    pub summary: String,
    pub target_label: Option<&'a str>,
}

/// Persists (or deduplicates) a Critical Security Incident inside a short RLS transaction and,
/// when newly opened outside the configured resolve cooldown, publishes `SystemEvent::IncidentFired`
/// and schedules bounded post-TX channel fan-out.
#[tracing::instrument(skip(state, input), fields(workspace_id = %input.workspace_id, kind = input.kind.as_str()))]
pub async fn record_and_notify_security_incident(
    state: &AppState,
    input: SecurityIncidentRecordInput<'_>,
) -> Result<IncidentId, AppError> {
    let cooldown_secs = state.config.auth.security_incident_notify_cooldown_secs;
    let inc_cand = IncidentId::new_v4();
    let mut tx = begin_workspace_tx(&state.pool, input.workspace_id).await?;

    let row = sqlx::query(
        "INSERT INTO incidents \
         (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
         VALUES ($1, $2, NULL, $3, $4, 'critical', 'open', $5, $6, now()) \
         ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' \
         DO UPDATE SET severity = 'critical', title = EXCLUDED.title, summary = EXCLUDED.summary \
         RETURNING id, opened_at, (xmax = 0) AS inserted",
    )
    .bind(inc_cand.as_uuid())
    .bind(input.workspace_id.as_uuid())
    .bind(input.node_id.map(|n| n.as_uuid()))
    .bind(&input.fingerprint)
    .bind(&input.title)
    .bind(&input.summary)
    .fetch_one(&mut *tx)
    .await?;

    let incident_id = IncidentId::from_uuid(row.try_get("id")?);
    let opened_at: DateTime<Utc> = row.try_get("opened_at")?;
    let inserted: bool = row.try_get("inserted")?;

    let (should_notify, raw_settings) = if inserted {
        let in_cooldown: bool = sqlx::query_scalar(
            "SELECT EXISTS( \
                 SELECT 1 FROM incidents \
                 WHERE workspace_id = $1 \
                   AND fingerprint = $2 \
                   AND id <> $3 \
                   AND status = 'resolved' \
                   AND COALESCE(resolved_at, opened_at) >= now() - ($4::bigint * interval '1 second') \
             )",
        )
        .bind(input.workspace_id.as_uuid())
        .bind(&input.fingerprint)
        .bind(incident_id.as_uuid())
        .bind(cooldown_secs)
        .fetch_one(&mut *tx)
        .await?;

        if in_cooldown {
            (false, None)
        } else {
            let ws_settings_opt: Option<sqlx::types::Json<Value>> =
                sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                    .bind(input.workspace_id.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await?;
            (
                true,
                Some(ws_settings_opt.map_or_else(|| json!({}), |j| j.0)),
            )
        }
    } else {
        (false, None)
    };

    tx.commit().await?;

    if inserted {
        crate::ha::event_bus::publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id: input.workspace_id,
                incident_id,
                rule_id: None,
                node_id: input.node_id,
                severity: AlertSeverity::Critical,
                fingerprint: input.fingerprint.clone(),
            }),
        )
        .await;
    }

    if should_notify {
        dispatch_security_incident_notifications(
            state,
            input.workspace_id,
            incident_id,
            input.node_id,
            input.fingerprint,
            input.kind,
            input.title,
            input.summary,
            input.target_label.map(str::to_owned),
            opened_at,
            raw_settings,
        )
        .await;
    }

    Ok(incident_id)
}

/// Checks whether a recently resolved same-fingerprint incident is still inside the cooldown window.
pub async fn is_security_incident_in_cooldown_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    workspace_id: WorkspaceId,
    fingerprint: &str,
    exclude_incident_id: IncidentId,
    cooldown_secs: i64,
) -> Result<bool, AppError> {
    let in_cooldown: bool = sqlx::query_scalar(
        "SELECT EXISTS( \
             SELECT 1 FROM incidents \
             WHERE workspace_id = $1 \
               AND fingerprint = $2 \
               AND id <> $3 \
               AND status = 'resolved' \
               AND COALESCE(resolved_at, opened_at) >= now() - ($4::bigint * interval '1 second') \
         )",
    )
    .bind(workspace_id.as_uuid())
    .bind(fingerprint)
    .bind(exclude_incident_id.as_uuid())
    .bind(cooldown_secs)
    .fetch_one(&mut **tx)
    .await?;
    Ok(in_cooldown)
}

/// Decrypts workspace notification settings and dispatches a Critical Security Incident across
/// all configured channels strictly off the hot path under `state.security_notify_sem` (`Semaphore(4)`).
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_security_incident_notifications(
    state: &AppState,
    workspace_id: WorkspaceId,
    incident_id: IncidentId,
    node_id: Option<NodeId>,
    fingerprint: String,
    kind: SecurityIncidentKind,
    title: String,
    summary: String,
    target_label: Option<String>,
    opened_at: DateTime<Utc>,
    raw_settings: Option<Value>,
) {
    let raw_ws_settings = match raw_settings {
        Some(v) => v,
        None => {
            let fetched: Result<Option<sqlx::types::Json<Value>>, AppError> = async {
                let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
                let opt: Option<sqlx::types::Json<Value>> =
                    sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                        .bind(workspace_id.as_uuid())
                        .fetch_optional(&mut *tx)
                        .await?;
                tx.commit().await?;
                Ok(opt)
            }
            .await;
            match fetched {
                Ok(opt) => opt.map_or_else(|| json!({}), |j| j.0),
                Err(err) => {
                    tracing::warn!(
                        workspace_id = %workspace_id,
                        incident_id = %incident_id,
                        error = ?err,
                        "failed loading workspace settings for security incident fan-out"
                    );
                    return;
                }
            }
        }
    };

    let ws_settings = match crate::crypto::decrypt_settings_secrets(
        &state.crypto,
        workspace_id,
        &raw_ws_settings,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            tracing::error!(
                workspace_id = %workspace_id,
                incident_id = %incident_id,
                error = ?err,
                "failed decrypting workspace settings for security incident fan-out"
            );
            return;
        }
    };

    let all_channels = json!([
        "webhook",
        "telegram",
        "slack",
        "discord",
        "email",
        "pagerduty"
    ]);
    let pending = build_incident_notifications_with_meta(
        workspace_id,
        incident_id,
        None,
        node_id,
        &fingerprint,
        AlertSeverity::Critical,
        &title,
        &summary,
        &all_channels,
        &ws_settings,
        opened_at,
        IncidentRichMeta {
            target: target_label.as_deref(),
            metric: Some(kind.metric_label()),
            observed_value: None,
        },
    );
    if pending.is_empty() {
        return;
    }

    let Ok(permit) = Arc::clone(&state.security_notify_sem).try_acquire_owned() else {
        tracing::warn!(
            workspace_id = %workspace_id,
            incident_id = %incident_id,
            kind = kind.as_str(),
            "security incident outbound notifier concurrency cap reached; dropping fan-out"
        );
        return;
    };

    #[cfg(any(test, feature = "test-support"))]
    let notifier = state
        .security_notifier_override
        .clone()
        .unwrap_or_else(|| NotifierClient::from_config(&state.config));
    #[cfg(not(any(test, feature = "test-support")))]
    let notifier = NotifierClient::from_config(&state.config);

    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        let _permit = permit;
        tokio::select! {
            () = shutdown.cancelled() => {
                tracing::debug!(
                    workspace_id = %workspace_id,
                    incident_id = %incident_id,
                    "cancelled security incident outbound fan-out during shutdown"
                );
            }
            res = tokio::time::timeout(
                SECURITY_INCIDENT_DISPATCH_TIMEOUT,
                notifier.dispatch_pending(pending),
            ) => {
                match res {
                    Ok(report) => {
                        tracing::info!(
                            workspace_id = %workspace_id,
                            incident_id = %incident_id,
                            kind = kind.as_str(),
                            sent = report.sent,
                            failed = report.failed,
                            "dispatched critical security incident notifications"
                        );
                    }
                    Err(_) => {
                        tracing::warn!(
                            workspace_id = %workspace_id,
                            incident_id = %incident_id,
                            kind = kind.as_str(),
                            "timed out dispatching critical security incident notifications"
                        );
                    }
                }
            }
        }
    });
}

/// Resolves the target workspaces for a user-scoped security event and emits a Critical Security
/// Incident into each workspace (best-effort; never masks the caller's auth rejection).
#[allow(clippy::too_many_arguments)]
pub async fn emit_security_incident_for_user(
    state: &AppState,
    user_id: UserId,
    is_superadmin: bool,
    preferred_workspace: Option<WorkspaceId>,
    kind: SecurityIncidentKind,
    fingerprint: String,
    title: String,
    summary: String,
) {
    let target_workspaces: Vec<WorkspaceId> = if let Some(ws_id) = preferred_workspace {
        vec![ws_id]
    } else {
        match sqlx::query_scalar::<_, Uuid>(
            "SELECT workspace_id \
             FROM workspace_members \
             WHERE user_id = $1 \
             ORDER BY created_at ASC, workspace_id ASC \
             LIMIT $2",
        )
        .bind(user_id.as_uuid())
        .bind(MAX_USER_ALERT_WORKSPACES)
        .fetch_all(&state.pool)
        .await
        {
            Ok(rows) if !rows.is_empty() => rows.into_iter().map(WorkspaceId::from_uuid).collect(),
            Ok(_) if is_superadmin => {
                match sqlx::query_scalar::<_, Uuid>(
                    "SELECT id FROM workspaces ORDER BY created_at ASC, id ASC LIMIT 1",
                )
                .fetch_optional(&state.pool)
                .await
                {
                    Ok(Some(ws_uuid)) => vec![WorkspaceId::from_uuid(ws_uuid)],
                    Ok(None) => Vec::new(),
                    Err(err) => {
                        tracing::warn!(user_id = %user_id, error = ?err, "failed resolving fallback workspace for superadmin security incident");
                        Vec::new()
                    }
                }
            }
            Ok(_) => Vec::new(),
            Err(err) => {
                tracing::warn!(user_id = %user_id, error = ?err, "failed resolving user workspaces for security incident");
                Vec::new()
            }
        }
    };

    let target_label = format!("user:{user_id}");
    for ws_id in target_workspaces {
        if let Err(err) = record_and_notify_security_incident(
            state,
            SecurityIncidentRecordInput {
                workspace_id: ws_id,
                kind,
                node_id: None,
                fingerprint: fingerprint.clone(),
                title: title.clone(),
                summary: summary.clone(),
                target_label: Some(&target_label),
            },
        )
        .await
        {
            tracing::warn!(
                workspace_id = %ws_id,
                user_id = %user_id,
                kind = kind.as_str(),
                error = ?err,
                "failed recording critical security incident for user"
            );
        }
    }
}
