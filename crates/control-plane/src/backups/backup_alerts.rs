//! Deduplicated Critical incident alerting and auto-resolution on backup policy failures.

use chrono::{DateTime, Utc};
use common::{InStreamRedactor, IncidentId, NodeId, PolicyId, WorkspaceId};
use serde_json::{Value, json};
use sqlx::Postgres;
use uuid::Uuid;

use crate::alerts::notifiers::{NotifierClient, build_incident_notifications};
use crate::backups::BackupTriggerKind;
use crate::crypto::decrypt_settings_secrets;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::ha::event_bus::publish_system_event;
use crate::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent};

const MAX_INCIDENT_ERR_CHARS: usize = 240;

pub fn backup_failure_fingerprint(policy_id: PolicyId) -> String {
    format!("backup_policy_failed:{policy_id}")
}

/// Prepared failure incident payload ready for post-commit `SystemEvent` & webhook/Telegram dispatch.
pub(crate) struct PreparedFailureIncident {
    pub workspace_id: WorkspaceId,
    pub policy_id: PolicyId,
    pub node_id: NodeId,
    pub incident_id: IncidentId,
    pub fingerprint: String,
    pub title: String,
    pub summary: String,
    pub opened_at: DateTime<Utc>,
    pub ws_settings_raw: Value,
}

/// Upserts a deduplicated Critical incident inside caller's already-open RLS transaction (after policy/run locks).
pub(crate) async fn upsert_failure_incident_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    node_id: NodeId,
    policy_name: &str,
    trigger_kind: BackupTriggerKind,
    error_message: &str,
) -> Result<Option<PreparedFailureIncident>, AppError> {
    if !matches!(
        trigger_kind,
        BackupTriggerKind::Cron | BackupTriggerKind::Manual
    ) {
        return Ok(None);
    }

    let now = Utc::now();
    let fingerprint = backup_failure_fingerprint(policy_id);
    let clean_name = InStreamRedactor::redact_str(policy_name);
    let clean_err: String = InStreamRedactor::redact_str(error_message)
        .chars()
        .take(MAX_INCIDENT_ERR_CHARS)
        .collect();
    let title = format!("Backup failed: {clean_name}");
    let summary = if clean_err.trim().is_empty() {
        format!("Scheduled/manual backup policy '{clean_name}' failed")
    } else {
        format!("Backup policy '{clean_name}' failed: {clean_err}")
    };

    let ws_settings_opt: Option<sqlx::types::Json<Value>> =
        sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

    let candidate_id = IncidentId::new_v4();
    let inserted: Option<Uuid> = sqlx::query_scalar(
        "INSERT INTO incidents \
         (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
         VALUES ($1, $2, NULL, $3, $4, 'critical', 'open', $5, $6, $7) \
         ON CONFLICT (workspace_id, fingerprint) WHERE status <> 'resolved' DO NOTHING \
         RETURNING id",
    )
    .bind(candidate_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(node_id.as_uuid())
    .bind(&fingerprint)
    .bind(&title)
    .bind(&summary)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?;

    Ok(inserted.map(|inc_uuid| PreparedFailureIncident {
        workspace_id,
        policy_id,
        node_id,
        incident_id: IncidentId::from_uuid(inc_uuid),
        fingerprint,
        title,
        summary,
        opened_at: now,
        ws_settings_raw: ws_settings_opt.map_or_else(|| json!({}), |j| j.0),
    }))
}

/// Emits `SystemEvent::IncidentFired` (`rule_id = None`) and dispatches notifications strictly post-commit.
pub(crate) async fn dispatch_prepared_failure_incident(
    state: &AppState,
    notifier: &NotifierClient,
    prep: PreparedFailureIncident,
) -> Result<IncidentId, AppError> {
    publish_system_event(
        &state.pool,
        &state.event_tx,
        state.replica_id,
        state.config.ha.internal_mesh_secret(),
        state.config.ha.is_cluster(),
        SystemEvent::IncidentFired(IncidentEventPayload {
            workspace_id: prep.workspace_id,
            incident_id: prep.incident_id,
            rule_id: None,
            node_id: Some(prep.node_id),
            severity: AlertSeverity::Critical,
            fingerprint: prep.fingerprint.clone(),
        }),
    )
    .await;

    let ws_settings =
        decrypt_settings_secrets(&state.crypto, prep.workspace_id, &prep.ws_settings_raw).await?;
    let channels = json!(["webhook", "telegram"]);
    let pending = build_incident_notifications(
        prep.workspace_id,
        prep.incident_id,
        None,
        Some(prep.node_id),
        &prep.fingerprint,
        AlertSeverity::Critical,
        &prep.title,
        &prep.summary,
        &channels,
        &ws_settings,
        prep.opened_at,
    );
    if !pending.is_empty() {
        let report = notifier.dispatch_pending(pending).await;
        if report.failed > 0 {
            tracing::warn!(
                workspace_id = %prep.workspace_id,
                policy_id = %prep.policy_id,
                incident_id = %prep.incident_id,
                sent = report.sent,
                failed = report.failed,
                "some backup failure incident notifications failed"
            );
        }
    }
    Ok(prep.incident_id)
}

/// Resolves any open `backup_policy_failed:{policy_id}` incidents inside caller's TX and returns resolved IDs.
pub(crate) async fn resolve_failure_incidents_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    trigger_kind: BackupTriggerKind,
) -> Result<Vec<IncidentId>, AppError> {
    if !matches!(
        trigger_kind,
        BackupTriggerKind::Cron | BackupTriggerKind::Manual
    ) {
        return Ok(Vec::new());
    }
    let fingerprint = backup_failure_fingerprint(policy_id);
    let resolved_ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE incidents \
         SET status = 'resolved', resolved_at = now() \
         WHERE workspace_id = $1 \
           AND fingerprint = $2 \
           AND status <> 'resolved' \
         RETURNING id",
    )
    .bind(workspace_id.as_uuid())
    .bind(&fingerprint)
    .fetch_all(&mut **tx)
    .await?;
    Ok(resolved_ids
        .into_iter()
        .map(IncidentId::from_uuid)
        .collect())
}

/// Publishes `SystemEvent::IncidentResolved` strictly post-commit.
pub(crate) async fn publish_resolved_incidents(
    state: &AppState,
    workspace_id: WorkspaceId,
    incident_ids: &[IncidentId],
) {
    for incident_id in incident_ids {
        publish_system_event(
            &state.pool,
            &state.event_tx,
            state.replica_id,
            state.config.ha.internal_mesh_secret(),
            state.config.ha.is_cluster(),
            SystemEvent::IncidentResolved {
                workspace_id,
                incident_id: *incident_id,
            },
        )
        .await;
    }
}

/// Opens (or deduplicates) a Critical incident on `cron`/`manual` backup failure and notifies post-TX.
#[tracing::instrument(
    skip(state, error_message),
    fields(workspace_id = %workspace_id, policy_id = %policy_id, node_id = %node_id, trigger_kind = %trigger_kind)
)]
pub async fn record_backup_failure_incident(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    node_id: NodeId,
    policy_name: &str,
    trigger_kind: BackupTriggerKind,
    error_message: &str,
) -> Result<Option<IncidentId>, AppError> {
    let notifier = NotifierClient::from_config(&state.config);
    record_backup_failure_incident_with_notifier(
        state,
        &notifier,
        workspace_id,
        policy_id,
        node_id,
        policy_name,
        trigger_kind,
        error_message,
    )
    .await
}

/// Opens (or deduplicates) a Critical incident using the caller-provided SSRF-hardened [`NotifierClient`].
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    skip(state, notifier, error_message),
    fields(workspace_id = %workspace_id, policy_id = %policy_id, node_id = %node_id, trigger_kind = %trigger_kind)
)]
pub async fn record_backup_failure_incident_with_notifier(
    state: &AppState,
    notifier: &NotifierClient,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    node_id: NodeId,
    policy_name: &str,
    trigger_kind: BackupTriggerKind,
    error_message: &str,
) -> Result<Option<IncidentId>, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let prep = upsert_failure_incident_in_tx(
        &mut tx,
        workspace_id,
        policy_id,
        node_id,
        policy_name,
        trigger_kind,
        error_message,
    )
    .await?;
    tx.commit().await?;

    let Some(prep) = prep else {
        return Ok(None);
    };
    let incident_id = dispatch_prepared_failure_incident(state, notifier, prep).await?;
    Ok(Some(incident_id))
}

/// Auto-resolves any open `backup_policy_failed:{policy_id}` incident on next `succeeded` `cron`/`manual` run.
#[tracing::instrument(
    skip(state),
    fields(workspace_id = %workspace_id, policy_id = %policy_id, trigger_kind = %trigger_kind)
)]
pub async fn resolve_backup_policy_failure_incident(
    state: &AppState,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    trigger_kind: BackupTriggerKind,
) -> Result<usize, AppError> {
    let mut tx = begin_workspace_tx(&state.pool, workspace_id).await?;
    let resolved =
        resolve_failure_incidents_in_tx(&mut tx, workspace_id, policy_id, trigger_kind).await?;
    tx.commit().await?;
    let count = resolved.len();
    publish_resolved_incidents(state, workspace_id, &resolved).await;
    Ok(count)
}
