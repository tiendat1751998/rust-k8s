//! Playbook trigger filter matching for event-driven automation runner dispatch.

use common::{PlaybookId, WorkspaceId};
use sqlx::PgPool;
use uuid::Uuid;

use crate::SystemEvent;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

pub(crate) fn trigger_filter_matches(filter: &serde_json::Value, event: &SystemEvent) -> bool {
    let Some(obj) = filter.as_object() else {
        return true;
    };
    match event {
        SystemEvent::IncidentFired(p) => {
            if let Some(sev) = obj.get("severity").and_then(|v| v.as_str())
                && sev != p.severity.as_str()
            {
                return false;
            }
            if let Some(nid) = obj.get("node_id").and_then(|v| v.as_str())
                && p.node_id.is_none_or(|ev_nid| ev_nid.to_string() != nid)
            {
                return false;
            }
            if let Some(rid) = obj.get("rule_id").and_then(|v| v.as_str())
                && p.rule_id.to_string() != rid
            {
                return false;
            }
            true
        }
        SystemEvent::NodeOffline { node_id, .. } => {
            if let Some(nid) = obj.get("node_id").and_then(|v| v.as_str())
                && node_id.to_string() != nid
            {
                return false;
            }
            !obj.get("severity").is_some_and(|v| !v.is_null())
                && !obj.get("rule_id").is_some_and(|v| !v.is_null())
        }
        _ => false,
    }
}

/// Acquires the `(workspace_id, event_dedup_hash)` transaction advisory lock and updates `last_triggered_at`.
pub(super) async fn claim_event_cooldown_slot(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    playbook_id: PlaybookId,
    dedup_key: &str,
) -> Result<bool, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    if !crate::ha::try_claim_event_xact_lock(&mut tx, workspace_id, dedup_key).await? {
        tx.commit().await?;
        return Ok(false);
    }
    let claimed: Option<Uuid> = sqlx::query_scalar(
        "UPDATE automation_playbooks \
         SET last_triggered_at = now() \
         WHERE id = $1 \
           AND workspace_id = $2 \
           AND enabled = true \
           AND pre_approved = true \
           AND (last_triggered_at IS NULL \
                OR last_triggered_at <= now() - (GREATEST(COALESCE((trigger_filter->>'cooldown_secs')::int, 300), 60) * interval '1 second')) \
         RETURNING id",
    )
    .bind(playbook_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(claimed.is_some())
}
