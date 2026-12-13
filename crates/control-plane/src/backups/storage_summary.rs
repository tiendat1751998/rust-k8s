//! `GET /api/v1/backups/storage/summary` (`viewer+`) workspace backup storage & health ledger.

use axum::extract::State;
use axum::response::IntoResponse;
use chrono::{DateTime, Utc};
use common::{BackupDestKind, Capability};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::AppState;
use crate::auth::policy::PolicyEngine;
use crate::auth::rbac::{AuthUser, WorkspaceContext, WorkspaceRole};
use crate::backups::parse_dest_kind;
use crate::db::begin_workspace_tx;
use crate::error::AppError;
use crate::http::middleware::RequestId;
use crate::http::ok_json;

/// Storage and verification rollup for a single `dest_kind` (`s3_worm`, `s3_standard`, or `local_nfs`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DestStorageSummaryDto {
    pub dest_kind: BackupDestKind,
    pub bytes_compressed: i64,
    pub total_snapshots: i64,
    pub verified_count: i64,
    pub failed_24h: i64,
    pub last_verified_at: Option<DateTime<Utc>>,
}

/// Workspace-level summary returned by `GET /api/v1/backups/storage/summary`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupStorageSummaryDto {
    pub destinations: Vec<DestStorageSummaryDto>,
    pub total_bytes_compressed: i64,
    pub total_snapshots: i64,
    pub verified_count: i64,
    pub failed_24h: i64,
    pub last_verified_at: Option<DateTime<Utc>>,
}

/// `GET /api/v1/backups/storage/summary` (`viewer+`).
#[tracing::instrument(skip(state), fields(user_id = %auth.user_id, workspace_id = %ws.workspace_id))]
pub async fn get_storage_summary(
    State(state): State<AppState>,
    req_id: RequestId,
    auth: AuthUser,
    ws: WorkspaceContext,
    policy: PolicyEngine,
) -> Result<impl IntoResponse, AppError> {
    policy.require_workspace(Capability::BackupsRead, WorkspaceRole::Viewer)?;

    let mut tx = begin_workspace_tx(&state.pool, ws.workspace_id).await?;
    let rows = sqlx::query(
        "SELECT p.dest_kind, \
                COALESCE(SUM(CASE \
                    WHEN r.trigger_kind IN ('cron', 'manual', 'pre_restore') \
                     AND (r.status = 'succeeded' OR (p.dest_kind = 's3_worm' AND r.status = 'archived')) \
                    THEN COALESCE(r.bytes_compressed, 0) \
                    ELSE 0 \
                END), 0)::bigint AS bytes_compressed, \
                COUNT(r.id) FILTER ( \
                    WHERE r.trigger_kind IN ('cron', 'manual') \
                      AND (r.status = 'succeeded' OR (p.dest_kind = 's3_worm' AND r.status = 'archived')) \
                )::bigint AS total_snapshots, \
                COUNT(r.id) FILTER ( \
                    WHERE r.trigger_kind IN ('cron', 'manual') \
                      AND (r.status = 'succeeded' OR (p.dest_kind = 's3_worm' AND r.status = 'archived')) \
                      AND r.verified_at IS NOT NULL \
                )::bigint AS verified_count, \
                COUNT(r.id) FILTER ( \
                    WHERE r.status = 'failed' \
                      AND r.started_at >= now() - interval '24 hours' \
                )::bigint AS failed_24h, \
                MAX(r.verified_at) FILTER (WHERE r.verified_at IS NOT NULL) AS last_verified_at \
         FROM backup_policies p \
         LEFT JOIN backup_runs r \
           ON r.policy_id = p.id \
          AND r.workspace_id = p.workspace_id \
         WHERE p.workspace_id = $1 \
         GROUP BY p.dest_kind",
    )
    .bind(ws.workspace_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let mut s3_slot: Option<DestStorageSummaryDto> = None;
    let mut s3_standard_slot: Option<DestStorageSummaryDto> = None;
    let mut nfs_slot: Option<DestStorageSummaryDto> = None;
    for row in rows {
        let kind_raw: String = row.try_get("dest_kind")?;
        let dest_kind = parse_dest_kind(&kind_raw)?;
        let dto = DestStorageSummaryDto {
            dest_kind,
            bytes_compressed: row.try_get("bytes_compressed")?,
            total_snapshots: row.try_get("total_snapshots")?,
            verified_count: row.try_get("verified_count")?,
            failed_24h: row.try_get("failed_24h")?,
            last_verified_at: row.try_get("last_verified_at")?,
        };
        match dest_kind {
            BackupDestKind::S3Worm => s3_slot = Some(dto),
            BackupDestKind::S3Standard => s3_standard_slot = Some(dto),
            BackupDestKind::LocalNfs => nfs_slot = Some(dto),
        }
    }

    let empty_for = |kind| DestStorageSummaryDto {
        dest_kind: kind,
        bytes_compressed: 0,
        total_snapshots: 0,
        verified_count: 0,
        failed_24h: 0,
        last_verified_at: None,
    };

    let destinations = vec![
        s3_slot.unwrap_or_else(|| empty_for(BackupDestKind::S3Worm)),
        s3_standard_slot.unwrap_or_else(|| empty_for(BackupDestKind::S3Standard)),
        nfs_slot.unwrap_or_else(|| empty_for(BackupDestKind::LocalNfs)),
    ];

    let mut total_bytes_compressed: i64 = 0;
    let mut total_snapshots: i64 = 0;
    let mut verified_count: i64 = 0;
    let mut failed_24h: i64 = 0;
    let mut last_verified_at: Option<DateTime<Utc>> = None;

    for entry in &destinations {
        total_bytes_compressed = total_bytes_compressed.saturating_add(entry.bytes_compressed);
        total_snapshots = total_snapshots.saturating_add(entry.total_snapshots);
        verified_count = verified_count.saturating_add(entry.verified_count);
        failed_24h = failed_24h.saturating_add(entry.failed_24h);
        if let Some(ts) = entry.last_verified_at {
            last_verified_at = Some(match last_verified_at {
                Some(prev) => prev.max(ts),
                None => ts,
            });
        }
    }

    Ok(ok_json(
        &req_id,
        BackupStorageSummaryDto {
            destinations,
            total_bytes_compressed,
            total_snapshots,
            verified_count,
            failed_24h,
            last_verified_at,
        },
    ))
}
