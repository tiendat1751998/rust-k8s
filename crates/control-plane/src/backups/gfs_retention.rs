//! WORM-safe Grandfather-Father-Son (GFS) snapshot retention (`status = 'archived'` only; post-TX delete strictly for `local_nfs` and `s3_standard`, NEVER `s3_worm`).

use std::collections::HashSet;
use std::path::{Component, Path as FsPath};

use chrono::{DateTime, Datelike, Utc};
use common::{BackupDestKind, PolicyId, RetentionPolicySpec, WorkspaceId};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::backups::net_guard::validate_contained_artifact_uri;
use crate::backups::parse_dest_kind;
use crate::backups::s3_auditor::S3AuditorClient;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

/// Snapshot row candidate considered during GFS retention evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSnapshotEntry {
    pub id: Uuid,
    pub started_at: DateTime<Utc>,
    pub protected: bool,
}

/// Partitions snapshots into UTC daily/weekly/monthly GFS buckets (or fallback `retention_count`), always keeping newest & protected runs.
pub fn select_gfs_expired_ids(
    snapshots: &[BackupSnapshotEntry],
    retention_count: i32,
    retention_policy: &RetentionPolicySpec,
) -> Vec<Uuid> {
    if snapshots.is_empty() {
        return Vec::new();
    }

    let mut ordered: Vec<&BackupSnapshotEntry> = snapshots.iter().collect();
    ordered.sort_by(|a, b| {
        b.started_at
            .cmp(&a.started_at)
            .then_with(|| b.id.cmp(&a.id))
    });

    let has_gfs = retention_policy.daily.is_some()
        || retention_policy.weekly.is_some()
        || retention_policy.monthly.is_some();

    let mut kept: HashSet<Uuid> = HashSet::new();
    kept.insert(ordered[0].id);
    for snap in &ordered {
        if snap.protected {
            kept.insert(snap.id);
        }
    }

    if !has_gfs {
        let keep_count = usize::try_from(retention_count).unwrap_or(1).max(1);
        for snap in ordered.iter().take(keep_count) {
            kept.insert(snap.id);
        }
    } else {
        let daily_cap = usize::from(retention_policy.daily.unwrap_or(0));
        let weekly_cap = usize::from(retention_policy.weekly.unwrap_or(0));
        let monthly_cap = usize::from(retention_policy.monthly.unwrap_or(0));

        let mut kept_days: HashSet<(i32, u32, u32)> = HashSet::new();
        let mut kept_weeks: HashSet<(i32, u32)> = HashSet::new();
        let mut kept_months: HashSet<(i32, u32)> = HashSet::new();

        for snap in &ordered {
            let dt = snap.started_at;
            let day_key = (dt.year(), dt.month(), dt.day());
            let iw = dt.iso_week();
            let week_key = (iw.year(), iw.week());
            let month_key = (dt.year(), dt.month());

            let mut select = false;
            if daily_cap > 0 && !kept_days.contains(&day_key) && kept_days.len() < daily_cap {
                kept_days.insert(day_key);
                select = true;
            }
            if weekly_cap > 0 && !kept_weeks.contains(&week_key) && kept_weeks.len() < weekly_cap {
                kept_weeks.insert(week_key);
                select = true;
            }
            if monthly_cap > 0
                && !kept_months.contains(&month_key)
                && kept_months.len() < monthly_cap
            {
                kept_months.insert(month_key);
                select = true;
            }
            if select {
                kept.insert(snap.id);
            }
        }
    }

    ordered
        .into_iter()
        .filter(|snap| !kept.contains(&snap.id))
        .map(|snap| snap.id)
        .collect()
}

/// Applies GFS retention in PG16 using `status = 'archived'` ONLY (never `DELETE FROM backup_runs`).
/// Post-TX object pruning runs only for `local_nfs`; pass an `S3AuditorClient` via
/// [`apply_gfs_retention_for_policy_with_s3_auditor`] to prune `s3_standard` objects.
#[tracing::instrument(skip(pool, retention_policy), fields(workspace_id = %workspace_id, policy_id = %policy_id))]
pub async fn apply_gfs_retention_for_policy(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    fallback_retention_count: i32,
    retention_policy: &RetentionPolicySpec,
) -> Result<u64, AppError> {
    apply_gfs_retention_for_policy_with_s3_auditor(
        pool,
        workspace_id,
        policy_id,
        fallback_retention_count,
        retention_policy,
        None,
    )
    .await
}

/// Applies GFS retention in PG16 using `status = 'archived'` ONLY (preserving `0008` WORM audit FKs).
/// Post-TX, prunes expired objects strictly for `local_nfs` and `BackupDestKind::S3Standard`
/// (NEVER issuing any S3 `DELETE` for `BackupDestKind::S3Worm`).
#[tracing::instrument(skip(pool, retention_policy, s3_auditor), fields(workspace_id = %workspace_id, policy_id = %policy_id))]
pub async fn apply_gfs_retention_for_policy_with_s3_auditor(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    fallback_retention_count: i32,
    retention_policy: &RetentionPolicySpec,
    s3_auditor: Option<&S3AuditorClient>,
) -> Result<u64, AppError> {
    let mut tx = begin_workspace_tx(pool, workspace_id).await?;

    let policy_meta = sqlx::query(
        "SELECT dest_kind, dest_uri FROM backup_policies WHERE id = $1 AND workspace_id = $2",
    )
    .bind(policy_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(policy_row) = policy_meta else {
        tx.commit().await?;
        return Ok(0);
    };
    let dest_kind_raw: String = policy_row.try_get("dest_kind")?;
    let dest_kind = parse_dest_kind(&dest_kind_raw)?;
    let dest_uri: String = policy_row.try_get("dest_uri")?;

    let rows = sqlx::query(
        "SELECT r.id, r.started_at, r.artifact_uri, \
                EXISTS( \
                    SELECT 1 FROM backup_runs active \
                    WHERE active.workspace_id = r.workspace_id \
                      AND active.status IN ('queued', 'running') \
                      AND (active.source_run_id = r.id OR active.pre_restore_run_id = r.id) \
                ) AS protected \
         FROM backup_runs r \
         WHERE r.workspace_id = $1 \
           AND r.policy_id = $2 \
           AND r.status = 'succeeded' \
           AND r.trigger_kind IN ('cron', 'manual') \
         ORDER BY r.started_at DESC, r.id DESC",
    )
    .bind(workspace_id.as_uuid())
    .bind(policy_id.as_uuid())
    .fetch_all(&mut *tx)
    .await?;

    let mut entries = Vec::with_capacity(rows.len());
    let mut uri_by_id = Vec::with_capacity(rows.len());
    for row in rows {
        let id: Uuid = row.try_get("id")?;
        let started_at: DateTime<Utc> = row.try_get("started_at")?;
        let protected: bool = row.try_get("protected")?;
        let artifact_uri: Option<String> = row.try_get("artifact_uri")?;
        entries.push(BackupSnapshotEntry {
            id,
            started_at,
            protected,
        });
        uri_by_id.push((id, artifact_uri));
    }

    let expired_ids = select_gfs_expired_ids(&entries, fallback_retention_count, retention_policy);
    if expired_ids.is_empty() {
        tx.commit().await?;
        return Ok(0);
    }

    // WORM preservation (`0006`/`0008`): NEVER DELETE FROM backup_runs (preserves audit FKs).
    // RETURNING id ensures concurrent retention sweeps only prune objects they actually transitioned.
    let archived_ids: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE backup_runs SET status = 'archived' \
         WHERE workspace_id = $1 AND id = ANY($2::uuid[]) AND status = 'succeeded' \
         RETURNING id",
    )
    .bind(workspace_id.as_uuid())
    .bind(&expired_ids)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    let archived_count = u64::try_from(archived_ids.len()).unwrap_or(0);
    let archived_set: HashSet<Uuid> = archived_ids.into_iter().collect();
    let expired_uris: Vec<String> = uri_by_id
        .into_iter()
        .filter(|(id, _)| archived_set.contains(id))
        .filter_map(|(_, uri)| uri)
        .filter(|uri| !uri.trim().is_empty())
        .collect();

    match dest_kind {
        // Explicit WORM compliance guard: NEVER issue any S3 DELETE against `s3_worm` buckets.
        BackupDestKind::S3Worm => {}
        BackupDestKind::S3Standard => {
            if !expired_uris.is_empty() {
                if let Some(auditor) = s3_auditor {
                    cleanup_s3_standard_artifacts(
                        auditor,
                        workspace_id,
                        policy_id,
                        &dest_uri,
                        expired_uris,
                    )
                    .await;
                } else {
                    tracing::warn!(
                        workspace_id = %workspace_id,
                        policy_id = %policy_id,
                        expired_count = expired_uris.len(),
                        "skipping s3_standard object pruning because S3 auditor client is not configured"
                    );
                }
            }
        }
        BackupDestKind::LocalNfs => {
            if !expired_uris.is_empty() {
                cleanup_local_nfs_artifacts(dest_uri, expired_uris).await;
            }
        }
    }

    Ok(archived_count)
}

async fn cleanup_s3_standard_artifacts(
    auditor: &S3AuditorClient,
    workspace_id: WorkspaceId,
    policy_id: PolicyId,
    dest_uri: &str,
    uris: Vec<String>,
) {
    for uri in uris {
        if let Err(err) =
            validate_contained_artifact_uri(BackupDestKind::S3Standard, dest_uri, &uri)
        {
            tracing::warn!(
                workspace_id = %workspace_id,
                policy_id = %policy_id,
                artifact_uri = %uri,
                error = ?err,
                "skipping s3_standard retention delete for artifact_uri outside policy dest_uri"
            );
            continue;
        }
        if let Err(err) = auditor.delete_object_standard(&uri).await {
            tracing::warn!(
                workspace_id = %workspace_id,
                policy_id = %policy_id,
                artifact_uri = %uri,
                error = ?err,
                "ignoring s3_standard retention object delete error; PG archival preserved"
            );
        }
    }
}

async fn cleanup_local_nfs_artifacts(dest_dir: String, paths: Vec<String>) {
    let join_res = tokio::task::spawn_blocking(move || {
        let Ok(base) = std::fs::canonicalize(FsPath::new(&dest_dir)) else {
            return;
        };
        for raw in paths {
            let p = FsPath::new(&raw);
            if p.components().any(|c| matches!(c, Component::ParentDir)) {
                continue;
            }
            if let Ok(canon) = std::fs::canonicalize(p)
                && canon.starts_with(&base)
                && let Err(err) = std::fs::remove_file(&canon)
            {
                tracing::warn!(path = %canon.display(), error = %err, "ignoring local_nfs retention file cleanup error");
            }
        }
    })
    .await;
    if let Err(err) = join_res {
        tracing::warn!(error = %err, "local_nfs cleanup task join error");
    }
}

#[cfg(test)]
mod tests {
    use anyhow::Context as _;
    use chrono::{TimeZone, Utc};
    use common::RetentionPolicySpec;
    use uuid::Uuid;

    use super::{BackupSnapshotEntry, select_gfs_expired_ids};

    #[test]
    fn gfs_keeps_daily_weekly_monthly_buckets_protected_and_at_least_one_snapshot()
    -> anyhow::Result<()> {
        let mk = |y, m, d, h, protected| -> anyhow::Result<BackupSnapshotEntry> {
            Ok(BackupSnapshotEntry {
                id: Uuid::new_v4(),
                started_at: Utc
                    .with_ymd_and_hms(y, m, d, h, 0, 0)
                    .single()
                    .context("valid UTC datetime")?,
                protected,
            })
        };
        let s0_today_new = mk(2026, 11, 20, 12, false)?;
        let s1_today_old = mk(2026, 11, 20, 2, false)?;
        let s2_day_prev = mk(2026, 11, 19, 12, false)?;
        let s3_week_prev = mk(2026, 11, 10, 12, false)?;
        let s4_month_prev = mk(2026, 10, 15, 12, false)?;
        let s5_old_protected = mk(2026, 8, 1, 12, true)?;
        let s6_old_expired = mk(2026, 7, 1, 12, false)?;

        let list = vec![
            s0_today_new.clone(),
            s1_today_old.clone(),
            s2_day_prev.clone(),
            s3_week_prev.clone(),
            s4_month_prev.clone(),
            s5_old_protected.clone(),
            s6_old_expired.clone(),
        ];
        let spec = RetentionPolicySpec {
            daily: Some(2),
            weekly: Some(2),
            monthly: Some(2),
            min_free_bytes: None,
        };
        let expired = select_gfs_expired_ids(&list, 1, &spec);
        assert!(expired.contains(&s1_today_old.id));
        assert!(expired.contains(&s6_old_expired.id));
        assert!(!expired.contains(&s0_today_new.id));
        assert!(!expired.contains(&s2_day_prev.id));
        assert!(!expired.contains(&s3_week_prev.id));
        assert!(!expired.contains(&s4_month_prev.id));
        assert!(!expired.contains(&s5_old_protected.id));

        let tiny = vec![s0_today_new.clone(), s1_today_old.clone()];
        let fallback_exp = select_gfs_expired_ids(&tiny, 0, &RetentionPolicySpec::default());
        assert_eq!(fallback_exp, vec![s1_today_old.id]);
        Ok(())
    }
}
