//! `60s` idempotent rollup (`node_metrics_raw -> node_metrics_1m`) and `DROP TABLE` partition lifecycle.

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use common::WorkspaceId;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::db::{begin_workspace_tx, ensure_upcoming_partitions, prune_expired_partitions};

pub const DEFAULT_ROLLUP_INTERVAL: Duration = Duration::from_secs(60);
const ROLLUP_LOOKBACK_MINUTES: i64 = 120;
const ROLLUP_CYCLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Truncates a UTC timestamp down to its enclosing minute boundary.
pub fn truncate_to_minute(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_second(0)
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

/// Idempotently aggregates `[start, end)` `node_metrics_raw` into `node_metrics_1m` for `workspace_id`.
#[tracing::instrument(skip(pool), fields(workspace_id = %workspace_id, start = %start, end = %end))]
pub async fn rollup_workspace_window(
    pool: &PgPool,
    workspace_id: WorkspaceId,
    start: DateTime<Utc>,
    end: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    if end <= start {
        return Ok(0);
    }

    let mut tx = begin_workspace_tx(pool, workspace_id).await?;
    let res = sqlx::query(
        "INSERT INTO node_metrics_1m ( \
             workspace_id, node_id, bucket_at, cpu_avg_pct, cpu_max_pct, \
             mem_avg_bytes, mem_max_bytes, disk_max_bytes, sample_count \
         ) \
         SELECT \
             workspace_id, \
             node_id, \
             date_trunc('minute', recorded_at) AS bucket_at, \
             AVG(cpu_pct)::real AS cpu_avg_pct, \
             MAX(cpu_pct)::real AS cpu_max_pct, \
             ROUND(AVG(mem_used_bytes))::bigint AS mem_avg_bytes, \
             MAX(mem_used_bytes)::bigint AS mem_max_bytes, \
             MAX(disk_used_bytes)::bigint AS disk_max_bytes, \
             COUNT(*)::integer AS sample_count \
         FROM node_metrics_raw \
         WHERE workspace_id = $1 \
           AND recorded_at >= $2 \
           AND recorded_at < $3 \
         GROUP BY workspace_id, node_id, date_trunc('minute', recorded_at) \
         ON CONFLICT (workspace_id, node_id, bucket_at) DO UPDATE SET \
             cpu_avg_pct    = EXCLUDED.cpu_avg_pct, \
             cpu_max_pct    = EXCLUDED.cpu_max_pct, \
             mem_avg_bytes  = EXCLUDED.mem_avg_bytes, \
             mem_max_bytes  = EXCLUDED.mem_max_bytes, \
             disk_max_bytes = EXCLUDED.disk_max_bytes, \
             sample_count   = EXCLUDED.sample_count",
    )
    .bind(workspace_id.as_uuid())
    .bind(start)
    .bind(end)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(res.rows_affected())
}

/// Runs one complete rollup pass across all workspaces plus partition pre-create / `DROP TABLE` pruning.
#[tracing::instrument(skip(app_pool, migrator_pool), fields(now = %now))]
pub async fn rollup_and_maintain_once(
    app_pool: &PgPool,
    migrator_pool: Option<&PgPool>,
    now: DateTime<Utc>,
) -> Result<u64, sqlx::Error> {
    let end = truncate_to_minute(now);
    let start = end - ChronoDuration::minutes(ROLLUP_LOOKBACK_MINUTES);

    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(app_pool)
        .await?;

    let mut total_rows = 0_u64;
    for ws_uuid in ws_ids {
        let ws = WorkspaceId::from_uuid(ws_uuid);
        let rows = rollup_workspace_window(app_pool, ws, start, end).await?;
        total_rows = total_rows.saturating_add(rows);
    }

    if let Some(mig_pool) = migrator_pool {
        ensure_upcoming_partitions(mig_pool, now).await?;
        let dropped = prune_expired_partitions(mig_pool, now).await?;
        if dropped > 0 {
            tracing::info!(dropped, "pruned expired PostgreSQL partitions");
        }
    }

    Ok(total_rows)
}

/// Spawns the `60s` rollup & partition retention background worker bound to `CancellationToken`.
pub fn spawn_rollup_worker(
    app_pool: PgPool,
    migrator_pool: Option<PgPool>,
    interval_duration: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval_duration);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("telemetry 1m rollup worker shutting down");
                    break;
                }
                _ = tick.tick() => {
                    let fut = rollup_and_maintain_once(
                        &app_pool,
                        migrator_pool.as_ref(),
                        Utc::now(),
                    );
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => {
                            tracing::info!("telemetry 1m rollup worker cancelled mid-cycle");
                            break;
                        }
                        res = tokio::time::timeout(ROLLUP_CYCLE_TIMEOUT, fut) => {
                            match res {
                                Ok(Ok(_)) => {}
                                Ok(Err(err)) => {
                                    tracing::warn!(error = %err, "telemetry 1m rollup cycle failed");
                                }
                                Err(_) => {
                                    tracing::warn!("telemetry 1m rollup cycle timed out");
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}
