//! `60s` idempotent rollup (`node_metrics_raw -> node_metrics_1m`) and `DROP TABLE` partition lifecycle.

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Timelike, Utc};
use common::WorkspaceId;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::RetentionConfig;
use crate::db::{
    begin_workspace_tx, ensure_upcoming_partitions, prune_expired_ephemeral_and_rate_limits,
    prune_expired_git_webhook_deliveries, prune_expired_partitions,
};
use crate::ha::advisory_leader::{
    AdvisoryLeaderElection, LOCK_PARTITIONS, LOCK_ROLLUP, LOCK_UNLOGGED_GC,
};

const ROLLUP_INITIAL_LOOKBACK_MINUTES: i64 = 120;
const ROLLUP_STEADY_LOOKBACK_MINUTES: i64 = 5;
const ROLLUP_CYCLE_TIMEOUT: Duration = Duration::from_secs(15);

/// Truncates a UTC timestamp down to its enclosing minute boundary.
pub fn truncate_to_minute(ts: DateTime<Utc>) -> DateTime<Utc> {
    ts.with_second(0)
        .and_then(|t| t.with_nanosecond(0))
        .unwrap_or(ts)
}

fn lookback_minutes_for_cycle(is_first_cycle: bool) -> i64 {
    if is_first_cycle {
        ROLLUP_INITIAL_LOOKBACK_MINUTES
    } else {
        ROLLUP_STEADY_LOOKBACK_MINUTES
    }
}

fn should_run_partition_maintenance(
    last_run: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    interval: Duration,
) -> bool {
    last_run.is_none_or(|prev| now.saturating_duration_since(prev) >= interval)
}

fn sync_rollup_leader_transition(was_leader: &mut bool, is_leader: bool, needs_catchup: &mut bool) {
    if is_leader && !*was_leader {
        *needs_catchup = true;
    }
    *was_leader = is_leader;
}

fn finish_rollup_catchup(ran_rollup: bool, succeeded: bool, needs_catchup: &mut bool) {
    if ran_rollup && succeeded {
        *needs_catchup = false;
    }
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
    let node_ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM nodes WHERE workspace_id = $1 ORDER BY id")
            .bind(workspace_id.as_uuid())
            .fetch_all(&mut *tx)
            .await?;
    if node_ids.is_empty() {
        tx.commit().await?;
        return Ok(0);
    }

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
           AND node_id = ANY($4::uuid[]) \
         GROUP BY workspace_id, node_id, date_trunc('minute', recorded_at) \
         ON CONFLICT (workspace_id, node_id, bucket_at) DO UPDATE SET \
             cpu_avg_pct    = EXCLUDED.cpu_avg_pct, \
             cpu_max_pct    = EXCLUDED.cpu_max_pct, \
             mem_avg_bytes  = EXCLUDED.mem_avg_bytes, \
             mem_max_bytes  = EXCLUDED.mem_max_bytes, \
             disk_max_bytes = EXCLUDED.disk_max_bytes, \
             sample_count   = EXCLUDED.sample_count \
         WHERE ( \
             node_metrics_1m.cpu_avg_pct, \
             node_metrics_1m.cpu_max_pct, \
             node_metrics_1m.mem_avg_bytes, \
             node_metrics_1m.mem_max_bytes, \
             node_metrics_1m.disk_max_bytes, \
             node_metrics_1m.sample_count \
         ) IS DISTINCT FROM ( \
             EXCLUDED.cpu_avg_pct, \
             EXCLUDED.cpu_max_pct, \
             EXCLUDED.mem_avg_bytes, \
             EXCLUDED.mem_max_bytes, \
             EXCLUDED.disk_max_bytes, \
             EXCLUDED.sample_count \
         )",
    )
    .bind(workspace_id.as_uuid())
    .bind(start)
    .bind(end)
    .bind(&node_ids)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(res.rows_affected())
}

async fn maintain_partitions_isolated(
    migrator_pool: &PgPool,
    now: DateTime<Utc>,
    retention: &RetentionConfig,
) {
    if let Err(err) = ensure_upcoming_partitions(migrator_pool, now, retention).await {
        tracing::warn!(error = %err, "failed ensuring upcoming PostgreSQL partitions");
    }
    match prune_expired_partitions(migrator_pool, now, retention).await {
        Ok(dropped) if dropped > 0 => {
            tracing::info!(dropped, "pruned expired PostgreSQL partitions");
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "failed pruning expired PostgreSQL partitions");
        }
    }
}

async fn maintain_auth_ephemeral_isolated(
    app_pool: &PgPool,
    rate_limit_window: Duration,
    git_webhook_retention_days: i64,
) {
    match prune_expired_ephemeral_and_rate_limits(app_pool, rate_limit_window).await {
        Ok((tokens, limits)) if tokens > 0 || limits > 0 => {
            tracing::info!(
                deleted_ephemeral_tokens = tokens,
                deleted_rate_limit_buckets = limits,
                "pruned expired UNLOGGED auth state"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "failed pruning expired UNLOGGED auth tables");
        }
    }
    match prune_expired_git_webhook_deliveries(app_pool, Utc::now(), git_webhook_retention_days)
        .await
    {
        Ok(deleted) if deleted > 0 => {
            tracing::info!(
                deleted_git_webhook_deliveries = deleted,
                "pruned expired git webhook deliveries"
            );
        }
        Ok(_) => {}
        Err(err) => {
            tracing::warn!(error = %err, "failed pruning expired git webhook deliveries");
        }
    }
}

/// Runs partition maintenance (when enabled, strictly BEFORE and isolated from rollup) plus workspace rollups.
#[tracing::instrument(skip(app_pool, migrator_pool, retention), fields(now = %now, lookback_minutes, run_partition_maintenance))]
pub async fn rollup_cycle_once(
    app_pool: &PgPool,
    migrator_pool: Option<&PgPool>,
    now: DateTime<Utc>,
    lookback_minutes: i64,
    run_partition_maintenance: bool,
    retention: &RetentionConfig,
) -> Result<u64, sqlx::Error> {
    if run_partition_maintenance && let Some(mig_pool) = migrator_pool {
        maintain_partitions_isolated(mig_pool, now, retention).await;
    }

    let end = truncate_to_minute(now);
    let start = end - ChronoDuration::minutes(lookback_minutes.max(1));

    let ws_ids: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM workspaces ORDER BY id")
        .fetch_all(app_pool)
        .await?;

    let mut total_rows = 0_u64;
    for ws_uuid in ws_ids {
        let ws = WorkspaceId::from_uuid(ws_uuid);
        match rollup_workspace_window(app_pool, ws, start, end).await {
            Ok(rows) => total_rows = total_rows.saturating_add(rows),
            Err(err) => {
                tracing::warn!(
                    workspace_id = %ws,
                    error = %err,
                    "workspace telemetry 1m rollup failed; continuing remaining workspaces"
                );
            }
        }
    }

    Ok(total_rows)
}

/// Runs one complete startup-lookback rollup pass plus partition pre-create / `DROP TABLE` pruning.
#[tracing::instrument(skip(app_pool, migrator_pool, retention), fields(now = %now))]
pub async fn rollup_and_maintain_once(
    app_pool: &PgPool,
    migrator_pool: Option<&PgPool>,
    now: DateTime<Utc>,
    retention: &RetentionConfig,
) -> Result<u64, sqlx::Error> {
    rollup_cycle_once(
        app_pool,
        migrator_pool,
        now,
        ROLLUP_INITIAL_LOOKBACK_MINUTES,
        true,
        retention,
    )
    .await
}

/// Spawns the rollup & partition retention background worker bound to `CancellationToken`.
pub fn spawn_rollup_worker(
    app_pool: PgPool,
    migrator_pool: Option<PgPool>,
    interval_duration: Duration,
    partition_maintenance_interval: Duration,
    retention: RetentionConfig,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    spawn_rollup_worker_with_auth_gc(
        app_pool,
        migrator_pool,
        interval_duration,
        partition_maintenance_interval,
        retention,
        Duration::from_secs(60),
        shutdown,
    )
}

/// Spawns rollup, partition retention, and `UNLOGGED` auth table GC bound to `CancellationToken`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_rollup_worker_with_auth_gc(
    app_pool: PgPool,
    migrator_pool: Option<PgPool>,
    interval_duration: Duration,
    partition_maintenance_interval: Duration,
    retention: RetentionConfig,
    auth_rate_limit_window: Duration,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    spawn_rollup_worker_with_leader(
        app_pool,
        migrator_pool,
        interval_duration,
        partition_maintenance_interval,
        retention,
        auth_rate_limit_window,
        AdvisoryLeaderElection::single_node(),
        shutdown,
    )
}

/// Spawns rollup, partition retention, and `UNLOGGED` auth GC gated by PG advisory leadership.
#[allow(clippy::too_many_arguments)]
pub fn spawn_rollup_worker_with_leader(
    app_pool: PgPool,
    migrator_pool: Option<PgPool>,
    interval_duration: Duration,
    partition_maintenance_interval: Duration,
    retention: RetentionConfig,
    auth_rate_limit_window: Duration,
    leader: Arc<AdvisoryLeaderElection>,
    shutdown: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval_duration);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut was_rollup_leader = false;
        let mut needs_catchup = true;
        let mut last_unlogged_gc: Option<tokio::time::Instant> = None;
        let mut last_part_maint: Option<tokio::time::Instant> = None;

        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => {
                    tracing::info!("telemetry 1m rollup worker shutting down");
                    break;
                }
                _ = tick.tick() => {
                    let cycle_started = tokio::time::Instant::now();
                    let gc_due = should_run_partition_maintenance(
                        last_unlogged_gc,
                        cycle_started,
                        partition_maintenance_interval,
                    );
                    let part_due = should_run_partition_maintenance(
                        last_part_maint,
                        cycle_started,
                        partition_maintenance_interval,
                    );
                    let run_unlogged_gc = gc_due && leader.is_leader(LOCK_UNLOGGED_GC);
                    let run_part_maint =
                        part_due && migrator_pool.is_some() && leader.is_leader(LOCK_PARTITIONS);
                    let run_rollup = leader.is_leader(LOCK_ROLLUP);
                    sync_rollup_leader_transition(
                        &mut was_rollup_leader,
                        run_rollup,
                        &mut needs_catchup,
                    );
                    if run_unlogged_gc {
                        last_unlogged_gc = Some(cycle_started);
                    }
                    if run_part_maint {
                        last_part_maint = Some(cycle_started);
                    }
                    if !run_unlogged_gc && !run_part_maint && !run_rollup {
                        continue;
                    }
                    let lookback = lookback_minutes_for_cycle(needs_catchup);
                    let app_pool_cycle = app_pool.clone();
                    let mig_pool_cycle = migrator_pool.clone();
                    let fut = async move {
                        if run_unlogged_gc {
                            maintain_auth_ephemeral_isolated(
                                &app_pool_cycle,
                                auth_rate_limit_window,
                                retention.git_webhook_deliveries_days,
                            )
                            .await;
                        }
                        if run_part_maint && let Some(mig_pool) = mig_pool_cycle.as_ref() {
                            maintain_partitions_isolated(mig_pool, Utc::now(), &retention).await;
                        }
                        if run_rollup {
                            rollup_cycle_once(
                                &app_pool_cycle,
                                None,
                                Utc::now(),
                                lookback,
                                false,
                                &retention,
                            )
                            .await
                        } else {
                            Ok(0)
                        }
                    };
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => {
                            tracing::info!("telemetry 1m rollup worker cancelled mid-cycle");
                            break;
                        }
                        res = tokio::time::timeout(ROLLUP_CYCLE_TIMEOUT, fut) => {
                            match res {
                                Ok(Ok(_)) => {
                                    finish_rollup_catchup(run_rollup, true, &mut needs_catchup);
                                }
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn lookback_uses_120m_catchup_then_5m_and_throttles_partition_maintenance() {
        assert_eq!(lookback_minutes_for_cycle(true), 120);
        assert_eq!(lookback_minutes_for_cycle(false), 5);

        let t0 = tokio::time::Instant::now();
        let maint = Duration::from_secs(3600);
        assert!(should_run_partition_maintenance(None, t0, maint));
        assert!(!should_run_partition_maintenance(
            Some(t0),
            t0 + Duration::from_secs(60),
            maint
        ));
        assert!(!should_run_partition_maintenance(
            Some(t0),
            t0 + Duration::from_secs(3599),
            maint
        ));
        assert!(should_run_partition_maintenance(
            Some(t0),
            t0 + Duration::from_secs(3600),
            maint
        ));

        let mut was_leader = false;
        let mut needs_catchup = true;
        // Standby running partition maint without LOCK_ROLLUP must not consume catchup flag
        sync_rollup_leader_transition(&mut was_leader, false, &mut needs_catchup);
        finish_rollup_catchup(false, true, &mut needs_catchup);
        assert!(needs_catchup);
        // Acquiring LOCK_ROLLUP uses 120m catchup, then clears on successful cycle
        sync_rollup_leader_transition(&mut was_leader, true, &mut needs_catchup);
        assert_eq!(lookback_minutes_for_cycle(needs_catchup), 120);
        finish_rollup_catchup(true, true, &mut needs_catchup);
        assert_eq!(lookback_minutes_for_cycle(needs_catchup), 5);
        // Losing leadership and later winning failover resets 120m catchup lookback
        sync_rollup_leader_transition(&mut was_leader, false, &mut needs_catchup);
        sync_rollup_leader_transition(&mut was_leader, true, &mut needs_catchup);
        assert_eq!(lookback_minutes_for_cycle(needs_catchup), 120);
    }
}
