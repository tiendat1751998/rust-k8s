//! Workspace telemetry pipeline: `/api/v1/metrics/*` router, `UNNEST` ingest, and `1m` rollup.

pub mod handlers;
pub mod ingest;
pub mod queries;
pub mod rollup;

#[cfg(any(test, feature = "test-support"))]
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use sqlx::PgPool;
use tokio::task::JoinHandle;
#[cfg(any(test, feature = "test-support"))]
use tokio_util::sync::CancellationToken;

use crate::AppState;
#[cfg(any(test, feature = "test-support"))]
use crate::config::RetentionConfig;

pub use ingest::{
    INGEST_BATCH_LIMIT, INGEST_CHANNEL_CAPACITY, INGEST_FLUSH_INTERVAL, QueuedMetricSample,
    TelemetryIngestBuffer, flush_workspace_samples, spawn_ingest_worker,
};
pub use queries::{
    FleetMetricPoint, FleetMetricsSeriesResponse, FleetTopNodesDto, MAX_TOP_NODES, MetricsRange,
    NodeMetricPoint, NodeMetricsSeriesResponse, NodeMetricsSummary, NodeWindowSample,
    OverviewMetricsResponse, TelemetryTier, TopNodeMetricEntry, aggregate_overview_metrics,
    query_node_window, query_node_window_at,
};
pub use rollup::{
    rollup_and_maintain_once, rollup_cycle_once, rollup_workspace_window, spawn_rollup_worker,
    spawn_rollup_worker_with_auth_gc, spawn_rollup_worker_with_leader, truncate_to_minute,
};

/// Timeout-protected Group 5 REST routes for `/api/v1/metrics/*`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/metrics/overview", get(handlers::get_overview))
        .route("/api/v1/metrics/fleet", get(handlers::get_fleet_metrics))
        .route(
            "/api/v1/metrics/nodes/{id}",
            get(handlers::get_node_metrics),
        )
        .route(
            "/api/v1/hosts/{id}/metrics",
            get(handlers::get_node_metrics),
        )
}

/// Spawns the `UNNEST` ingest flusher and configured rollup + partition retention workers.
pub fn spawn_workers(state: &AppState, migrator_pool: Option<PgPool>) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(2);
    if let Some(ingest_handle) = spawn_ingest_worker(
        state.pool.clone(),
        state.telemetry_ingest.clone(),
        state.shutdown.child_token(),
    ) {
        handles.push(ingest_handle);
    }
    handles.push(spawn_rollup_worker_only(state, migrator_pool));
    handles
}

/// Spawns only the PG advisory-lock-gated rollup + partition + UNLOGGED GC worker.
pub fn spawn_rollup_worker_only(state: &AppState, migrator_pool: Option<PgPool>) -> JoinHandle<()> {
    spawn_rollup_worker_with_leader(
        state.pool.clone(),
        migrator_pool,
        state.config.timings.metrics_rollup_interval,
        state.config.timings.partition_maintenance_interval,
        state.config.retention,
        state.config.auth_rate_limit.window,
        std::sync::Arc::clone(&state.advisory_leader),
        state.shutdown.child_token(),
    )
}

/// Test-friendly variant allowing a custom cancellation token for isolated worker lifecycle checks.
#[cfg(any(test, feature = "test-support"))]
pub fn spawn_workers_with_shutdown(
    pool: PgPool,
    ingest: TelemetryIngestBuffer,
    migrator_pool: Option<PgPool>,
    retention: RetentionConfig,
    shutdown: CancellationToken,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(2);
    if let Some(h) = spawn_ingest_worker(pool.clone(), ingest, shutdown.child_token()) {
        handles.push(h);
    }
    handles.push(spawn_rollup_worker(
        pool,
        migrator_pool,
        Duration::from_secs(60),
        Duration::from_secs(3600),
        retention,
        shutdown,
    ));
    handles
}
