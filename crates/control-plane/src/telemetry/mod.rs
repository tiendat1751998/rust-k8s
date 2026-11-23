//! Workspace telemetry pipeline: `/api/v1/metrics/*` router, `UNNEST` ingest, and `1m` rollup.

pub mod handlers;
pub mod ingest;
pub mod queries;
pub mod rollup;

use axum::Router;
use axum::routing::get;
use sqlx::PgPool;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::AppState;

pub use ingest::{
    INGEST_BATCH_LIMIT, INGEST_CHANNEL_CAPACITY, INGEST_FLUSH_INTERVAL, QueuedMetricSample,
    TelemetryIngestBuffer, flush_workspace_samples, spawn_ingest_worker,
};
pub use queries::{
    MetricsRange, NodeMetricPoint, NodeMetricsSeriesResponse, NodeMetricsSummary, NodeWindowSample,
    OverviewMetricsResponse, TelemetryTier, aggregate_overview_metrics, query_node_window,
    query_node_window_at,
};
pub use rollup::{
    DEFAULT_ROLLUP_INTERVAL, PARTITION_MAINTENANCE_INTERVAL, rollup_and_maintain_once,
    rollup_cycle_once, rollup_workspace_window, spawn_rollup_worker, truncate_to_minute,
};

/// Timeout-protected Group 5 REST routes for `/api/v1/metrics/*`.
pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/metrics/overview", get(handlers::get_overview))
        .route(
            "/api/v1/metrics/nodes/{id}",
            get(handlers::get_node_metrics),
        )
}

/// Spawns the `UNNEST` ingest flusher and `60s` rollup + partition retention workers.
pub fn spawn_workers(state: &AppState, migrator_pool: Option<PgPool>) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(2);
    if let Some(ingest_handle) = spawn_ingest_worker(
        state.pool.clone(),
        state.telemetry_ingest.clone(),
        state.shutdown.child_token(),
    ) {
        handles.push(ingest_handle);
    }
    handles.push(spawn_rollup_worker(
        state.pool.clone(),
        migrator_pool,
        DEFAULT_ROLLUP_INTERVAL,
        state.shutdown.child_token(),
    ));
    handles
}

/// Test-friendly variant allowing a custom cancellation token for isolated worker lifecycle checks.
pub fn spawn_workers_with_shutdown(
    pool: PgPool,
    ingest: TelemetryIngestBuffer,
    migrator_pool: Option<PgPool>,
    shutdown: CancellationToken,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(2);
    if let Some(h) = spawn_ingest_worker(pool.clone(), ingest, shutdown.child_token()) {
        handles.push(h);
    }
    handles.push(spawn_rollup_worker(
        pool,
        migrator_pool,
        DEFAULT_ROLLUP_INTERVAL,
        shutdown,
    ));
    handles
}
