//! Group 6 Logs REST (`/api/v1/logs/{query,histogram,sources,archives*,traces*}`),
//! Observability Traces (`/api/v1/observability/traces*`), and `100 ms` WS stream (`/api/v1/logs/stream`).

pub mod archive;
pub mod query;
pub mod ws_stream;

use axum::Router;
use axum::routing::{get, post};

use crate::AppState;

/// Timeout-protected REST routes for log search, sources, archive listing, and trace waterfall queries.
pub fn rest_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/logs/query", get(query::query_logs))
        .route("/api/v1/logs/histogram", get(query::log_histogram))
        .route("/api/v1/logs/sources", get(query::get_log_sources))
        .route("/api/v1/logs/archives", get(archive::list_archives))
        .route(
            "/api/v1/logs/traces",
            get(crate::observability::traces::list_traces),
        )
        .route(
            "/api/v1/logs/traces/{trace_id}",
            get(crate::observability::traces::get_trace),
        )
        .route(
            "/api/v1/observability/traces",
            get(crate::observability::traces::list_traces),
        )
        .route(
            "/api/v1/observability/traces/{trace_id}",
            get(crate::observability::traces::get_trace),
        )
}

/// Long-timeout (`HTTP_LONG_OPS_TIMEOUT_SECS`) routes for S3 cold archive ship and bounded S3 query.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/logs/archives/ship", post(archive::ship_archives))
        .route(
            "/api/v1/logs/archives/{id}/query",
            get(archive::query_archive),
        )
}

/// Timeout-exempt WebSocket route for `100 ms` / `<= 200`-line micro-batched log tailing.
pub fn stream_router() -> Router<AppState> {
    Router::new().route("/api/v1/logs/stream", get(ws_stream::logs_stream_ws))
}
