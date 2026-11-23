//! Group 6 Logs REST (`/api/v1/logs/{query,histogram}`) and `100 ms` WS stream (`/api/v1/logs/stream`).

pub mod query;
pub mod ws_stream;

use axum::Router;
use axum::routing::get;

use crate::AppState;

/// Timeout-protected REST routes for log search and histogram aggregation.
pub fn rest_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/logs/query", get(query::query_logs))
        .route("/api/v1/logs/histogram", get(query::log_histogram))
}

/// Timeout-exempt WebSocket route for `100 ms` / `<= 200`-line micro-batched log tailing.
pub fn stream_router() -> Router<AppState> {
    Router::new().route("/api/v1/logs/stream", get(ws_stream::logs_stream_ws))
}
