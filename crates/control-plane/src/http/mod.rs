//! Root Axum router composition, timeout isolation, and JSON response envelope helpers.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::Extension;
use axum::routing::get;
use axum::{Json, Router, middleware as axum_mw};
use common::{ApiEnvelope, EnvelopeMeta};
use serde::Serialize;

use crate::AppState;
use crate::http::middleware::{
    RequestId, apply_rest_timeout, apply_rest_timeout_with, apply_security_headers,
    build_cors_layer, request_context_middleware,
};
use crate::http::probes::HttpMetrics;

pub mod middleware;
pub mod probes;

/// Wraps a payload inside the canonical `{ "data": ..., "meta": { "request_id": ... } }` envelope.
pub fn ok_json<T: Serialize>(request_id: &RequestId, data: T) -> Json<ApiEnvelope<T>> {
    Json(ApiEnvelope::ok(data, request_id.as_str()))
}

/// Wraps a cursor-paginated list payload inside [`ApiEnvelope`].
pub fn paginated_json<T: Serialize>(
    request_id: &RequestId,
    data: T,
    next_cursor: Option<String>,
    has_more: bool,
    limit: u16,
) -> Json<ApiEnvelope<T>> {
    Json(ApiEnvelope::new(
        data,
        EnvelopeMeta::paginated(request_id.as_str(), next_cursor, has_more, limit),
    ))
}

/// Builds the base HTTP router with `/healthz`, `/readyz`, `/metrics`, `/api/v1/auth/*`, `/api/v1/agents/*`, `/api/v1/hosts/*`, `/api/v1/backups/*`, `/api/v1/automation/*`, `/api/v1/settings*`, `/api/v1/workspaces/members*`, `/api/v1/audit`, and hardened middleware.
pub fn build_router(state: AppState) -> Router {
    let rest_routes = Router::new()
        .nest("/api/v1/auth", crate::auth::router())
        .merge(crate::inventory::rest_router())
        .merge(crate::telemetry::router())
        .merge(crate::logs::rest_router())
        .merge(crate::backups::router())
        .merge(crate::workloads::rest_router())
        .merge(crate::alerts::router())
        .merge(crate::automation::router());
    let long_ops_routes = apply_rest_timeout_with(
        crate::backups::long_ops_router().merge(crate::automation::long_ops_router()),
        Duration::from_secs(300),
    );
    let stream_routes = crate::inventory::stream_router()
        .merge(crate::logs::stream_router())
        .merge(crate::workloads::stream_router())
        .merge(long_ops_routes);
    build_router_with(state, rest_routes, stream_routes)
}

/// Composes probes, `15s`-timeout REST routes, and timeout-exempt WebSocket/SSE routes.
pub fn build_router_with(
    state: AppState,
    rest_routes: Router<AppState>,
    stream_routes: Router<AppState>,
) -> Router {
    let cors = build_cors_layer(state.config.cors_origins());
    let metrics = Arc::new(HttpMetrics::new());

    let core_router = Router::new()
        .route("/healthz", get(probes::healthz))
        .route("/readyz", get(probes::readyz))
        .route("/metrics", get(probes::metrics))
        .merge(apply_rest_timeout(rest_routes))
        .merge(stream_routes)
        .fallback(crate::spa::spa_fallback)
        .with_state(state)
        .layer(Extension(metrics.clone()))
        .layer(cors);

    apply_security_headers(core_router).layer(axum_mw::from_fn_with_state(
        metrics,
        request_context_middleware,
    ))
}
