//! Root Axum router composition, timeout isolation, and JSON response envelope helpers.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Extension};
use axum::routing::{delete, get};
use axum::{Json, Router, middleware as axum_mw};
use common::{ApiEnvelope, EnvelopeMeta};
use serde::Serialize;

use crate::AppState;
use crate::auth::{AuthRateLimiter, AuthRuntime, build_auth_router};
use crate::http::middleware::{
    RequestId, apply_rest_timeout_with, apply_security_headers_with, build_cors_layer,
    request_context_middleware,
};

pub mod middleware;
pub mod probes;
pub mod server;
pub mod ws_keepalive;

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

/// Builds the base HTTP router with configured auth rate limits, timeouts, CORS, and security headers.
pub fn build_router(state: AppState) -> Router {
    let auth_runtime = Arc::new(AuthRuntime::with_rate_limiter(AuthRateLimiter::with_pool(
        state.config.auth_rate_limit,
        state.pool.clone(),
    )));
    let rest_routes = Router::new()
        .nest("/api/v1/auth", build_auth_router(auth_runtime))
        .merge(crate::auth::iam_router())
        .merge(crate::inventory::rest_router())
        .merge(crate::telemetry::router())
        .merge(crate::logs::rest_router())
        .merge(crate::backups::router())
        .merge(crate::workloads::rest_router())
        .merge(crate::alerts::router())
        .merge(crate::automation::router())
        .merge(crate::approvals::router())
        .merge(crate::deploy::router())
        .merge(crate::deploy::webhook_router())
        .merge(crate::git_hub::rest_router())
        .merge(crate::git_hub::webhook_router())
        .merge(crate::db_ops::router())
        .merge(crate::secops::router())
        .merge(crate::vault::router())
        .route(
            "/api/v1/sessions/terminals/{stream_id}",
            delete(crate::auth::session_handlers::terminate_ws_stream),
        );
    let long_ops_routes = apply_rest_timeout_with(
        crate::backups::long_ops_router()
            .merge(crate::alerts::long_ops_router())
            .merge(crate::automation::long_ops_router())
            .merge(crate::inventory::long_ops_router())
            .merge(crate::logs::long_ops_router())
            .merge(crate::workloads::long_ops_router())
            .merge(crate::deploy::long_ops_router())
            .merge(crate::git_hub::long_ops_router())
            .merge(crate::db_ops::long_ops_router())
            .merge(crate::secops::long_ops_router()),
        state.config.timings.http_long_ops_timeout,
    );
    let stream_routes = crate::inventory::stream_router()
        .merge(crate::logs::stream_router())
        .merge(crate::workloads::stream_router())
        .merge(crate::deploy::stream_router())
        .merge(crate::automation::stream_router())
        .merge(crate::db_ops::stream_router())
        .merge(long_ops_routes);
    build_router_inner(state, rest_routes, stream_routes)
}

/// Test-only router composition hook accepting custom route slices.
#[cfg(any(test, feature = "test-support"))]
pub fn build_router_with(
    state: AppState,
    rest_routes: Router<AppState>,
    stream_routes: Router<AppState>,
) -> Router {
    build_router_inner(state, rest_routes, stream_routes)
}

fn build_router_inner(
    state: AppState,
    rest_routes: Router<AppState>,
    stream_routes: Router<AppState>,
) -> Router {
    let cors = build_cors_layer(state.config.cors_origins());
    let request_timeout = state.config.timings.http_request_timeout;
    let hsts_enabled = state.config.security.hsts_enabled;
    let metrics = Arc::clone(&state.http_metrics);

    let core_router = Router::new()
        .route("/healthz", get(probes::healthz))
        .route("/readyz", get(probes::readyz))
        .route("/metrics", get(probes::metrics))
        .merge(apply_rest_timeout_with(rest_routes, request_timeout))
        .merge(stream_routes)
        .fallback(crate::spa::spa_fallback)
        .with_state(state)
        .layer(DefaultBodyLimit::max(64 * 1024))
        .layer(Extension(metrics.clone()))
        .layer(cors);

    apply_security_headers_with(core_router, hsts_enabled).layer(axum_mw::from_fn_with_state(
        metrics,
        request_context_middleware,
    ))
}
