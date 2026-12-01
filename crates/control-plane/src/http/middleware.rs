//! Request ID tracing, security response headers, CORS allowlist, and REST timeout layers.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::error_handling::HandleErrorLayer;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::Response;
use common::ErrorCode;
use tower::ServiceBuilder;
use tower::timeout::TimeoutLayer;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::set_header::SetResponseHeaderLayer;
use tracing::Instrument as _;
use uuid::Uuid;

use crate::error::AppError;
use crate::http::probes::HttpMetrics;

#[cfg(any(test, feature = "test-support"))]
pub const REST_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

tokio::task_local! {
    static CURRENT_REQUEST_ID: String;
}

/// Per-request UUID propagated from valid `X-Request-Id` or generated server-side.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestId(pub String);

impl RequestId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn as_uuid(&self) -> Option<Uuid> {
        Uuid::parse_str(&self.0).ok()
    }
}

impl<S> FromRequestParts<S> for RequestId
where
    S: Send + Sync,
{
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        if let Some(id) = parts.extensions.get::<Self>() {
            return Ok(id.clone());
        }
        if let Some(id) = current_request_id() {
            return Ok(Self(id));
        }
        Ok(Self(Uuid::now_v7().to_string()))
    }
}

/// Returns the active request's `X-Request-Id` inside the HTTP task scope, if present.
pub fn current_request_id() -> Option<String> {
    CURRENT_REQUEST_ID.try_with(Clone::clone).ok()
}

/// Propagates or generates `X-Request-Id`, opens the `tracing` request span, and tracks HTTP metrics.
pub async fn request_context_middleware(
    State(metrics): State<Arc<HttpMetrics>>,
    mut req: Request,
    next: Next,
) -> Response {
    let incoming_uuid = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok());
    let request_id = incoming_uuid.unwrap_or_else(Uuid::now_v7).to_string();

    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let ws_uuid = req
        .headers()
        .get("x-workspace-id")
        .and_then(|val| val.to_str().ok())
        .and_then(|raw| Uuid::parse_str(raw.trim()).ok());
    req.extensions_mut().insert(RequestId(request_id.clone()));

    let span = tracing::info_span!(
        "http_request",
        method = %method,
        path = %path,
        request_id = %request_id,
        workspace_id = tracing::field::Empty,
        http_method = %method,
        http_route = %path,
        http_status = tracing::field::Empty,
    );
    if let Some(ws_id) = ws_uuid {
        span.record("workspace_id", ws_id.to_string().as_str());
    }

    let started = Instant::now();
    let mut response = CURRENT_REQUEST_ID
        .scope(request_id.clone(), next.run(req).instrument(span.clone()))
        .await;
    span.record("http_status", response.status().as_u16());

    metrics.record_response_with_latency(response.status(), started.elapsed());

    if let Ok(header_val) = HeaderValue::from_str(&request_id) {
        response.headers_mut().insert(X_REQUEST_ID, header_val);
    }
    response
}

/// Attaches security headers across every HTTP response, optionally disabling HSTS (`ws:` allowed only when `!hsts`).
pub fn apply_security_headers_with<S>(router: Router<S>, hsts_enabled: bool) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let csp = if hsts_enabled {
        "default-src 'self'; connect-src 'self' wss:; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"
    } else {
        "default-src 'self'; connect-src 'self' ws: wss:; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; form-action 'self'"
    };
    let secured = router
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static(
                "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
            ),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(csp),
        ));
    if hsts_enabled {
        secured.layer(SetResponseHeaderLayer::overriding(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        ))
    } else {
        secured
    }
}

/// Attaches all mandatory security headers including HSTS (test-support convenience wrapper).
#[cfg(any(test, feature = "test-support"))]
pub fn apply_security_headers<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    apply_security_headers_with(router, true)
}

/// Configures an explicit-origin `CorsLayer` allowlist with credentials enabled.
pub fn build_cors_layer(origins: &[HeaderValue]) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins.iter().cloned()))
        .allow_credentials(true)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            HeaderName::from_static("x-workspace-id"),
            HeaderName::from_static("x-step-up-token"),
            HeaderName::from_static("x-approval-request-id"),
            X_REQUEST_ID,
        ])
        .expose_headers([X_REQUEST_ID])
}

/// Wraps standard REST routes in the default `15s` request timeout returning `504 UPSTREAM_TIMEOUT`.
#[cfg(any(test, feature = "test-support"))]
pub fn apply_rest_timeout<S>(router: Router<S>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    apply_rest_timeout_with(router, REST_REQUEST_TIMEOUT)
}

/// Wraps standard REST routes in a caller-specified timeout returning `504 UPSTREAM_TIMEOUT`.
pub fn apply_rest_timeout_with<S>(router: Router<S>, timeout: Duration) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    router.layer(
        ServiceBuilder::new()
            .layer(HandleErrorLayer::new(|err: axum::BoxError| async move {
                if err.is::<tower::timeout::error::Elapsed>() {
                    AppError::new(ErrorCode::UpstreamTimeout, "request timed out")
                } else {
                    tracing::error!(error = %err, "unexpected REST middleware error");
                    AppError::new(
                        ErrorCode::InternalError,
                        "an internal server error occurred",
                    )
                }
            }))
            .layer(TimeoutLayer::new(timeout)),
    )
}
