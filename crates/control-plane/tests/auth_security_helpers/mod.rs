#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use control_plane::AppState;
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub const TEST_JWT_SECRET: &str = "test-jwt-secret-must-be-at-least-32-bytes";
const TEST_MASTER_KEY_HEX: &str =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

pub fn test_config_for_url(app_url: &str) -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", TEST_JWT_SECRET),
        ("MASTER_ENCRYPTION_KEY", TEST_MASTER_KEY_HEX),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .unwrap();
    Arc::new(cfg)
}

pub fn build_real_state(app_pool: PgPool, app_url: &str) -> AppState {
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    AppState::try_new(
        app_pool,
        test_config_for_url(app_url),
        readiness,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap()
}

pub async fn req_json(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let body_bytes = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body_bytes).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let raw = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        resp_headers,
        serde_json::from_slice(&raw).unwrap_or(Value::Null),
    )
}

pub async fn post_json(app: &Router, uri: &str, body: Value) -> (StatusCode, HeaderMap, Value) {
    req_json(app, Method::POST, uri, vec![], Some(body)).await
}
