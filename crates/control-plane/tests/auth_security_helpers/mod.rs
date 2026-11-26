#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use control_plane::auth::JwtKeys;
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{AppState, EphemeralTokenStore, TunnelHub};
use serde_json::Value;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

pub const TEST_JWT_SECRET: &str = "test-jwt-secret-must-be-at-least-32-bytes";
const TEST_MASTER_KEY_HEX: &str =
    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

pub fn test_config() -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", TEST_JWT_SECRET),
        ("MASTER_ENCRYPTION_KEY", TEST_MASTER_KEY_HEX),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .unwrap();
    Arc::new(cfg)
}

pub fn make_lazy_state() -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(16);
    let cfg = test_config();
    AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: Arc::new(TunnelHub::new()),
        ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: CancellationToken::new(),
        replica_id: uuid::Uuid::new_v4(),
        draining: Arc::new(AtomicBool::new(false)),
        advisory_leader: control_plane::AdvisoryLeaderElection::single_node(),
        aws_provider: Arc::new(
            control_plane::aws::AwsCredentialProvider::new(cfg.aws.clone()).unwrap(),
        ),
        k8s_pool: Arc::new(control_plane::K8sClientPool::new()),
        http_metrics: Arc::new(control_plane::HttpMetrics::new()),
        otlp_exporter: None,
    }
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
