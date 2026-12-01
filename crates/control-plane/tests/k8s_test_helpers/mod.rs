#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod mock_server;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::{Extension, Router};
use common::{ClusterId, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::clusters::encrypt_kubeconfig_with_cipher;
use control_plane::workloads::k8s_client::K8sClient;
use control_plane::workloads::rest_router as workloads_rest_router;
use control_plane::workloads::stream_router as workloads_stream_router;
use control_plane::{AppState, build_router_with, inventory::rest_router as inventory_rest_router};
use serde_json::Value;
use sqlx::PgPool;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

#[allow(unused_imports)]
pub use mock_server::{MockK8sState, spawn_mock_k8s_server};

pub fn test_config_for_url(app_url: &str, allow_loopback_k8s_http: bool) -> Arc<AppConfig> {
    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .unwrap();
    cfg.allow_loopback_k8s_http_for_tests = allow_loopback_k8s_http;
    Arc::new(cfg)
}

pub fn build_real_k8s_state(
    app_pool: PgPool,
    app_url: &str,
    allow_loopback_k8s_http: bool,
) -> AppState {
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    AppState::try_new(
        app_pool,
        test_config_for_url(app_url, allow_loopback_k8s_http),
        readiness,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap()
}

pub async fn seed_mock_k8s_cluster(
    app_pool: &PgPool,
    state: &AppState,
    ws: WorkspaceId,
    cluster_id: ClusterId,
    name: &str,
    mock_addr: SocketAddr,
    bearer_token: &str,
) {
    let endpoint = format!("http://{mock_addr}");
    let kubeconfig_yaml = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: test\n  cluster:\n    server: {endpoint}\ncontexts:\n- name: test\n  context:\n    cluster: test\n    user: test\ncurrent-context: test\nusers:\n- name: test\n  user:\n    token: {bearer_token}\n"
    );
    let sealed =
        encrypt_kubeconfig_with_cipher(&state.crypto, ws, cluster_id, kubeconfig_yaml.as_bytes())
            .await
            .unwrap();
    let mut tx = begin_workspace_tx(app_pool, ws).await.unwrap();
    sqlx::query(
        "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, kubeconfig_key_version, status) \
         VALUES ($1, $2, $3, 'kubernetes', $4, $5, $6, 'healthy') \
         ON CONFLICT (id) DO UPDATE SET api_endpoint = EXCLUDED.api_endpoint, kubeconfig_enc = EXCLUDED.kubeconfig_enc, kubeconfig_key_version = EXCLUDED.kubeconfig_key_version, status = 'healthy'",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.as_uuid())
    .bind(name)
    .bind(&endpoint)
    .bind(&sealed.ciphertext)
    .bind(sealed.key_version)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

pub fn layered_k8s_app(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
    custom_streams: Option<Router<AppState>>,
) -> Router {
    let auth = AuthUser {
        user_id,
        is_superadmin: false,
        session_id: Some(Uuid::new_v4()),
        token_session_id: None,
    };
    let wctx = WorkspaceContext {
        workspace_id: ws,
        role,
    };
    let auth_router = control_plane::auth::router_with_runtime(Arc::new(
        control_plane::auth::AuthRuntime::with_rate_limiter(
            control_plane::auth::AuthRateLimiter::with_pool(
                state.config.auth_rate_limit,
                state.pool.clone(),
            ),
        ),
    ));
    let rest = inventory_rest_router()
        .merge(workloads_rest_router())
        .nest("/api/v1/auth", auth_router)
        .layer(Extension(wctx))
        .layer(Extension(auth.clone()));
    let streams = custom_streams
        .unwrap_or_else(workloads_stream_router)
        .merge(control_plane::workloads::long_ops_router())
        .layer(Extension(wctx))
        .layer(Extension(auth));
    build_router_with(state, rest, streams)
}

pub async fn req_json(
    app: Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    step_up: Option<&str>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(method).uri(uri);
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    if let Some(tok) = step_up {
        b = b.header("x-step-up-token", tok);
    }
    let req = b
        .body(match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 262_144).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub fn test_k8s_client(addr: SocketAddr, token: &str) -> K8sClient {
    K8sClient::new_insecure_http_for_test(&format!("http://{addr}"), Some(token)).unwrap()
}
