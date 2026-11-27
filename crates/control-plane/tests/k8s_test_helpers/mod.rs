#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod mock_server;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::{Extension, Router};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind,
    rest_router as inventory_rest_router,
};
use control_plane::workloads::k8s::K8sTestOverride;
use control_plane::workloads::k8s_client::K8sClient;
use control_plane::workloads::rest_router as workloads_rest_router;
use control_plane::workloads::stream_router as workloads_stream_router;
use control_plane::{
    AppState, EphemeralTokenStore, TelemetryIngestBuffer, TunnelHub, build_router_with,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

#[allow(unused_imports)]
pub use mock_server::{MockK8sState, spawn_mock_k8s_server};

pub fn test_config() -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap(),
    )
}

pub fn make_in_memory_state(store: Arc<InMemoryNodeStore>) -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(32);
    let hub = Arc::new(TunnelHub::new_in_memory(store, HeartbeatTiming::default()));
    let cfg = test_config();
    AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: hub,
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

pub fn seed_in_memory_node(
    store: &InMemoryNodeStore,
    ws: WorkspaceId,
    hostname: &str,
    runtime_kind: RuntimeKind,
) -> NodeId {
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    store.insert(InMemoryNodeRecord {
        id: node_id,
        workspace_id: ws,
        cluster_id: None,
        hostname: hostname.to_owned(),
        runtime_kind,
        agent_token_hash: hex::encode(Sha256::digest(token.as_bytes())),
        agent_version: None,
        os_arch: None,
        status: NodeStatus::Online,
        host_shell_enabled: false,
        host_shell_approved: false,
        last_heartbeat_at: None,
        checked_at: None,
        metadata: json!({}),
    });
    node_id
}

pub fn layered_k8s_app(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
    k8s_override: Option<K8sTestOverride>,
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
            control_plane::auth::AuthRateLimiter::new(state.config.auth_rate_limit),
        ),
    ));
    let mut rest = inventory_rest_router()
        .merge(workloads_rest_router())
        .nest("/api/v1/auth", auth_router)
        .layer(Extension(wctx))
        .layer(Extension(auth.clone()));
    let mut streams = custom_streams
        .unwrap_or_else(workloads_stream_router)
        .layer(Extension(wctx))
        .layer(Extension(auth));
    if let Some(ov) = k8s_override {
        rest = rest.layer(Extension(ov.clone()));
        streams = streams.layer(Extension(ov));
    }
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
