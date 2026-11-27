#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Extension;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind,
};
use control_plane::{
    AppState, EphemeralTokenStore, TelemetryIngestBuffer, TunnelHub, build_router_with,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn append_line(path: &Path, line: &str) {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap();
    writeln!(f, "{line}").unwrap();
    f.flush().unwrap();
}

pub fn make_state(store: Arc<InMemoryNodeStore>) -> (AppState, Arc<TunnelHub>) {
    let cfg = Arc::new(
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
    );
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(32);
    let hub = Arc::new(TunnelHub::new_in_memory(store, HeartbeatTiming::default()));
    let state = AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: hub.clone(),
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
    };
    (state, hub)
}

pub fn seed_node(store: &InMemoryNodeStore, ws: WorkspaceId, hostname: &str) -> (NodeId, String) {
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    store.insert(InMemoryNodeRecord {
        id: node_id,
        workspace_id: ws,
        cluster_id: None,
        hostname: hostname.to_owned(),
        runtime_kind: RuntimeKind::Docker,
        agent_token_hash: hex::encode(Sha256::digest(token.as_bytes())),
        agent_version: None,
        os_arch: None,
        status: NodeStatus::Offline,
        host_shell_enabled: false,
        host_shell_approved: false,
        last_heartbeat_at: None,
        checked_at: None,
        metadata: json!({}),
    });
    (node_id, token)
}

pub async fn spawn_server(app: Router, shutdown: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    addr
}

pub fn authed_logs_app(state: &AppState, ws: WorkspaceId) -> Router {
    let auth = AuthUser {
        user_id: UserId::new_v4(),
        is_superadmin: false,
        session_id: None,
        token_session_id: None,
    };
    let ctx = WorkspaceContext {
        workspace_id: ws,
        role: WorkspaceRole::Viewer,
    };
    build_router_with(
        state.clone(),
        control_plane::logs::rest_router()
            .layer(Extension(ctx))
            .layer(Extension(auth)),
        control_plane::logs::stream_router(),
    )
}

pub async fn get_json(app: &Router, uri: String) -> (StatusCode, Value) {
    let resp = app
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let st = resp.status();
    let raw = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (st, serde_json::from_slice(&raw).unwrap_or(Value::Null))
}

pub async fn assert_ws_rejected(url: String, expected: u16) {
    match connect_async(url).await.unwrap_err() {
        WsError::Http(resp) => assert_eq!(resp.status().as_u16(), expected),
        other => panic!("expected HTTP {expected}, got {other:?}"),
    }
}

pub async fn assert_ws_rejected_with_ticket(url: String, ticket: &str, expected: u16) {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{ticket}")
            .parse()
            .unwrap(),
    );
    match connect_async(req).await.unwrap_err() {
        WsError::Http(resp) => assert_eq!(resp.status().as_u16(), expected),
        other => panic!("expected HTTP {expected}, got {other:?}"),
    }
}
