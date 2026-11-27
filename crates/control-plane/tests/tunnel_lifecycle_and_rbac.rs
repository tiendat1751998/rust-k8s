#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::{Extension, Router};
use common::{
    AgentCommand, AgentResponse, NodeId, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind, rest_router,
    stream_router,
};
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{
    AppState, EphemeralTokenPayload, EphemeralTokenStore, TunnelHub, build_router,
    build_router_with,
};
use futures_util::SinkExt;
use k8s_agent::config::AgentConfig;
use k8s_agent::health::{AgentTelemetryState, bind_health_server};
use k8s_agent::tunnel_client::{CommandHandler, TunnelClientConfig, connect_once};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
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
    .unwrap();
    Arc::new(cfg)
}

fn make_in_memory_state(
    store: Arc<InMemoryNodeStore>,
    timing: HeartbeatTiming,
) -> (AppState, Arc<TunnelHub>) {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(32);
    let hub = Arc::new(TunnelHub::new_in_memory(store, timing));
    let cfg = test_config();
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

fn seed_in_memory_node(
    store: &InMemoryNodeStore,
    ws: WorkspaceId,
    hostname: &str,
    runtime_kind: RuntimeKind,
) -> (NodeId, String) {
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    store.insert(InMemoryNodeRecord {
        id: node_id,
        workspace_id: ws,
        cluster_id: None,
        hostname: hostname.to_owned(),
        runtime_kind,
        agent_token_hash: token_hash,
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

async fn spawn_test_server(app: Router, shutdown: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    addr
}

#[tokio::test]
async fn heartbeat_staleness_preserves_last_heartbeat_at_across_degraded_and_offline() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let (node_id, token) = seed_in_memory_node(&store, ws, "edge-hb-01", RuntimeKind::Kubernetes);

    let timing = HeartbeatTiming {
        ping_interval: Duration::from_millis(70),
        degraded_after: Duration::from_millis(140),
        offline_after: Duration::from_millis(260),
    };
    let (state, hub) = make_in_memory_state(store.clone(), timing);
    let addr = spawn_test_server(build_router(state.clone()), state.shutdown.child_token()).await;

    let mut req = format!("ws://{addr}/api/v1/agents/tunnel")
        .into_client_request()
        .unwrap();
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    let (mut ws_client, _) = connect_async(req).await.unwrap();

    // Send one explicit TunnelHeartbeat so last_heartbeat_at is stamped, then go silent
    let hb = TunnelHeartbeat {
        agent_version: "0.1.0".into(),
        os_arch: "x86_64".into(),
        host_shell_enabled: false,
        dropped_logs_total: 3,
        sent_at_ms: Some(1234),
        docker_available: Some(false),
        swarm_active: Some(false),
    };
    let wire = TunnelFrame::encode_heartbeat(&hb)
        .unwrap()
        .encode()
        .unwrap();
    ws_client
        .send(Message::Binary(Bytes::from(wire)))
        .await
        .unwrap();

    // Wait until heartbeat is recorded
    let (recorded_hb, initial_checked) = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(rec) = store.get(node_id)
                && rec.status == NodeStatus::Online
                && rec.agent_version.is_some()
                && let (Some(hb_ts), Some(chk)) = (rec.last_heartbeat_at, rec.checked_at)
            {
                break (hb_ts, chk);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // Do NOT poll ws_client so tungstenite never answers Pings -> real silence triggers degraded -> offline
    let degraded_checked = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let rec = store.get(node_id).unwrap();
            if rec.status == NodeStatus::Degraded {
                assert_eq!(rec.last_heartbeat_at, Some(recorded_hb));
                let chk = rec.checked_at.unwrap();
                assert!(chk >= initial_checked);
                break chk;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let rec = store.get(node_id).unwrap();
            if rec.status == NodeStatus::Offline && hub.connected_count() == 0 {
                assert_eq!(
                    rec.last_heartbeat_at,
                    Some(recorded_hb),
                    "last_heartbeat_at MUST remain unchanged when going offline"
                );
                assert!(rec.checked_at.unwrap() >= degraded_checked);
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    drop(ws_client);
    state.shutdown.cancel();
}

#[tokio::test]
async fn agent_loopback_health_and_config_rejects_non_loopback_bind() {
    for bad in ["0.0.0.0:9100", "[::]:9100", "192.168.10.20:9100"] {
        let err = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.example.com/api/v1/agents/tunnel",
            ),
            (
                "AGENT_AUTH_TOKEN",
                "k8sa_00000000-0000-0000-0000-000000000001_00",
            ),
            ("AGENT_HEALTH_BIND", bad),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("loopback"));
    }

    let telemetry = Arc::new(AgentTelemetryState::new());
    let shutdown = CancellationToken::new();
    let (addr, handle) = bind_health_server(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        telemetry,
        shutdown.clone(),
    )
    .await
    .unwrap();

    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK"));
    assert!(out.contains("\"service\":\"k8s-agent\""));

    let mut s2 = TcpStream::connect(addr).await.unwrap();
    s2.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out2 = String::new();
    s2.read_to_string(&mut out2).await.unwrap();
    assert!(out2.contains("agent_tunnel_connected 0"));
    assert!(out2.contains("agent_rss_bytes "));

    shutdown.cancel();
    handle.await.unwrap();
}

#[tokio::test]
async fn delete_host_and_issue_token_enforce_rbac_and_step_up_gates_without_pg() {
    let store = Arc::new(InMemoryNodeStore::new());
    let (state, _) = make_in_memory_state(store, HeartbeatTiming::default());
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let other_id = UserId::new_v4();

    // Expired/wrong-user step-up token stored
    state
        .ephemeral_tokens
        .insert(
            "sup-wrong-user",
            EphemeralTokenPayload::step_up(other_id, ws, Uuid::new_v4()),
            Duration::from_secs(30),
        )
        .unwrap();

    let make_app = |user_id: UserId, role: WorkspaceRole| {
        build_router_with(
            state.clone(),
            rest_router()
                .layer(Extension(WorkspaceContext {
                    workspace_id: ws,
                    role,
                }))
                .layer(Extension(AuthUser {
                    user_id,
                    is_superadmin: false,
                    session_id: Some(Uuid::new_v4()),
                    token_session_id: None,
                })),
            stream_router(),
        )
    };

    let target = NodeId::new_v4();

    // Viewer & Operator -> 403 FORBIDDEN on DELETE /api/v1/hosts/{id}
    for role in [WorkspaceRole::Viewer, WorkspaceRole::Operator] {
        let resp = make_app(admin_id, role)
            .oneshot(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/hosts/{target}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let json: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 1_048_576).await.unwrap()).unwrap();
        assert_eq!(json["error"]["code"], "FORBIDDEN");
    }

    // Admin without X-Step-Up-Token -> 403 STEP_UP_REQUIRED
    let no_su = make_app(admin_id, WorkspaceRole::Admin)
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/hosts/{target}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_su.status(), StatusCode::FORBIDDEN);
    let no_su_json: Value =
        serde_json::from_slice(&to_bytes(no_su.into_body(), 1_048_576).await.unwrap()).unwrap();
    assert_eq!(no_su_json["error"]["code"], "STEP_UP_REQUIRED");

    // Admin with wrong-user X-Step-Up-Token -> 403 STEP_UP_REQUIRED
    let bad_su = make_app(admin_id, WorkspaceRole::Admin)
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/api/v1/hosts/{target}"))
                .header("x-step-up-token", "sup-wrong-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_su.status(), StatusCode::FORBIDDEN);
    let bad_su_json: Value =
        serde_json::from_slice(&to_bytes(bad_su.into_body(), 1_048_576).await.unwrap()).unwrap();
    assert_eq!(bad_su_json["error"]["code"], "STEP_UP_REQUIRED");

    // Operator on POST /api/v1/agents/tokens -> 403 FORBIDDEN
    let op_tok = make_app(admin_id, WorkspaceRole::Operator)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/agents/tokens")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "hostname": "edge-01",
                        "runtime_kind": "docker"
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(op_tok.status(), StatusCode::FORBIDDEN);
}

struct LeakingStreamHandler;

impl CommandHandler for LeakingStreamHandler {
    async fn handle_command(
        &self,
        stream_id: u64,
        _cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
    ) -> AgentResponse {
        // Hold a clone of `frame_tx` beyond disconnect (simulating T007/T008 background stream)
        tokio::spawn(async move {
            let _held = outbound;
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        AgentResponse::StreamOpened { stream_id }
    }
}

#[tokio::test]
async fn agent_disconnect_unblocks_promptly_when_handler_retains_frame_tx_clone() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let (node_id, token) = seed_in_memory_node(&store, ws, "edge-leak-01", RuntimeKind::Docker);
    let (state, hub) = make_in_memory_state(store, HeartbeatTiming::default());
    let addr = spawn_test_server(build_router(state.clone()), state.shutdown.child_token()).await;

    let agent_cfg = Arc::new(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                format!("ws://{addr}/api/v1/agents/tunnel"),
            ),
            ("AGENT_AUTH_TOKEN", token),
            ("AGENT_HOSTNAME", "edge-leak-01".to_owned()),
        ])
        .unwrap(),
    );
    let telemetry = Arc::new(AgentTelemetryState::new());
    let handler = Arc::new(LeakingStreamHandler);
    let shutdown = state.shutdown.child_token();

    let client_task = tokio::spawn({
        let agent_cfg = agent_cfg.clone();
        let telemetry = telemetry.clone();
        let handler = handler.clone();
        let shutdown = shutdown.clone();
        async move {
            connect_once(
                &agent_cfg,
                telemetry,
                handler,
                TunnelClientConfig::default(),
                shutdown,
            )
            .await
        }
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while !hub.is_connected_in_workspace(ws, node_id) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Trigger command that retains a cloned `frame_tx` inside a 30s background task
    let _stream = hub
        .open_stream(
            node_id,
            AgentCommand::StreamLogs {
                source: Some("systemd".into()),
                filter: Some("docker".into()),
                tail_lines: 10,
            },
        )
        .await
        .unwrap();

    assert!(hub.disconnect_node(node_id).await);

    // Must complete promptly (< 1s), NOT block 30s waiting for `_held` clone to drop
    let res = tokio::time::timeout(Duration::from_secs(1), client_task)
        .await
        .expect("agent tunnel client hung waiting for held frame_tx clone")
        .unwrap();
    assert!(res.is_ok());

    state.shutdown.cancel();
}
