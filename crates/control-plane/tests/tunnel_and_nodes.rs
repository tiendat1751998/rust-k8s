#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, HostInspectInfo, NodeId,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind, StreamChunk,
    rest_router, stream_router,
};
use control_plane::telemetry::TelemetryIngestBuffer;
use control_plane::{AppState, EphemeralTokenStore, TunnelHub, build_router, build_router_with};
use k8s_agent::config::AgentConfig;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::{
    CommandHandler, TunnelClientConfig, TunnelConnectError, connect_once, run_tunnel_client,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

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
        ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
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

struct TestStreamCommandHandler {
    hostname: String,
}

impl CommandHandler for TestStreamCommandHandler {
    async fn handle_command(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
    ) -> AgentResponse {
        match cmd {
            AgentCommand::InspectHost {} => AgentResponse::HostInspect(HostInspectInfo {
                hostname: self.hostname.clone(),
                os_name: "linux".into(),
                os_arch: "x86_64".into(),
                kernel_version: "6.8.0".into(),
                uptime_secs: 42,
                agent_version: "0.1.0".into(),
                docker_available: true,
                swarm_active: false,
                host_shell_enabled: false,
            }),
            AgentCommand::StreamLogs { .. } => {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let _ = outbound
                        .send(TunnelFrame {
                            version: TUNNEL_PROTOCOL_VERSION,
                            stream_id,
                            kind: FrameKind::StreamData,
                            payload: b"line-1\n".to_vec(),
                        })
                        .await;
                    let _ = outbound
                        .send(TunnelFrame {
                            version: TUNNEL_PROTOCOL_VERSION,
                            stream_id,
                            kind: FrameKind::StreamClose,
                            payload: Vec::new(),
                        })
                        .await;
                });
                AgentResponse::StreamOpened { stream_id }
            }
            _ => AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "ERR_UNSUPPORTED_COMMAND: test handler".into(),
            },
        }
    }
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

async fn wait_until_connected(hub: &TunnelHub, ws: WorkspaceId, node_id: NodeId) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if hub.is_connected_in_workspace(ws, node_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("timed out waiting for agent tunnel to connect");
}

#[tokio::test]
async fn live_ws_agent_connects_multiplexes_rpc_and_streams_and_reports_agents() {
    let store = Arc::new(InMemoryNodeStore::new());
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (node_id, token) = seed_in_memory_node(&store, ws_a, "edge-ws-01", RuntimeKind::Docker);

    let (state, hub) = make_in_memory_state(store.clone(), HeartbeatTiming::default());
    let addr = spawn_test_server(build_router(state.clone()), state.shutdown.child_token()).await;

    let agent_cfg = Arc::new(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                format!("ws://{addr}/api/v1/agents/tunnel").as_str(),
            ),
            ("AGENT_AUTH_TOKEN", token.as_str()),
            ("AGENT_HOSTNAME", "edge-ws-01"),
        ])
        .unwrap(),
    );
    let telemetry = Arc::new(AgentTelemetryState::new());
    let handler = Arc::new(TestStreamCommandHandler {
        hostname: "edge-ws-01".into(),
    });
    let agent_shutdown = state.shutdown.child_token();
    let agent_handle = tokio::spawn(run_tunnel_client(
        agent_cfg,
        telemetry.clone(),
        handler,
        TunnelClientConfig::default(),
        agent_shutdown,
    ));

    wait_until_connected(&hub, ws_a, node_id).await;
    assert!(telemetry.is_tunnel_connected());

    let agents_a = hub.connected_agents_for_workspace(ws_a);
    assert_eq!(agents_a.len(), 1);
    assert_eq!(agents_a[0].node_id, node_id);
    assert!(hub.connected_agents_for_workspace(ws_b).is_empty());

    // Verify /metrics reports real connected agent count
    let metrics_resp = build_router(state.clone())
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(
                    axum::http::header::AUTHORIZATION,
                    "Bearer test-metrics-scrape-token-32bytes!",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let metrics_text = String::from_utf8(
        to_bytes(metrics_resp.into_body(), 1_048_576)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("control_plane_tunnel_agents_connected 1"));

    // Verify GET /api/v1/agents HTTP handler via injected RBAC extensions
    let authed_app = build_router_with(
        state.clone(),
        rest_router()
            .layer(Extension(WorkspaceContext {
                workspace_id: ws_a,
                role: WorkspaceRole::Viewer,
            }))
            .layer(Extension(AuthUser {
                user_id: UserId::new_v4(),
                is_superadmin: false,
                session_id: None,
                token_session_id: None,
            })),
        stream_router(),
    );
    let agents_http = authed_app
        .oneshot(
            Request::builder()
                .uri("/api/v1/agents")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(agents_http.status(), StatusCode::OK);
    let agents_json: Value =
        serde_json::from_slice(&to_bytes(agents_http.into_body(), 1_048_576).await.unwrap())
            .unwrap();
    assert_eq!(agents_json["data"][0]["hostname"], "edge-ws-01");

    // Cross-workspace RPC MUST fail with 404 NOT_FOUND
    let cross_ws_err = hub
        .dispatch_rpc_in_workspace(
            ws_b,
            node_id,
            AgentCommand::InspectHost {},
            Duration::from_secs(1),
        )
        .await
        .unwrap_err();
    assert_eq!(cross_ws_err.code(), ErrorCode::NotFound);

    // Multiplexed RPC round-trips
    let resp = hub
        .dispatch_rpc(
            node_id,
            AgentCommand::InspectHost {},
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    match resp {
        AgentResponse::HostInspect(info) => assert_eq!(info.hostname, "edge-ws-01"),
        other => panic!("expected HostInspect, got {other:?}"),
    }

    let unsupported = hub
        .dispatch_rpc(
            node_id,
            AgentCommand::DrainNode {
                target_node: "edge-ws-01".into(),
            },
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(matches!(
        unsupported,
        AgentResponse::Error { message, .. } if message.contains("ERR_UNSUPPORTED_COMMAND")
    ));

    // Multiplexed stream round-trip
    let mut stream = hub
        .open_stream(
            node_id,
            AgentCommand::StreamLogs {
                source: Some("docker:api".into()),
                filter: None,
                tail_lines: 10,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        stream.recv().await,
        Some(StreamChunk::Data(b"line-1\n".to_vec()))
    );
    assert_eq!(stream.recv().await, Some(StreamChunk::Closed));

    state.shutdown.cancel();
    agent_handle.await.unwrap();
    assert_eq!(store.get(node_id).unwrap().status, NodeStatus::Offline);
}

#[tokio::test]
async fn duplicate_agent_connection_rejected_with_409_tunnel_already_active() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let (node_id, token) = seed_in_memory_node(&store, ws, "edge-dup-01", RuntimeKind::BareMetal);

    let (state, hub) = make_in_memory_state(store, HeartbeatTiming::default());
    let addr = spawn_test_server(build_router(state.clone()), state.shutdown.child_token()).await;

    let agent_cfg = Arc::new(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                format!("ws://{addr}/api/v1/agents/tunnel").as_str(),
            ),
            ("AGENT_AUTH_TOKEN", token.as_str()),
            ("AGENT_HOSTNAME", "edge-dup-01"),
        ])
        .unwrap(),
    );
    let tel1 = Arc::new(AgentTelemetryState::new());
    let h1 = Arc::new(TestStreamCommandHandler {
        hostname: "edge-dup-01".into(),
    });
    let first_task = tokio::spawn(run_tunnel_client(
        agent_cfg.clone(),
        tel1,
        h1.clone(),
        TunnelClientConfig::default(),
        state.shutdown.child_token(),
    ));
    wait_until_connected(&hub, ws, node_id).await;

    // Second concurrent connection with identical token MUST get 409 TUNNEL_ALREADY_ACTIVE
    let err = connect_once(
        &agent_cfg,
        Arc::new(AgentTelemetryState::new()),
        h1.clone(),
        TunnelClientConfig::default(),
        state.shutdown.child_token(),
    )
    .await
    .unwrap_err();
    match err {
        TunnelConnectError::HttpRejected { status, body } => {
            assert_eq!(status, 409);
            assert!(body.contains("TUNNEL_ALREADY_ACTIVE"), "got body: {body}");
        }
        other => panic!("expected 409 HttpRejected, got {other:?}"),
    }

    // Invalid token MUST get 401 UNAUTHORIZED
    let bad_cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            format!("ws://{addr}/api/v1/agents/tunnel").as_str(),
        ),
        ("AGENT_AUTH_TOKEN", &generate_agent_token(ws)),
        ("AGENT_HOSTNAME", "edge-invalid-01"),
    ])
    .unwrap();
    let unauth_err = connect_once(
        &bad_cfg,
        Arc::new(AgentTelemetryState::new()),
        h1,
        TunnelClientConfig::default(),
        state.shutdown.child_token(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        unauth_err,
        TunnelConnectError::HttpRejected { status: 401, .. }
    ));

    // Original tunnel must still be intact and servicing RPCs
    let ok = hub
        .dispatch_rpc(
            node_id,
            AgentCommand::InspectHost {},
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(matches!(ok, AgentResponse::HostInspect(_)));

    state.shutdown.cancel();
    first_task.await.unwrap();
}
