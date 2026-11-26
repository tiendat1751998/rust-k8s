#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::{Extension, Router};
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, NodeId, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole, WsScope};
use control_plane::config::AppConfig;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind,
    stream_router as inventory_stream_router,
};
use control_plane::workloads::docker::exec_stream_router_with_timeout;
use control_plane::workloads::rest_router as workloads_rest_router;
use control_plane::{
    AppState, EphemeralTokenStore, TelemetryIngestBuffer, TunnelHub, build_router,
    build_router_with,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{CommandHandler, StreamRegistry};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::pty_session::PtyCommandSpec;
use k8s_agent::tunnel_client::{TunnelClientConfig, connect_once};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use std::sync::atomic::Ordering;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

pub type TestWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub async fn connect_ws(url: String) -> TestWs {
    let (ws, _) = connect_async(url.into_client_request().unwrap())
        .await
        .unwrap();
    ws
}

pub async fn connect_ws_with_ticket(url: String, ticket: &str) -> TestWs {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{ticket}")
            .parse()
            .unwrap(),
    );
    let (ws, resp) = connect_async(req).await.unwrap();
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("k8sagents-v1")
    );
    ws
}

pub async fn await_ws_close(ws: &mut TestWs) {
    use futures_util::StreamExt;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(msg) = ws.next().await {
            if matches!(msg, Ok(Message::Close(_)) | Err(_)) {
                break;
            }
        }
    })
    .await
    .unwrap();
}

pub fn agent_cfg(hostname: &str, host_shell: bool) -> AgentConfig {
    AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            "k8sa_00000000-0000-0000-0000-000000000001_testsecret",
        ),
        ("AGENT_HOSTNAME", hostname),
        (
            "AGENT_ENABLE_HOST_SHELL",
            if host_shell { "true" } else { "false" },
        ),
    ])
    .unwrap()
}

pub async fn get_json(app: Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub async fn get_json_with_ticket(app: Router, uri: &str, ticket: &str) -> (StatusCode, Value) {
    let resp = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(
                    "sec-websocket-protocol",
                    format!("k8sagents-v1, k8sagents-ticket.{ticket}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub async fn post_json(
    app: Router,
    uri: &str,
    body: Option<Value>,
    step_up: Option<&str>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(Method::POST).uri(uri);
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
    let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub struct MockExecAgent {
    pub closed_flag: Arc<AtomicBool>,
}

impl CommandHandler for MockExecAgent {
    async fn handle_command(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
    ) -> AgentResponse {
        let standalone = StreamRegistry::standalone();
        self.handle_command_with_context(stream_id, cmd, outbound, &standalone)
            .await
    }

    async fn handle_command_with_context(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<TunnelFrame>,
        streams: &StreamRegistry,
    ) -> AgentResponse {
        match cmd {
            AgentCommand::ExecContainer { .. } => {
                let (mut rx, cancel) = streams.register(stream_id, 16);
                let closed = self.closed_flag.clone();
                let reg = streams.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = cancel.cancelled() => {}
                        frame = rx.recv() => { let _unused = frame; }
                    }
                    closed.store(true, Ordering::SeqCst);
                    if let Err(err) = outbound
                        .send(TunnelFrame {
                            version: 1,
                            stream_id,
                            kind: FrameKind::StreamClose,
                            payload: Vec::new(),
                        })
                        .await
                    {
                        tracing::debug!(?err, "mock exec stream close skipped");
                    }
                    reg.remove(stream_id);
                });
                AgentResponse::StreamOpened { stream_id }
            }
            _ => AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                message: "unexpected".into(),
            },
        }
    }
}

pub fn test_config() -> Arc<AppConfig> {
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

pub fn make_state(store: Arc<InMemoryNodeStore>) -> AppState {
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

pub fn seed_node(
    store: &InMemoryNodeStore,
    ws: WorkspaceId,
    hostname: &str,
    host_shell_enabled: bool,
) -> (NodeId, String) {
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    let token_hash = hex::encode(Sha256::digest(token.as_bytes()));
    store.insert(InMemoryNodeRecord {
        id: node_id,
        workspace_id: ws,
        cluster_id: None,
        hostname: hostname.to_owned(),
        runtime_kind: RuntimeKind::BareMetal,
        agent_token_hash: token_hash,
        agent_version: None,
        os_arch: None,
        status: NodeStatus::Offline,
        host_shell_enabled,
        host_shell_approved: host_shell_enabled,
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

pub fn layered_app(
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
    let rest = workloads_rest_router()
        .nest("/api/v1/auth", auth_router)
        .layer(Extension(wctx))
        .layer(Extension(auth.clone()));
    let streams = custom_streams
        .unwrap_or_else(inventory_stream_router)
        .layer(Extension(wctx))
        .layer(Extension(auth));
    build_router_with(state, rest, streams)
}

pub fn pty_test_shell_spec(_sleep_secs: u16) -> PtyCommandSpec {
    #[cfg(windows)]
    return PtyCommandSpec {
        program: "cmd.exe".into(),
        args: vec!["/Q".into(), "/K".into()],
    };
    #[cfg(unix)]
    return PtyCommandSpec {
        program: "/bin/cat".into(),
        args: Vec::new(),
    };
}

pub fn pty_echo_stdin_bytes(msg: &str) -> Vec<u8> {
    #[cfg(windows)]
    return format!("echo {msg}\r\n").into_bytes();
    #[cfg(unix)]
    return format!("{msg}\n").into_bytes();
}

pub async fn spawn_agent<H: CommandHandler + 'static>(
    addr: SocketAddr,
    token: String,
    hostname: &str,
    enable_host_shell: bool,
    handler: Arc<H>,
    shutdown: CancellationToken,
) {
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            format!("ws://{addr}/api/v1/agents/tunnel").as_str(),
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", hostname),
        (
            "AGENT_ENABLE_HOST_SHELL",
            if enable_host_shell { "true" } else { "false" },
        ),
    ])
    .unwrap();
    let telemetry = Arc::new(AgentTelemetryState::new());
    tokio::spawn(async move {
        let _ = connect_once(
            &cfg,
            telemetry,
            handler,
            TunnelClientConfig::default(),
            shutdown,
        )
        .await;
    });
}

pub async fn wait_agent_online(hub: &TunnelHub, ws: WorkspaceId, node_id: NodeId) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if hub.is_connected_in_workspace(ws, node_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
}

pub async fn mk_ticket(
    s: &AppState,
    uid: UserId,
    ws: WorkspaceId,
    scope: WsScope,
    step_up: bool,
    target_id: Option<&str>,
) -> String {
    issue_ws_ticket(s, uid, false, ws, None, scope, step_up, target_id)
        .await
        .unwrap()
}

pub async fn verify_docker_exec_idle_and_rbac_gates(ws: WorkspaceId, admin_id: UserId) {
    let exec_closed = Arc::new(AtomicBool::new(false));
    let store2 = Arc::new(InMemoryNodeStore::new());
    let (node_e, tok_e) = seed_node(&store2, ws, "docker-exec-01", false);
    let state2 = make_state(store2);
    let t_srv2 = spawn_server(build_router(state2.clone()), state2.shutdown.child_token()).await;
    let sh2 = CancellationToken::new();
    let handler = Arc::new(MockExecAgent {
        closed_flag: exec_closed.clone(),
    });
    spawn_agent(t_srv2, tok_e, "docker-exec-01", false, handler, sh2.clone()).await;
    wait_agent_online(&state2.tunnel_hub, ws, node_e).await;

    let exec_url =
        format!("/api/v1/workloads/docker/containers/c1/exec?workspace_id={ws}&node_id={node_e}");
    let exec_opt = || Some(exec_stream_router_with_timeout(Duration::from_millis(250)));

    let vt = mk_ticket(&state2, admin_id, ws, WsScope::Exec, true, Some("c1")).await;
    let (v_st, _) = get_json_with_ticket(
        layered_app(
            state2.clone(),
            admin_id,
            ws,
            WorkspaceRole::Viewer,
            exec_opt(),
        ),
        &exec_url,
        &vt,
    )
    .await;
    assert_eq!(v_st, StatusCode::FORBIDDEN);

    let no_su = mk_ticket(&state2, admin_id, ws, WsScope::Exec, false, Some("c1")).await;
    let (su_st, su_j) = get_json_with_ticket(
        layered_app(
            state2.clone(),
            admin_id,
            ws,
            WorkspaceRole::Operator,
            exec_opt(),
        ),
        &exec_url,
        &no_su,
    )
    .await;
    assert_eq!(
        (su_st, su_j["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
    );

    let op_exec = layered_app(
        state2.clone(),
        admin_id,
        ws,
        WorkspaceRole::Operator,
        exec_opt(),
    );
    let exec_srv = spawn_server(op_exec, state2.shutdown.child_token()).await;
    let et = mk_ticket(&state2, admin_id, ws, WsScope::Exec, true, Some("c1")).await;
    let mut exec_ws = connect_ws_with_ticket(format!("ws://{exec_srv}{exec_url}"), &et).await;
    await_ws_close(&mut exec_ws).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !exec_closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    sh2.cancel();
    state2.shutdown.cancel();
}
