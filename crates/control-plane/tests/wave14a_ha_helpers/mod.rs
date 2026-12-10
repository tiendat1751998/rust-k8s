#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use common::{NodeId, WorkspaceId};
use control_plane::config::AppConfig;
use control_plane::ha::drain::DrainHandles;
use control_plane::ha::mesh::{MeshServerState, MeshVerifier, serve_mesh};
use control_plane::ha::{event_bus, register_replica, spawn_replica_heartbeat_worker};
use control_plane::http::probes::{
    ReadinessSnapshot, probe_once, spawn_readiness_probe_with_interval,
};
use control_plane::http::server::serve_with_hardened_hyper_with_keepalive;
use control_plane::telemetry::spawn_ingest_worker;
use control_plane::{AppState, build_router};
use futures_util::StreamExt;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMsg;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

pub const TEST_MESH_SECRET: &str = "wave14a-shared-mesh-secret-at-least-32-bytes!";

pub async fn assert_cross_replica_logs_ws(
    ext_addr: SocketAddr,
    jwt: &str,
    ws: WorkspaceId,
    node_id: NodeId,
    dispatcher: &k8s_agent::tunnel_client::AgentDispatcher,
) {
    let http = reqwest::Client::new();
    let ticket_resp = http
        .post(format!("http://{ext_addr}/api/v1/auth/ws-ticket"))
        .bearer_auth(jwt)
        .header("x-workspace-id", ws.to_string())
        .json(&json!({ "scope": "logs", "target_id": node_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(ticket_resp.status(), reqwest::StatusCode::OK);
    let ticket_val: Value = ticket_resp.json().await.unwrap();
    let logs_ticket = ticket_val["data"]["ticket"].as_str().unwrap();

    let ws_url = format!(
        "ws://{ext_addr}/api/v1/logs/stream?node_id={node_id}&workspace_id={ws}&tail_lines=0"
    );
    let mut ws_req = ws_url.into_client_request().unwrap();
    ws_req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{logs_ticket}")
            .parse()
            .unwrap(),
    );
    let (mut logs_ws, _) = connect_async(ws_req)
        .await
        .expect("connect Replica B logs WS");
    dispatcher.ingest_raw_log(
        chrono::Utc::now(),
        common::LogLevel::Info,
        "systemd",
        "wave14a-cross-replica-log",
    );
    let log_msg = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(Ok(WsMsg::Text(txt))) = logs_ws.next().await
                && txt.contains("wave14a-cross-replica-log")
            {
                return txt;
            }
        }
    })
    .await
    .expect("receive log frame via Replica B WS over :8081 mesh");
    assert!(log_msg.contains("wave14a-cross-replica-log"));
}

pub fn sign_internal_delete_headers(
    ws: WorkspaceId,
    pq: &str,
    ts: i64,
    nonce: &str,
    bad_sig: bool,
) -> (String, String, String) {
    let ts_s = ts.to_string();
    let ws_s = ws.to_string();
    let gen_s = "1";
    let body_hash = hex::encode(Sha256::digest(b""));
    let mut mac = Hmac::<Sha256>::new_from_slice(TEST_MESH_SECRET.as_bytes()).unwrap();
    mac.update(format!("DELETE\n{pq}\n{ts_s}\n{nonce}\n{ws_s}\n{gen_s}\n{body_hash}").as_bytes());
    let sig = if bad_sig {
        "deadbeef".repeat(8)
    } else {
        hex::encode(mac.finalize().into_bytes())
    };
    (ts_s, ws_s, sig)
}

pub async fn connect_ha_agent_through_alb(
    router: &Router,
    jwt: &str,
    ws: WorkspaceId,
    alb_addr: SocketAddr,
) -> (
    NodeId,
    Arc<k8s_agent::tunnel_client::AgentDispatcher>,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let (st, tok_resp) = authed_router_json(
        router,
        Method::POST,
        "/api/v1/agents/tokens",
        jwt,
        ws,
        Some(json!({ "hostname": "ha-edge-01", "runtime_kind": "docker" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let node_id: NodeId = tok_resp["data"]["node_id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let raw_token = tok_resp["data"]["token"].as_str().unwrap().to_owned();

    let agent_cfg = Arc::new(
        k8s_agent::config::AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                format!("ws://{alb_addr}/api/v1/agents/tunnel").as_str(),
            ),
            ("AGENT_AUTH_TOKEN", raw_token.as_str()),
            ("AGENT_HOSTNAME", "ha-edge-01"),
        ])
        .unwrap(),
    );
    let dispatcher = Arc::new(k8s_agent::tunnel_client::AgentDispatcher::from_config(
        &agent_cfg,
    ));
    let cancel = CancellationToken::new();
    let handle = tokio::spawn(k8s_agent::tunnel_client::run_tunnel_client(
        agent_cfg,
        Arc::new(k8s_agent::health::AgentTelemetryState::new()),
        dispatcher.clone(),
        k8s_agent::tunnel_client::TunnelClientConfig::default(),
        cancel.clone(),
    ));
    (node_id, dispatcher, cancel, handle)
}

pub struct HaReplicaNode {
    pub state: AppState,
    pub ext_addr: SocketAddr,
    pub mesh_addr: SocketAddr,
    pub drain_handles: Option<DrainHandles>,
}

impl HaReplicaNode {
    pub async fn spawn(app_pool: PgPool, database_url: &str) -> Self {
        let ext_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ext_addr = ext_listener.local_addr().unwrap();
        let mesh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mesh_addr = mesh_listener.local_addr().unwrap();

        let advertise_url = format!("http://{mesh_addr}");
        let mesh_bind = mesh_addr.to_string();
        let ext_bind = ext_addr.to_string();
        let cfg = Arc::new(
            AppConfig::from_vars([
                ("DATABASE_URL", database_url),
                ("CONTROL_PLANE_ADDR", ext_bind.as_str()),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                (
                    "MASTER_ENCRYPTION_KEY",
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                ),
                ("APP_CORS_ORIGINS", "https://console.example.com"),
                ("HA_MODE", "cluster"),
                ("INTERNAL_MESH_SHARED_SECRET", TEST_MESH_SECRET),
                ("REPLICA_ADVERTISE_URL", advertise_url.as_str()),
                ("INTERNAL_MESH_BIND_ADDR", mesh_bind.as_str()),
                ("DRAIN_READY_GRACE_SECS", "1"),
                ("DRAIN_TUNNEL_STAGGER_SECS", "1"),
                ("HTTP_KEEPALIVE_TIMEOUT_SECS", "5"),
            ])
            .unwrap(),
        );

        let shutdown = CancellationToken::new();
        let http_shutdown = shutdown.child_token();
        let mesh_shutdown = shutdown.child_token();
        let ingest_shutdown = shutdown.child_token();
        let worker_shutdown = shutdown.child_token();

        let (readiness_tx, readiness_rx) = watch::channel(ReadinessSnapshot::initial());
        let tunnel_liveness = Arc::new(AtomicBool::new(true));
        probe_once(&app_pool, &tunnel_liveness, &readiness_tx).await;

        let state = AppState::try_new(
            app_pool.clone(),
            cfg.clone(),
            readiness_rx,
            tunnel_liveness.clone(),
            shutdown.clone(),
        )
        .unwrap();

        register_replica(&state.pool, state.replica_id, &advertise_url)
            .await
            .unwrap();

        let router = build_router(state.clone());
        let keepalive = cfg.ha.http_keepalive_timeout;
        let http_tok = http_shutdown.clone();
        let http_handle = tokio::spawn(async move {
            serve_with_hardened_hyper_with_keepalive(ext_listener, router, http_tok, keepalive)
                .await
        });

        let mesh_state = MeshServerState {
            tunnel_hub: Arc::clone(&state.tunnel_hub),
            active_ws: Arc::clone(&state.active_ws),
            pool: state.pool.clone(),
            verifier: MeshVerifier::new(cfg.ha.internal_mesh_shared_secret.clone()),
            shutdown: mesh_shutdown.child_token(),
        };
        let mesh_tok = mesh_shutdown.child_token();
        let mesh_handle = tokio::spawn(serve_mesh(mesh_listener, mesh_state, mesh_tok, keepalive));

        let ingest_handle = spawn_ingest_worker(
            state.pool.clone(),
            state.telemetry_ingest.clone(),
            ingest_shutdown.clone(),
        );

        let probe_handle = spawn_readiness_probe_with_interval(
            app_pool,
            tunnel_liveness,
            readiness_tx,
            worker_shutdown.child_token(),
            Duration::from_secs(1),
        );
        let hb_handle = spawn_replica_heartbeat_worker(
            state.pool.clone(),
            state.replica_id,
            Arc::clone(&state.draining),
            worker_shutdown.child_token(),
        );
        let leader_handle = state.advisory_leader.spawn_with_interval(
            state.pool.connect_options().as_ref().clone(),
            Duration::from_millis(100),
            worker_shutdown.child_token(),
        );
        let bus_handle = event_bus::spawn_event_bus_listener(
            state.pool.clone(),
            state.replica_id,
            cfg.ha.internal_mesh_shared_secret.clone(),
            state.event_tx.clone(),
            worker_shutdown.child_token(),
        );
        let ws_rev_handle = control_plane::inventory::shell_approval::spawn_ws_revocation_listener(
            state.clone(),
            worker_shutdown.child_token(),
        );

        let handles = DrainHandles {
            state: state.clone(),
            http_shutdown,
            mesh_shutdown,
            ingest_shutdown,
            worker_shutdown,
            http_handle,
            mtls_handle: None,
            mesh_handle: Some(mesh_handle),
            ingest_handle,
            background_handles: vec![
                probe_handle,
                hb_handle,
                leader_handle,
                bus_handle,
                ws_rev_handle,
            ],
        };

        Self {
            state,
            ext_addr,
            mesh_addr,
            drain_handles: Some(handles),
        }
    }

    pub async fn shutdown_quietly(&mut self) {
        if let Some(handles) = self.drain_handles.take() {
            control_plane::ha::drain::execute_graceful_drain(handles).await;
        }
    }
}

/// Tiny TCP proxy simulating an AWS ALB switching traffic from Replica A -> Replica B on drain.
pub async fn spawn_tcp_alb_proxy(
    initial_upstream: SocketAddr,
) -> (SocketAddr, Arc<RwLock<SocketAddr>>, CancellationToken) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target = Arc::new(RwLock::new(initial_upstream));
    let target_clone = Arc::clone(&target);
    let shutdown = CancellationToken::new();
    let tok = shutdown.child_token();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = tok.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut client, _)) = accepted else { break; };
                    let upstream_addr = *target_clone.read().unwrap();
                    tokio::spawn(async move {
                        if let Ok(mut upstream) = TcpStream::connect(upstream_addr).await {
                            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                        }
                    });
                }
            }
        }
    });

    (addr, target, shutdown)
}

pub async fn authed_router_json(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    authed_router_json_with_headers(app, method, uri, jwt, ws, &[], body).await
}

pub async fn authed_router_json_with_headers(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: WorkspaceId,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let bytes = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header("x-workspace-id", ws.to_string())
        .header(header::CONTENT_TYPE, "application/json");
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Body::from(bytes)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let raw = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, val)
}

pub async fn route_row(pool: &PgPool, node_id: NodeId) -> Option<(Uuid, i64)> {
    sqlx::query("SELECT replica_id, generation FROM node_tunnel_routes WHERE node_id = $1")
        .bind(node_id.as_uuid())
        .fetch_optional(pool)
        .await
        .unwrap()
        .map(|r| {
            (
                r.get::<Uuid, _>("replica_id"),
                r.get::<i64, _>("generation"),
            )
        })
}

pub async fn replica_exists(pool: &PgPool, replica_id: Uuid) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM control_plane_replicas WHERE replica_id = $1)",
    )
    .bind(replica_id)
    .fetch_one(pool)
    .await
    .unwrap()
}
