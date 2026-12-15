#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::{Extension, Router};
use chrono::{DateTime, Utc};
use common::{
    AgentCommand, AgentResponse, NodeId, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::{
    HeartbeatTiming, RuntimeKind, TunnelHub, rest_router, stream_router,
};
use control_plane::{EphemeralTokenPayload, build_router, build_router_with};
use futures_util::SinkExt;
use k8s_agent::config::AgentConfig;
use k8s_agent::health::{AgentTelemetryState, bind_health_server};
use k8s_agent::tunnel_client::{CommandHandler, TunnelClientConfig, connect_once};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls, live_pg_pools,
    run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Bytes;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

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
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("tun-hb-{ws}"), None).await?;
            let (node_id, token) =
                create_test_node(&app_pool, ws, "edge-hb-01", RuntimeKind::Kubernetes, false)
                    .await?;

            let timing = HeartbeatTiming {
                ping_interval: Duration::from_millis(70),
                degraded_after: Duration::from_millis(140),
                offline_after: Duration::from_millis(260),
            };
            let mut state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let hub = Arc::new(TunnelHub::with_timing(timing));
            state.tunnel_hub = Arc::clone(&hub);
            let addr =
                spawn_test_server(build_router(state.clone()), state.shutdown.child_token()).await;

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
                script_runner_enabled: false,
                file_manager_enabled: false,
                sysops_enabled: false,
                health_summary: None,
                agent_x25519_pubkey_hex: None,
                discovered_capabilities: None,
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
            let (recorded_hb, initial_checked) = tokio::time::timeout(Duration::from_secs(3), async {
                type NodeHbRow = (
                    String,
                    Option<String>,
                    Option<DateTime<Utc>>,
                    Option<DateTime<Utc>>,
                );
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    let row: NodeHbRow = sqlx::query_as(
                        "SELECT status, agent_version, last_heartbeat_at, checked_at FROM nodes WHERE id = $1",
                    )
                    .bind(node_id.as_uuid())
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    if row.0 == "online"
                        && row.1.is_some()
                        && let (Some(hb_ts), Some(chk)) = (row.2, row.3)
                    {
                        break (hb_ts, chk);
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();

            // Do NOT poll ws_client so tungstenite never answers Pings -> real silence triggers degraded -> offline
            let degraded_checked = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    let row: (String, Option<DateTime<Utc>>, Option<DateTime<Utc>>) =
                        sqlx::query_as(
                            "SELECT status, last_heartbeat_at, checked_at FROM nodes WHERE id = $1",
                        )
                        .bind(node_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    if row.0 == "degraded" {
                        assert_eq!(row.1, Some(recorded_hb));
                        let chk = row.2.unwrap();
                        assert!(chk >= initial_checked);
                        break chk;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();

            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    let row: (String, Option<DateTime<Utc>>, Option<DateTime<Utc>>) =
                        sqlx::query_as(
                            "SELECT status, last_heartbeat_at, checked_at FROM nodes WHERE id = $1",
                        )
                        .bind(node_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    if row.0 == "offline" && hub.connected_count() == 0 {
                        assert_eq!(
                            row.1,
                            Some(recorded_hb),
                            "last_heartbeat_at MUST remain unchanged when going offline"
                        );
                        assert!(row.2.unwrap() >= degraded_checked);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();

            drop(ws_client);
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![]),
    )
    .await;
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
async fn delete_host_and_issue_token_enforce_rbac_and_step_up_gates_with_pg() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let other_id = UserId::new_v4();
    let step_tok = format!("sup-wrong-user-{ws}");
    let cleanup_pool = migrator_pool.clone();
    let cleanup_tok = step_tok.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("tun-rbac-{ws}"),
                Some((admin_id, &format!("tun-adm-{ws}@example.test"))),
            )
            .await?;
            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));

            state
                .ephemeral_tokens
                .insert_async(
                    &step_tok,
                    EphemeralTokenPayload::step_up(other_id, ws, Uuid::new_v4()),
                    Duration::from_secs(30),
                )
                .await
                .map_err(|e| format!("insert step_up: {e}"))?;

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
                    serde_json::from_slice(&to_bytes(resp.into_body(), 1_048_576).await.unwrap())
                        .unwrap();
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
                serde_json::from_slice(&to_bytes(no_su.into_body(), 1_048_576).await.unwrap())
                    .unwrap();
            assert_eq!(no_su_json["error"]["code"], "STEP_UP_REQUIRED");

            // Admin with wrong-user X-Step-Up-Token -> 403 STEP_UP_REQUIRED
            let bad_su = make_app(admin_id, WorkspaceRole::Admin)
                .oneshot(
                    Request::builder()
                        .method(Method::DELETE)
                        .uri(format!("/api/v1/hosts/{target}"))
                        .header("x-step-up-token", step_tok.as_str())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_su.status(), StatusCode::FORBIDDEN);
            let bad_su_json: Value =
                serde_json::from_slice(&to_bytes(bad_su.into_body(), 1_048_576).await.unwrap())
                    .unwrap();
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
            Ok(())
        },
        || {
            let pool = cleanup_pool.clone();
            let tok = cleanup_tok.clone();
            async move {
                let hash = Sha256::digest(tok.as_bytes()).to_vec();
                let _ = sqlx::query("DELETE FROM ephemeral_tokens WHERE token_hash = $1")
                    .bind(&hash)
                    .execute(&pool)
                    .await;
                teardown_lifo(pool, vec![ws], vec![admin_id]).await;
            }
        },
    )
    .await;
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
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("tun-leak-{ws}"), None).await?;
            let (node_id, token) =
                create_test_node(&app_pool, ws, "edge-leak-01", RuntimeKind::Docker, false).await?;
            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let hub = Arc::clone(&state.tunnel_hub);
            let addr =
                spawn_test_server(build_router(state.clone()), state.shutdown.child_token()).await;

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
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![]),
    )
    .await;
}
