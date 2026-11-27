#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, HostInspectInfo, NodeId,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::build_router_with;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{RuntimeKind, StreamChunk, TunnelHub, rest_router, stream_router};
use k8s_agent::config::AgentConfig;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::{
    CommandHandler, TunnelClientConfig, TunnelConnectError, connect_once, run_tunnel_client,
};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls, live_pg_pools,
    run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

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
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let uid = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("tun-a-{ws_a}"),
                Some((uid, &format!("tun-{ws_a}@example.test"))),
            )
            .await?;
            let (node_id, token) =
                create_test_node(&app_pool, ws_a, "edge-ws-01", RuntimeKind::Docker, false).await?;

            let mut cfg = (*base_test_config(&app_url, None)).clone();
            cfg.metrics_scrape_token = Some(secrecy::SecretString::from(
                "test-metrics-scrape-token-32bytes!",
            ));
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
            let hub = Arc::clone(&state.tunnel_hub);
            let addr = spawn_test_server(
                control_plane::build_router(state.clone()),
                state.shutdown.child_token(),
            )
            .await;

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
            let agent_shutdown = CancellationToken::new();
            let agent_handle = tokio::spawn(run_tunnel_client(
                agent_cfg,
                telemetry.clone(),
                handler,
                TunnelClientConfig::default(),
                agent_shutdown.clone(),
            ));

            wait_until_connected(&hub, ws_a, node_id).await;
            assert!(telemetry.is_tunnel_connected());

            let agents_a = hub.connected_agents_for_workspace(ws_a);
            assert_eq!(agents_a.len(), 1);
            assert_eq!(agents_a[0].node_id, node_id);
            assert!(hub.connected_agents_for_workspace(ws_b).is_empty());

            // Verify /metrics reports real connected agent count
            let metrics_resp = control_plane::build_router(state.clone())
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
                        user_id: uid,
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
            let agents_json: Value = serde_json::from_slice(
                &to_bytes(agents_http.into_body(), 1_048_576).await.unwrap(),
            )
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

            agent_shutdown.cancel();
            agent_handle.await.unwrap();
            let st = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                    let cur: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
                        .bind(node_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    if cur == "offline" {
                        break cur;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("node status must transition to offline in PG16 after agent disconnect");
            assert_eq!(st, "offline");
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws_a], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn duplicate_agent_connection_rejected_with_409_tunnel_already_active() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("tun-dup-{ws}"), None).await?;
            let (node_id, token) =
                create_test_node(&app_pool, ws, "edge-dup-01", RuntimeKind::BareMetal, false)
                    .await?;

            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let hub = Arc::clone(&state.tunnel_hub);
            let addr = spawn_test_server(
                control_plane::build_router(state.clone()),
                state.shutdown.child_token(),
            )
            .await;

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
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![]),
    )
    .await;
}
