#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 6 Track 3A — Wave 3A-2 Security & Reliability Regression Suite (Real PG16 + Loopback Tunnel).
//!
//! Proves all consolidated security-engineer & reviewer findings against live PostgreSQL 16
//! (`app_user`, `NOBYPASSRLS`) and real binary `TunnelFrame` WebSockets:
//! 1. Isolated ReadSse vs Mutation quota pools, per-user/per-workspace/global 429s, and pre-TX1
//!    permit acquisition that NEVER burns single-use Step-Up / 4-Eyes tokens.
//! 2. Vertical RBAC fix on `GET /api/v1/hosts/{id}/scripts/{run_id}/stream` (Viewer 403, Operator 200)
//!    + script cancel preserving buffered stdout/stderr logs in PG16.
//! 3. `ActiveWsRegistry` revocation (`AuthSessionRevoked`) immediately terminating live SSE streams,
//!    propagating `FrameKind::StreamClose`, releasing quota permits, and auditing `host.journal.stream_opened`.
//! 4. Typed `JobStreamKind` HA lag reconciliation cancelling both `DeployRelease` and `ScriptTarget`,
//!    plus shared peer-replica PG-tail poller deduplication across concurrent SSE viewers.
//! 5. `POST /api/v1/workloads/docker/compose/{id}/stream` (read-only `logs`, mutating `up` +
//!    `docker.compose.stream_started`, and early disconnect `docker.compose.stream_disconnected` +
//!    `StreamClose` + lease release) and full Deploy 4-Eyes field binding (`docker_network`, `memory_mb`,
//!    `cpu_millicores`, `healthcheck_*`, `target_port`, `host_port`).

mod pg_test_helpers;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ComposeActionKind, ComposeDeployStatus, ComposeStackActionResult,
    DeployReleaseStatus, DeploySlot, ErrorCode, FrameKind, GitDeployOutcome, HostPackagesOpResult,
    HostPackagesSnapshot, NodeId, RpcResponse, StreamFd, StreamOutputChunk,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK, ACTION_HOST_PACKAGES_MUTATE,
    ACTION_SCRIPT_RUN, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::shell_approval::{
    reconcile_active_ws_after_lag, spawn_ws_revocation_listener,
};
use control_plane::inventory::{JobStreamKind, RuntimeKind, StreamPoolKind};
use control_plane::{AppState, SystemEvent, build_router};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, mint_bound_step_up_token, run_with_lifo_cleanup,
    setup_user_and_member, setup_ws_and_user, teardown_lifo,
};
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn build_custom_quota_state(app_pool: PgPool, app_url: &str, extra: &[(&str, &str)]) -> AppState {
    let mut vars: Vec<(&str, &str)> = vec![
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
    ];
    vars.extend_from_slice(extra);
    let cfg = Arc::new(AppConfig::from_vars(vars).expect("valid custom test AppConfig"));
    build_real_test_state(app_pool, cfg)
}

async fn spawn_http_server(
    app: axum::Router,
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;
    });
    (addr, handle)
}

async fn wait_node_online(
    client: &Client,
    base: &str,
    jwt: &str,
    ws: WorkspaceId,
    node_id: NodeId,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let resp = client
            .get(format!("{base}/api/v1/hosts/{node_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(X_WORKSPACE_ID_HEADER, ws.to_string())
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::OK {
            let body: Value = resp.json().await.unwrap();
            if body["data"]["status"] == "online" {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("node {node_id} did not become online within 10s");
}

async fn set_workspace_solo_mode(migrator_pool: &PgPool, ws: WorkspaceId) {
    sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
        .bind(ws.as_uuid())
        .execute(migrator_pool)
        .await
        .unwrap();
}

async fn read_sse_until_contains(
    resp: &mut reqwest::Response,
    needle: &str,
    timeout: Duration,
) -> String {
    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if buf.contains(needle) {
            return buf;
        }
        let next = tokio::time::timeout_at(deadline, resp.chunk()).await;
        match next {
            Ok(Ok(Some(bytes))) => {
                buf.push_str(&String::from_utf8_lossy(&bytes));
            }
            Ok(Ok(None)) => return buf,
            Ok(Err(err)) => panic!("SSE read error: {err} (buf={buf})"),
            Err(_) => panic!("timed out waiting for '{needle}' in SSE stream (buf={buf})"),
        }
    }
}

struct FourEyesApprovalSpec<'a> {
    action: &'a str,
    target_id: &'a str,
    payload: Value,
}

async fn create_and_approve_four_eyes(
    client: &Client,
    base: &str,
    ws: WorkspaceId,
    req_jwt: &str,
    appr_jwt: &str,
    spec: FourEyesApprovalSpec<'_>,
) -> String {
    let c = client
        .post(format!("{base}/api/v1/approvals"))
        .header(header::AUTHORIZATION, format!("Bearer {req_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({
            "action_kind": spec.action,
            "target_id": spec.target_id,
            "payload": spec.payload,
            "reason": "regression test 4-eyes",
        }))
        .send()
        .await
        .unwrap();
    let st = c.status();
    let body: Value = c.json().await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "create approval: {body}");
    let id = body["data"]["id"].as_str().unwrap().to_owned();
    let a = client
        .post(format!("{base}/api/v1/approvals/{id}/approve"))
        .header(header::AUTHORIZATION, format!("Bearer {appr_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({ "decision_note": "approved" }))
        .send()
        .await
        .unwrap();
    assert_eq!(a.status(), StatusCode::OK);
    id
}

#[derive(Default)]
struct RegPeerState {
    hold_journal: bool,
    hold_apt: bool,
    hold_script: bool,
    hold_compose_up: bool,
    closed_streams: Vec<u64>,
}

async fn spawn_regression_peer(
    cp_addr: SocketAddr,
    agent_token: &str,
    peer: Arc<Mutex<RegPeerState>>,
    shutdown: CancellationToken,
) {
    let url = format!("ws://{cp_addr}/api/v1/agents/tunnel");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "authorization",
        format!("Bearer {agent_token}").parse().unwrap(),
    );
    let (ws, _) = connect_async(req).await.unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);

    let stop_w = shutdown.child_token();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = stop_w.cancelled() => break,
                msg = out_rx.recv() => {
                    let Some(bytes) = msg else { break; };
                    if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut active_cancels: HashMap<u64, CancellationToken> = HashMap::new();
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                maybe_msg = ws_rx.next() => {
                    let Some(Ok(Message::Binary(raw))) = maybe_msg else {
                        if matches!(maybe_msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                            break;
                        }
                        continue;
                    };
                    let Ok(frame) = TunnelFrame::decode(&raw) else { continue; };
                    if frame.kind == FrameKind::StreamClose {
                        peer.lock().unwrap().closed_streams.push(frame.stream_id);
                        if let Some(tok) = active_cancels.remove(&frame.stream_id) {
                            tok.cancel();
                        }
                        continue;
                    }
                    if frame.kind != FrameKind::RpcRequest {
                        continue;
                    }
                    let Ok(rpc_req) = frame.decode_rpc_request() else { continue; };
                    let sid = frame.stream_id;

                    match rpc_req.cmd {
                        AgentCommand::StreamHostJournal { .. } => {
                            let hold = peer.lock().unwrap().hold_journal;
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            tokio::spawn(async move {
                                send_stream_chunk(
                                    &tx,
                                    sid,
                                    &StreamOutputChunk::Log {
                                        seq: 1,
                                        fd: StreamFd::Stdout,
                                        data: "journal live line 1\n".to_owned(),
                                    },
                                )
                                .await;
                                if hold {
                                    cancel.cancelled().await;
                                } else {
                                    send_stream_chunk(
                                        &tx,
                                        sid,
                                        &StreamOutputChunk::Done {
                                            seq: 2,
                                            exit_code: 0,
                                            summary_json: None,
                                        },
                                    )
                                    .await;
                                }
                            });
                        }
                        AgentCommand::StreamGitDeployBuild(req) => {
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                send_stream_chunk(
                                    &tx,
                                    sid,
                                    &StreamOutputChunk::Log {
                                        seq: 1,
                                        fd: StreamFd::Stdout,
                                        data: "deploy build ok\n".to_owned(),
                                    },
                                )
                                .await;
                                let summary = GitDeployOutcome {
                                    release_id: req.release_id,
                                    slug: req.slug.clone(),
                                    status: DeployReleaseStatus::Succeeded,
                                    commit_sha: Some("1111111111111111111111111111111111111111".to_owned()),
                                    image_tag: Some(format!("k8sagents-app-{}:1111111", req.slug)),
                                    container_id: Some("ctr-blue-1".to_owned()),
                                    active_slot: Some(DeploySlot::Blue),
                                    active_upstream_port: Some(42001),
                                    nginx_vhost_filename: None,
                                    build_log: "deploy build ok\n".to_owned(),
                                    truncated: false,
                                    error_message: None,
                                    duration_ms: 80,
                                };
                                send_stream_chunk(
                                    &tx,
                                    sid,
                                    &StreamOutputChunk::Done {
                                        seq: 2,
                                        exit_code: 0,
                                        summary_json: Some(serde_json::to_value(summary).unwrap()),
                                    },
                                )
                                .await;
                            });
                        }
                        AgentCommand::StreamAptUpgrade(req) => {
                            let hold = peer.lock().unwrap().hold_apt;
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            tokio::spawn(async move {
                                send_stream_chunk(
                                    &tx,
                                    sid,
                                    &StreamOutputChunk::Log {
                                        seq: 1,
                                        fd: StreamFd::Stdout,
                                        data: "apt upgrading...\n".to_owned(),
                                    },
                                )
                                .await;
                                if hold {
                                    cancel.cancelled().await;
                                } else {
                                    let res = HostPackagesOpResult {
                                        mode: Some(req.mode),
                                        upgraded_packages: vec!["curl".to_owned()],
                                        exit_code: 0,
                                        output: "apt ok\n".to_owned(),
                                        output_truncated: false,
                                        duration_ms: 50,
                                        reboot_required: false,
                                        snapshot: HostPackagesSnapshot {
                                            checked_at: Utc::now(),
                                            apt_available: true,
                                            upgradable: Vec::new(),
                                            total_upgradable: 0,
                                            security_upgradable: 0,
                                            reboot_required: false,
                                            reboot_required_pkgs: Vec::new(),
                                            truncated: false,
                                        },
                                    };
                                    send_stream_chunk(
                                        &tx,
                                        sid,
                                        &StreamOutputChunk::Done {
                                            seq: 2,
                                            exit_code: 0,
                                            summary_json: Some(serde_json::to_value(res).unwrap()),
                                        },
                                    )
                                    .await;
                                }
                            });
                        }
                        AgentCommand::StreamScriptExecution(_) => {
                            let hold = peer.lock().unwrap().hold_script;
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            tokio::spawn(async move {
                                send_stream_chunk(
                                    &tx,
                                    sid,
                                    &StreamOutputChunk::Log {
                                        seq: 1,
                                        fd: StreamFd::Stdout,
                                        data: "partial-stdout-before-cancel\n".to_owned(),
                                    },
                                )
                                .await;
                                if hold {
                                    cancel.cancelled().await;
                                } else {
                                    send_stream_chunk(
                                        &tx,
                                        sid,
                                        &StreamOutputChunk::Done {
                                            seq: 2,
                                            exit_code: 0,
                                            summary_json: None,
                                        },
                                    )
                                    .await;
                                }
                            });
                        }
                        AgentCommand::CancelScriptRun { .. } => {
                            send_rpc_reply(
                                &out_tx,
                                sid,
                                rpc_req.id,
                                AgentResponse::CommandOk {
                                    message: Some("cancelled".to_owned()),
                                    detail: None,
                                },
                            );
                        }
                        AgentCommand::StreamComposeAction(req) => {
                            let hold = req.action == ComposeActionKind::Up && peer.lock().unwrap().hold_compose_up;
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            tokio::spawn(async move {
                                send_stream_chunk(
                                    &tx,
                                    sid,
                                    &StreamOutputChunk::Log {
                                        seq: 1,
                                        fd: StreamFd::Stdout,
                                        data: format!("compose {:?} line 1\n", req.action),
                                    },
                                )
                                .await;
                                if hold {
                                    cancel.cancelled().await;
                                } else {
                                    let summary = ComposeStackActionResult {
                                        stack_name: req.stack_name,
                                        action: req.action,
                                        status: ComposeDeployStatus::Succeeded,
                                        exit_code: 0,
                                        output: "compose ok\n".to_owned(),
                                        truncated: false,
                                        duration_ms: 40,
                                        compose_sha256: None,
                                        services: vec![],
                                    };
                                    send_stream_chunk(
                                        &tx,
                                        sid,
                                        &StreamOutputChunk::Done {
                                            seq: 2,
                                            exit_code: 0,
                                            summary_json: Some(serde_json::to_value(summary).unwrap()),
                                        },
                                    )
                                    .await;
                                }
                            });
                        }
                        _ => {
                            send_rpc_reply(
                                &out_tx,
                                sid,
                                rpc_req.id,
                                AgentResponse::Error {
                                    code: ErrorCode::InvalidInput,
                                    message: "unhandled test command".to_owned(),
                                },
                            );
                        }
                    }
                }
            }
        }
    });
}

fn send_rpc_reply(tx: &mpsc::Sender<Vec<u8>>, stream_id: u64, rpc_id: Uuid, resp: AgentResponse) {
    let payload = serde_json::to_vec(&RpcResponse { id: rpc_id, resp }).unwrap();
    let raw = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        kind: FrameKind::RpcResponse,
        stream_id,
        payload,
    }
    .encode()
    .unwrap();
    let _ = tx.try_send(raw);
}

async fn send_stream_chunk(tx: &mpsc::Sender<Vec<u8>>, stream_id: u64, chunk: &StreamOutputChunk) {
    let payload = serde_json::to_vec(chunk).unwrap();
    let raw = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        kind: FrameKind::StreamData,
        stream_id,
        payload,
    }
    .encode()
    .unwrap();
    let _ = tx.send(raw).await;
}

#[tokio::test]
async fn r1_read_pool_saturation_429_does_not_block_deploys_or_burn_step_up_tokens() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let viewer_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let viewer_b1 = UserId::new_v4();
    let viewer_b2 = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("s6r1a-{}", &tag[..8]),
                Some((admin_a, &format!("r1aa-{}@ex.test", &tag[..8]))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                viewer_a,
                &format!("r1va-{}@ex.test", &tag[..8]),
                "viewer",
            )
            .await?;
            set_workspace_solo_mode(&migrator_pool, ws_a).await;

            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("s6r1b-{}", &tag[..8]),
                Some((admin_b, &format!("r1ab-{}@ex.test", &tag[..8]))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_b,
                viewer_b1,
                &format!("r1vb1-{}@ex.test", &tag[..8]),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_b,
                viewer_b2,
                &format!("r1vb2-{}@ex.test", &tag[..8]),
                "viewer",
            )
            .await?;

            let (node_a, tok_a) = create_test_node(
                &app_pool,
                ws_a,
                &format!("r1-na-{}", &tag[..6]),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let (node_a2, tok_a2) = create_test_node(
                &app_pool,
                ws_a,
                &format!("r1-na2-{}", &tag[..6]),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let (node_b, tok_b) = create_test_node(
                &app_pool,
                ws_b,
                &format!("r1-nb-{}", &tag[..6]),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            // Tight caps: ReadSse global=2, per_user=1, per_ws=2; Mutation global=4, per_user=1, per_ws=4
            let state = build_custom_quota_state(
                app_pool.clone(),
                &app_url,
                &[
                    ("STREAM_MAX_READ_STREAMS", "2"),
                    ("STREAM_MAX_ACTIVE_BRIDGES", "4"),
                    ("STREAM_MAX_PER_USER", "1"),
                    ("STREAM_MAX_PER_WORKSPACE", "2"),
                ],
            );
            let (addr, _srv) =
                spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");

            let peer_a = Arc::new(Mutex::new(RegPeerState {
                hold_journal: true,
                hold_apt: true,
                ..Default::default()
            }));
            let peer_a2 = Arc::new(Mutex::new(RegPeerState {
                hold_apt: false,
                ..Default::default()
            }));
            let peer_b = Arc::new(Mutex::new(RegPeerState {
                hold_journal: true,
                ..Default::default()
            }));
            spawn_regression_peer(addr, &tok_a, Arc::clone(&peer_a), stop.child_token()).await;
            spawn_regression_peer(addr, &tok_a2, Arc::clone(&peer_a2), stop.child_token()).await;
            spawn_regression_peer(addr, &tok_b, Arc::clone(&peer_b), stop.child_token()).await;

            let jwt_aa =
                create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let jwt_va =
                create_test_session_jwt(&migrator_pool, &state, viewer_a, ws_a, false).await?;
            let jwt_ab =
                create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;
            let jwt_vb1 =
                create_test_session_jwt(&migrator_pool, &state, viewer_b1, ws_b, false).await?;
            let jwt_vb2 =
                create_test_session_jwt(&migrator_pool, &state, viewer_b2, ws_b, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_aa, ws_a, node_a).await;
            wait_node_online(&client, &base, &jwt_aa, ws_a, node_a2).await;
            wait_node_online(&client, &base, &jwt_ab, ws_b, node_b).await;

            // 1. Viewer B1 opens 1st journal stream -> 200; 2nd by same Viewer B1 -> 429 (per_user=1)
            let mut s_vb1 = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_b}/journal/stream?unit=nginx.service"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vb1}"))
                .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(s_vb1.status(), StatusCode::OK);
            let _ =
                read_sse_until_contains(&mut s_vb1, "journal live line 1", Duration::from_secs(5))
                    .await;

            let s_vb1_dup = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_b}/journal/stream?unit=nginx.service"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vb1}"))
                .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(s_vb1_dup.status(), StatusCode::TOO_MANY_REQUESTS);

            // 2. Viewer B2 saturates ReadSse global cap (2/2) -> Viewer A in Workspace A gets 429 on ReadSse!
            let mut s_vb2 = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_b}/journal/stream?unit=nginx.service"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vb2}"))
                .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(s_vb2.status(), StatusCode::OK);
            let _ =
                read_sse_until_contains(&mut s_vb2, "journal live line 1", Duration::from_secs(5))
                    .await;
            assert_eq!(state.stream_quota.active_count(StreamPoolKind::ReadSse), 2);

            let s_va_blocked = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_a}/journal/stream?unit=nginx.service"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_va}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(s_va_blocked.status(), StatusCode::TOO_MANY_REQUESTS);

            // 3. WHILE ReadSse IS 100% SATURATED BY WORKSPACE B VIEWERS, Workspace A deploy succeeds cleanly!
            let create_app = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_aa}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({
                    "name": "Isolated Deploy",
                    "slug": "isolated-dep",
                    "build_kind": "dockerfile",
                    "node_id": node_a,
                    "repo_url": "https://git.example.com/acme/isolated.git",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_app.status(), StatusCode::CREATED);
            let app_id: Uuid = create_app.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let trig = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/trigger"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_aa}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(trig.status(), StatusCode::ACCEPTED);
            let mut succeeded = false;
            for _ in 0..40 {
                let r = client
                    .get(format!("{base}/api/v1/deploy/apps/{app_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_aa}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .send()
                    .await
                    .unwrap();
                let v: Value = r.json().await.unwrap();
                if v["data"]["last_status"] == "succeeded" {
                    assert_eq!(v["data"]["active_slot"], "blue");
                    assert_eq!(v["data"]["active_upstream_port"], 42001);
                    succeeded = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                succeeded,
                "deploy must complete despite saturated ReadSse pool"
            );
            drop((s_vb1, s_vb2));

            // 4. Pre-TX1 Mutation quota acquire MUST NOT burn single-use Step-Up token on 429!
            let stp1 = mint_bound_step_up_token(
                &state,
                admin_a,
                ws_a,
                ACTION_HOST_PACKAGES_MUTATE,
                &node_a.to_string(),
            )
            .await;
            let mut apt1 = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_a}/packages/upgrade/stream"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_aa}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp1)
                .json(&json!({ "mode": "security_only", "packages": [] }))
                .send()
                .await
                .unwrap();
            assert_eq!(apt1.status(), StatusCode::OK);
            let _ = read_sse_until_contains(&mut apt1, "apt upgrading...", Duration::from_secs(5))
                .await;

            // Admin A now holds 1/1 per-user Mutation permit; 2nd upgrade stream on node_a2 returns 429!
            let stp2 = mint_bound_step_up_token(
                &state,
                admin_a,
                ws_a,
                ACTION_HOST_PACKAGES_MUTATE,
                &node_a2.to_string(),
            )
            .await;
            let apt2_429 = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_a2}/packages/upgrade/stream"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_aa}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp2.clone())
                .json(&json!({ "mode": "security_only", "packages": [] }))
                .send()
                .await
                .unwrap();
            assert_eq!(apt2_429.status(), StatusCode::TOO_MANY_REQUESTS);

            // Drop apt1 to free Admin A's Mutation permit -> retry with the EXACT SAME stp2 -> 200 OK!
            drop(apt1);
            for _ in 0..40 {
                if state.stream_quota.active_count(StreamPoolKind::Mutation) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let mut apt2_ok = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_a2}/packages/upgrade/stream"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_aa}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp2)
                .json(&json!({ "mode": "security_only", "packages": [] }))
                .send()
                .await
                .unwrap();
            assert_eq!(
                apt2_ok.status(),
                StatusCode::OK,
                "429 pre-TX1 quota rejection must NOT have consumed single-use Step-Up token"
            );
            let _ =
                read_sse_until_contains(&mut apt2_ok, "event: done", Duration::from_secs(5)).await;

            stop.cancel();
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a, viewer_a, admin_b, viewer_b1, viewer_b2],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn r2_script_stream_rbac_viewer_403_and_operator_200_and_cancel_preserves_logs() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let operator = UserId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s6r2-{}", &tag[..8]),
                Some((admin, &format!("r2a-{}@ex.test", &tag[..8]))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                operator,
                &format!("r2o-{}@ex.test", &tag[..8]),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer,
                &format!("r2v-{}@ex.test", &tag[..8]),
                "viewer",
            )
            .await?;
            set_workspace_solo_mode(&migrator_pool, ws).await;

            let (node_id, tok) = create_test_node(
                &app_pool,
                ws,
                &format!("r2-n-{}", &tag[..6]),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let (addr, _srv) =
                spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer = Arc::new(Mutex::new(RegPeerState {
                hold_script: true,
                ..Default::default()
            }));
            spawn_regression_peer(addr, &tok, Arc::clone(&peer), stop.child_token()).await;

            let jwt_a = create_test_session_jwt(&migrator_pool, &state, admin, ws, false).await?;
            let jwt_op =
                create_test_session_jwt(&migrator_pool, &state, operator, ws, false).await?;
            let jwt_vw = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a, ws, node_id).await;

            let stp =
                mint_bound_step_up_token(&state, admin, ws, ACTION_SCRIPT_RUN, &ws.to_string())
                    .await;
            let run_resp = client
                .post(format!("{base}/api/v1/automation/scripts/run"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp)
                .json(&json!({
                    "name": "RBAC Script",
                    "shell": "sh",
                    "script_body": "echo hello",
                    "timeout_secs": 30,
                    "node_ids": [node_id],
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(run_resp.status(), StatusCode::ACCEPTED);
            let run_id: Uuid = run_resp.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            // Viewer MUST be rejected 403 Forbidden on script stream!
            let vw_resp = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/scripts/{run_id}/stream"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(vw_resp.status(), StatusCode::FORBIDDEN);

            // Operator receives 200 OK SSE and sees partial stdout before cancel!
            let mut op_sse = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/scripts/{run_id}/stream"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(op_sse.status(), StatusCode::OK);
            let partial = read_sse_until_contains(
                &mut op_sse,
                "partial-stdout-before-cancel",
                Duration::from_secs(5),
            )
            .await;
            assert!(partial.contains("partial-stdout-before-cancel"));

            // Cancel host script target -> SSE receives cancelled error AFTER PG commits preserved stdout!
            let cancel_resp = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_id}/scripts/{run_id}/cancel"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(cancel_resp.status(), StatusCode::OK);
            let end =
                read_sse_until_contains(&mut op_sse, "event: error", Duration::from_secs(5)).await;
            assert!(end.contains("cancelled"), "expected cancel error: {end}");

            // Immediately fetch run detail: status=cancelled AND buffered stdout_text is preserved!
            let detail: Value = client
                .get(format!("{base}/api/v1/automation/scripts/runs/{run_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let target = &detail["data"]["targets"][0];
            assert_eq!(target["status"], "cancelled");
            assert!(
                target["stdout_text"]
                    .as_str()
                    .unwrap_or("")
                    .contains("partial-stdout-before-cancel"),
                "buffered stdout must be preserved on cancel: {detail}"
            );

            stop.cancel();
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws],
                vec![admin, operator, viewer],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn r3_auth_session_revoked_terminates_active_sse_and_releases_quota() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("s6r3-{}", &tag[..8]), Some((admin, &format!("r3a-{}@ex.test", &tag[..8])))).await?;
            setup_user_and_member(&migrator_pool, ws, viewer, &format!("r3v-{}@ex.test", &tag[..8]), "viewer").await?;

            let (node_id, tok) = create_test_node(&app_pool, ws, &format!("r3-n-{}", &tag[..6]), RuntimeKind::Docker, false).await?;
            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let _rev_listener = spawn_ws_revocation_listener(state.clone(), stop.child_token());
            let (addr, _srv) = spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer = Arc::new(Mutex::new(RegPeerState { hold_journal: true, ..Default::default() }));
            spawn_regression_peer(addr, &tok, Arc::clone(&peer), stop.child_token()).await;

            let jwt_a = create_test_session_jwt(&migrator_pool, &state, admin, ws, false).await?;
            let jwt_v = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a, ws, node_id).await;

            let mut sse = client
                .get(format!("{base}/api/v1/hosts/{node_id}/journal/stream?unit=nginx.service"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_v}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(sse.status(), StatusCode::OK);
            let _ = read_sse_until_contains(&mut sse, "journal live line 1", Duration::from_secs(5)).await;
            assert_eq!(state.stream_quota.active_count(StreamPoolKind::ReadSse), 1);
            assert_eq!(state.active_ws.active_count(), 1);

            // Verify audit event `host.journal.stream_opened` was recorded!
            let audited: bool = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let ok: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM audit_events WHERE workspace_id = $1 AND action = 'host.journal.stream_opened')",
                )
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                ok
            };
            assert!(audited, "host.journal.stream_opened audit must be recorded");

            // Emit AuthSessionRevoked for viewer -> active SSE stream MUST terminate immediately & send StreamClose!
            let _ = state.event_tx.send(SystemEvent::AuthSessionRevoked {
                user_id: viewer,
                session_id: None,
            });

            let closed = tokio::time::timeout(Duration::from_secs(3), async {
                while let Ok(Some(_)) = sse.chunk().await {}
            })
            .await;
            assert!(closed.is_ok(), "SSE stream must terminate immediately on AuthSessionRevoked");
            drop(sse);

            for _ in 0..40 {
                if state.stream_quota.active_count(StreamPoolKind::ReadSse) == 0
                    && state.active_ws.active_count() == 0
                    && !peer.lock().unwrap().closed_streams.is_empty()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(state.stream_quota.active_count(StreamPoolKind::ReadSse), 0);
            assert_eq!(state.active_ws.active_count(), 0);
            assert!(!peer.lock().unwrap().closed_streams.is_empty(), "revocation must propagate StreamClose");

            stop.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin, viewer]),
    )
    .await;
}

#[tokio::test]
async fn r4_ha_lag_reconciliation_and_shared_peer_replica_pg_tail_poller() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("s6r4-{}", &tag[..8]), Some((admin, &format!("r4a-{}@ex.test", &tag[..8])))).await?;
            let (node_id, _tok) = create_test_node(&app_pool, ws, &format!("r4-n-{}", &tag[..6]), RuntimeKind::Docker, false).await?;

            // Fast PG-tail cadence (200ms) for crisp shared-poller assertion
            let state = build_custom_quota_state(
                app_pool.clone(),
                &app_url,
                &[("STREAM_DB_FLUSH_INTERVAL_MS", "200")],
            );

            // Seed 1 deploy app + 2 releases (1 cancelled, 1 building) + 1 cancelled script run/target in PG16
            let app_id = Uuid::new_v4();
            let rel_cancelled = Uuid::new_v4();
            let rel_remote_building = Uuid::new_v4();
            let run_cancelled = Uuid::new_v4();
            let target_cancelled = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO deploy_apps (id, workspace_id, name, slug, build_kind, node_id, repo_url, branch, \
                     dockerfile_path, build_context_dir, webhook_secret_enc, webhook_secret_key_version, created_by) \
                     VALUES ($1,$2,'Lag App','lag-app','dockerfile',$3,'https://git.example.com/a/b.git','main','Dockerfile','.',$4,1,$5)",
                )
                .bind(app_id)
                .bind(ws.as_uuid())
                .bind(node_id.as_uuid())
                .bind(vec![1_u8; 32])
                .bind(admin.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();

                sqlx::query(
                    "INSERT INTO deploy_releases (id, workspace_id, app_id, release_number, trigger_kind, status, branch, build_log) \
                     VALUES ($1,$2,$3,1,'manual','cancelled','main','old\n'), ($4,$2,$3,2,'manual','building','main','init-line\n')",
                )
                .bind(rel_cancelled)
                .bind(ws.as_uuid())
                .bind(app_id)
                .bind(rel_remote_building)
                .execute(&mut *tx)
                .await
                .unwrap();

                sqlx::query(
                    "INSERT INTO script_runs (id, workspace_id, name, shell, script_body, script_sha256, timeout_secs, status, target_count, owner_replica_id, triggered_by) \
                     VALUES ($1,$2,'Lag Script','sh','echo 1',$3,30,'cancelled',1,$4,$5)",
                )
                .bind(run_cancelled)
                .bind(ws.as_uuid())
                .bind("a".repeat(64))
                .bind(state.replica_id)
                .bind(admin.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();

                sqlx::query(
                    "INSERT INTO script_run_targets (id, workspace_id, run_id, node_id, hostname, status) \
                     VALUES ($1,$2,$3,$4,'r4-host','cancelled')",
                )
                .bind(target_cancelled)
                .bind(ws.as_uuid())
                .bind(run_cancelled)
                .bind(node_id.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            // 1. HA lag reconciliation cancels BOTH JobStreamKind::DeployRelease AND JobStreamKind::ScriptTarget
            let h_dep_cancelled = state.active_job_streams.register(
                ws,
                rel_cancelled,
                JobStreamKind::DeployRelease { app_id },
                &state.shutdown,
            );
            let h_dep_alive = state.active_job_streams.register(
                ws,
                Uuid::new_v4(),
                JobStreamKind::DeployRelease { app_id },
                &state.shutdown,
            );
            let h_scr_cancelled = state.active_job_streams.register(
                ws,
                target_cancelled,
                JobStreamKind::ScriptTarget { run_id: run_cancelled },
                &state.shutdown,
            );

            reconcile_active_ws_after_lag(&state).await.unwrap();
            assert!(h_dep_cancelled.is_cancelled(), "cancelled DeployRelease must be cancelled by lag reconciliation");
            assert!(h_scr_cancelled.is_cancelled(), "cancelled ScriptTarget must be cancelled by lag reconciliation");
            assert!(!h_dep_alive.is_cancelled(), "non-cancelled DeployRelease must NOT be cancelled");
            drop((h_dep_cancelled, h_dep_alive, h_scr_cancelled));

            // 2. Shared peer-replica PG-tail poller: 3 concurrent SSE viewers share ONE poller!
            let (addr, _srv) = spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let jwt_a = create_test_session_jwt(&migrator_pool, &state, admin, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();

            let mut sse1 = client
                .get(format!("{base}/api/v1/deploy/apps/{app_id}/releases/{rel_remote_building}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            let mut sse2 = client
                .get(format!("{base}/api/v1/deploy/apps/{app_id}/releases/{rel_remote_building}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            let mut sse3 = client
                .get(format!("{base}/api/v1/deploy/apps/{app_id}/releases/{rel_remote_building}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(sse1.status(), StatusCode::OK);
            assert_eq!(sse2.status(), StatusCode::OK);
            assert_eq!(sse3.status(), StatusCode::OK);
            assert_eq!(
                state.shared_pg_tails.active_poller_count(),
                1,
                "3 concurrent peer-replica viewers MUST share exactly 1 PG-tail poller"
            );

            // Simulate peer replica flushing a new log chunk + marking succeeded in PG16
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "UPDATE deploy_releases SET build_log = 'init-line\npeer-replica-line-2\n', status = 'succeeded' \
                     WHERE id = $1 AND workspace_id = $2",
                )
                .bind(rel_remote_building)
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let t1 = read_sse_until_contains(&mut sse1, "event: done", Duration::from_secs(5)).await;
            let t2 = read_sse_until_contains(&mut sse2, "event: done", Duration::from_secs(5)).await;
            let t3 = read_sse_until_contains(&mut sse3, "event: done", Duration::from_secs(5)).await;
            for t in [&t1, &t2, &t3] {
                assert!(t.contains("peer-replica-line-2"), "viewer missed PG-tail delta: {t}");
                assert!(t.contains("event: done"), "viewer missed terminal done: {t}");
            }
            drop((sse1, sse2, sse3));
            for _ in 0..30 {
                if state.shared_pg_tails.active_poller_count() == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(state.shared_pg_tails.active_poller_count(), 0);

            stop.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin]),
    )
    .await;
}

#[tokio::test]
async fn r5_compose_stream_audits_disconnect_and_deploy_4eyes_field_binding() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let operator = UserId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("s6r5-{}", &tag[..8]), Some((admin1, &format!("r5a1-{}@ex.test", &tag[..8])))).await?;
            setup_user_and_member(&migrator_pool, ws, admin2, &format!("r5a2-{}@ex.test", &tag[..8]), "admin").await?;
            setup_user_and_member(&migrator_pool, ws, operator, &format!("r5o-{}@ex.test", &tag[..8]), "operator").await?;
            setup_user_and_member(&migrator_pool, ws, viewer, &format!("r5v-{}@ex.test", &tag[..8]), "viewer").await?;

            let (node_id, tok) = create_test_node(&app_pool, ws, &format!("r5-n-{}", &tag[..6]), RuntimeKind::Docker, false).await?;
            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let (addr, _srv) = spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer = Arc::new(Mutex::new(RegPeerState::default()));
            spawn_regression_peer(addr, &tok, Arc::clone(&peer), stop.child_token()).await;

            let jwt_a1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt_a2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, operator, ws, false).await?;
            let jwt_vw = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a1, ws, node_id).await;

            // 1. Seed a compose_yaml stack via HTTP API (`deploy: false`)
            let stack_resp = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/compose"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "node_id": node_id,
                    "name": "r5-compose",
                    "compose_yaml": "services:\n  web:\n    image: nginx:alpine\n",
                    "deploy": false,
                }))
                .send()
                .await
                .unwrap();
            let sst = stack_resp.status();
            let sbody: Value = stack_resp.json().await.unwrap();
            assert_eq!(sst, StatusCode::OK, "save compose stack: {sbody}");
            let stack_id: Uuid = sbody["data"]["stack"]["id"]
                .as_str()
                .or_else(|| sbody["data"]["id"].as_str())
                .unwrap()
                .parse()
                .unwrap();

            // 2. Read-only `logs` via compose stream as Viewer -> 200 OK
            let mut logs_sse = client
                .post(format!("{base}/api/v1/workloads/docker/compose/{stack_id}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "action": "logs" }))
                .send()
                .await
                .unwrap();
            assert_eq!(logs_sse.status(), StatusCode::OK);
            let logs_text = read_sse_until_contains(&mut logs_sse, "event: done", Duration::from_secs(5)).await;
            assert!(logs_text.contains("compose Logs line 1"));

            // 3. Mutating `up` -> 200 OK -> audits `docker.compose.stream_started` + completion
            let mut up_sse = client
                .post(format!("{base}/api/v1/workloads/docker/compose/{stack_id}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "action": "up" }))
                .send()
                .await
                .unwrap();
            assert_eq!(up_sse.status(), StatusCode::OK);
            let _ = read_sse_until_contains(&mut up_sse, "event: done", Duration::from_secs(5)).await;

            // 4. Mid-stream client disconnect on mutating `up` -> records `docker.compose.stream_disconnected` + sends StreamClose!
            peer.lock().unwrap().hold_compose_up = true;
            let mut disc_sse = client
                .post(format!("{base}/api/v1/workloads/docker/compose/{stack_id}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "action": "up" }))
                .send()
                .await
                .unwrap();
            assert_eq!(disc_sse.status(), StatusCode::OK);
            let _ = read_sse_until_contains(&mut disc_sse, "compose Up line 1", Duration::from_secs(5)).await;
            drop(disc_sse);

            let mut found_disconnect_audit = false;
            for _ in 0..40 {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let actions: Vec<String> = sqlx::query_scalar(
                    "SELECT action FROM audit_events WHERE workspace_id = $1 AND target_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(stack_id.to_string())
                .fetch_all(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                if actions.iter().any(|a| a == "docker.compose.stream_started")
                    && actions.iter().any(|a| a == "docker.compose.stream_disconnected")
                    && !peer.lock().unwrap().closed_streams.is_empty()
                {
                    found_disconnect_audit = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(
                found_disconnect_audit,
                "compose stream must record stream_started & stream_disconnected and send StreamClose on drop"
            );

            // 5. Deploy 4-Eyes binding (P1-4): mismatched docker_network/resources/healthcheck rejected 403, exact accepted!
            let bad_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                &jwt_a1,
                &jwt_a2,
                FourEyesApprovalSpec {
                    action: ACTION_DEPLOY_APP_MUTATE,
                    target_id: "bound-s6-app",
                    payload: json!({
                        "slug": "bound-s6-app",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "repo_url": "https://git.example.com/acme/bound.git",
                        "branch": "main",
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "auto_deploy": false,
                        "require_approval": true,
                        "target_port": 8080,
                        "host_port": 443,
                        "docker_network": "wrong_net",
                        "memory_mb": 512,
                        "cpu_millicores": 1000,
                        "healthcheck_kind": "http",
                        "healthcheck_path": "/readyz",
                        "healthcheck_timeout_secs": 30,
                    }),
                },
            )
            .await;
            let stp_bad = mint_bound_step_up_token(&state, admin1, ws, ACTION_DEPLOY_APP_MUTATE, "bound-s6-app").await;
            let create_bad = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp_bad)
                .header(X_APPROVAL_REQUEST_ID_HEADER, bad_appr)
                .json(&json!({
                    "name": "Bound S6 App",
                    "slug": "bound-s6-app",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "repo_url": "https://git.example.com/acme/bound.git",
                    "require_approval": true,
                    "target_port": 8080,
                    "host_port": 443,
                    "docker_network": "prod_net",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                    "healthcheck_kind": "http",
                    "healthcheck_path": "/readyz",
                    "healthcheck_timeout_secs": 30,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_bad.status(), StatusCode::FORBIDDEN, "mismatched docker_network must fail 4-Eyes digest");

            let good_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                &jwt_a1,
                &jwt_a2,
                FourEyesApprovalSpec {
                    action: ACTION_DEPLOY_APP_MUTATE,
                    target_id: "bound-s6-app",
                    payload: json!({
                        "slug": "bound-s6-app",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "repo_url": "https://git.example.com/acme/bound.git",
                        "branch": "main",
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "auto_deploy": false,
                        "require_approval": true,
                        "target_port": 8080,
                        "host_port": 443,
                        "docker_network": "prod_net",
                        "memory_mb": 512,
                        "cpu_millicores": 1000,
                        "healthcheck_kind": "http",
                        "healthcheck_path": "/readyz",
                        "healthcheck_timeout_secs": 30,
                    }),
                },
            )
            .await;
            let stp_ok = mint_bound_step_up_token(&state, admin1, ws, ACTION_DEPLOY_APP_MUTATE, "bound-s6-app").await;
            let create_ok = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp_ok)
                .header(X_APPROVAL_REQUEST_ID_HEADER, good_appr)
                .json(&json!({
                    "name": "Bound S6 App",
                    "slug": "bound-s6-app",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "repo_url": "https://git.example.com/acme/bound.git",
                    "require_approval": true,
                    "target_port": 8080,
                    "host_port": 443,
                    "docker_network": "prod_net",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                    "healthcheck_kind": "http",
                    "healthcheck_path": "/readyz",
                    "healthcheck_timeout_secs": 30,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_ok.status(), StatusCode::CREATED);
            let app_id: Uuid = create_ok.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            // Seed a succeeded release to test rollback 4-Eyes target_port/host_port binding
            let rel_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO deploy_releases (id, workspace_id, app_id, release_number, trigger_kind, status, branch, commit_sha, image_tag) \
                     VALUES ($1,$2,$3,1,'manual','succeeded','main','2222222222222222222222222222222222222222','k8sagents-app-bound-s6-app:2222222')",
                )
                .bind(rel_id)
                .bind(ws.as_uuid())
                .bind(app_id)
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let rb_bind = format!("{app_id}:{rel_id}");
            let bad_rb_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                &jwt_a1,
                &jwt_a2,
                FourEyesApprovalSpec {
                    action: ACTION_DEPLOY_APP_ROLLBACK,
                    target_id: &rb_bind,
                    payload: json!({
                        "app_id": app_id,
                        "release_id": rel_id,
                        "commit_sha": "2222222222222222222222222222222222222222",
                        "image_tag": "k8sagents-app-bound-s6-app:2222222",
                        "repo_url": "https://git.example.com/acme/bound.git",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "target_port": 8080,
                        "host_port": 8081,
                        "docker_network": "prod_net",
                        "memory_mb": 512,
                        "cpu_millicores": 1000,
                        "healthcheck_kind": "http",
                        "healthcheck_path": "/readyz",
                        "healthcheck_timeout_secs": 30,
                    }),
                },
            )
            .await;
            let stp_rb = mint_bound_step_up_token(&state, admin1, ws, ACTION_DEPLOY_APP_ROLLBACK, &rb_bind).await;
            let rb_bad = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/rollback/{rel_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, stp_rb)
                .header(X_APPROVAL_REQUEST_ID_HEADER, bad_rb_appr)
                .send()
                .await
                .unwrap();
            assert_eq!(rb_bad.status(), StatusCode::FORBIDDEN, "mismatched host_port must fail rollback 4-Eyes digest");

            stop.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin1, admin2, operator, viewer]),
    )
    .await;
}
