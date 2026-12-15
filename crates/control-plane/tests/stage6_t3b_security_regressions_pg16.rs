#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 6 Track 3B — Wave 3B-2 Security & Class-3 HA/Concurrency Regressions Suite.
//!
//! Covers every consolidated P0/P1 finding from security-engineer & reviewer double-review:
//! 1. Concurrent `tokio::join!` of two `poll_workspace_due_probes` workers (`FOR UPDATE SKIP LOCKED` -> exactly 1 HTTP hit).
//! 2. `/db/dump/stream`: Operator `403`, premature agent close fails closed (HTTP body error, NOT clean EOF),
//!    and mid-stream client disconnect emits `StreamClose` & releases `Mutation` quota permit + PG dump lease.
//! 3. `host_files_ext`: Viewer/Operator `403` on `/read`, `/search`, `/move`, `/copy`, `/compress`;
//!    `/compress` requires 4-Eyes in team mode; `/files/download?from_end=true` rejected with `400`;
//!    `/files/content?from_end=true` strips leading UTF-8 continuation bytes (`0x80..=0xBF`) cleanly.
//! 4. `k8s_configmaps`: `kube-system` Operator `403`, Admin + 4-Eyes `data_sha256` mismatch rejection,
//!    stale `resourceVersion` `409`, and matching canonical `data_sha256` `200`.
//! 5. `docker_exec` `user`: Operator `403` when specifying `user`, Admin invalid `user` `400`.
//! 6. `db/restore`: client-supplied `restore_id` rejected `400`, null `expected_sha256` rejected `400`,
//!    server-generated `restore_id` + `target_sha256` bound in PG `ephemeral_tokens`, target-swap 4-Eyes rejected,
//!    and agent commit error writes `db.restore.failed` audit event.
//! 7. IPv6 SIIT/NAT64/Teredo/6to4/ULA SSRF blocks + Slack/Discord `..`/port/query/fragment traversal rejections +
//!    CSV `\n=CMD` / `\u{FEFF}=CMD` neutralization + Viewer inline DB `403` + IMDS host `400` + non-Admin `env:` `403`.

mod k8s_test_helpers;
mod pg_test_helpers;

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{StatusCode, header};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, ClusterId, DbRestoreStagedResult, ErrorCode, FrameKind,
    HostArchiveResult, HostFileChunk, NodeId, RpcResponse, StreamOutputChunk,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId, sha256_hex,
};
use control_plane::alerts::channels::{
    is_disallowed_ip, validate_discord_webhook_url_str, validate_slack_webhook_url_str,
};
use control_plane::alerts::uptime_probes::poll_workspace_due_probes_allowing_loopback_for_test;
use control_plane::approvals::{
    ACTION_DB_CONN_DUMP, ACTION_DB_RESTORE_COMMIT, ACTION_HOST_FILE_MUTATE,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::jwt::{WsScope, issue_ws_ticket};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::automation::audit_export::neutralize_csv_formula;
use control_plane::config::IpCidr;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::terminal_relay::{WS_SUBPROTOCOL_V1, WS_TICKET_PROTO_PREFIX};
use control_plane::workloads::k8s_configmaps::STEP_UP_K8S_CONFIGMAP_UPDATE;
use control_plane::{AppState, build_router};
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::{SinkExt, StreamExt};
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node,
    create_test_session_jwt as pg_create_session_jwt, live_db_urls, live_pg_pools_with_partitions,
    mint_bound_step_up_token as pg_mint_step_up, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user as pg_setup_ws_and_user, teardown_lifo,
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

fn build_reg_state(app_pool: PgPool, app_url: &str, allow_k8s_http: bool) -> AppState {
    let mut cfg = (*base_test_config(app_url, None)).clone();
    cfg.allow_loopback_k8s_http_for_tests = allow_k8s_http;
    build_real_test_state(app_pool, Arc::new(cfg))
}

async fn setup_ws_admin(mig: &PgPool, ws: WorkspaceId, uid: UserId, email: &str) {
    let slug = format!("s6r-{}", ws.as_uuid().simple());
    pg_setup_ws_and_user(mig, ws, &slug, Some((uid, email)))
        .await
        .unwrap();
}

async fn mint_jwt(mig: &PgPool, state: &AppState, ws: WorkspaceId, uid: UserId) -> String {
    pg_create_session_jwt(mig, state, uid, ws, false)
        .await
        .unwrap()
}

async fn mint_su(
    state: &AppState,
    ws: WorkspaceId,
    uid: UserId,
    action: &str,
    target: &str,
) -> String {
    pg_mint_step_up(state, uid, ws, action, target).await
}

async fn spawn_http_server(
    app: Router,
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
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("node {node_id} did not become online within 10s");
}

async fn approve_four_eyes(
    client: &Client,
    base: &str,
    ws: WorkspaceId,
    jwts: (&str, &str),
    action: &str,
    target_id: &str,
    payload: Value,
) -> String {
    let (req_jwt, app_jwt) = jwts;
    let c = client
        .post(format!("{base}/api/v1/approvals"))
        .header(header::AUTHORIZATION, format!("Bearer {req_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({
            "action_kind": action,
            "target_id": target_id,
            "payload": payload,
            "reason": "stage6 track 3b security regression test",
        }))
        .send()
        .await
        .unwrap();
    let st = c.status();
    let body: Value = c.json().await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "create approval failed: {body}");
    let id = body["data"]["id"].as_str().unwrap().to_owned();

    let a = client
        .post(format!("{base}/api/v1/approvals/{id}/approve"))
        .header(header::AUTHORIZATION, format!("Bearer {app_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({ "decision_note": "approved" }))
        .send()
        .await
        .unwrap();
    assert_eq!(a.status(), StatusCode::OK);
    id
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DumpMode {
    PrematureClose,
    HoldAfterChunk,
    Normal,
}

#[derive(Default)]
struct RegPeerState {
    dump_mode: Option<DumpMode>,
    closed_streams: Vec<u64>,
    fail_restore_commit: bool,
    utf8_mid_chunk_bytes: Option<Vec<u8>>,
}

async fn spawn_reg_peer(
    ws_url: String,
    agent_token: String,
    peer_state: Arc<Mutex<RegPeerState>>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req).await.unwrap();
        let (mut ws_tx, mut ws_rx) = ws_stream.split();
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s6r".to_owned(),
            os_arch: "linux/amd64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(true),
            swarm_active: Some(false),
            script_runner_enabled: true,
            file_manager_enabled: true,
            sysops_enabled: true,
            health_summary: None,
            agent_x25519_pubkey_hex: None,
            discovered_capabilities: None,
        };
        let hb_bytes = TunnelFrame::encode_heartbeat(&hb)
            .unwrap()
            .encode()
            .unwrap();
        ws_tx.send(Message::Binary(hb_bytes.into())).await.unwrap();

        let stop_w = shutdown.child_token();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = stop_w.cancelled() => break,
                    maybe = out_rx.recv() => {
                        let Some(b) = maybe else { break; };
                        if ws_tx.send(Message::Binary(b.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let mut active_cancels: BTreeMap<u64, CancellationToken> = BTreeMap::new();
        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                msg = ws_rx.next() => msg,
            };
            let Some(Ok(Message::Binary(raw))) = next else {
                break;
            };
            let frame = TunnelFrame::decode(&raw).unwrap();
            if frame.kind == FrameKind::StreamClose {
                peer_state
                    .lock()
                    .unwrap()
                    .closed_streams
                    .push(frame.stream_id);
                if let Some(tok) = active_cancels.remove(&frame.stream_id) {
                    tok.cancel();
                }
                continue;
            }
            if frame.kind != FrameKind::RpcRequest {
                continue;
            }
            let rpc = frame.decode_rpc_request().unwrap();
            let sid = frame.stream_id;

            let send_rpc = |resp: AgentResponse| {
                let raw = TunnelFrame {
                    version: TUNNEL_PROTOCOL_VERSION,
                    kind: FrameKind::RpcResponse,
                    stream_id: sid,
                    payload: serde_json::to_vec(&RpcResponse { id: rpc.id, resp }).unwrap(),
                }
                .encode()
                .unwrap();
                let _ = out_tx.try_send(raw);
            };

            match rpc.cmd {
                AgentCommand::StreamDbDump(_) => {
                    let mode = peer_state
                        .lock()
                        .unwrap()
                        .dump_mode
                        .unwrap_or(DumpMode::Normal);
                    send_rpc(AgentResponse::StreamOpened { stream_id: sid });
                    let cancel = shutdown.child_token();
                    active_cancels.insert(sid, cancel.clone());
                    let tx = out_tx.clone();
                    tokio::spawn(async move {
                        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                        enc.write_all(b"-- dump ok\nSELECT 1;\n").unwrap();
                        let gz = enc.finish().unwrap();
                        let send_chunk = |tx: &mpsc::Sender<Vec<u8>>, c: &StreamOutputChunk| {
                            let raw = TunnelFrame {
                                version: TUNNEL_PROTOCOL_VERSION,
                                kind: FrameKind::StreamData,
                                stream_id: sid,
                                payload: serde_json::to_vec(c).unwrap(),
                            }
                            .encode()
                            .unwrap();
                            let _ = tx.try_send(raw);
                        };
                        send_chunk(
                            &tx,
                            &StreamOutputChunk::Binary {
                                seq: 1,
                                data_b64: B64.encode(&gz[..gz.len().min(12)]),
                            },
                        );
                        match mode {
                            DumpMode::PrematureClose => {
                                // Let HTTP 200 headers + first chunk flush, then close WITHOUT sending Done!
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                let close = TunnelFrame {
                                    version: TUNNEL_PROTOCOL_VERSION,
                                    kind: FrameKind::StreamClose,
                                    stream_id: sid,
                                    payload: Vec::new(),
                                }
                                .encode()
                                .unwrap();
                                let _ = tx.send(close).await;
                            }
                            DumpMode::HoldAfterChunk => {
                                // Wait until client disconnect emits StreamClose!
                                cancel.cancelled().await;
                            }
                            DumpMode::Normal => {
                                send_chunk(
                                    &tx,
                                    &StreamOutputChunk::Binary {
                                        seq: 2,
                                        data_b64: B64.encode(&gz[gz.len().min(12)..]),
                                    },
                                );
                                send_chunk(
                                    &tx,
                                    &StreamOutputChunk::Done {
                                        seq: 3,
                                        exit_code: 0,
                                        summary_json: None,
                                    },
                                );
                            }
                        }
                    });
                }
                AgentCommand::ReadHostFileChunk(req) => {
                    let bytes = peer_state
                        .lock()
                        .unwrap()
                        .utf8_mid_chunk_bytes
                        .clone()
                        .unwrap_or_else(|| b"ok-line\n".to_vec());
                    send_rpc(AgentResponse::HostFileChunk(HostFileChunk {
                        path: req.path,
                        offset: if req.from_end { 128 } else { req.offset },
                        data_b64: B64.encode(&bytes),
                        bytes_read: bytes.len() as u32,
                        total_size: 128 + bytes.len() as u64,
                        sha256: sha256_hex(&bytes),
                        is_binary: false,
                        eof: true,
                        mode: 0o644,
                        mode_octal: "0644".to_owned(),
                    }));
                }
                AgentCommand::CompressHostPaths(req) => {
                    send_rpc(AgentResponse::HostArchiveCreated(HostArchiveResult {
                        archive_path: req.archive_path,
                        entries_archived: req.source_paths.len() as u64,
                        uncompressed_bytes: 512,
                        compressed_bytes: 128,
                        sha256: sha256_hex(b"arch"),
                    }));
                }
                AgentCommand::DbRestoreBegin(req) => {
                    send_rpc(AgentResponse::DbRestoreStaged(DbRestoreStagedResult {
                        restore_id: req.restore_id,
                        bytes_received: 0,
                        total_expected_bytes: req.total_compressed_bytes,
                        expires_at: Utc::now() + ChronoDuration::minutes(15),
                    }));
                }
                AgentCommand::DbRestoreCommit(_) => {
                    if peer_state.lock().unwrap().fail_restore_commit {
                        send_rpc(AgentResponse::Error {
                            code: ErrorCode::InternalError,
                            message: "simulated psql restore failure".to_owned(),
                        });
                    } else {
                        send_rpc(AgentResponse::Error {
                            code: ErrorCode::InvalidInput,
                            message: "unexpected commit".to_owned(),
                        });
                    }
                }
                _ => send_rpc(AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "unhandled".to_owned(),
                }),
            }
        }
    })
}

/// 1. Concurrent HA `poll_workspace_due_probes` (`FOR UPDATE SKIP LOCKED`) executes exactly 1 HTTP hit.
#[tokio::test]
async fn r1_concurrent_uptime_probe_workers_skip_locked_single_execution() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin, &format!("r1_{ws}@test.local")).await;
            let state = build_reg_state(app.clone(), &app_url, false);

            let hits = Arc::new(AtomicUsize::new(0));
            let hits_srv = hits.clone();
            let shutdown = CancellationToken::new();
            let (probe_addr, srv_h) = spawn_http_server(
                Router::new().route(
                    "/health",
                    get(move || {
                        let h = hits_srv.clone();
                        async move {
                            h.fetch_add(1, Ordering::SeqCst);
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            StatusCode::OK
                        }
                    }),
                ),
                shutdown.clone(),
            )
            .await;

            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO http_uptime_probes (workspace_id, name, url, method, expected_status, timeout_ms, interval_secs, enabled, last_checked_at) \
                 VALUES ($1, 'ha-probe', $2, 'GET', 200, 2000, 60, TRUE, NULL)",
            )
            .bind(ws.as_uuid())
            .bind(format!("http://{probe_addr}/health"))
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let (res_a, res_b) = tokio::join!(
                poll_workspace_due_probes_allowing_loopback_for_test(&state, ws),
                poll_workspace_due_probes_allowing_loopback_for_test(&state, ws),
            );
            let total_claimed = res_a.unwrap() + res_b.unwrap();
            assert_eq!(total_claimed, 1, "FOR UPDATE SKIP LOCKED must claim probe once");
            assert_eq!(hits.load(Ordering::SeqCst), 1, "HTTP target must be hit exactly once");

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin]),
    )
    .await;
}

/// 2. `/db/dump/stream`: Operator 403, premature close fails closed, mid-stream disconnect emits StreamClose + releases lease & quota.
#[tokio::test]
async fn r2_db_dump_stream_rbac_premature_close_and_midstream_disconnect() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin1, &format!("r2a1_{ws}@test.local")).await;
            setup_user_and_member(&mig, ws, admin2, &format!("r2a2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("r2op_{ws}@test.local"), "operator")
                .await
                .unwrap();

            let state = build_reg_state(app.clone(), &app_url, false);
            let a1_jwt = mint_jwt(&mig, &state, ws, admin1).await;
            let a2_jwt = mint_jwt(&mig, &state, ws, admin2).await;
            let op_jwt = mint_jwt(&mig, &state, ws, oper).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "dump-reg-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let peer_state = Arc::new(Mutex::new(RegPeerState {
                dump_mode: Some(DumpMode::PrematureClose),
                ..RegPeerState::default()
            }));
            let peer_h = spawn_reg_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                peer_state.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::builder().pool_max_idle_per_host(0).build().unwrap();
            wait_node_online(&client, &base, &a1_jwt, ws, node_id).await;

            let pg_target = json!({
                "engine": "postgres",
                "access_mode": "docker_container",
                "container_name": "pg-primary",
                "database": "appdb",
                "tls_mode": "prefer",
            });

            // Operator MUST receive 403
            let op_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/dump/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(op_resp.status(), StatusCode::FORBIDDEN);

            // Helper to start a governed dump
            let dump_bind = node_id.to_string();
            let pg_target_spec: common::DbTargetSpec =
                serde_json::from_value(pg_target.clone()).unwrap();
            let dump_payload = json!({
                "node_id": node_id,
                "connection_id": null,
                "database": "appdb",
                "access_mode": "docker_container",
                "target_sha256": control_plane::db_ops::compute_db_target_sha256(node_id, &pg_target_spec),
            });

            // Premature close WITHOUT Done -> HTTP stream MUST error (not clean truncated EOF!)
            let ap1 = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_CONN_DUMP,
                &dump_bind,
                dump_payload.clone(),
            )
            .await;
            let su1 = mint_su(&state, ws, admin1, ACTION_DB_CONN_DUMP, &dump_bind).await;
            let prem_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/dump/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su1)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ap1)
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(prem_resp.status(), StatusCode::OK);
            assert!(
                prem_resp.bytes().await.is_err(),
                "premature StreamClose without Done must error HTTP body stream"
            );

            // Wait briefly for Drop lease cleanup, then test mid-stream disconnect -> StreamClose + release!
            tokio::time::sleep(Duration::from_millis(120)).await;
            peer_state.lock().unwrap().dump_mode = Some(DumpMode::HoldAfterChunk);
            let ap2 = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_CONN_DUMP,
                &dump_bind,
                dump_payload.clone(),
            )
            .await;
            let su2 = mint_su(&state, ws, admin1, ACTION_DB_CONN_DUMP, &dump_bind).await;
            let mut hold_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/dump/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su2)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ap2)
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(hold_resp.status(), StatusCode::OK);
            let first_chunk = hold_resp.chunk().await.unwrap();
            assert!(first_chunk.is_some());
            drop(hold_resp); // Client disconnects mid-stream!

            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if !peer_state.lock().unwrap().closed_streams.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert!(
                !peer_state.lock().unwrap().closed_streams.is_empty(),
                "client disconnect must emit StreamClose to agent"
            );

            // Subsequent dump succeeds cleanly -> proves PG dump lease & Mutation permit were both released!
            tokio::time::sleep(Duration::from_millis(120)).await;
            peer_state.lock().unwrap().dump_mode = Some(DumpMode::Normal);
            let ap3 = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_CONN_DUMP,
                &dump_bind,
                dump_payload,
            )
            .await;
            let su3 = mint_su(&state, ws, admin1, ACTION_DB_CONN_DUMP, &dump_bind).await;
            let ok_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/dump/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su3)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ap3)
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(ok_resp.status(), StatusCode::OK);
            assert!(!ok_resp.bytes().await.unwrap().is_empty());

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper]),
    )
    .await;
}

/// 3. `host_files_ext` Admin-only RBAC + compress 4-Eyes + `/files/download?from_end=true` 400 + UTF-8 tail strip.
#[tokio::test]
async fn r3_host_files_ext_admin_only_compress_four_eyes_and_utf8_tail() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin1, &format!("r3a1_{ws}@test.local")).await;
            setup_user_and_member(&mig, ws, admin2, &format!("r3a2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("r3op_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("r3vw_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_reg_state(app.clone(), &app_url, false);
            let a1_jwt = mint_jwt(&mig, &state, ws, admin1).await;
            let a2_jwt = mint_jwt(&mig, &state, ws, admin2).await;
            let op_jwt = mint_jwt(&mig, &state, ws, oper).await;
            let vw_jwt = mint_jwt(&mig, &state, ws, viewer).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "files-reg-1", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();

            // Lead with 2 orphaned UTF-8 continuation bytes (`0x9F`, `0x8E`) followed by valid UTF-8
            let mut mid_utf8 = vec![0x9F_u8, 0x8E_u8];
            mid_utf8.extend_from_slice("tail-utf8-ok\n".as_bytes());
            let peer_state = Arc::new(Mutex::new(RegPeerState {
                utf8_mid_chunk_bytes: Some(mid_utf8),
                ..RegPeerState::default()
            }));

            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let peer_h = spawn_reg_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                peer_state.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            wait_node_online(&client, &base, &a1_jwt, ws, node_id).await;

            // Viewer & Operator MUST get 403 on all 5 ext endpoints
            for jwt in [&vw_jwt, &op_jwt] {
                let r_read = client
                    .get(format!("{base}/api/v1/hosts/{node_id}/files/read?path=/etc/hosts"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r_read.status(), StatusCode::FORBIDDEN);

                for (suffix, body) in [
                    ("search", json!({ "root_path": "/etc", "name_query": "hosts" })),
                    ("move", json!({ "src_path": "/tmp/a", "dst_path": "/tmp/b" })),
                    ("copy", json!({ "src_path": "/tmp/a", "dst_path": "/tmp/b" })),
                    ("compress", json!({ "source_paths": ["/tmp/a"], "archive_path": "/tmp/a.tar.gz" })),
                ] {
                    let r = client
                        .post(format!("{base}/api/v1/hosts/{node_id}/files/{suffix}"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                        .json(&body)
                        .send()
                        .await
                        .unwrap();
                    assert_eq!(r.status(), StatusCode::FORBIDDEN, "expected 403 on /files/{suffix}");
                }
            }

            // Admin compress WITHOUT 4-Eyes in team_four_eyes mode MUST be rejected; WITH 4-Eyes -> 200
            let target = node_id.to_string();
            let su_no_app = mint_su(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target).await;
            let comp_no_app = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/compress"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_no_app)
                .json(&json!({ "source_paths": ["/tmp/a"], "archive_path": "/tmp/a.tar.gz" }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    comp_no_app.status(),
                    StatusCode::FORBIDDEN | StatusCode::CONFLICT | StatusCode::PRECONDITION_REQUIRED
                ),
                "compress without 4-Eyes must fail closed, got {}",
                comp_no_app.status()
            );

            let comp_app = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "compress",
                    "node_id": node_id,
                    "source_paths": ["/tmp/a"],
                    "archive_path": "/tmp/a.tar.gz",
                    "overwrite": false,
                }),
            )
            .await;
            let su_ok = mint_su(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target).await;
            let comp_ok = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/compress"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_ok)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, comp_app)
                .json(&json!({ "source_paths": ["/tmp/a"], "archive_path": "/tmp/a.tar.gz" }))
                .send()
                .await
                .unwrap();
            assert_eq!(comp_ok.status(), StatusCode::OK);

            // `/files/download?from_end=true` MUST return 400 (prevents Content-Length mismatch)
            let dl_bad = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/files/download?path=/etc/hosts&from_end=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(dl_bad.status(), StatusCode::BAD_REQUEST);

            // `/files/content?from_end=true` strips leading UTF-8 continuation bytes when offset > 0
            let content_tail = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/files/content?path=/var/log/utf8.log&from_end=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(content_tail.status(), StatusCode::OK);
            let content_v: Value = content_tail.json().await.unwrap();
            assert_eq!(content_v["data"]["is_binary"], false);
            assert_eq!(content_v["data"]["content_utf8"], "tail-utf8-ok\n");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper, viewer]),
    )
    .await;
}

/// 4. `k8s_configmaps` `kube-system`: Operator 403, 4-Eyes `data_sha256` mismatch rejection, `resourceVersion` 409, valid 200.
#[tokio::test]
async fn r4_k8s_configmaps_kube_system_four_eyes_data_sha_and_rv_409() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin1, &format!("r4a1_{ws}@test.local")).await;
            sqlx::query(
                "UPDATE workspaces SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', 'true'::jsonb) WHERE id = $1",
            )
            .bind(ws.as_uuid())
            .execute(&mig)
            .await
            .unwrap();
            setup_user_and_member(&mig, ws, admin2, &format!("r4a2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("r4op_{ws}@test.local"), "operator")
                .await
                .unwrap();

            let state = build_reg_state(app.clone(), &app_url, true);
            let a1_jwt = mint_jwt(&mig, &state, ws, admin1).await;
            let a2_jwt = mint_jwt(&mig, &state, ws, admin2).await;
            let op_jwt = mint_jwt(&mig, &state, ws, oper).await;

            #[derive(Default)]
            struct CmWire {
                data: BTreeMap<String, String>,
                rv: String,
            }
            let cm_state = Arc::new(Mutex::new(CmWire {
                data: BTreeMap::from([("Corefile".to_owned(), "old-corefile".to_owned())]),
                rv: "7".to_owned(),
            }));

            let k8s_app = Router::new()
                .route(
                    "/api/v1/namespaces/{ns}/configmaps/{name}",
                    get({
                        let st = cm_state.clone();
                        move |AxumPath((ns, name)): AxumPath<(String, String)>| {
                            let st = st.clone();
                            async move {
                                let g = st.lock().unwrap();
                                Json(json!({
                                    "apiVersion": "v1",
                                    "kind": "ConfigMap",
                                    "metadata": { "name": name, "namespace": ns, "resourceVersion": g.rv },
                                    "data": g.data,
                                }))
                            }
                        }
                    })
                    .put({
                        let st = cm_state.clone();
                        move |AxumState(_): AxumState<()>,
                              AxumPath((ns, name)): AxumPath<(String, String)>,
                              Json(body): Json<Value>| {
                            let st = st.clone();
                            async move {
                                let mut g = st.lock().unwrap();
                                g.data.clear();
                                if let Some(obj) = body.get("data").and_then(|v| v.as_object()) {
                                    for (k, v) in obj {
                                        if let Some(s) = v.as_str() {
                                            g.data.insert(k.clone(), s.to_owned());
                                        }
                                    }
                                }
                                g.rv = "8".to_owned();
                                Json(json!({
                                    "apiVersion": "v1",
                                    "kind": "ConfigMap",
                                    "metadata": { "name": name, "namespace": ns, "resourceVersion": g.rv },
                                    "data": g.data,
                                }))
                            }
                        }
                    }),
                )
                .with_state(());

            let shutdown = CancellationToken::new();
            let (k8s_addr, k8s_h) = spawn_http_server(k8s_app, shutdown.clone()).await;
            let cluster_id = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app, &state, ws, cluster_id, "reg-k8s", k8s_addr, "test-k8s-tok")
                .await;

            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let cm_url = format!(
                "{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/kube-system/configmaps/coredns"
            );
            let target_bind = format!("{cluster_id}:kube-system:coredns");

            // Operator forbidden on kube-system ConfigMap
            let op_r = client
                .put(&cm_url)
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "data": { "Corefile": "new" } }))
                .send()
                .await
                .unwrap();
            assert_eq!(op_r.status(), StatusCode::FORBIDDEN);

            // Compute exact canonical data_sha256 for ("Corefile", "good-val")
            let canonical_good = format!("{}:Corefile={}:good-val\n", "Corefile".len(), "good-val".len());
            let good_sha = sha256_hex(canonical_good.as_bytes());
            let good_payload = json!({
                "action": "update_configmap",
                "cluster_id": cluster_id,
                "namespace": "kube-system",
                "name": "coredns",
                "mode": "merge",
                "keys": ["Corefile"],
                "remove_keys": [],
                "data_sha256": good_sha,
            });

            // 4-Eyes approval for `good-val` MUST REJECT tampered `evil-val`!
            let ap_mismatch = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_K8S_KUBE_SYSTEM_MUTATE,
                &target_bind,
                good_payload.clone(),
            )
            .await;
            let su_mismatch = mint_su(
                &state,
                ws,
                admin1,
                STEP_UP_K8S_CONFIGMAP_UPDATE,
                &target_bind,
            )
            .await;
            let r_tamper = client
                .put(&cm_url)
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_mismatch)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ap_mismatch)
                .json(&json!({ "mode": "merge", "data": { "Corefile": "tampered-val" }, "expected_resource_version": "7" }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(
                    r_tamper.status(),
                    StatusCode::CONFLICT | StatusCode::FORBIDDEN
                ),
                "tampered data_sha256 must fail closed with 403/409, got {}",
                r_tamper.status()
            );
            assert_eq!(
                cm_state.lock().unwrap().data.get("Corefile").map(String::as_str),
                Some("old-corefile"),
                "tampered ConfigMap update must NOT mutate cluster state"
            );

            // Stale expected_resource_version -> 409 Conflict
            let su_rv = mint_su(
                &state,
                ws,
                admin1,
                STEP_UP_K8S_CONFIGMAP_UPDATE,
                &target_bind,
            )
            .await;
            let r_stale = client
                .put(&cm_url)
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_rv)
                .json(&json!({ "mode": "merge", "data": { "Corefile": "good-val" }, "expected_resource_version": "5" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_stale.status(), StatusCode::CONFLICT);

            // Matching canonical data_sha256 + matching expected_resource_version -> 200 OK
            let ap_ok = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_K8S_KUBE_SYSTEM_MUTATE,
                &target_bind,
                good_payload,
            )
            .await;
            let su_ok = mint_su(
                &state,
                ws,
                admin1,
                STEP_UP_K8S_CONFIGMAP_UPDATE,
                &target_bind,
            )
            .await;
            let r_ok = client
                .put(&cm_url)
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_ok)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ap_ok)
                .json(&json!({ "mode": "merge", "data": { "Corefile": "good-val" }, "expected_resource_version": "7" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_ok.status(), StatusCode::OK);
            let ok_v: Value = r_ok.json().await.unwrap();
            assert_eq!(ok_v["data"]["data"]["Corefile"], "good-val");

            shutdown.cancel();
            let _ = srv_h.await;
            let _ = k8s_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper]),
    )
    .await;
}

/// 5. `docker_exec` `user`: Operator 403 when specifying `user`, Admin invalid `user` 400.
#[tokio::test]
async fn r5_docker_exec_user_rbac_and_validation() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let oper = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin, &format!("r5a_{ws}@test.local")).await;
            setup_user_and_member(&mig, ws, oper, &format!("r5o_{ws}@test.local"), "operator")
                .await
                .unwrap();

            let state = build_reg_state(app.clone(), &app_url, false);

            let (node_id, _agent_token) =
                create_test_node(&app, ws, "exec-reg-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;

            // Operator requesting exec with `user=root` -> 403 Forbidden
            let op_ticket = issue_ws_ticket(
                &state,
                oper,
                false,
                ws,
                None,
                WsScope::Exec,
                true,
                Some("web-1"),
            )
            .await
            .unwrap();
            let op_url = format!(
                "ws://{addr}/api/v1/workloads/docker/containers/web-1/exec?workspace_id={ws}&node_id={node_id}&user=root"
            );
            let mut op_req = op_url.into_client_request().unwrap();
            op_req.headers_mut().insert(
                header::ORIGIN,
                "https://console.example.com".parse().unwrap(),
            );
            op_req.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                format!("{WS_SUBPROTOCOL_V1}, {WS_TICKET_PROTO_PREFIX}{op_ticket}")
                    .parse()
                    .unwrap(),
            );
            let op_err = connect_async(op_req).await.unwrap_err();
            match op_err {
                tokio_tungstenite::tungstenite::Error::Http(resp) => {
                    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
                }
                other => panic!("expected HTTP 403 for operator exec user, got {other:?}"),
            }

            // Admin requesting exec with invalid `user` (`root;id`) -> 400 Bad Request
            let ad_ticket = issue_ws_ticket(
                &state,
                admin,
                false,
                ws,
                None,
                WsScope::Exec,
                true,
                Some("web-1"),
            )
            .await
            .unwrap();
            let ad_url = format!(
                "ws://{addr}/api/v1/workloads/docker/containers/web-1/exec?workspace_id={ws}&node_id={node_id}&user=root%3Bid"
            );
            let mut ad_req = ad_url.into_client_request().unwrap();
            ad_req.headers_mut().insert(
                header::ORIGIN,
                "https://console.example.com".parse().unwrap(),
            );
            ad_req.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                format!("{WS_SUBPROTOCOL_V1}, {WS_TICKET_PROTO_PREFIX}{ad_ticket}")
                    .parse()
                    .unwrap(),
            );
            let ad_err = connect_async(ad_req).await.unwrap_err();
            match ad_err {
                tokio_tungstenite::tungstenite::Error::Http(resp) => {
                    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
                }
                other => panic!("expected HTTP 400 for invalid exec user, got {other:?}"),
            }

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin, oper]),
    )
    .await;
}

/// 6. `db/restore` server-generated `restore_id` + non-null `expected_sha256` + target-swap rejection + `db.restore.failed` audit.
#[tokio::test]
async fn r6_db_restore_server_id_target_swap_and_failed_audit() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin1, &format!("r6a1_{ws}@test.local")).await;
            setup_user_and_member(&mig, ws, admin2, &format!("r6a2_{ws}@test.local"), "admin")
                .await
                .unwrap();

            let state = build_reg_state(app.clone(), &app_url, false);
            let a1_jwt = mint_jwt(&mig, &state, ws, admin1).await;
            let a2_jwt = mint_jwt(&mig, &state, ws, admin2).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "restore-reg-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let peer_state = Arc::new(Mutex::new(RegPeerState {
                fail_restore_commit: true,
                ..RegPeerState::default()
            }));
            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let peer_h = spawn_reg_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                peer_state,
                shutdown.clone(),
            )
            .await;

            let client = Client::builder()
                .pool_max_idle_per_host(0)
                .build()
                .unwrap();
            wait_node_online(&client, &base, &a1_jwt, ws, node_id).await;

            let pg_target = json!({
                "engine": "postgres",
                "access_mode": "docker_container",
                "container_name": "pg-primary",
                "database": "appdb",
                "tls_mode": "prefer",
            });
            let valid_sha = sha256_hex(b"sample-backup-bytes");

            // Client-supplied restore_id -> 400
            let bad_id_r = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/begin"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "restore_id": Uuid::new_v4(),
                    "target": pg_target,
                    "total_compressed_bytes": 128,
                    "expected_sha256": valid_sha,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_id_r.status(), StatusCode::BAD_REQUEST);

            // Null expected_sha256 -> 400
            let null_sha_r = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/begin"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "target": pg_target,
                    "total_compressed_bytes": 128,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(null_sha_r.status(), StatusCode::BAD_REQUEST);

            // Valid begin -> server-generated restore_id + 64-hex target_sha256
            let su_beg = mint_su(&state, ws, admin1, ACTION_DB_RESTORE_COMMIT, &node_id.to_string()).await;
            let ok_beg = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/begin"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_beg)
                .json(&json!({
                    "target": pg_target,
                    "total_compressed_bytes": 128,
                    "expected_sha256": valid_sha,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(ok_beg.status(), StatusCode::OK);
            let beg_v: Value = ok_beg.json().await.unwrap();
            let restore_id: Uuid = beg_v["data"]["restore_id"].as_str().unwrap().parse().unwrap();
            let target_sha256 = beg_v["data"]["target_sha256"].as_str().unwrap().to_owned();
            assert_eq!(target_sha256.len(), 64);

            // Commit with null expected_sha256 -> 400
            let commit_null = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/commit"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "restore_id": restore_id }))
                .send()
                .await
                .unwrap();
            assert_eq!(commit_null.status(), StatusCode::BAD_REQUEST);

            // Commit with mismatched expected_sha256 -> 409
            let commit_bad_sha = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/commit"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "restore_id": restore_id,
                    "expected_sha256": sha256_hex(b"other-bytes"),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(commit_bad_sha.status(), StatusCode::CONFLICT);

            // Target-swap attack: 4-Eyes approved for DIFFERENT target_sha256 MUST fail!
            let commit_target = format!("{node_id}:{restore_id}");
            let forged_app = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_RESTORE_COMMIT,
                &commit_target,
                json!({
                    "node_id": node_id,
                    "restore_id": restore_id,
                    "target_sha256": sha256_hex(b"different-staging-db"),
                    "expected_sha256": valid_sha,
                    "timeout_secs": null,
                }),
            )
            .await;
            let su_swap = mint_su(&state, ws, admin1, ACTION_DB_RESTORE_COMMIT, &commit_target).await;
            let r_swap = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/commit"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_swap)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, forged_app)
                .json(&json!({
                    "restore_id": restore_id,
                    "expected_sha256": valid_sha,
                }))
                .send()
                .await
                .unwrap();
            assert!(
                matches!(r_swap.status(), StatusCode::CONFLICT | StatusCode::FORBIDDEN),
                "target-swap 4-Eyes mismatch must fail, got {}",
                r_swap.status()
            );

            // Valid 4-Eyes commit where agent returns Error -> returns 502/500 AND writes `db.restore.failed` audit!
            let real_app = approve_four_eyes(
                &client,
                &base,
                ws,
                (&a1_jwt, &a2_jwt),
                ACTION_DB_RESTORE_COMMIT,
                &commit_target,
                json!({
                    "node_id": node_id,
                    "restore_id": restore_id,
                    "target_sha256": target_sha256,
                    "expected_sha256": valid_sha,
                    "timeout_secs": null,
                }),
            )
            .await;
            let su_real = mint_su(&state, ws, admin1, ACTION_DB_RESTORE_COMMIT, &commit_target).await;
            let r_fail = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/commit"))
                .header(header::AUTHORIZATION, format!("Bearer {a1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, su_real)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, real_app)
                .json(&json!({
                    "restore_id": restore_id,
                    "expected_sha256": valid_sha,
                }))
                .send()
                .await
                .unwrap();
            assert!(!r_fail.status().is_success());

            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            let fail_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'db.restore.failed'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert_eq!(fail_cnt, 1, "agent restore failure must emit db.restore.failed audit");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2]),
    )
    .await;
}

/// 7. IPv6 SIIT/NAT64/Teredo/6to4/ULA SSRF + Slack/Discord traversal + CSV controls + Viewer inline DB 403 / IMDS / env:.
#[tokio::test]
async fn r7_ssrf_ipv6_slack_discord_csv_controls_and_inline_db_guards() {
    // 7a. IPv6 SSRF evasion classes MUST remain blocked even with poisoned allowlists!
    let allow_ula_and_rfc1918 = vec![
        IpCidr::parse("fd00::/8").unwrap(),
        IpCidr::parse("10.0.0.0/8").unwrap(),
    ];
    for blocked_ip in [
        "::ffff:0:169.254.169.254",             // SIIT
        "64:ff9b:1::a9fe:a9fe",                 // Local-use NAT64
        "2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
        "2002:a9fe:a9fe::1",                    // 6to4
        "fd00:ec2::254",                        // AWS IPv6 IMDS ULA
        "fc00::1",                              // ULA
    ] {
        let ip: IpAddr = blocked_ip.parse().unwrap();
        assert!(
            is_disallowed_ip(ip, false, &allow_ula_and_rfc1918),
            "expected SSRF block for {blocked_ip}"
        );
    }
    assert!(!is_disallowed_ip(
        "10.1.2.3".parse().unwrap(),
        false,
        &allow_ula_and_rfc1918
    ));

    // 7b. Slack/Discord path traversal, port, query, fragment, and malformed segment rejections
    for bad_slack in [
        "https://hooks.slack.com/services/../../admin",
        "https://hooks.slack.com:8443/services/T1/B2/C3",
        "https://hooks.slack.com/services/T1/B2/C3?foo=bar",
        "https://hooks.slack.com/services/T1/B2/C3#frag",
        "https://hooks.slack.com/services/T1/B2",
    ] {
        assert!(
            validate_slack_webhook_url_str(bad_slack).is_err(),
            "expected Slack rejection for {bad_slack}"
        );
    }
    assert!(
        validate_slack_webhook_url_str("https://hooks.slack.com/services/T123/B456/tok789").is_ok()
    );

    for bad_discord in [
        "https://discord.com/api/webhooks/../../v10/users/@me",
        "https://discord.com:8443/api/webhooks/123456/tok",
        "https://discord.com/api/webhooks/123456/tok?wait=true",
        "https://discord.com/api/webhooks/123456/tok#frag",
        "https://discord.com/api/webhooks/notdigits/tok",
    ] {
        assert!(
            validate_discord_webhook_url_str(bad_discord).is_err(),
            "expected Discord rejection for {bad_discord}"
        );
    }
    assert!(
        validate_discord_webhook_url_str("https://discord.com/api/webhooks/123456789/tok_abc-1")
            .is_ok()
    );

    // 7c. CSV leading newline/BOM/control formula neutralization
    assert_eq!(neutralize_csv_formula("\n=CMD|calc"), "'\n=CMD|calc");
    assert_eq!(
        neutralize_csv_formula("\u{FEFF}=CMD|calc"),
        "'\u{FEFF}=CMD|calc"
    );
    assert_eq!(neutralize_csv_formula("\u{000B}+1"), "'\u{000B}+1");

    // 7d. Live PG16 inline DB guards: Viewer 403, IMDS host 400, non-Admin env: password 403
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_admin(&mig, ws, admin, &format!("r7a_{ws}@test.local")).await;
            setup_user_and_member(&mig, ws, oper, &format!("r7o_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("r7v_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_reg_state(app.clone(), &app_url, false);
            let op_jwt = mint_jwt(&mig, &state, ws, oper).await;
            let vw_jwt = mint_jwt(&mig, &state, ws, viewer).await;

            let (node_id, _tok) =
                create_test_node(&app, ws, "db-guard-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();

            // Viewer inline target -> 403
            let vw_inline = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/tables"))
                .header(header::AUTHORIZATION, format!("Bearer {vw_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "target": {
                        "engine": "postgres",
                        "access_mode": "host_tcp",
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database": "appdb",
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(vw_inline.status(), StatusCode::FORBIDDEN);

            // Operator inline IMDS host -> 400
            let imds_r = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/tables"))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "target": {
                        "engine": "postgres",
                        "access_mode": "host_tcp",
                        "host": "169.254.169.254",
                        "port": 5432,
                        "database": "appdb",
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(imds_r.status(), StatusCode::BAD_REQUEST);

            // Operator inline `env:` password ref -> 403
            let env_pw_r = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/tables"))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "target": {
                        "engine": "postgres",
                        "access_mode": "host_tcp",
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database": "appdb",
                    },
                    "credentials": {
                        "username": "postgres",
                        "password": "env:PGPASSWORD",
                    }
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(env_pw_r.status(), StatusCode::FORBIDDEN);

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin, oper, viewer]),
    )
    .await;
}
