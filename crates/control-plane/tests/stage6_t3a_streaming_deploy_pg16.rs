#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 6 Track 3A — Wave 3A-2 3-Class Real-Boundary PG16 + Loopback Tunnel Streaming & Blue-Green Deploy Suite.
//!
//! Covers:
//! 1. Migration `0020_stage6_deep_devops.sql` + `http_uptime_probes` cross-tenant `FORCE`-RLS isolation as `app_user` (`NOBYPASSRLS`) + `alert_rules` 6 Track 3B metrics.
//! 2. `NginxReverseProxySpec` wizard preview/apply + injection rejection + `IssueNginxTlsCert` RBAC (Viewer/Operator 403, Admin+Step-Up+4-Eyes 200 over real WS tunnel).
//! 3. Blue-Green `deploy_apps` CRUD (`POST`/`PATCH`) + `StreamGitDeployBuild` SSE replay+live + `active_slot`/`active_upstream_port` persistence + `GET .../runtime` + `POST .../cancel` (`StreamClose`) + `DELETE ?teardown_runtime=true` (fail-closed + success) + `POST .../rollback`.
//! 4. Cross-tenant isolation on SSE stream & cancel endpoints (Workspace B gets 404 on Workspace A deploy/script/journal streams & cancel) + live script stream/cancel.
//! 5. Ephemeral streams: Docker logs, Host journal (`openssh` rejected 403 pre-stream), Docker pull, APT upgrade SSE framing + client-disconnect `StreamClose` propagation.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod pg_test_helpers;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, DeployReleaseStatus, DeploySlot, DockerContainerSummary,
    ErrorCode, FrameKind, GitDeployOutcome, GitDeployTeardownResult, HostNginxVhostApplied,
    HostPackagesOpResult, HostPackagesSnapshot, IssueNginxTlsCertResult, NginxRevisionChangeKind,
    NginxVhostLayout, NodeId, RpcResponse, StreamFd, StreamOutputChunk, TUNNEL_PROTOCOL_VERSION,
    TunnelFrame, UserId, WorkspaceId, sha256_hex,
};
use control_plane::approvals::{
    ACTION_DEPLOY_APP_DELETE, ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK,
    ACTION_DEPLOY_APP_TRIGGER, ACTION_HOST_NGINX_MUTATE, ACTION_HOST_PACKAGES_MUTATE,
    ACTION_SCRIPT_RUN, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::{AppState, build_router};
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

fn build_s6_test_state(app_pool: PgPool, app_url: &str) -> AppState {
    build_real_test_state(app_pool, base_test_config(app_url, None))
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

struct FourEyesSpec<'a> {
    action: &'a str,
    target_id: &'a str,
    payload: Value,
}

async fn create_and_approve_four_eyes(
    client: &Client,
    base: &str,
    ws: WorkspaceId,
    requester_jwt: &str,
    approver_jwt: &str,
    spec: FourEyesSpec<'_>,
) -> String {
    let create_resp = client
        .post(format!("{base}/api/v1/approvals"))
        .header(header::AUTHORIZATION, format!("Bearer {requester_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({
            "action_kind": spec.action,
            "target_id": spec.target_id,
            "payload": spec.payload,
            "reason": "stage6 track 3a integration test",
        }))
        .send()
        .await
        .unwrap();
    let st = create_resp.status();
    let body: Value = create_resp.json().await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "create approval failed: {body}");
    let approval_id = body["data"]["id"].as_str().unwrap().to_owned();

    let approve_resp = client
        .post(format!("{base}/api/v1/approvals/{approval_id}/approve"))
        .header(header::AUTHORIZATION, format!("Bearer {approver_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({ "decision_note": "approved for test" }))
        .send()
        .await
        .unwrap();
    let ast = approve_resp.status();
    let abody: Value = approve_resp.json().await.unwrap();
    assert_eq!(ast, StatusCode::OK, "approve failed: {abody}");
    approval_id
}

#[derive(Default)]
struct StreamPeerState {
    seen_commands: Vec<String>,
    closed_streams: Vec<u64>,
    hold_stream_open: bool,
    fail_teardown: bool,
    last_rollback: Option<(bool, Option<String>, Option<DeploySlot>)>,
    last_certbot: Option<(String, String, bool)>,
    last_teardown: Option<(String, bool)>,
}

/// Real loopback WebSocket tunnel peer speaking full `TunnelFrame` binary protocol (`RpcRequest`,
/// `RpcResponse`, `StreamOpened`, `StreamData`, and inbound `StreamClose` cancellation tracking).
async fn spawn_streaming_edge_peer(
    cp_addr: SocketAddr,
    agent_token: &str,
    peer_state: Arc<Mutex<StreamPeerState>>,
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

    let stop_writer = shutdown.child_token();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = stop_writer.cancelled() => break,
                maybe = out_rx.recv() => {
                    let Some(bytes) = maybe else { break; };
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
                        peer_state.lock().unwrap().closed_streams.push(frame.stream_id);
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

                    let send_frame = |tx: &mpsc::Sender<Vec<u8>>, f: TunnelFrame| {
                        let enc = f.encode().unwrap();
                        let _ = tx.try_send(enc);
                    };

                    match rpc_req.cmd {
                        AgentCommand::ApplyHostNginxVhost(req) => {
                            peer_state.lock().unwrap().seen_commands.push("ApplyHostNginxVhost".into());
                            let resp = AgentResponse::HostNginxVhostApplied(HostNginxVhostApplied {
                                name: req.name,
                                layout: req.layout.unwrap_or(NginxVhostLayout::SitesAvailable),
                                path: "/etc/nginx/sites-available/api.example.com.conf".to_owned(),
                                enabled: req.enabled,
                                change_kind: NginxRevisionChangeKind::Create,
                                sha256: sha256_hex(req.content.as_bytes()),
                                previous_sha256: None,
                                bytes_written: u64::try_from(req.content.len()).unwrap_or(0),
                                test_output: "nginx: configuration file syntax is ok".to_owned(),
                                reloaded: true,
                                applied_at: Utc::now(),
                            });
                            send_rpc_reply(&out_tx, sid, rpc_req.id, resp);
                        }
                        AgentCommand::IssueNginxTlsCert(req) => {
                            peer_state.lock().unwrap().seen_commands.push("IssueNginxTlsCert".into());
                            peer_state.lock().unwrap().last_certbot = Some((req.domain.clone(), req.email.clone(), req.staging));
                            let resp = AgentResponse::IssueNginxTlsCert(IssueNginxTlsCertResult {
                                domain: req.domain.clone(),
                                cert_path: format!("/etc/letsencrypt/live/{}/fullchain.pem", req.domain),
                                key_path: format!("/etc/letsencrypt/live/{}/privkey.pem", req.domain),
                                output: "Successfully received certificate.".to_owned(),
                                renewed: false,
                            });
                            send_rpc_reply(&out_tx, sid, rpc_req.id, resp);
                        }
                        AgentCommand::ListContainers { .. } => {
                            peer_state.lock().unwrap().seen_commands.push("ListContainers".into());
                            let resp = AgentResponse::ContainersList {
                                docker_available: true,
                                swarm_active: false,
                                containers: vec![
                                    DockerContainerSummary {
                                        id: "ctr-green-1".to_owned(),
                                        names: vec!["/k8sagents-app-bg-api-green".to_owned()],
                                        image: "k8sagents-app-bg-api:111111111111".to_owned(),
                                        state: "running".to_owned(),
                                        status: "Up 2 minutes".to_owned(),
                                        created_at: Some(Utc::now()),
                                        ports: vec!["127.0.0.1:41234->8080/tcp".to_owned()],
                                        labels: BTreeMap::from([
                                            ("com.k8sagents.git_deploy.slug".to_owned(), "bg-api".to_owned()),
                                            ("com.k8sagents.git_deploy.slot".to_owned(), "green".to_owned()),
                                        ]),
                                    },
                                    DockerContainerSummary {
                                        id: "ctr-unrelated".to_owned(),
                                        names: vec!["/redis-cache".to_owned()],
                                        image: "redis:7".to_owned(),
                                        state: "running".to_owned(),
                                        status: "Up 1 hour".to_owned(),
                                        created_at: Some(Utc::now()),
                                        ports: vec![],
                                        labels: BTreeMap::new(),
                                    },
                                ],
                            };
                            send_rpc_reply(&out_tx, sid, rpc_req.id, resp);
                        }
                        AgentCommand::GitDeployTeardown(req) => {
                            let fail = {
                                let mut g = peer_state.lock().unwrap();
                                g.seen_commands.push("GitDeployTeardown".into());
                                g.last_teardown = Some((req.app_slug.clone(), req.remove_nginx_vhost));
                                g.fail_teardown
                            };
                            let resp = if fail {
                                AgentResponse::Error {
                                    code: ErrorCode::InternalError,
                                    message: "simulated docker teardown error".to_owned(),
                                }
                            } else {
                                AgentResponse::GitDeployTeardown(GitDeployTeardownResult {
                                    removed_containers: 2,
                                    removed_nginx_vhost: req.remove_nginx_vhost,
                                    warnings: Vec::new(),
                                })
                            };
                            send_rpc_reply(&out_tx, sid, rpc_req.id, resp);
                        }
                        AgentCommand::GitDeployRollback(req) => {
                            peer_state.lock().unwrap().seen_commands.push("GitDeployRollback".into());
                            peer_state.lock().unwrap().last_rollback = Some((
                                req.nginx_auto_proxy,
                                req.public_domain.clone(),
                                req.active_slot,
                            ));
                            let next_slot = req.active_slot.map_or(DeploySlot::Blue, |s| s.opposite());
                            let resp = AgentResponse::GitDeployResult(GitDeployOutcome {
                                release_id: req.release_id,
                                slug: req.slug.clone(),
                                status: DeployReleaseStatus::Succeeded,
                                commit_sha: None,
                                image_tag: Some(req.image_tag),
                                container_id: Some("ctr-blue-rb".to_owned()),
                                build_log: "rolled back cleanly\n".to_owned(),
                                truncated: false,
                                error_message: None,
                                duration_ms: 88,
                                active_slot: Some(next_slot),
                                active_upstream_port: Some(41235),
                                nginx_vhost_filename: Some(format!("k8sagents-app-{}.conf", req.slug)),
                            });
                            send_rpc_reply(&out_tx, sid, rpc_req.id, resp);
                        }
                        AgentCommand::StreamGitDeployBuild(req) => {
                            let hold = {
                                let mut g = peer_state.lock().unwrap();
                                g.seen_commands.push("StreamGitDeployBuild".into());
                                g.hold_stream_open
                            };
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            let tx = out_tx.clone();
                            let slug = req.slug.clone();
                            let rel_id = req.release_id;
                            let next_slot = req.active_slot.map_or(DeploySlot::Green, |s| s.opposite());
                            tokio::spawn(async move {
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Phase {
                                    seq: 1,
                                    phase: "build".to_owned(),
                                    message: "Building image".to_owned(),
                                }).await;
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Log {
                                    seq: 2,
                                    fd: StreamFd::Stdout,
                                    data: "Step 1/2: FROM alpine:3.20\n".to_owned(),
                                }).await;
                                if hold {
                                    // Stay open until cancelled via StreamClose!
                                    cancel.cancelled().await;
                                    return;
                                }
                                tokio::time::sleep(Duration::from_millis(60)).await;
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Phase {
                                    seq: 3,
                                    phase: "swap".to_owned(),
                                    message: "Cutting over Nginx blue-green slot".to_owned(),
                                }).await;
                                let outcome = GitDeployOutcome {
                                    release_id: rel_id,
                                    slug: slug.clone(),
                                    status: DeployReleaseStatus::Succeeded,
                                    commit_sha: Some("1111111111111111111111111111111111111111".to_owned()),
                                    image_tag: Some(format!("k8sagents-app-{slug}:111111111111")),
                                    container_id: Some("ctr-green-1".to_owned()),
                                    build_log: "Step 1/2: FROM alpine:3.20\n".to_owned(),
                                    truncated: false,
                                    error_message: None,
                                    duration_ms: 140,
                                    active_slot: Some(next_slot),
                                    active_upstream_port: Some(41234),
                                    nginx_vhost_filename: Some(format!("k8sagents-app-{slug}.conf")),
                                };
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Done {
                                    seq: 4,
                                    exit_code: 0,
                                    summary_json: Some(serde_json::to_value(outcome).unwrap()),
                                }).await;
                                let _ = tx.send(TunnelFrame {
                                    version: TUNNEL_PROTOCOL_VERSION,
                                    kind: FrameKind::StreamClose,
                                    stream_id: sid,
                                    payload: Vec::new(),
                                }.encode().unwrap()).await;
                            });
                        }
                        AgentCommand::StreamScriptExecution(_req) => {
                            let hold = {
                                let mut g = peer_state.lock().unwrap();
                                g.seen_commands.push("StreamScriptExecution".into());
                                g.hold_stream_open
                            };
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Log {
                                    seq: 1,
                                    fd: StreamFd::Stdout,
                                    data: "script line 1\n".to_owned(),
                                }).await;
                                if hold {
                                    cancel.cancelled().await;
                                    return;
                                }
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Done {
                                    seq: 2,
                                    exit_code: 0,
                                    summary_json: None,
                                }).await;
                            });
                        }
                        AgentCommand::StreamHostJournal { unit, .. } => {
                            peer_state.lock().unwrap().seen_commands.push(format!("StreamHostJournal:{}", unit.as_str()));
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Log {
                                    seq: 1,
                                    fd: StreamFd::Stdout,
                                    data: "nginx[101]: started worker process\n".to_owned(),
                                }).await;
                                cancel.cancelled().await;
                            });
                        }
                        AgentCommand::StreamDockerLogs { container_id, .. } => {
                            peer_state.lock().unwrap().seen_commands.push(format!("StreamDockerLogs:{container_id}"));
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let cancel = shutdown.child_token();
                            active_cancels.insert(sid, cancel.clone());
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Log {
                                    seq: 1,
                                    fd: StreamFd::Stdout,
                                    data: "2026-12-11T00:00:00Z server listening on :8080\n".to_owned(),
                                }).await;
                                cancel.cancelled().await;
                            });
                        }
                        AgentCommand::StreamDockerPull(req) => {
                            peer_state.lock().unwrap().seen_commands.push(format!("StreamDockerPull:{}", req.image));
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Progress {
                                    seq: 1,
                                    current: 50,
                                    total: Some(100),
                                    label: "Downloading layer".to_owned(),
                                }).await;
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Done {
                                    seq: 2,
                                    exit_code: 0,
                                    summary_json: Some(json!({ "image": req.image })),
                                }).await;
                            });
                        }
                        AgentCommand::StreamAptUpgrade(req) => {
                            peer_state.lock().unwrap().seen_commands.push("StreamAptUpgrade".into());
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::StreamOpened { stream_id: sid });
                            let tx = out_tx.clone();
                            tokio::spawn(async move {
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Phase {
                                    seq: 1,
                                    phase: "upgrade".to_owned(),
                                    message: "Running apt-get upgrade".to_owned(),
                                }).await;
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Log {
                                    seq: 2,
                                    fd: StreamFd::Stdout,
                                    data: "Setting up openssl (3.0.13) ...\n".to_owned(),
                                }).await;
                                let op = HostPackagesOpResult {
                                    mode: Some(req.mode),
                                    upgraded_packages: vec!["openssl".to_owned()],
                                    exit_code: 0,
                                    output: "ok".to_owned(),
                                    output_truncated: false,
                                    duration_ms: 120,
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
                                send_stream_chunk(&tx, sid, &StreamOutputChunk::Done {
                                    seq: 3,
                                    exit_code: 0,
                                    summary_json: Some(serde_json::to_value(op).unwrap()),
                                }).await;
                            });
                        }
                        AgentCommand::CancelScriptRun { .. } => {
                            send_frame(&out_tx, TunnelFrame {
                                version: TUNNEL_PROTOCOL_VERSION,
                                kind: FrameKind::RpcResponse,
                                stream_id: sid,
                                payload: serde_json::to_vec(&RpcResponse {
                                    id: rpc_req.id,
                                    resp: AgentResponse::CommandOk {
                                        message: Some("cancelled".to_owned()),
                                        detail: None,
                                    },
                                }).unwrap(),
                            });
                        }
                        _ => {
                            send_rpc_reply(&out_tx, sid, rpc_req.id, AgentResponse::Error {
                                code: ErrorCode::InvalidInput,
                                message: "unhandled command in stage6_t3a peer".to_owned(),
                            });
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

async fn read_sse_until_contains(
    resp: &mut reqwest::Response,
    needle: &str,
    timeout: Duration,
) -> String {
    let mut acc = String::new();
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if acc.contains(needle) {
            return acc;
        }
        match tokio::time::timeout_at(deadline, resp.chunk()).await {
            Ok(Ok(Some(bytes))) => {
                acc.push_str(&String::from_utf8_lossy(&bytes));
            }
            Ok(Ok(None)) => return acc,
            Ok(Err(err)) => panic!("SSE read error: {err}; accumulated={acc}"),
            Err(_) => panic!("timed out waiting for '{needle}' in SSE stream; got: {acc}"),
        }
    }
}

#[tokio::test]
async fn t1_migration_0020_and_http_uptime_probes_rls_isolation() {
    let (_mig_url, _app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("s6t3a-t1a-{}", &tag[..8]), None).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("s6t3a-t1b-{}", &tag[..8]), None).await?;

            // Insert probe in Workspace A as `app_user` (`NOBYPASSRLS`)
            let probe_id = Uuid::new_v4();
            {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO http_uptime_probes (id, workspace_id, name, url, method, expected_status, interval_secs, timeout_ms) \
                     VALUES ($1, $2, 'API Health', 'https://api.example.com/healthz', 'GET', 200, 60, 5000)",
                )
                .bind(probe_id)
                .bind(ws_a.as_uuid())
                .execute(&mut *tx_a)
                .await
                .unwrap();
                tx_a.commit().await.unwrap();
            }

            // Workspace B MUST see 0 rows for Workspace A's probe
            {
                let mut tx_b = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
                let count_b: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM http_uptime_probes WHERE id = $1",
                )
                .bind(probe_id)
                .fetch_one(&mut *tx_b)
                .await
                .unwrap();
                assert_eq!(count_b, 0, "Workspace B must not read Workspace A http_uptime_probes");
                let del_b = sqlx::query("DELETE FROM http_uptime_probes WHERE id = $1")
                    .bind(probe_id)
                    .execute(&mut *tx_b)
                    .await
                    .unwrap();
                assert_eq!(del_b.rows_affected(), 0, "Workspace B must not delete Workspace A probe");
                tx_b.commit().await.unwrap();
            }

            // Verify all 6 new Track 3B alert_rules metrics satisfy widened CHECK constraint!
            {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                for metric in [
                    "container_stopped",
                    "container_oom",
                    "k8s_pod_crashloop",
                    "systemd_unit_failed",
                    "http_endpoint_down",
                    "backup_failed",
                ] {
                    sqlx::query(
                        "INSERT INTO alert_rules (workspace_id, name, metric_name, operator, threshold, window_secs, severity) \
                         VALUES ($1, $2, $3, 'gt', 0, 60, 'warning')",
                    )
                    .bind(ws_a.as_uuid())
                    .bind(format!("Track3B-{metric}"))
                    .bind(metric)
                    .execute(&mut *tx_a)
                    .await
                    .unwrap();
                }
                tx_a.commit().await.unwrap();
            }

            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![]),
    )
    .await;
}

#[tokio::test]
async fn t2_nginx_wizard_preview_apply_and_certbot_rbac_over_tunnel() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let op = UserId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s6t3a-t2-{}", &tag[..8]),
                Some((admin1, &format!("a1-{}@ex.test", &tag[..8]))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin2,
                &format!("a2-{}@ex.test", &tag[..8]),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                op,
                &format!("op-{}@ex.test", &tag[..8]),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer,
                &format!("vw-{}@ex.test", &tag[..8]),
                "viewer",
            )
            .await?;

            let (node_id, agent_token) = create_test_node(
                &app_pool,
                ws,
                &format!("edge-t2-{}", &tag[..6]),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let state = build_s6_test_state(app_pool.clone(), &app_url);
            let (addr, _srv) =
                spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer_state = Arc::new(Mutex::new(StreamPeerState::default()));
            spawn_streaming_edge_peer(
                addr,
                &agent_token,
                Arc::clone(&peer_state),
                stop.child_token(),
            )
            .await;

            let jwt_a1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt_a2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op, ws, false).await?;
            let jwt_vw = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a1, ws, node_id).await;

            let wizard_spec = json!({
                "vhost_filename": "api.example.com.conf",
                "server_names": ["api.example.com"],
                "upstream_url": "http://127.0.0.1:3001",
                "enable_websocket": true,
                "client_max_body_size_mb": 32,
                "force_https_redirect": false,
                "enable_tls": false,
                "extra_security_headers": true,
                "rate_limit_rps": 100
            });

            // 1. Preview allowed for Viewer and renders valid vhost
            let prev = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_id}/nginx/wizard/preview"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&wizard_spec)
                .send()
                .await
                .unwrap();
            assert_eq!(prev.status(), StatusCode::OK);
            let prev_body: Value = prev.json().await.unwrap();
            let rendered = prev_body["data"]["content"].as_str().unwrap().to_owned();
            assert!(rendered.contains("server_name api.example.com;"));
            assert!(rendered.contains("proxy_pass http://127.0.0.1:3001;"));

            // 2. Preview rejects injection attempts with 400
            let bad_prev = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_id}/nginx/wizard/preview"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "vhost_filename": "evil.conf",
                    "server_names": ["api.example.com; include /etc/passwd"],
                    "upstream_url": "http://127.0.0.1:3001",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_prev.status(), StatusCode::BAD_REQUEST);

            // 3. Wizard apply rejects Operator (403)
            let op_apply = client
                .post(format!("{base}/api/v1/hosts/{node_id}/nginx/wizard/apply"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&wizard_spec)
                .send()
                .await
                .unwrap();
            assert_eq!(op_apply.status(), StatusCode::FORBIDDEN);

            // 4. Wizard apply succeeds for Admin + Step-Up + 4-Eyes
            let wizard_sha = sha256_hex(rendered.as_bytes());
            let apply_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                &jwt_a1,
                &jwt_a2,
                FourEyesSpec {
                    action: ACTION_HOST_NGINX_MUTATE,
                    target_id: &node_id.to_string(),
                    payload: json!({
                        "op": "wizard_apply",
                        "node_id": node_id,
                        "name": "api.example.com.conf",
                        "server_names": ["api.example.com"],
                        "upstream_url": "http://127.0.0.1:3001",
                        "enable_tls": false,
                        "content_sha256": wizard_sha,
                    }),
                },
            )
            .await;
            let step_apply = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_HOST_NGINX_MUTATE,
                &node_id.to_string(),
            )
            .await;
            let ok_apply = client
                .post(format!("{base}/api/v1/hosts/{node_id}/nginx/wizard/apply"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_apply)
                .header(X_APPROVAL_REQUEST_ID_HEADER, apply_appr)
                .json(&wizard_spec)
                .send()
                .await
                .unwrap();
            assert_eq!(
                ok_apply.status(),
                StatusCode::OK,
                "wizard apply: {}",
                ok_apply.text().await.unwrap()
            );

            // 5. Certbot TLS: Viewer 403, Operator 403, Admin without Step-Up 403, Admin+Step-Up+4-Eyes 200
            let cert_req = json!({
                "domain": "api.example.com",
                "email": "ops@example.com",
                "staging": true
            });
            for (label, tok) in [
                ("viewer", &jwt_vw),
                ("operator", &jwt_op),
                ("admin-no-stepup", &jwt_a1),
            ] {
                let r = client
                    .post(format!("{base}/api/v1/hosts/{node_id}/nginx/certbot"))
                    .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .json(&cert_req)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    StatusCode::FORBIDDEN,
                    "certbot must 403 for {label}"
                );
            }

            let cert_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                &jwt_a1,
                &jwt_a2,
                FourEyesSpec {
                    action: ACTION_HOST_NGINX_MUTATE,
                    target_id: &node_id.to_string(),
                    payload: json!({
                        "op": "certbot_issue",
                        "node_id": node_id,
                        "domain": "api.example.com",
                        "email": "ops@example.com",
                        "staging": true,
                    }),
                },
            )
            .await;
            let step_cert = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_HOST_NGINX_MUTATE,
                &node_id.to_string(),
            )
            .await;
            let cert_ok = client
                .post(format!("{base}/api/v1/hosts/{node_id}/nginx/certbot"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_cert)
                .header(X_APPROVAL_REQUEST_ID_HEADER, cert_appr)
                .json(&cert_req)
                .send()
                .await
                .unwrap();
            assert_eq!(cert_ok.status(), StatusCode::OK);
            let cert_body: Value = cert_ok.json().await.unwrap();
            assert_eq!(cert_body["data"]["domain"], "api.example.com");
            assert_eq!(
                cert_body["data"]["cert_path"],
                "/etc/letsencrypt/live/api.example.com/fullchain.pem"
            );
            assert_eq!(
                peer_state.lock().unwrap().last_certbot,
                Some((
                    "api.example.com".to_owned(),
                    "ops@example.com".to_owned(),
                    true
                ))
            );

            stop.cancel();
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws],
                vec![admin1, admin2, op, viewer],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn t3_blue_green_deploy_crud_streaming_sse_runtime_cancel_and_teardown() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let op = UserId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s6t3a-t3-{}", &tag[..8]),
                Some((admin1, &format!("a1-{}@ex.test", &tag[..8]))),
            )
            .await?;
            // Single-admin solo_devops workspace (still enforces Step-Up on privileged ops, zero 2nd admin needed)
            set_workspace_solo_mode(&migrator_pool, ws).await;
            setup_user_and_member(&migrator_pool, ws, op, &format!("op-{}@ex.test", &tag[..8]), "operator").await?;
            setup_user_and_member(&migrator_pool, ws, viewer, &format!("vw-{}@ex.test", &tag[..8]), "viewer").await?;

            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, &format!("edge-t3-{}", &tag[..6]), RuntimeKind::Docker, false).await?;
            let state = build_s6_test_state(app_pool.clone(), &app_url);
            let (addr, _srv) = spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer_state = Arc::new(Mutex::new(StreamPeerState::default()));
            spawn_streaming_edge_peer(addr, &agent_token, Arc::clone(&peer_state), stop.child_token()).await;

            let jwt_a1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op, ws, false).await?;
            let jwt_vw = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a1, ws, node_id).await;

            // 1. Operator cannot enable nginx_auto_proxy=true (privileged Admin+Step-Up invariant!)
            let op_priv = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "name": "BG API",
                    "slug": "bg-api",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "repo_url": "https://git.example.com/acme/bg-api.git",
                    "target_port": 8080,
                    "nginx_auto_proxy": true,
                    "public_domain": "bg.example.com",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(op_priv.status(), StatusCode::FORBIDDEN);

            // 2. Admin + Step-Up creates Blue-Green app with resources + volumes + HTTP healthcheck
            let step_create = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_MUTATE,
                "bg-api",
            )
            .await;
            let create_resp = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_create)
                .json(&json!({
                    "name": "BG API",
                    "slug": "bg-api",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "repo_url": "https://git.example.com/acme/bg-api.git",
                    "target_port": 8080,
                    "healthcheck_kind": "http",
                    "healthcheck_path": "/readyz",
                    "healthcheck_timeout_secs": 30,
                    "nginx_auto_proxy": true,
                    "public_domain": "bg.example.com",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                    "docker_network": "app_net",
                    "volume_bindings": [{ "source": "bg_data", "target": "/data", "read_only": false }],
                    "allow_existing_volumes": true,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_resp.status(), StatusCode::CREATED);
            let app_json: Value = create_resp.json().await.unwrap();
            let app_id: Uuid = app_json["data"]["id"].as_str().unwrap().parse().unwrap();
            assert_eq!(app_json["data"]["healthcheck_kind"], "http");
            assert_eq!(app_json["data"]["healthcheck_path"], "/readyz");
            assert_eq!(app_json["data"]["nginx_auto_proxy"], true);
            assert_eq!(app_json["data"]["memory_mb"], 512);
            assert_eq!(app_json["data"]["allow_existing_volumes"], true);

            // 3. PATCH /api/v1/deploy/apps/{id} updates resources cleanly
            let step_patch = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_MUTATE,
                &app_id.to_string(),
            )
            .await;
            let patch_resp = client
                .patch(format!("{base}/api/v1/deploy/apps/{app_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_patch)
                .json(&json!({ "memory_mb": 1024 }))
                .send()
                .await
                .unwrap();
            assert_eq!(patch_resp.status(), StatusCode::OK);
            let patched: Value = patch_resp.json().await.unwrap();
            assert_eq!(patched["data"]["memory_mb"], 1024);

            // 4. POST /api/v1/deploy/apps/{id}/trigger + live SSE stream + slot/port persistence!
            let step_trig = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_TRIGGER,
                &app_id.to_string(),
            )
            .await;
            let trig_resp = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/trigger"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_trig)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(trig_resp.status(), StatusCode::ACCEPTED);
            let rel1_json: Value = trig_resp.json().await.unwrap();
            let rel1_id: Uuid = rel1_json["data"]["id"].as_str().unwrap().parse().unwrap();

            let mut sse_resp = client
                .get(format!("{base}/api/v1/deploy/apps/{app_id}/releases/{rel1_id}/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(sse_resp.status(), StatusCode::OK);
            assert!(
                sse_resp
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("text/event-stream")
            );
            assert_eq!(
                sse_resp.headers().get("x-accel-buffering").unwrap(),
                "no"
            );
            let sse_text = read_sse_until_contains(&mut sse_resp, "event: done", Duration::from_secs(10)).await;
            assert!(sse_text.contains("Step 1/2: FROM alpine:3.20"), "SSE log missing: {sse_text}");
            assert!(sse_text.contains("event: done"), "SSE done missing: {sse_text}");

            // Poll briefly until PG16 commits terminal state
            let mut app_after = Value::Null;
            for _ in 0..40 {
                let r = client
                    .get(format!("{base}/api/v1/deploy/apps/{app_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                app_after = r.json().await.unwrap();
                if app_after["data"]["last_status"] == "succeeded" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(app_after["data"]["active_slot"], "green");
            assert_eq!(app_after["data"]["active_upstream_port"], 41234);

            // 5. GET /api/v1/deploy/apps/{id}/runtime filters to slug containers only!
            let rt_resp = client
                .get(format!("{base}/api/v1/deploy/apps/{app_id}/runtime"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(rt_resp.status(), StatusCode::OK);
            let rt_json: Value = rt_resp.json().await.unwrap();
            assert_eq!(rt_json["data"]["node_id"], node_id.to_string());
            assert_eq!(rt_json["data"]["public_domain"], "bg.example.com");
            assert!(rt_json["data"]["checked_at"].is_string());
            assert_eq!(rt_json["data"]["active_slot"], "green");
            assert_eq!(rt_json["data"]["active_upstream_port"], 41234);
            assert_eq!(rt_json["data"]["nginx_vhost_filename"], "k8sagents-app-bg-api.conf");
            let ctrs = rt_json["data"]["containers"].as_array().unwrap();
            assert_eq!(ctrs.len(), 1, "must filter out unrelated redis-cache container");
            assert_eq!(ctrs[0]["id"], "ctr-green-1");

            // 6. POST /api/v1/deploy/apps/{id}/rollback forwards blue-green fields & flips slot!
            let step_rb = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_ROLLBACK,
                &format!("{app_id}:{rel1_id}"),
            )
            .await;
            let rb_resp = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/rollback"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_rb)
                .json(&json!({ "release_id": rel1_id }))
                .send()
                .await
                .unwrap();
            assert_eq!(rb_resp.status(), StatusCode::ACCEPTED);
            for _ in 0..40 {
                let r = client
                    .get(format!("{base}/api/v1/deploy/apps/{app_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                let v: Value = r.json().await.unwrap();
                if v["data"]["active_slot"] == "blue" {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(
                peer_state.lock().unwrap().last_rollback,
                Some((true, Some("bg.example.com".to_owned()), Some(DeploySlot::Green)))
            );

            // 7. Cancel an in-flight build and verify FrameKind::StreamClose is sent to the agent!
            peer_state.lock().unwrap().hold_stream_open = true;
            let step_trig2 = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_TRIGGER,
                &app_id.to_string(),
            )
            .await;
            let trig2 = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/trigger"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_trig2)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(trig2.status(), StatusCode::ACCEPTED);
            let rel2_json: Value = trig2.json().await.unwrap();
            let rel2_id: Uuid = rel2_json["data"]["id"].as_str().unwrap().parse().unwrap();

            // Wait briefly for agent stream to open
            tokio::time::sleep(Duration::from_millis(120)).await;
            let cancel_resp = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/releases/{rel2_id}/cancel"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(cancel_resp.status(), StatusCode::OK);
            let cancel_json: Value = cancel_resp.json().await.unwrap();
            assert_eq!(cancel_json["data"]["status"], "cancelled");
            assert!(cancel_json["data"]["cancelled_at"].is_string());

            // Verify peer received FrameKind::StreamClose!
            let mut got_close = false;
            for _ in 0..40 {
                if !peer_state.lock().unwrap().closed_streams.is_empty() {
                    got_close = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(got_close, "cancel must propagate FrameKind::StreamClose to agent");
            // Wait briefly so worker releases deploy_app_lease before delete teardown
            tokio::time::sleep(Duration::from_millis(150)).await;

            // 8. DELETE ?teardown_runtime=true&remove_nginx_vhost=true: fail-closed first, then succeed!
            peer_state.lock().unwrap().fail_teardown = true;
            let step_del_fail = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_DELETE,
                &app_id.to_string(),
            )
            .await;
            let del_fail = client
                .delete(format!(
                    "{base}/api/v1/deploy/apps/{app_id}?teardown_runtime=true&remove_nginx_vhost=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_del_fail)
                .send()
                .await
                .unwrap();
            assert_eq!(del_fail.status(), StatusCode::INTERNAL_SERVER_ERROR);
            // App MUST still exist in DB (fail-closed!)
            let still_there = client
                .get(format!("{base}/api/v1/deploy/apps/{app_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(still_there.status(), StatusCode::OK);

            peer_state.lock().unwrap().fail_teardown = false;
            let step_del_ok = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_DELETE,
                &app_id.to_string(),
            )
            .await;
            let del_ok = client
                .delete(format!(
                    "{base}/api/v1/deploy/apps/{app_id}?teardown_runtime=true&remove_nginx_vhost=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_del_ok)
                .send()
                .await
                .unwrap();
            assert_eq!(del_ok.status(), StatusCode::OK);
            let del_body: Value = del_ok.json().await.unwrap();
            assert_eq!(del_body["data"]["deleted"], true);
            assert_eq!(del_body["data"]["teardown"]["removed_containers"], 2);
            assert_eq!(del_body["data"]["teardown"]["removed_nginx_vhost"], true);
            assert_eq!(
                peer_state.lock().unwrap().last_teardown,
                Some(("bg-api".to_owned(), true))
            );

            stop.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin1, op, viewer]),
    )
    .await;
}

#[tokio::test]
async fn t4_cross_tenant_isolation_on_sse_streams_and_cancel() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("s6t3a-t4a-{}", &tag[..8]),
                Some((admin_a, &format!("aa-{}@ex.test", &tag[..8]))),
            )
            .await?;
            set_workspace_solo_mode(&migrator_pool, ws_a).await;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("s6t3a-t4b-{}", &tag[..8]),
                Some((admin_b, &format!("ab-{}@ex.test", &tag[..8]))),
            )
            .await?;

            let (node_a, token_a) = create_test_node(
                &app_pool,
                ws_a,
                &format!("edge-t4-{}", &tag[..6]),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let state = build_s6_test_state(app_pool.clone(), &app_url);
            let (addr, _srv) =
                spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer_state = Arc::new(Mutex::new(StreamPeerState {
                hold_stream_open: true,
                ..Default::default()
            }));
            spawn_streaming_edge_peer(addr, &token_a, Arc::clone(&peer_state), stop.child_token())
                .await;

            let jwt_a =
                create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let jwt_b =
                create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a, ws_a, node_a).await;

            // Create deploy app + trigger active release in Workspace A
            let app_resp = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({
                    "name": "Tenant A App",
                    "slug": "tenant-a-app",
                    "build_kind": "dockerfile",
                    "node_id": node_a,
                    "repo_url": "https://git.example.com/acme/tenant-a.git",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(app_resp.status(), StatusCode::CREATED);
            let app_id: Uuid = app_resp.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            let rel_resp = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/trigger"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(rel_resp.status(), StatusCode::ACCEPTED);
            let rel_id: Uuid = rel_resp.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            // Launch active script run in Workspace A
            let step_script = mint_bound_step_up_token(
                &state,
                admin_a,
                ws_a,
                ACTION_SCRIPT_RUN,
                &ws_a.to_string(),
            )
            .await;
            let scr_resp = client
                .post(format!("{base}/api/v1/automation/scripts/run"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_script)
                .json(&json!({
                    "name": "Live Tail Script",
                    "shell": "sh",
                    "script_body": "echo script line 1",
                    "timeout_secs": 30,
                    "node_ids": [node_a],
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(scr_resp.status(), StatusCode::ACCEPTED);
            let run_id: Uuid = scr_resp.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            tokio::time::sleep(Duration::from_millis(120)).await;

            // Workspace B Admin MUST get 404 on EVERY Workspace A stream/cancel/runtime endpoint!
            for (method, path) in [
                (
                    reqwest::Method::GET,
                    format!("/api/v1/deploy/apps/{app_id}/releases/{rel_id}/stream"),
                ),
                (
                    reqwest::Method::POST,
                    format!("/api/v1/deploy/apps/{app_id}/releases/{rel_id}/cancel"),
                ),
                (
                    reqwest::Method::GET,
                    format!("/api/v1/deploy/apps/{app_id}/runtime"),
                ),
                (
                    reqwest::Method::GET,
                    format!("/api/v1/hosts/{node_a}/scripts/{run_id}/stream"),
                ),
                (
                    reqwest::Method::POST,
                    format!("/api/v1/hosts/{node_a}/scripts/{run_id}/cancel"),
                ),
                (
                    reqwest::Method::GET,
                    format!("/api/v1/hosts/{node_a}/journal/stream?unit=nginx.service"),
                ),
            ] {
                let r = client
                    .request(method.clone(), format!("{base}{path}"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_b}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    StatusCode::NOT_FOUND,
                    "Workspace B must get 404 on {method} {path}"
                );
            }

            // Workspace A streams live script output then cancels host script target cleanly
            let mut scr_sse = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_a}/scripts/{run_id}/stream"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(scr_sse.status(), StatusCode::OK);
            let scr_cancel = client
                .post(format!(
                    "{base}/api/v1/hosts/{node_a}/scripts/{run_id}/cancel"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(scr_cancel.status(), StatusCode::OK);
            let sse_after_cancel =
                read_sse_until_contains(&mut scr_sse, "event: error", Duration::from_secs(5)).await;
            assert!(
                sse_after_cancel.contains("cancelled"),
                "script SSE should emit cancel error: {sse_after_cancel}"
            );

            // Cancel deploy release too so background task exits cleanly
            let _ = client
                .post(format!(
                    "{base}/api/v1/deploy/apps/{app_id}/releases/{rel_id}/cancel"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap();

            stop.cancel();
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a, admin_b],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn t5_ephemeral_streams_docker_logs_journal_pull_apt_and_disconnect_close() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tag = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let op = UserId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s6t3a-t5-{}", &tag[..8]),
                Some((admin, &format!("a1-{}@ex.test", &tag[..8]))),
            )
            .await?;
            set_workspace_solo_mode(&migrator_pool, ws).await;
            setup_user_and_member(&migrator_pool, ws, op, &format!("op-{}@ex.test", &tag[..8]), "operator").await?;
            setup_user_and_member(&migrator_pool, ws, viewer, &format!("vw-{}@ex.test", &tag[..8]), "viewer").await?;

            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, &format!("edge-t5-{}", &tag[..6]), RuntimeKind::Docker, false).await?;
            let state = build_s6_test_state(app_pool.clone(), &app_url);
            let (addr, _srv) = spawn_http_server(build_router(state.clone()), stop.child_token()).await;
            let base = format!("http://{addr}");
            let peer_state = Arc::new(Mutex::new(StreamPeerState::default()));
            spawn_streaming_edge_peer(addr, &agent_token, Arc::clone(&peer_state), stop.child_token()).await;

            let jwt_a = create_test_session_jwt(&migrator_pool, &state, admin, ws, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op, ws, false).await?;
            let jwt_vw = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a, ws, node_id).await;

            // 1. Journal stream rejects openssh* BEFORE opening any tunnel stream!
            let ssh_rej = client
                .get(format!("{base}/api/v1/hosts/{node_id}/journal/stream?unit=openssh.service&lines=50&follow=true"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(ssh_rej.status(), StatusCode::FORBIDDEN);
            assert!(
                peer_state.lock().unwrap().seen_commands.is_empty(),
                "openssh must be rejected before touching agent tunnel"
            );

            // 2. Host journal stream delivers SSE log chunk AND dropping client sends FrameKind::StreamClose!
            let closed_before = peer_state.lock().unwrap().closed_streams.len();
            {
                let mut j_resp = client
                    .get(format!("{base}/api/v1/hosts/{node_id}/journal/stream?unit=nginx.service&lines=50&follow=true"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(j_resp.status(), StatusCode::OK);
                assert_eq!(j_resp.headers().get("x-accel-buffering").unwrap(), "no");
                let text = read_sse_until_contains(&mut j_resp, "nginx[101]: started worker process", Duration::from_secs(5)).await;
                assert!(text.contains("event: log"));
                // Drop j_resp here to simulate browser tab disconnect!
            }
            let mut got_j_close = false;
            for _ in 0..40 {
                if peer_state.lock().unwrap().closed_streams.len() > closed_before {
                    got_j_close = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(got_j_close, "dropping journal SSE client must send FrameKind::StreamClose");

            // 3. Docker container logs stream delivers SSE log AND dropping client sends FrameKind::StreamClose!
            let closed_before_doc = peer_state.lock().unwrap().closed_streams.len();
            {
                let mut d_resp = client
                    .get(format!(
                        "{base}/api/v1/workloads/docker/containers/ctr-green-1/logs/stream?node_id={node_id}&tail=50&timestamps=true&follow=true"
                    ))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_vw}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(d_resp.status(), StatusCode::OK);
                let text = read_sse_until_contains(&mut d_resp, "server listening on :8080", Duration::from_secs(5)).await;
                assert!(text.contains("event: log"));
            }
            let mut got_d_close = false;
            for _ in 0..40 {
                if peer_state.lock().unwrap().closed_streams.len() > closed_before_doc {
                    got_d_close = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(got_d_close, "dropping docker logs SSE client must send FrameKind::StreamClose");

            // 4. Docker pull stream (Operator+) emits progress + done events
            let mut pull_resp = client
                .post(format!("{base}/api/v1/workloads/docker/images/pull/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "node_id": node_id, "image": "alpine:3.20" }))
                .send()
                .await
                .unwrap();
            assert_eq!(pull_resp.status(), StatusCode::OK);
            let pull_text = read_sse_until_contains(&mut pull_resp, "event: done", Duration::from_secs(5)).await;
            assert!(pull_text.contains("event: progress"), "pull SSE missing progress: {pull_text}");
            assert!(pull_text.contains("Downloading layer"));

            // 5. APT upgrade stream enforces Admin + Step-Up and emits phase/log/done + releases lease!
            let apt_op = client
                .post(format!("{base}/api/v1/hosts/{node_id}/packages/upgrade/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "mode": "security_only", "packages": [] }))
                .send()
                .await
                .unwrap();
            assert_eq!(apt_op.status(), StatusCode::FORBIDDEN);

            let step_apt = mint_bound_step_up_token(
                &state,
                admin,
                ws,
                ACTION_HOST_PACKAGES_MUTATE,
                &node_id.to_string(),
            )
            .await;
            let mut apt_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/packages/upgrade/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, step_apt)
                .json(&json!({ "mode": "security_only", "packages": [] }))
                .send()
                .await
                .unwrap();
            assert_eq!(apt_resp.status(), StatusCode::OK);
            let apt_text = read_sse_until_contains(&mut apt_resp, "event: done", Duration::from_secs(5)).await;
            assert!(apt_text.contains("event: phase"), "apt SSE missing phase: {apt_text}");
            assert!(apt_text.contains("Setting up openssl"), "apt SSE missing log: {apt_text}");

            // Confirm PG lease released after stream completion (no orphaned sysops_apt_lease!)
            tokio::time::sleep(Duration::from_millis(100)).await;
            let lease_key = format!("sysops_apt_lease:{ws}:{node_id}");
            let probe_owner = Uuid::new_v4();
            let reacquired = control_plane::ephemeral::try_acquire_lease_async(
                &app_pool,
                &lease_key,
                probe_owner,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            assert!(
                reacquired,
                "sysops_apt_lease must be released after stream completion"
            );
            control_plane::ephemeral::release_lease_async(&app_pool, &lease_key, probe_owner)
                .await
                .unwrap();

            stop.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin, op, viewer]),
    )
    .await;
}
