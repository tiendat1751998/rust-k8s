#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 6 Track 3B — Wave 3B-2 3-Class Real-Boundary PG16 + Loopback Tunnel/HTTP/K8s/SMTP Suite.
//!
//! Covers:
//! 1. Host file ext routes (`read` w/ `from_end`, `search`, `move`, `copy`, `chmod` Admin vs Operator 403, `compress`, `extract` Admin vs Operator 403) + audit entries.
//! 2. Docker `pause`/`unpause`/`stats`/`recreate` (`allow_privileged_ports` Admin vs Operator 403)/`volume usage`/`network detail` + Compose `restart` & `down` w/ `service` rejection + Exec `user` Admin-only + K8s Pod Logs (`previous`/`timestamps`) & ConfigMaps CRUD.
//! 3. Interactive PG16 & Redis 8 workbench (`tables`/`inspect`/`activity`/`signal` RBAC/`dump/stream` raw gzip bytes/`restore/{begin,chunk,commit,abort}`/`redis/{keys,key,mutate}` RBAC & zero secret leaks).
//! 4. `http_uptime_probes` cross-tenant `FORCE`-RLS isolation + SSRF rejection (`169.254.169.254` & loopback blocked!) + live loopback HTTP probe execution + 11-metric alerts (`NodeHealthSummary` heartbeat persistence, presets, dry-run, mute, evaluator) + Slack/Discord URL validation + encrypted settings masking + pure-Rust SMTP loopback session test.
//! 5. Audit date/actor/target filters + CSV formula-injection neutralization (`=CMD|...` -> `'=CMD|...`) & JSONL export + RBAC.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::http::{StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, ChmodHostPathResult, ComposeActionKind, ComposeDeployStatus,
    ComposeStackActionResult, ContainerLiveStatsDto, CopyHostPathResult, DbActivityListResult,
    DbExplainResult, DbLocksResult, DbRestoreCommittedResult, DbRestoreStagedResult,
    DbSignalSessionResult, DbTableDetailResult, DbTablesListResult,
    DockerContainerLiveStatsSnapshot, DockerNetworkDetailDto, DockerNetworkEndpointDto,
    DockerNetworkIpamPoolDto, DockerVolumeUsageItem, DockerVolumeUsageReport, ErrorCode, FrameKind,
    HostArchiveExtractedResult, HostArchiveResult, HostFileChunk, HostFileEntryKind,
    HostFileSearchHit, HostFileSearchResult, MoveHostPathResult, NodeHealthSummary, NodeId,
    PgLockSessionDto, PgSessionActivityDto, PgTableColumnDto, PgTableListEntryDto,
    RecreateContainerResult, RedisBrowseKeysResult, RedisDiagnosticsResult, RedisGetKeyResult,
    RedisKeyPreviewDto, RedisKeyType, RedisMutateAction, RedisMutateKeyResult,
    RedisSlowlogEntryDto, RpcResponse, StreamOutputChunk, TUNNEL_PROTOCOL_VERSION, TunnelFrame,
    TunnelHeartbeat, UserId, WorkspaceId, sha256_hex,
};
use control_plane::AppState;
use control_plane::auth::rbac::X_WORKSPACE_ID_HEADER;
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::{SinkExt, StreamExt};

use super::pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_session_jwt as pg_create_session_jwt,
    mint_bound_step_up_token as pg_mint_step_up, setup_ws_and_user as pg_setup_ws_and_user,
};
use reqwest::Client;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;

pub fn build_s6b_test_state(app_pool: PgPool, app_url: &str, allow_k8s_http: bool) -> AppState {
    let mut cfg = (*base_test_config(app_url, None)).clone();
    cfg.allow_loopback_k8s_http_for_tests = allow_k8s_http;
    build_real_test_state(app_pool, Arc::new(cfg))
}

pub async fn setup_ws_and_user(
    mig: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    email: &str,
    _role: &str,
) -> Result<(), String> {
    let slug = format!("s6b-{}", ws.as_uuid().simple());
    pg_setup_ws_and_user(mig, ws, &slug, Some((uid, email))).await
}

pub async fn create_test_session_jwt(
    mig: &PgPool,
    state: &AppState,
    ws: WorkspaceId,
    uid: UserId,
) -> String {
    pg_create_session_jwt(mig, state, uid, ws, false)
        .await
        .expect("create_test_session_jwt must succeed")
}

pub async fn mint_bound_step_up_token(
    state: &AppState,
    ws: WorkspaceId,
    uid: UserId,
    action: &str,
    target_id: &str,
) -> String {
    pg_mint_step_up(state, uid, ws, action, target_id).await
}

pub async fn spawn_http_server(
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

pub async fn wait_node_online(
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

pub async fn create_and_approve_four_eyes(
    client: &Client,
    base: &str,
    ws: WorkspaceId,
    jwts: (&str, &str),
    action: &str,
    target_id: &str,
    payload: Value,
) -> String {
    let (requester_jwt, approver_jwt) = jwts;
    let create_resp = client
        .post(format!("{base}/api/v1/approvals"))
        .header(header::AUTHORIZATION, format!("Bearer {requester_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({
            "action_kind": action,
            "target_id": target_id,
            "payload": payload,
            "reason": "stage6 track 3b integration test",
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
pub struct PeerTrace {
    pub commands: Vec<String>,
    pub saw_from_end_true: bool,
    pub saw_recreate_priv_ports: bool,
    pub saw_recreate_mem_mb: Option<u32>,
    pub saw_compose_restart_service: Option<String>,
}

pub async fn spawn_workbench_agent_peer(
    ws_url: String,
    agent_token: String,
    health_summary: Option<NodeHealthSummary>,
    trace: Arc<Mutex<PeerTrace>>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req)
            .await
            .expect("agent tunnel WS connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s6t3b".to_owned(),
            os_arch: "linux/amd64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(true),
            swarm_active: Some(false),
            script_runner_enabled: true,
            file_manager_enabled: true,
            sysops_enabled: true,
            health_summary,
            agent_x25519_pubkey_hex: None,
            discovered_capabilities: None,
        };
        let hb_frame = TunnelFrame::encode_heartbeat(&hb).unwrap();
        sink.send(Message::Binary(hb_frame.encode().unwrap().into()))
            .await
            .unwrap();

        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                msg = stream.next() => msg,
            };
            let Some(Ok(Message::Binary(raw))) = next else {
                break;
            };
            let frame = TunnelFrame::decode(&raw).unwrap();
            if frame.kind == FrameKind::RpcRequest {
                let rpc = frame.decode_rpc_request().unwrap();
                let sid = frame.stream_id;
                if let AgentCommand::StreamDbDump(_req) = rpc.cmd {
                    trace
                        .lock()
                        .unwrap()
                        .commands
                        .push("StreamDbDump".to_owned());
                    let opened = TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        kind: FrameKind::RpcResponse,
                        stream_id: sid,
                        payload: serde_json::to_vec(&RpcResponse {
                            id: rpc.id,
                            resp: AgentResponse::StreamOpened { stream_id: sid },
                        })
                        .unwrap(),
                    }
                    .encode()
                    .unwrap();
                    if sink.send(Message::Binary(opened.into())).await.is_err() {
                        break;
                    }
                    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(
                        b"-- PG16 DUMP\nCREATE TABLE demo(id INT);\nINSERT INTO demo VALUES (42);\n",
                    )
                    .unwrap();
                    let gz_bytes = enc.finish().unwrap();
                    let mid = gz_bytes.len() / 2;
                    for (idx, part) in [&gz_bytes[..mid], &gz_bytes[mid..]].iter().enumerate() {
                        let chunk = StreamOutputChunk::Binary {
                            seq: (idx + 1) as u64,
                            data_b64: B64.encode(part),
                        };
                        let data_frame = TunnelFrame {
                            version: TUNNEL_PROTOCOL_VERSION,
                            kind: FrameKind::StreamData,
                            stream_id: sid,
                            payload: serde_json::to_vec(&chunk).unwrap(),
                        }
                        .encode()
                        .unwrap();
                        let _ = sink.send(Message::Binary(data_frame.into())).await;
                    }
                    let done_chunk = StreamOutputChunk::Done {
                        seq: 3,
                        exit_code: 0,
                        summary_json: Some(json!({ "ok": true })),
                    };
                    let done_frame = TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        kind: FrameKind::StreamData,
                        stream_id: sid,
                        payload: serde_json::to_vec(&done_chunk).unwrap(),
                    }
                    .encode()
                    .unwrap();
                    let _ = sink.send(Message::Binary(done_frame.into())).await;
                    let close_frame = TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        kind: FrameKind::StreamClose,
                        stream_id: sid,
                        payload: Vec::new(),
                    }
                    .encode()
                    .unwrap();
                    let _ = sink.send(Message::Binary(close_frame.into())).await;
                } else {
                    let resp = handle_peer_rpc(rpc.cmd, &trace);
                    let reply = TunnelFrame {
                        version: TUNNEL_PROTOCOL_VERSION,
                        kind: FrameKind::RpcResponse,
                        stream_id: sid,
                        payload: serde_json::to_vec(&RpcResponse { id: rpc.id, resp }).unwrap(),
                    }
                    .encode()
                    .unwrap();
                    if sink.send(Message::Binary(reply.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

fn handle_peer_rpc(cmd: AgentCommand, trace: &Arc<Mutex<PeerTrace>>) -> AgentResponse {
    let mut g = trace.lock().unwrap();
    match cmd {
        AgentCommand::ReadHostFileChunk(req) => {
            g.commands.push("ReadHostFileChunk".to_owned());
            if req.from_end {
                g.saw_from_end_true = true;
            }
            let data = b"tail-log-line-last\n";
            AgentResponse::HostFileChunk(HostFileChunk {
                path: req.path,
                offset: req.offset,
                data_b64: B64.encode(data),
                bytes_read: data.len() as u32,
                total_size: 4096,
                sha256: sha256_hex(data),
                is_binary: false,
                eof: true,
                mode: 0o644,
                mode_octal: "0644".to_owned(),
            })
        }
        AgentCommand::SearchHostFiles(req) => {
            g.commands.push("SearchHostFiles".to_owned());
            AgentResponse::HostFilesSearched(HostFileSearchResult {
                root_path: req.root_path,
                hits: vec![HostFileSearchHit {
                    path: "/var/log/app.log".to_owned(),
                    name: "app.log".to_owned(),
                    kind: HostFileEntryKind::File,
                    size_bytes: 128,
                    line_number: Some(4),
                    snippet: Some("matched error line".to_owned()),
                }],
                visited_entries: 12,
                truncated: false,
                timed_out: false,
                duration_ms: 8,
            })
        }
        AgentCommand::MoveHostPath(req) => {
            g.commands.push("MoveHostPath".to_owned());
            AgentResponse::HostPathMoved(MoveHostPathResult {
                src_path: req.src_path,
                dst_path: req.dst_path,
                entry_kind: HostFileEntryKind::File,
            })
        }
        AgentCommand::CopyHostPath(req) => {
            g.commands.push("CopyHostPath".to_owned());
            AgentResponse::HostPathCopied(CopyHostPathResult {
                src_path: req.src_path,
                dst_path: req.dst_path,
                entries_copied: 1,
                bytes_copied: 512,
            })
        }
        AgentCommand::ChmodHostPath(req) => {
            g.commands.push("ChmodHostPath".to_owned());
            AgentResponse::HostPathChmodded(ChmodHostPathResult {
                path: req.path,
                mode: req.mode,
                mode_octal: format!("{:04o}", req.mode),
            })
        }
        AgentCommand::CompressHostPaths(req) => {
            g.commands.push("CompressHostPaths".to_owned());
            AgentResponse::HostArchiveCreated(HostArchiveResult {
                archive_path: req.archive_path,
                entries_archived: req.source_paths.len() as u64,
                uncompressed_bytes: 1024,
                compressed_bytes: 384,
                sha256: sha256_hex(b"archive-bytes"),
            })
        }
        AgentCommand::ExtractHostArchive(req) => {
            g.commands.push("ExtractHostArchive".to_owned());
            AgentResponse::HostArchiveExtracted(HostArchiveExtractedResult {
                archive_path: req.archive_path,
                destination_dir: req.destination_dir,
                entries_extracted: 3,
                bytes_extracted: 1024,
                skipped_existing: 0,
            })
        }
        AgentCommand::PauseContainer { container_id } => {
            g.commands.push(format!("PauseContainer:{container_id}"));
            AgentResponse::CommandOk {
                message: Some("paused".to_owned()),
                detail: None,
            }
        }
        AgentCommand::UnpauseContainer { container_id } => {
            g.commands.push(format!("UnpauseContainer:{container_id}"));
            AgentResponse::CommandOk {
                message: Some("running".to_owned()),
                detail: None,
            }
        }
        AgentCommand::InspectContainerLiveStats { container_id } => {
            g.commands.push("InspectContainerLiveStats".to_owned());
            let cid = container_id.unwrap_or_else(|| "web-1".to_owned());
            AgentResponse::ContainerLiveStats(DockerContainerLiveStatsSnapshot {
                captured_at: Utc::now(),
                docker_available: true,
                containers: vec![ContainerLiveStatsDto {
                    container_id: cid,
                    name: "/web-1".to_owned(),
                    image: "nginx:1.27".to_owned(),
                    state: "running".to_owned(),
                    cpu_pct: 4.5,
                    mem_usage_bytes: 64 * 1024 * 1024,
                    mem_limit_bytes: 512 * 1024 * 1024,
                    net_rx_bytes: 1024,
                    net_tx_bytes: 2048,
                    block_read_bytes: 4096,
                    block_write_bytes: 512,
                    pids: 8,
                }],
            })
        }
        AgentCommand::RecreateContainer(req) => {
            g.commands.push("RecreateContainer".to_owned());
            g.saw_recreate_priv_ports = req.allow_privileged_ports;
            g.saw_recreate_mem_mb = req.memory_mb;
            AgentResponse::ContainerRecreated(RecreateContainerResult {
                old_container_id: req.container_id,
                new_container_id: Some("new-web-2".to_owned()),
                name: "web-1".to_owned(),
                image: req.new_image.unwrap_or_else(|| "nginx:1.27".to_owned()),
                recreated: true,
                rolled_back: false,
                was_running: true,
                failure_reason: None,
                rollback_error: None,
                warnings: Vec::new(),
            })
        }
        AgentCommand::InspectDockerVolumeUsage => {
            g.commands.push("InspectDockerVolumeUsage".to_owned());
            AgentResponse::DockerVolumeUsage(DockerVolumeUsageReport {
                captured_at: Utc::now(),
                volumes: vec![DockerVolumeUsageItem {
                    name: "pgdata".to_owned(),
                    driver: "local".to_owned(),
                    mountpoint: "/var/lib/docker/volumes/pgdata/_data".to_owned(),
                    scope: "local".to_owned(),
                    size_bytes: Some(128 * 1024 * 1024),
                    ref_count: 1,
                    used_by_containers: vec!["pg-primary".to_owned()],
                    labels: BTreeMap::new(),
                }],
                total_size_bytes: 128 * 1024 * 1024,
                total_count: 1,
                truncated: false,
            })
        }
        AgentCommand::InspectDockerNetworkDetail { id_or_name } => {
            g.commands.push("InspectDockerNetworkDetail".to_owned());
            AgentResponse::DockerNetworkDetail(DockerNetworkDetailDto {
                id: "net-001".to_owned(),
                name: id_or_name,
                driver: "bridge".to_owned(),
                scope: "local".to_owned(),
                internal: false,
                attachable: true,
                enable_ipv6: false,
                created_at: Some(Utc::now().to_rfc3339()),
                ipam_driver: "default".to_owned(),
                ipam_pools: vec![DockerNetworkIpamPoolDto {
                    subnet: Some("172.24.0.0/16".to_owned()),
                    gateway: Some("172.24.0.1".to_owned()),
                    ip_range: None,
                }],
                endpoints: vec![DockerNetworkEndpointDto {
                    container_id: "web-1".to_owned(),
                    container_name: "web-1".to_owned(),
                    ipv4_address: Some("172.24.0.2/16".to_owned()),
                    ipv6_address: None,
                    mac_address: Some("02:42:ac:18:00:02".to_owned()),
                }],
                options: BTreeMap::new(),
                labels: BTreeMap::new(),
                endpoints_truncated: false,
            })
        }
        AgentCommand::ComposeStackAction(req) => {
            g.commands
                .push(format!("ComposeStackAction:{:?}", req.action));
            if req.action == ComposeActionKind::Restart {
                g.saw_compose_restart_service = req.service.clone();
            }
            AgentResponse::ComposeStackResult(ComposeStackActionResult {
                stack_name: req.stack_name,
                action: req.action,
                status: ComposeDeployStatus::Succeeded,
                exit_code: 0,
                output: "restarted service".to_owned(),
                truncated: false,
                services: Vec::new(),
                compose_sha256: None,
                duration_ms: 15,
            })
        }
        AgentCommand::DbListTables(_) => {
            g.commands.push("DbListTables".to_owned());
            AgentResponse::DbTablesList(DbTablesListResult {
                database: "appdb".to_owned(),
                schemas: vec!["public".to_owned()],
                tables: vec![PgTableListEntryDto {
                    schema: "public".to_owned(),
                    name: "orders".to_owned(),
                    table_type: "BASE TABLE".to_owned(),
                    row_estimate: 1200,
                    total_bytes: 65536,
                    index_bytes: 16384,
                }],
                truncated: false,
                duration_ms: 5,
            })
        }
        AgentCommand::DbInspectTable(req) => {
            g.commands.push("DbInspectTable".to_owned());
            AgentResponse::DbTableDetail(Box::new(DbTableDetailResult {
                schema: req.schema,
                table: req.table,
                row_estimate: 1200,
                total_bytes: 65536,
                index_bytes: 16384,
                columns: vec![PgTableColumnDto {
                    name: "id".to_owned(),
                    data_type: "bigint".to_owned(),
                    nullable: false,
                    default_expr: None,
                    is_primary_key: true,
                }],
                indexes: Vec::new(),
                preview_columns: vec!["id".to_owned()],
                preview_rows: vec![vec![Some("1".to_owned())]],
                preview_truncated: false,
                duration_ms: 7,
            }))
        }
        AgentCommand::DbListActivity(_) => {
            g.commands.push("DbListActivity".to_owned());
            AgentResponse::DbActivityList(DbActivityListResult {
                sessions: vec![PgSessionActivityDto {
                    pid: 4242,
                    username: "app".to_owned(),
                    database: "appdb".to_owned(),
                    application_name: "api".to_owned(),
                    client_addr: Some("10.0.0.5".to_owned()),
                    state: "active".to_owned(),
                    wait_event_type: None,
                    wait_event: None,
                    duration_ms: 210,
                    query_preview: "SELECT * FROM orders".to_owned(),
                    is_current_backend: false,
                }],
                truncated: false,
                captured_at: Utc::now(),
                duration_ms: 4,
                db_stats: None,
            })
        }
        AgentCommand::DbSignalSession(req) => {
            g.commands.push("DbSignalSession".to_owned());
            AgentResponse::DbSessionSignaled(DbSignalSessionResult {
                pid: req.pid,
                signal: req.signal,
                signaled: true,
                message: "signaled backend".to_owned(),
            })
        }
        AgentCommand::DbRestoreBegin(req) => {
            g.commands.push("DbRestoreBegin".to_owned());
            AgentResponse::DbRestoreStaged(DbRestoreStagedResult {
                restore_id: req.restore_id,
                bytes_received: 0,
                total_expected_bytes: req.total_compressed_bytes,
                expires_at: Utc::now() + ChronoDuration::minutes(15),
            })
        }
        AgentCommand::DbRestoreChunk(req) => {
            g.commands.push("DbRestoreChunk".to_owned());
            let decoded = B64.decode(&req.data_b64).unwrap();
            AgentResponse::DbRestoreStaged(DbRestoreStagedResult {
                restore_id: req.restore_id,
                bytes_received: req.offset + decoded.len() as u64,
                total_expected_bytes: req.offset + decoded.len() as u64,
                expires_at: Utc::now() + ChronoDuration::minutes(15),
            })
        }
        AgentCommand::DbRestoreCommit(req) => {
            g.commands.push("DbRestoreCommit".to_owned());
            AgentResponse::DbRestoreCommitted(DbRestoreCommittedResult {
                restore_id: req.restore_id,
                bytes_compressed: 64,
                bytes_decompressed: 128,
                sha256_hex: sha256_hex(b"restored"),
                exit_code: 0,
                output: "SET\nCREATE TABLE\n".to_owned(),
                output_truncated: false,
                duration_ms: 25,
            })
        }
        AgentCommand::DbRestoreAbort(_) => {
            g.commands.push("DbRestoreAbort".to_owned());
            AgentResponse::CommandOk {
                message: Some("aborted".to_owned()),
                detail: None,
            }
        }
        AgentCommand::RedisBrowseKeys(req) => {
            g.commands.push("RedisBrowseKeys".to_owned());
            AgentResponse::RedisKeysBrowsed(RedisBrowseKeysResult {
                cursor: req.cursor,
                next_cursor: 0,
                pattern: req.pattern,
                keys: vec![RedisKeyPreviewDto {
                    key: "session:42".to_owned(),
                    key_type: "string".to_owned(),
                    ttl_secs: 600,
                }],
                truncated: false,
                duration_ms: 3,
            })
        }
        AgentCommand::RedisGetKey(req) => {
            g.commands.push("RedisGetKey".to_owned());
            AgentResponse::RedisKeyValue(Box::new(RedisGetKeyResult {
                key: req.key,
                key_type: RedisKeyType::String,
                exists: true,
                ttl_secs: 600,
                pttl_ms: Some(600_000),
                memory_bytes: Some(128),
                total_items: 1,
                next_cursor: 0,
                list_offset: req.list_offset,
                string_value: Some("active".to_owned()),
                list_values: Vec::new(),
                hash_entries: BTreeMap::new(),
                zset_entries: Vec::new(),
                stream_entries: Vec::new(),
                truncated: false,
                duration_ms: 2,
            }))
        }
        AgentCommand::RedisMutateKey(req) => {
            g.commands.push("RedisMutateKey".to_owned());
            let stream_entry_id = if req.action == RedisMutateAction::Xadd {
                Some("1700000000000-0".to_owned())
            } else {
                None
            };
            AgentResponse::RedisKeyMutated(RedisMutateKeyResult {
                key: req.key,
                action: req.action,
                applied: true,
                affected_count: 1,
                ttl_secs: req.ttl_secs.map(|t| t as i64),
                stream_entry_id,
                duration_ms: 3,
            })
        }
        AgentCommand::RedisInspectDiagnostics(req) => {
            g.commands.push("RedisInspectDiagnostics".to_owned());
            AgentResponse::RedisDiagnostics(Box::new(RedisDiagnosticsResult {
                server_version: "8.0.0".to_owned(),
                uptime_secs: 86_400,
                used_memory_bytes: 2_097_152,
                used_memory_peak_bytes: 4_194_304,
                used_memory_rss_bytes: 5_242_880,
                maxmemory_bytes: 67_108_864,
                mem_fragmentation_ratio: Some("1.25".to_owned()),
                connected_clients: 12,
                blocked_clients: 0,
                instantaneous_ops_per_sec: 450,
                keyspace_hits: 10_000,
                keyspace_misses: 500,
                evicted_keys: 0,
                expired_keys: 42,
                total_keys: 320,
                slowlog_entries: vec![RedisSlowlogEntryDto {
                    id: 1,
                    timestamp_unix: 1_700_000_000,
                    duration_us: 12_500,
                    command_preview: format!("GET session:hot (limit={})", req.slowlog_count),
                    client_addr: Some("127.0.0.1:45120".to_owned()),
                    client_name: Some("api".to_owned()),
                }],
                slowlog_truncated: false,
                captured_at: Utc::now(),
                duration_ms: 4,
            }))
        }
        AgentCommand::DbExplain(req) => {
            g.commands.push("DbExplain".to_owned());
            AgentResponse::DbExplainResult(Box::new(DbExplainResult {
                analyze: req.analyze,
                planning_time_ms: Some(0.15),
                execution_time_ms: req.analyze.then_some(0.42),
                total_cost: Some(12.5),
                plan_json: json!([{
                    "Plan": { "Node Type": "Result", "Total Cost": 12.5 },
                    "Planning Time": 0.15
                }]),
                truncated: false,
                duration_ms: 5,
            }))
        }
        AgentCommand::DbInspectLocks(req) => {
            g.commands.push("DbInspectLocks".to_owned());
            let locks = vec![PgLockSessionDto {
                pid: 4002,
                usename: Some("app_user".to_owned()),
                datname: Some("appdb".to_owned()),
                state: Some("active".to_owned()),
                wait_event_type: Some("Lock".to_owned()),
                wait_event: Some("transactionid".to_owned()),
                blocking_pids: vec![4001],
                duration_ms: 900,
                query_preview: "UPDATE orders SET status = 'paid' WHERE id = 1".to_owned(),
                lock_mode: Some("ShareLock".to_owned()),
                lock_type: Some("transactionid".to_owned()),
                granted: false,
                relation_name: Some("public.orders".to_owned()),
                is_current_backend: false,
                is_blocker: false,
            }];
            let _ = req.only_blocking;
            AgentResponse::DbLocksResult(Box::new(DbLocksResult {
                locks,
                waiting_count: 1,
                blocking_root_pids: vec![4001],
                truncated: false,
                captured_at: Utc::now(),
                duration_ms: 4,
            }))
        }
        other => AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!("unhandled test RPC: {other:?}"),
        },
    }
}
