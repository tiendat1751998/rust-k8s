#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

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

mod k8s_test_helpers;
mod pg_test_helpers;

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
use axum::http::{StatusCode, header};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, ChmodHostPathResult, ClusterId, ComposeActionKind,
    ComposeDeployStatus, ComposeStackActionResult, ContainerLiveStatsDto, CopyHostPathResult,
    DbActivityListResult, DbRestoreCommittedResult, DbRestoreStagedResult, DbSignalSessionResult,
    DbTableDetailResult, DbTablesListResult, DockerContainerLiveStatsSnapshot,
    DockerNetworkDetailDto, DockerNetworkEndpointDto, DockerNetworkIpamPoolDto,
    DockerVolumeUsageItem, DockerVolumeUsageReport, ErrorCode, FrameKind,
    HostArchiveExtractedResult, HostArchiveResult, HostFileChunk, HostFileEntryKind,
    HostFileSearchHit, HostFileSearchResult, MoveHostPathResult, NodeHealthSummary, NodeId,
    PgSessionActivityDto, PgTableColumnDto, PgTableListEntryDto, RecreateContainerResult,
    RedisBrowseKeysResult, RedisGetKeyResult, RedisKeyPreviewDto, RedisKeyType,
    RedisMutateKeyResult, RpcResponse, StreamOutputChunk, TUNNEL_PROTOCOL_VERSION, TunnelFrame,
    TunnelHeartbeat, UserId, WorkspaceId, sha256_hex,
};
use control_plane::alerts::evaluator::evaluate_workspace_alerts_at;
use control_plane::alerts::notifiers::NotifierClient;
use control_plane::alerts::smtp::{
    SmtpConfig, SmtpTlsMode, run_smtp_protocol_over_stream_for_test,
};
use control_plane::alerts::uptime_probes::{
    HttpProbeMethod, execute_http_probe_allowing_loopback_for_test,
    poll_workspace_due_probes_allowing_loopback_for_test,
};
use control_plane::approvals::{
    ACTION_DB_CONN_DUMP, ACTION_DB_RESTORE_COMMIT, ACTION_DB_SESSION_SIGNAL,
    ACTION_DOCKER_CONTAINER_BIND_MOUNT, ACTION_HOST_FILE_MUTATE, ACTION_REDIS_MUTATE,
    X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use control_plane::inventory::RuntimeKind;
use control_plane::workloads::k8s_configmaps::STEP_UP_K8S_CONFIGMAP_UPDATE;
use control_plane::{AppState, build_router};
use flate2::Compression;
use flate2::read::GzDecoder;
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
use secrecy::SecretString;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn build_s6b_test_state(app_pool: PgPool, app_url: &str, allow_k8s_http: bool) -> AppState {
    let mut cfg = (*base_test_config(app_url, None)).clone();
    cfg.allow_loopback_k8s_http_for_tests = allow_k8s_http;
    build_real_test_state(app_pool, Arc::new(cfg))
}

async fn setup_ws_and_user(
    mig: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    email: &str,
    _role: &str,
) -> Result<(), String> {
    let slug = format!("s6b-{}", ws.as_uuid().simple());
    pg_setup_ws_and_user(mig, ws, &slug, Some((uid, email))).await
}

async fn create_test_session_jwt(
    mig: &PgPool,
    state: &AppState,
    ws: WorkspaceId,
    uid: UserId,
) -> String {
    pg_create_session_jwt(mig, state, uid, ws, false)
        .await
        .expect("create_test_session_jwt must succeed")
}

async fn mint_bound_step_up_token(
    state: &AppState,
    ws: WorkspaceId,
    uid: UserId,
    action: &str,
    target_id: &str,
) -> String {
    pg_mint_step_up(state, uid, ws, action, target_id).await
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
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("node {node_id} did not become online within 10s");
}

async fn create_and_approve_four_eyes(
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
struct PeerTrace {
    commands: Vec<String>,
    saw_from_end_true: bool,
    saw_recreate_priv_ports: bool,
    saw_recreate_mem_mb: Option<u32>,
    saw_compose_restart_service: Option<String>,
}

async fn spawn_workbench_agent_peer(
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
                total_items: 1,
                string_value: Some("active".to_owned()),
                list_values: Vec::new(),
                hash_entries: BTreeMap::new(),
                zset_entries: Vec::new(),
                truncated: false,
                duration_ms: 2,
            }))
        }
        AgentCommand::RedisMutateKey(req) => {
            g.commands.push("RedisMutateKey".to_owned());
            AgentResponse::RedisKeyMutated(RedisMutateKeyResult {
                key: req.key,
                action: req.action,
                applied: true,
                affected_count: 1,
                ttl_secs: req.ttl_secs.map(|t| t as i64),
                duration_ms: 3,
            })
        }
        other => AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!("unhandled test RPC: {other:?}"),
        },
    }
}

/// 1. Host file ext routes (`read` w/ `from_end`, `search`, `move`, `copy`, `chmod` RBAC, `compress`, `extract` RBAC) + audit.
#[tokio::test]
async fn t1_host_file_ext_routes_rbac_and_audit() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    let cleanup_ws = vec![ws];
    let cleanup_users = vec![admin1, admin2, oper, viewer];

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("a1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, admin2, &format!("a2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("op_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("vw_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            let oper_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;
            let viewer_jwt = create_test_session_jwt(&mig, &state, ws, viewer).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "host-files-ext-1", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                None,
                trace.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            wait_node_online(&client, &base, &admin1_jwt, ws, node_id).await;

            // 1a. GET /files/read?from_end=true: Viewer/Operator 403; Admin 200
            let read_vw = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/files/read?path=/var/log/app.log&offset=0&length=4096&from_end=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(read_vw.status(), StatusCode::FORBIDDEN);
            let read_resp = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/files/read?path=/var/log/app.log&offset=0&length=4096&from_end=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(read_resp.status(), StatusCode::OK);
            assert!(trace.lock().unwrap().saw_from_end_true);

            // 1b. POST /files/search: Operator 403; Admin 200
            let search_op = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/search"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "root_path": "/var/log", "name_query": "app.log" }))
                .send()
                .await
                .unwrap();
            assert_eq!(search_op.status(), StatusCode::FORBIDDEN);
            let search_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/search"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "root_path": "/var/log", "name_query": "app.log" }))
                .send()
                .await
                .unwrap();
            assert_eq!(search_resp.status(), StatusCode::OK);
            let search_json: Value = search_resp.json().await.unwrap();
            assert_eq!(search_json["data"]["hits"][0]["name"], "app.log");

            let target = node_id.to_string();

            // 1c. POST /files/move (Admin + Step-Up + 4-Eyes)
            let move_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "move",
                    "node_id": node_id,
                    "src_path": "/tmp/a.txt",
                    "dst_path": "/tmp/b.txt",
                    "overwrite": false,
                }),
            )
            .await;
            let move_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target)
                    .await;
            let move_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/move"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, move_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, move_approval)
                .json(&json!({ "src_path": "/tmp/a.txt", "dst_path": "/tmp/b.txt" }))
                .send()
                .await
                .unwrap();
            assert_eq!(move_resp.status(), StatusCode::OK);

            // 1d. POST /files/copy (Admin + Step-Up + 4-Eyes)
            let copy_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "copy",
                    "node_id": node_id,
                    "src_path": "/tmp/b.txt",
                    "dst_path": "/tmp/c.txt",
                    "recursive": false,
                    "overwrite": false,
                }),
            )
            .await;
            let copy_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target)
                    .await;
            let copy_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/copy"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, copy_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, copy_approval)
                .json(&json!({ "src_path": "/tmp/b.txt", "dst_path": "/tmp/c.txt" }))
                .send()
                .await
                .unwrap();
            assert_eq!(copy_resp.status(), StatusCode::OK);

            // 1e. POST /files/chmod: Operator MUST get 403; Admin + Step-Up + 4-Eyes gets 200
            let chmod_op_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/chmod"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "path": "/tmp/c.txt", "mode": 0o640 }))
                .send()
                .await
                .unwrap();
            assert_eq!(chmod_op_resp.status(), StatusCode::FORBIDDEN);

            let chmod_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({ "op": "chmod", "node_id": node_id, "path": "/tmp/c.txt", "mode": 0o640 }),
            )
            .await;
            let chmod_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target).await;
            let chmod_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/chmod"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, chmod_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, chmod_approval)
                .json(&json!({ "path": "/tmp/c.txt", "mode": 0o640 }))
                .send()
                .await
                .unwrap();
            assert_eq!(chmod_resp.status(), StatusCode::OK);

            // 1f. POST /files/compress (Admin + Step-Up + 4-Eyes parity)
            let comp_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "compress",
                    "node_id": node_id,
                    "source_paths": ["/tmp/c.txt"],
                    "archive_path": "/tmp/bundle.tar.gz",
                    "overwrite": false,
                }),
            )
            .await;
            let comp_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target)
                    .await;
            let comp_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/compress"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, comp_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, comp_approval)
                .json(&json!({
                    "source_paths": ["/tmp/c.txt"],
                    "archive_path": "/tmp/bundle.tar.gz",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(comp_resp.status(), StatusCode::OK);

            // 1g. POST /files/extract: Operator 403; Admin + Step-Up + 4-Eyes 200
            let ext_op_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/extract"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "archive_path": "/tmp/bundle.tar.gz",
                    "destination_dir": "/tmp/out",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(ext_op_resp.status(), StatusCode::FORBIDDEN);

            let ext_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "extract",
                    "node_id": node_id,
                    "archive_path": "/tmp/bundle.tar.gz",
                    "destination_dir": "/tmp/out",
                    "overwrite": false,
                }),
            )
            .await;
            let ext_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target).await;
            let ext_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/extract"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, ext_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ext_approval)
                .json(&json!({
                    "archive_path": "/tmp/bundle.tar.gz",
                    "destination_dir": "/tmp/out",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(ext_resp.status(), StatusCode::OK);

            // Verify all 5 audit actions landed in PG16 audit_events
            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            let actions: Vec<String> = sqlx::query_scalar(
                "SELECT action FROM audit_events WHERE workspace_id = $1 AND action LIKE 'host.file.%'",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            for expected in [
                "host.file.moved",
                "host.file.copied",
                "host.file.chmod",
                "host.file.compressed",
                "host.file.extracted",
            ] {
                assert!(
                    actions.iter().any(|a| a == expected),
                    "missing audit action {expected} in {actions:?}"
                );
            }

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), cleanup_ws, cleanup_users),
    )
    .await;
}

/// 2. Docker pause/unpause/stats/recreate/volume usage/network detail + Compose restart/down-guard + K8s logs & ConfigMaps.
#[tokio::test]
async fn t2_docker_workbench_recreate_compose_and_k8s_configmaps_logs() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("da1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, admin2, &format!("da2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("dop_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("dvw_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, true);
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            let oper_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;
            let viewer_jwt = create_test_session_jwt(&mig, &state, ws, viewer).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "docker-wb-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            // Seed real loopback K8s wire server for pod logs (`previous`/`timestamps`) & ConfigMaps!
            #[derive(Default)]
            struct K8sWireState {
                log_query: Option<String>,
                cm_data: BTreeMap<String, String>,
            }
            let k8s_state = Arc::new(Mutex::new(K8sWireState {
                log_query: None,
                cm_data: BTreeMap::from([("LOG_LEVEL".to_owned(), "info".to_owned())]),
            }));
            let k8s_router = Router::new()
                .route(
                    "/api/v1/namespaces/{ns}/pods/{pod}/log",
                    get(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumQuery(q): AxumQuery<BTreeMap<String, String>>| async move {
                        let rendered = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
                        st.lock().unwrap().log_query = Some(rendered);
                        "previous-pod-crash-line\n"
                    }),
                )
                .route(
                    "/api/v1/namespaces/{ns}/configmaps",
                    get(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumPath(ns): AxumPath<String>| async move {
                        let data = st.lock().unwrap().cm_data.clone();
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "ConfigMapList",
                            "items": [{
                                "apiVersion": "v1",
                                "kind": "ConfigMap",
                                "metadata": { "name": "app-cfg", "namespace": ns, "resourceVersion": "7" },
                                "data": data,
                            }]
                        }))
                    }),
                )
                .route(
                    "/api/v1/namespaces/{ns}/configmaps/{name}",
                    get(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumPath((ns, name)): AxumPath<(String, String)>| async move {
                        let data = st.lock().unwrap().cm_data.clone();
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": { "name": name, "namespace": ns, "resourceVersion": "7" },
                            "data": data,
                        }))
                    })
                    .put(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumPath((ns, name)): AxumPath<(String, String)>, Json(mut body): Json<Value>| async move {
                        let mut next = BTreeMap::new();
                        if let Some(obj) = body.get("data").and_then(Value::as_object) {
                            for (k, v) in obj {
                                if let Some(s) = v.as_str() {
                                    next.insert(k.clone(), s.to_owned());
                                }
                            }
                        }
                        st.lock().unwrap().cm_data = next;
                        body["metadata"]["namespace"] = json!(ns);
                        body["metadata"]["name"] = json!(name);
                        body["metadata"]["resourceVersion"] = json!("8");
                        Json(body)
                    }),
                )
                .with_state(k8s_state.clone());

            let shutdown = CancellationToken::new();
            let (k8s_addr, k8s_h) = spawn_http_server(k8s_router, shutdown.clone()).await;
            let cluster_id = ClusterId::new_v4();
            let k8s_tok = format!("{}{}", concat!("k8s_test_", "bearer_"), Uuid::new_v4().simple());
            seed_mock_k8s_cluster(&app, &state, ws, cluster_id, "test-eks", k8s_addr, &k8s_tok).await;

            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                None,
                trace.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            wait_node_online(&client, &base, &admin1_jwt, ws, node_id).await;

            // 2a. Pause / Unpause / Stats
            let pause_r = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/pause?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(pause_r.status(), StatusCode::OK);
            let pause_v: Value = pause_r.json().await.unwrap();
            assert_eq!(pause_v["data"]["status"], "paused");

            let unpause_r = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/unpause?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(unpause_r.status(), StatusCode::OK);
            let unpause_v: Value = unpause_r.json().await.unwrap();
            assert_eq!(unpause_v["data"]["status"], "running");

            let stats_r = client
                .get(format!("{base}/api/v1/workloads/docker/containers/web-1/stats?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(stats_r.status(), StatusCode::OK);
            let stats_v: Value = stats_r.json().await.unwrap();
            assert_eq!(stats_v["data"]["container_id"], "web-1");

            // 2b. Recreate w/ allow_privileged_ports: Operator 403; Admin + Step-Up + 4-Eyes 200
            let rec_op = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/recreate?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "allow_privileged_ports": true,
                    "port_bindings": [{ "host_ip": "127.0.0.1", "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(rec_op.status(), StatusCode::FORBIDDEN);

            let rec_target = format!("{node_id}:web-1");
            let rec_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_DOCKER_CONTAINER_BIND_MOUNT,
                &rec_target,
                json!({
                    "node_id": node_id,
                    "container_id": "web-1",
                    "new_image": "nginx:1.27-alpine",
                    "pull_image": true,
                    "stop_timeout_secs": 10,
                    "registry_id": null,
                    "allow_bind_mounts": false,
                    "allow_privileged_ports": true,
                    "env_override_keys": ["APP_MODE"],
                    "env_overrides_sha256": sha256_hex(b"APP_MODE=prod\n"),
                    "port_bindings": [{ "host_ip": "127.0.0.1", "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                    "restart_policy": "unless_stopped",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                }),
            )
            .await;
            let rec_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DOCKER_CONTAINER_BIND_MOUNT,
                &rec_target,
            )
            .await;
            let rec_admin = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/recreate?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, rec_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, rec_approval)
                .json(&json!({
                    "new_image": "nginx:1.27-alpine",
                    "allow_privileged_ports": true,
                    "env_overrides": [{ "key": "APP_MODE", "value": "prod" }],
                    "port_bindings": [{ "host_ip": "127.0.0.1", "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                    "restart_policy": "unless_stopped",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(rec_admin.status(), StatusCode::OK);
            assert!(trace.lock().unwrap().saw_recreate_priv_ports);
            assert_eq!(trace.lock().unwrap().saw_recreate_mem_mb, Some(512));

            // 2c. Volume usage & Network detail
            let vol_r = client
                .get(format!("{base}/api/v1/workloads/docker/volumes/pgdata/usage?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(vol_r.status(), StatusCode::OK);
            let vol_v: Value = vol_r.json().await.unwrap();
            assert_eq!(vol_v["data"]["name"], "pgdata");

            let net_r = client
                .get(format!("{base}/api/v1/workloads/docker/networks/app-net/detail?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(net_r.status(), StatusCode::OK);
            let net_v: Value = net_r.json().await.unwrap();
            assert_eq!(net_v["data"]["name"], "app-net");

            // 2d. Compose stack restart & service-on-down rejection
            let stack_id = Uuid::new_v4();
            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO docker_stacks (id, workspace_id, node_id, name, stack_kind, compose_yaml, normalized_spec, spec_sha256, status, services_count) \
                 VALUES ($1, $2, $3, 'demo-stack', 'compose_yaml', $4, $5, $6, 'running', 1)",
            )
            .bind(stack_id)
            .bind(ws.as_uuid())
            .bind(node_id.as_uuid())
            .bind("services:\n  api:\n    image: nginx:1.27\n")
            .bind(json!({ "services": { "api": { "image": "nginx:1.27" } } }))
            .bind(sha256_hex(b"services:\n  api:\n    image: nginx:1.27\n"))
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let restart_r = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/{stack_id}/compose/restart"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "service": "api" }))
                .send()
                .await
                .unwrap();
            assert_eq!(restart_r.status(), StatusCode::OK);
            assert_eq!(
                trace.lock().unwrap().saw_compose_restart_service.as_deref(),
                Some("api")
            );

            let bad_down_r = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/{stack_id}/compose/down"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "service": "api" }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_down_r.status(), StatusCode::BAD_REQUEST);

            // 2e. K8s Pod Logs (previous=true&timestamps=false) & K8s ConfigMaps list/update
            let logs_r = client
                .get(format!(
                    "{base}/api/v1/workloads/k8s/pods/default/api-0/logs?previous=true&timestamps=false&follow=false&cluster_id={cluster_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(logs_r.status(), StatusCode::OK);
            let sse_text = logs_r.text().await.unwrap();
            assert!(sse_text.contains("previous-pod-crash-line"));
            let seen_q = k8s_state.lock().unwrap().log_query.clone().unwrap_or_default();
            assert!(seen_q.contains("previous=true"), "missing previous=true in {seen_q}");
            assert!(seen_q.contains("timestamps=false"), "missing timestamps=false in {seen_q}");

            let cm_list_r = client
                .get(format!("{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/default/configmaps"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(cm_list_r.status(), StatusCode::OK);
            let cm_list_v: Value = cm_list_r.json().await.unwrap();
            assert_eq!(cm_list_v["data"]["items"][0]["name"], "app-cfg");

            // Viewer forbidden to mutate ConfigMap
            let cm_vw = client
                .put(format!("{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/default/configmaps/app-cfg"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "data": { "LOG_LEVEL": "debug" } }))
                .send()
                .await
                .unwrap();
            assert_eq!(cm_vw.status(), StatusCode::FORBIDDEN);

            // Operator + Step-Up updates ConfigMap + writes audit
            let cm_target = format!("{cluster_id}:default:app-cfg");
            let cm_su = mint_bound_step_up_token(
                &state,
                ws,
                oper,
                STEP_UP_K8S_CONFIGMAP_UPDATE,
                &cm_target,
            )
            .await;
            let cm_put_r = client
                .put(format!("{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/default/configmaps/app-cfg"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, cm_su)
                .json(&json!({
                    "expected_resource_version": "7",
                    "data": { "LOG_LEVEL": "debug", "FEATURE_X": "on" },
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(cm_put_r.status(), StatusCode::OK);
            let cm_put_v: Value = cm_put_r.json().await.unwrap();
            assert_eq!(cm_put_v["data"]["data"]["LOG_LEVEL"], "debug");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            let _ = k8s_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper, viewer]),
    )
    .await;
}

/// 3. PG16 & Redis 8 workbench routes (tables, inspect, activity, signal RBAC, streaming gzip dump, restore lifecycle, redis keys/key/mutate RBAC & zero secret leak).
#[tokio::test]
async fn t3_pg16_and_redis_workbench_and_streaming_gzip_dump() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("ba1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, admin2, &format!("ba2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("bop_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("bvw_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            let oper_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;
            let viewer_jwt = create_test_session_jwt(&mig, &state, ws, viewer).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "db-wb-host-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                None,
                trace.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            wait_node_online(&client, &base, &admin1_jwt, ws, node_id).await;

            let pg_target = json!({
                "engine": "postgres",
                "access_mode": "docker_container",
                "container_name": "pg-primary",
                "database": "appdb",
                "tls_mode": "prefer",
            });
            let redis_target = json!({
                "engine": "redis",
                "access_mode": "docker_container",
                "container_name": "redis-cache",
                "redis_db": 0,
                "tls_mode": "disable",
            });

            // 3a. PG tables / inspect / activity (Operator inline; Viewer forbidden on inline!)
            let r_tables_vw = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/tables"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_tables_vw.status(), StatusCode::FORBIDDEN);

            let r_tables = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/tables"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_tables.status(), StatusCode::OK);
            let v_tables: Value = r_tables.json().await.unwrap();
            assert_eq!(v_tables["data"]["tables"][0]["name"], "orders");

            let r_insp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/tables/inspect"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": pg_target, "schema": "public", "table": "orders" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_insp.status(), StatusCode::OK);

            let r_act = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/activity"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_act.status(), StatusCode::OK);

            // 3b. PG signal: Operator 403; Admin + Step-Up + 4-Eyes 200
            let r_sig_op = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/activity/signal"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": pg_target, "pid": 4242, "signal": "cancel" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_sig_op.status(), StatusCode::FORBIDDEN);

            let sig_target = format!("{node_id}:4242");
            let sig_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_DB_SESSION_SIGNAL,
                &sig_target,
                json!({ "node_id": node_id, "database": "appdb", "pid": 4242, "signal": "cancel" }),
            )
            .await;
            let sig_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DB_SESSION_SIGNAL,
                &sig_target,
            )
            .await;
            let r_sig_ok = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/activity/signal"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, sig_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, sig_app)
                .json(&json!({ "target": pg_target, "pid": 4242, "signal": "cancel" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_sig_ok.status(), StatusCode::OK);

            // 3c. PG dump/stream (Admin + Step-Up + 4-Eyes + PG dump lease -> raw gzip bytes!)
            let dump_target_bind = node_id.to_string();
            let dump_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_DB_CONN_DUMP,
                &dump_target_bind,
                json!({
                    "node_id": node_id,
                    "connection_id": null,
                    "database": "appdb",
                    "access_mode": "docker_container",
                }),
            )
            .await;
            let dump_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DB_CONN_DUMP,
                &dump_target_bind,
            )
            .await;
            let r_dump = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/dump/stream"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, dump_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, dump_app)
                .json(&json!({ "target": pg_target }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_dump.status(), StatusCode::OK);
            assert_eq!(
                r_dump
                    .headers()
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok()),
                Some("application/gzip")
            );
            let disp = r_dump
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(disp.contains("appdb.sql.gz"), "unexpected disposition: {disp}");
            let gz_body = r_dump.bytes().await.unwrap();
            let mut dec = GzDecoder::new(&gz_body[..]);
            let mut sql_text = String::new();
            dec.read_to_string(&mut sql_text).unwrap();
            assert!(sql_text.contains("INSERT INTO demo VALUES (42);"));

            // 3d. PG restore/{begin,chunk,commit,abort} (Admin-only, server-generated restore_id + target_sha256 + expected_sha256!)
            let expected_gz_sha = sha256_hex(&gz_body);
            let rest_begin_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DB_RESTORE_COMMIT,
                &node_id.to_string(),
            )
            .await;
            let r_begin = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/begin"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, rest_begin_su)
                .json(&json!({
                    "target": pg_target,
                    "total_compressed_bytes": gz_body.len() as u64,
                    "expected_sha256": expected_gz_sha,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_begin.status(), StatusCode::OK);
            let v_begin: Value = r_begin.json().await.unwrap();
            let restore_id: Uuid = v_begin["data"]["restore_id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let target_sha256 = v_begin["data"]["target_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(target_sha256.len(), 64);

            let r_chunk = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/chunk"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "restore_id": restore_id,
                    "offset": 0,
                    "data_b64": B64.encode(&gz_body),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_chunk.status(), StatusCode::OK);

            let commit_target = format!("{node_id}:{restore_id}");
            let commit_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_DB_RESTORE_COMMIT,
                &commit_target,
                json!({
                    "node_id": node_id,
                    "restore_id": restore_id,
                    "target_sha256": target_sha256,
                    "expected_sha256": expected_gz_sha,
                    "timeout_secs": null,
                }),
            )
            .await;
            let commit_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DB_RESTORE_COMMIT,
                &commit_target,
            )
            .await;
            let r_commit = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/commit"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, commit_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, commit_app)
                .json(&json!({
                    "restore_id": restore_id,
                    "expected_sha256": expected_gz_sha,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_commit.status(), StatusCode::OK);

            let r_abort = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/restore/abort"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "restore_id": Uuid::new_v4() }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_abort.status(), StatusCode::OK);
            let v_abort: Value = r_abort.json().await.unwrap();
            assert_eq!(v_abort["data"]["aborted"], true);

            // 3e. Redis keys / key / mutate RBAC & zero plaintext secret value in audit
            let r_rkeys = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/redis/keys"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": redis_target, "pattern": "session:*" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_rkeys.status(), StatusCode::OK);

            let r_rget = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/redis/key"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "target": redis_target, "key": "session:42" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_rget.status(), StatusCode::OK);

            let synthetic_val = format!("{}{}", concat!("redis_val_", "sentinel_"), Uuid::new_v4().simple());
            let r_rmut_op = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/redis/mutate"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "target": redis_target,
                    "key": "session:42",
                    "action": "set",
                    "value": synthetic_val,
                    "ttl_secs": 120,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_rmut_op.status(), StatusCode::FORBIDDEN);

            let redis_target_bind = format!("{node_id}:session:42");
            let val_sha = sha256_hex(synthetic_val.as_bytes());
            let rmut_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_REDIS_MUTATE,
                &redis_target_bind,
                json!({
                    "node_id": node_id,
                    "redis_db": 0,
                    "key": "session:42",
                    "action": "set",
                    "value_sha256": val_sha,
                    "ttl_secs": 120,
                }),
            )
            .await;
            let rmut_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_REDIS_MUTATE,
                &redis_target_bind,
            )
            .await;
            let r_rmut_ok = client
                .post(format!("{base}/api/v1/hosts/{node_id}/db/redis/mutate"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, rmut_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, rmut_app)
                .json(&json!({
                    "target": redis_target,
                    "key": "session:42",
                    "action": "set",
                    "value": synthetic_val,
                    "ttl_secs": 120,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(r_rmut_ok.status(), StatusCode::OK);

            // Assert zero plaintext secret value in audit_events metadata!
            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            let meta_strs: Vec<String> = sqlx::query_scalar(
                "SELECT metadata::text FROM audit_events WHERE workspace_id = $1 AND action = 'db.redis.mutated'",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert_eq!(meta_strs.len(), 1);
            assert!(!meta_strs[0].contains(&synthetic_val), "Redis value leaked into audit!");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper, viewer]),
    )
    .await;
}

/// 4. `http_uptime_probes` cross-tenant RLS + SSRF rejection + live loopback probe + 11-metric alerts/presets/dry-run/mute + Slack/Discord validation + pure-Rust SMTP loopback session.
#[tokio::test]
async fn t4_uptime_probes_rls_ssrf_11_metrics_presets_dry_run_and_smtp() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let admin_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig,
                ws_a,
                admin_a,
                &format!("ua_{ws_a}@test.local"),
                "admin",
            )
            .await
            .unwrap();
            setup_ws_and_user(
                &mig,
                ws_b,
                admin_b,
                &format!("ub_{ws_b}@test.local"),
                "admin",
            )
            .await
            .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let jwt_a = create_test_session_jwt(&mig, &state, ws_a, admin_a).await;
            let jwt_b = create_test_session_jwt(&mig, &state, ws_b, admin_b).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws_a, "alerts-node-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");

            // Connect agent with populated NodeHealthSummary in TunnelHeartbeat!
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                Some(NodeHealthSummary {
                    stopped_containers: vec!["worker-1".to_owned()],
                    oom_killed_containers: vec!["cache-oom".to_owned()],
                    failed_systemd_units: vec!["nginx.service".to_owned()],
                }),
                trace,
                shutdown.clone(),
            )
            .await;
            let client = Client::new();
            wait_node_online(&client, &base, &jwt_a, ws_a, node_id).await;

            // 4a. SSRF blocking on http_uptime_probes (IMDS & loopback rejected 400!)
            for blocked_url in [
                "http://169.254.169.254/latest/meta-data/",
                "http://127.0.0.1:8080/healthz",
                "http://localhost:8080/healthz",
            ] {
                let r = client
                    .post(format!("{base}/api/v1/alerts/uptime-probes"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .json(&json!({ "name": "ssrf-bad", "url": blocked_url }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(
                    r.status(),
                    StatusCode::BAD_REQUEST,
                    "SSRF URL {blocked_url} must be rejected"
                );
            }

            // 4b. Cross-tenant RLS on http_uptime_probes
            let create_p = client
                .post(format!("{base}/api/v1/alerts/uptime-probes"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({
                    "name": "public-api",
                    "url": "https://example.com/healthz",
                    "method": "GET",
                    "expected_status": 200,
                    "interval_secs": 30,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_p.status(), StatusCode::CREATED);
            let probe_id: Uuid = create_p.json::<Value>().await.unwrap()["data"]["id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();

            let list_b: Value = client
                .get(format!("{base}/api/v1/alerts/uptime-probes"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_b}"))
                .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(list_b["data"].as_array().unwrap().len(), 0);

            let del_b = client
                .delete(format!("{base}/api/v1/alerts/uptime-probes/{probe_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_b}"))
                .header(X_WORKSPACE_ID_HEADER, ws_b.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(del_b.status(), StatusCode::NOT_FOUND);

            // 4c. Live loopback HTTP server probe execution (200 ok + 503 failure -> triggers http_endpoint_down alert!)
            let (probe_srv_addr, probe_srv_h) = spawn_http_server(
                Router::new()
                    .route("/ok", get(|| async { StatusCode::OK }))
                    .route("/down", get(|| async { StatusCode::SERVICE_UNAVAILABLE })),
                shutdown.clone(),
            )
            .await;

            let ok_out = execute_http_probe_allowing_loopback_for_test(
                &format!("http://{probe_srv_addr}/ok"),
                HttpProbeMethod::Get,
                200,
                2000,
                &[],
            )
            .await;
            assert!(ok_out.ok && ok_out.status_code == Some(200));

            // Point probe row at loopback `/down` via SQLx in workspace TX and poll with test loopback helper
            let mut tx = begin_workspace_tx(&app, ws_a).await.unwrap();
            sqlx::query(
                "UPDATE http_uptime_probes SET url = $2, last_checked_at = NULL WHERE id = $1",
            )
            .bind(probe_id)
            .bind(format!("http://{probe_srv_addr}/down"))
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let polled = poll_workspace_due_probes_allowing_loopback_for_test(&state, ws_a)
                .await
                .unwrap();
            assert_eq!(polled, 1);

            // 4d. Presets (10 curated), Dry-Run (0 DB writes), Evaluator (11 metrics), and Mute/Unmute
            let presets_v: Value = client
                .get(format!("{base}/api/v1/alerts/presets"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(presets_v["data"].as_array().unwrap().len(), 10);

            for (metric, expected_target) in [
                ("container_stopped", "alerts-node-1"),
                ("container_oom", "alerts-node-1"),
                ("systemd_unit_failed", "alerts-node-1"),
                ("http_endpoint_down", "public-api"),
            ] {
                let dr_r = client
                    .post(format!("{base}/api/v1/alerts/rules/dry-run"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .json(&json!({
                        "name": format!("dry-{metric}"),
                        "metric_name": metric,
                        "operator": "gte",
                        "threshold": 1.0,
                        "window_secs": 60,
                        "severity": "critical",
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(dr_r.status(), StatusCode::OK, "dry-run failed for {metric}");
                let dr_v: Value = dr_r.json().await.unwrap();
                assert_eq!(
                    dr_v["data"]["would_fire"], true,
                    "expected {metric} to fire"
                );
                assert_eq!(dr_v["data"]["matches"][0]["target"], expected_target);
            }

            // Create real alert rules for `container_oom` & `http_endpoint_down` and evaluate
            let mut created_rule_id = String::new();
            for metric in ["container_oom", "http_endpoint_down"] {
                let cr = client
                    .post(format!("{base}/api/v1/alerts/rules"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                    .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                    .json(&json!({
                        "name": format!("live-{metric}"),
                        "metric_name": metric,
                        "operator": "gte",
                        "threshold": 1.0,
                        "window_secs": 60,
                        "severity": "critical",
                    }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(cr.status(), StatusCode::CREATED);
                let cr_v: Value = cr.json().await.unwrap();
                created_rule_id = cr_v["data"]["id"].as_str().unwrap().to_owned();
            }

            let eval_summary = evaluate_workspace_alerts_at(
                &state,
                &NotifierClient::new_for_test(),
                ws_a,
                Utc::now(),
            )
            .await
            .unwrap();
            assert_eq!(eval_summary.incidents_opened, 2);

            // Mute + Unmute rule
            let mute_r = client
                .post(format!("{base}/api/v1/alerts/rules/{created_rule_id}/mute"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({ "duration_minutes": 30 }))
                .send()
                .await
                .unwrap();
            assert_eq!(mute_r.status(), StatusCode::OK);
            let mute_v: Value = mute_r.json().await.unwrap();
            assert!(mute_v["data"]["silenced_until"].is_string());

            let unmute_r = client
                .post(format!("{base}/api/v1/alerts/rules/{created_rule_id}/mute"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({ "duration_minutes": null }))
                .send()
                .await
                .unwrap();
            assert_eq!(unmute_r.status(), StatusCode::OK);
            let unmute_v: Value = unmute_r.json().await.unwrap();
            assert!(unmute_v["data"]["silenced_until"].is_null());

            // 4e. Slack & Discord URL validation + encrypted storage + masked GET
            let bad_slack = client
                .put(format!("{base}/api/v1/settings"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({ "slack_webhook_url": "https://evil.example/hook" }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_slack.status(), StatusCode::BAD_REQUEST);

            let synth_slack = format!(
                "{}{}/{}/{}",
                concat!("https://hooks.slack.", "com/services/"),
                "T9999TEST",
                "B8888TEST",
                Uuid::new_v4().simple()
            );
            let synth_discord = format!(
                "{}{}/{}",
                concat!("https://discord.", "com/api/webhooks/"),
                "1234567890",
                Uuid::new_v4().simple()
            );
            let ok_ch = client
                .put(format!("{base}/api/v1/settings"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a}"))
                .header(X_WORKSPACE_ID_HEADER, ws_a.to_string())
                .json(&json!({
                    "slack_webhook_url": synth_slack,
                    "discord_webhook_url": synth_discord,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(ok_ch.status(), StatusCode::OK);
            let ok_ch_v: Value = ok_ch.json().await.unwrap();
            assert_eq!(ok_ch_v["data"]["slack_webhook_url_masked"], "[CONFIGURED]");
            assert_eq!(
                ok_ch_v["data"]["discord_webhook_url_masked"],
                "[CONFIGURED]"
            );
            let serialized_get = serde_json::to_string(&ok_ch_v).unwrap();
            assert!(!serialized_get.contains(&synth_slack));
            assert!(!serialized_get.contains(&synth_discord));

            // Verify raw PG16 JSONB stores `enc:...` ciphertext, NEVER plaintext!
            let raw_settings: sqlx::types::Json<Value> =
                sqlx::query_scalar("SELECT settings FROM workspaces WHERE id = $1")
                    .bind(ws_a.as_uuid())
                    .fetch_one(&mig)
                    .await
                    .unwrap();
            assert!(
                raw_settings.0["slack_webhook_url"]
                    .as_str()
                    .unwrap()
                    .starts_with("enc:")
            );
            assert!(
                raw_settings.0["discord_webhook_url"]
                    .as_str()
                    .unwrap()
                    .starts_with("enc:")
            );

            // 4f. Pure-Rust SMTP loopback protocol test (EHLO, AUTH PLAIN, MAIL FROM, RCPT TO, dot-stuffed DATA, QUIT)
            let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let smtp_addr = smtp_listener.local_addr().unwrap();
            let captured_mail = Arc::new(Mutex::new(String::new()));
            let cap_clone = captured_mail.clone();
            let smtp_srv = tokio::spawn(async move {
                let (stream, _) = smtp_listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                reader
                    .get_mut()
                    .write_all(b"220 smtp.test.local ESMTP Ready\r\n")
                    .await
                    .unwrap();
                let mut line = String::new();
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.starts_with("EHLO") {
                        reader
                            .get_mut()
                            .write_all(
                                b"250-smtp.test.local\r\n250-STARTTLS\r\n250 AUTH PLAIN LOGIN\r\n",
                            )
                            .await
                            .unwrap();
                    } else if trimmed.starts_with("AUTH PLAIN ") {
                        reader
                            .get_mut()
                            .write_all(b"235 Authentication successful\r\n")
                            .await
                            .unwrap();
                    } else if trimmed.starts_with("MAIL FROM:") || trimmed.starts_with("RCPT TO:") {
                        reader.get_mut().write_all(b"250 OK\r\n").await.unwrap();
                    } else if trimmed == "DATA" {
                        reader
                            .get_mut()
                            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                            .await
                            .unwrap();
                        let mut data_buf = String::new();
                        loop {
                            let mut dl = String::new();
                            let dn = reader.read_line(&mut dl).await.unwrap();
                            if dn == 0 || dl == ".\r\n" {
                                break;
                            }
                            data_buf.push_str(&dl);
                        }
                        *cap_clone.lock().unwrap() = data_buf;
                        reader.get_mut().write_all(b"250 Queued\r\n").await.unwrap();
                    } else if trimmed == "QUIT" {
                        reader.get_mut().write_all(b"221 Bye\r\n").await.unwrap();
                        break;
                    }
                }
            });

            let tcp = TcpStream::connect(smtp_addr).await.unwrap();
            let smtp_cfg = SmtpConfig {
                host: "smtp.example.com".to_owned(),
                port: 587,
                tls_mode: SmtpTlsMode::Starttls,
                username: Some("alerts@example.com".to_owned()),
                password: Some(SecretString::from(format!(
                    "{}{}",
                    concat!("smtp_test_", "pass_"),
                    Uuid::new_v4().simple()
                ))),
                from_email: "alerts@example.com".to_owned(),
                to_emails: vec!["oncall@example.com".to_owned()],
            };
            run_smtp_protocol_over_stream_for_test(
                tcp,
                &smtp_cfg,
                "[critical] Container OOMKilled",
                "Line 1\n.dot-stuffed-line\nLine 3",
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            smtp_srv.await.unwrap();
            let mail_body = captured_mail.lock().unwrap().clone();
            assert!(mail_body.contains("Subject: [critical] Container OOMKilled"));
            assert!(mail_body.contains("\r\n..dot-stuffed-line\r\n"));

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            let _ = probe_srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws_a, ws_b], vec![admin_a, admin_b]),
    )
    .await;
}

/// 5. Audit date/actor/target filters + CSV formula-injection neutralization & JSONL export + RBAC.
#[tokio::test]
async fn t5_audit_ledger_date_filters_and_csv_jsonl_export() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let oper = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("ea_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("eo_{ws}@test.local"), "operator")
                .await
                .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let oper_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;

            // Insert a real hash-chained audit event carrying a spreadsheet formula payload in target_id
            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            record_audit_event(
                &mut tx,
                state.audit_chain_key.as_bytes(),
                AuditEventInsert {
                    workspace_id: ws,
                    actor_user_id: Some(admin),
                    request_id: Some(Uuid::new_v4()),
                    step_up: true,
                    action: "host.file.moved",
                    target_type: "host",
                    target_id: "=CMD|' /C calc'!A0",
                    metadata: json!({ "path": "/tmp/a" }),
                    ip_addr: None,
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();

            // Operator is forbidden from exporting audit logs
            let op_r = client
                .get(format!("{base}/api/v1/settings/audit/export?format=csv"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(op_r.status(), StatusCode::FORBIDDEN);

            // Admin filtered list by from/to/action/target/actor
            let from_str = (Utc::now() - ChronoDuration::minutes(5)).to_rfc3339();
            let to_str = (Utc::now() + ChronoDuration::minutes(5)).to_rfc3339();
            let list_r = client
                .get(format!("{base}/api/v1/audit"))
                .query(&[
                    ("from", from_str.as_str()),
                    ("to", to_str.as_str()),
                    ("action", "host.file"),
                    ("target", "CMD"),
                    ("actor", &format!("ea_{ws}@test.local")),
                ])
                .header(header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(list_r.status(), StatusCode::OK);
            let list_v: Value = list_r.json().await.unwrap();
            assert_eq!(list_v["data"].as_array().unwrap().len(), 1);

            // CSV export neutralizes `=CMD|' /C calc'!A0` -> `'=CMD|' /C calc'!A0`
            let csv_r = client
                .get(format!("{base}/api/v1/settings/audit/export"))
                .query(&[("format", "csv"), ("action", "host.file")])
                .header(header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(csv_r.status(), StatusCode::OK);
            let csv_text = csv_r.text().await.unwrap();
            assert!(
                csv_text.contains("'=CMD|' /C calc'!A0"),
                "CSV formula was not neutralized: {csv_text}"
            );

            // JSONL export returns valid JSON lines
            let jsonl_r = client
                .get(format!("{base}/api/v1/settings/audit/export"))
                .query(&[("format", "jsonl"), ("action", "host.file")])
                .header(header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(jsonl_r.status(), StatusCode::OK);
            let jsonl_text = jsonl_r.text().await.unwrap();
            let lines: Vec<&str> = jsonl_text.lines().collect();
            assert_eq!(lines.len(), 1);
            let row: Value = serde_json::from_str(lines[0]).unwrap();
            assert_eq!(row["action"], "host.file.moved");
            assert_eq!(row["target_id"], "=CMD|' /C calc'!A0");

            shutdown.cancel();
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin, oper]),
    )
    .await;
}
