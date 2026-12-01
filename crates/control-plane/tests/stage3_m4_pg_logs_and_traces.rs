#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, LogArchiveCodec, LogArchiveManifestFrame,
    LogBatchItem, LogHistogramBucket, LogLevel, LogSourceInfoDto, RpcRequest, RpcResponse,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId, compress_log_archive_gzip,
    compress_log_archive_zstd_rle, sha256_hex,
};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::observability::OtelPgSink;
use control_plane::{AppState, ReadinessSnapshot, build_router};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, create_test_node, create_test_session_jwt, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::layer::SubscriberExt;
use uuid::Uuid;

type S3ObjectMap = Arc<Mutex<HashMap<(String, String), Vec<u8>>>>;

#[derive(Clone, Default)]
struct LoopbackS3Store {
    objects: S3ObjectMap,
}

impl LoopbackS3Store {
    fn put(&self, bucket: &str, key: &str, body: Vec<u8>) {
        self.objects
            .lock()
            .unwrap()
            .insert((bucket.to_owned(), key.to_owned()), body);
    }
}

async fn s3_get_handler(
    AxumState(store): AxumState<LoopbackS3Store>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !auth.starts_with("AWS4-HMAC-SHA256 ") {
        return (StatusCode::FORBIDDEN, Bytes::from_static(b"missing sigv4")).into_response();
    }
    let clean_key = key.trim_start_matches('/').to_owned();
    let map = store.objects.lock().unwrap();
    match map.get(&(bucket, clean_key)) {
        Some(bytes) => (StatusCode::OK, Bytes::from(bytes.clone())).into_response(),
        None => (StatusCode::NOT_FOUND, Bytes::from_static(b"NoSuchKey")).into_response(),
    }
}

async fn spawn_loopback_s3(shutdown: CancellationToken) -> (SocketAddr, LoopbackS3Store) {
    let store = LoopbackS3Store::default();
    let router = Router::new()
        .route("/{bucket}/{*key}", get(s3_get_handler))
        .with_state(store.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, store)
}

async fn spawn_edge_tunnel_peer(
    cp_addr: SocketAddr,
    agent_token: &str,
    recorded_cmds: Arc<Mutex<Vec<AgentCommand>>>,
    ship_responses: Arc<Mutex<Vec<Vec<LogArchiveManifestFrame>>>>,
    shutdown: CancellationToken,
) -> mpsc::Sender<Vec<u8>> {
    let url = format!("ws://{cp_addr}/api/v1/agents/tunnel");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "authorization",
        format!("Bearer {agent_token}").parse().unwrap(),
    );
    let (ws, _) = connect_async(req).await.unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(32);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(raw) = out_rx.recv() => {
                    if ws_tx.send(Message::Binary(raw.into())).await.is_err() {
                        break;
                    }
                }
                maybe_msg = ws_rx.next() => {
                    let Some(Ok(Message::Binary(raw))) = maybe_msg else {
                        if matches!(maybe_msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                            break;
                        }
                        continue;
                    };
                    let Ok(frame) = TunnelFrame::decode(&raw) else {
                        continue;
                    };
                    if frame.kind == FrameKind::RpcRequest
                        && let Ok(rpc_req) = serde_json::from_slice::<RpcRequest>(&frame.payload)
                    {
                        recorded_cmds.lock().unwrap().push(rpc_req.cmd.clone());
                        let resp = match rpc_req.cmd {
                            AgentCommand::ListLogSources => AgentResponse::LogSources {
                                sources: vec![LogSourceInfoDto {
                                    path: "/var/log/syslog".to_owned(),
                                    active_bytes: 2048,
                                    rotated_segments: 3,
                                    rotated_bytes: 12_288,
                                }],
                            },
                            AgentCommand::QueryLogs { .. } => AgentResponse::LogQueryResult {
                                items: vec![LogBatchItem {
                                    ts: Utc::now(),
                                    node: "edge-n1".to_owned(),
                                    level: LogLevel::Info,
                                    source: "/var/log/syslog".to_owned(),
                                    line: "rotated line ok".to_owned(),
                                }],
                                has_more: false,
                            },
                            AgentCommand::QueryLogHistogram { .. } => {
                                AgentResponse::LogHistogramResult {
                                    buckets: vec![LogHistogramBucket {
                                        bucket_at: Utc::now(),
                                        error_count: 1,
                                        warn_count: 2,
                                        info_count: 5,
                                    }],
                                }
                            }
                            AgentCommand::ShipLogArchives { .. } => {
                                let manifests = ship_responses
                                    .lock()
                                    .unwrap()
                                    .pop()
                                    .unwrap_or_default();
                                AgentResponse::LogArchivesShipped { manifests }
                            }
                            _ => AgentResponse::Error {
                                code: ErrorCode::InvalidInput,
                                message: "unexpected command".to_owned(),
                            },
                        };
                        let payload = serde_json::to_vec(&RpcResponse {
                            id: rpc_req.id,
                            resp,
                        })
                        .unwrap();
                        let reply = TunnelFrame {
                            version: TUNNEL_PROTOCOL_VERSION,
                            kind: FrameKind::RpcResponse,
                            stream_id: frame.stream_id,
                            payload,
                        }
                        .encode()
                        .unwrap();
                        if ws_tx.send(Message::Binary(reply.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    out_tx
}

async fn send_authed_req(
    app: &Router,
    method: &str,
    uri: &str,
    jwt: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {jwt}"))
        .header("x-workspace-id", ws.to_string());
    let req_body = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn stage3_m4_log_archives_tunnel_frame_9_ship_s3_query_and_security_guards() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;

    let bg_stop = CancellationToken::new();
    let (s3_addr, s3_store) = spawn_loopback_s3(bg_stop.child_token()).await;
    let s3_ep = format!("http://{s3_addr}");

    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
        ("MIGRATOR_DATABASE_URL", migrator_url.as_str()),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("S3_AUDITOR_ACCESS_KEY_ID", "AKIAREADONLYAUDITOR1"),
        ("S3_AUDITOR_SECRET_ACCESS_KEY", "read-only-secret"),
        ("S3_AUDITOR_ENDPOINT_URL", s3_ep.as_str()),
        ("S3_AUDITOR_REGION", "us-east-1"),
        ("LOG_ARCHIVE_S3_URI", "s3://k8sagents-logs"),
    ])
    .unwrap();
    cfg.allow_insecure_s3_for_tests = true;
    let cfg = Arc::new(cfg);

    let suffix = Uuid::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let viewer_a = UserId::new_v4();
    let scoped_op_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let cluster_1 = Uuid::new_v4();
    let cluster_2 = Uuid::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("ws-m4a-{suffix}"),
                Some((admin_a, &format!("admin-a-{suffix}@example.test"))),
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("ws-m4b-{suffix}"),
                Some((admin_b, &format!("admin-b-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                viewer_a,
                &format!("viewer-a-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                scoped_op_a,
                &format!("scoped-op-a-{suffix}@example.test"),
                "operator",
            )
            .await?;

            // Scope `scoped_op_a` strictly to `cluster_1` (`node_1` only, NOT `node_2`).
            {
                let mut cluster_tx = begin_workspace_tx(&app_pool, ws_a)
                    .await
                    .map_err(|e| format!("cluster_tx: {e}"))?;
                for (cid, cname) in [(cluster_1, "c1"), (cluster_2, "c2")] {
                    sqlx::query(
                        "INSERT INTO clusters (id, workspace_id, name, kind, status) \
                         VALUES ($1, $2, $3, 'docker_swarm', 'healthy')",
                    )
                    .bind(cid)
                    .bind(ws_a.as_uuid())
                    .bind(format!("{cname}-{suffix}"))
                    .execute(&mut *cluster_tx)
                    .await
                    .map_err(|e| format!("insert cluster: {e}"))?;
                }
                cluster_tx
                    .commit()
                    .await
                    .map_err(|e| format!("commit clusters: {e}"))?;
            }
            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = $1 \
                 WHERE workspace_id = $2 AND user_id = $3",
            )
            .bind(vec![cluster_1])
            .bind(ws_a.as_uuid())
            .bind(scoped_op_a.as_uuid())
            .execute(&migrator_pool)
            .await
            .map_err(|e| format!("set allowed_cluster_ids: {e}"))?;

            let (node_1, token_1) = create_test_node(
                &app_pool,
                ws_a,
                &format!("edge-n1-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let (node_2, _token_2) = create_test_node(
                &app_pool,
                ws_a,
                &format!("edge-n2-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            for (nid, cid) in [(node_1, cluster_1), (node_2, cluster_2)] {
                let mut tx = begin_workspace_tx(&app_pool, ws_a)
                    .await
                    .map_err(|e| format!("bind node cluster tx: {e}"))?;
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2")
                    .bind(cid)
                    .bind(nid.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("update node cluster_id: {e}"))?;
                tx.commit().await.map_err(|e| format!("commit: {e}"))?;
            }

            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                bg_stop.child_token(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let srv_stop = bg_stop.child_token();
            let app_srv = app.clone();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app_srv.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let recorded_cmds = Arc::new(Mutex::new(Vec::new()));
            let ship_responses = Arc::new(Mutex::new(Vec::new()));
            let tunnel_tx = spawn_edge_tunnel_peer(
                cp_addr,
                &token_1,
                recorded_cmds.clone(),
                ship_responses.clone(),
                bg_stop.child_token(),
            )
            .await;

            tokio::time::timeout(Duration::from_secs(3), async {
                while !state.tunnel_hub.is_connected_in_workspace(ws_a, node_1) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .map_err(|_| "edge tunnel failed to connect".to_owned())?;

            let admin_a_jwt =
                create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let viewer_a_jwt =
                create_test_session_jwt(&migrator_pool, &state, viewer_a, ws_a, false).await?;
            let scoped_op_jwt =
                create_test_session_jwt(&migrator_pool, &state, scoped_op_a, ws_a, false).await?;
            let admin_b_jwt =
                create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;

            // 1. Seed real compressed .gz and .zst log archives in loopback S3.
            let now = Utc::now();
            let raw_gz_logs = concat!(
                "2026-12-01T10:00:00Z INFO startup complete\n",
                "2026-12-01T10:01:00Z ERROR payment failed Authorization: Bearer SuperSecretToken_999\n",
                "2026-12-01T10:02:00Z ERROR db connect failed dsn=postgres://svc:SecretDbPass@10.0.0.9:5432/prod\n",
                "2026-12-01T10:02:30Z ERROR leaked key below:\n",
                "-----BEGIN RSA PRIVATE KEY-----\n",
                "MIIEowIBAAKCAQEA_PEM_SECRET_BODY_LINE_1\n",
                "PEM_SECRET_BODY_LINE_2\n",
                "-----END RSA PRIVATE KEY-----\n",
                "2026-12-01T10:03:00Z WARN retry scheduled\n",
            );
            let gz_bytes = compress_log_archive_gzip(raw_gz_logs.as_bytes()).unwrap();
            let gz_sha = sha256_hex(&gz_bytes);
            let gz_key = format!("{ws_a}/{node_1}/var-log-syslog/2026-12-01T10-03-00Z.log.gz");
            s3_store.put("k8sagents-logs", &gz_key, gz_bytes.clone());

            let raw_zst_logs = concat!(
                "2026-12-01T11:00:00Z ERROR kernel oom-killer invoked\n",
                "2026-12-01T11:01:00Z INFO recovery finished\n",
            );
            let zst_bytes = compress_log_archive_zstd_rle(raw_zst_logs.as_bytes()).unwrap();
            let zst_sha = sha256_hex(&zst_bytes);
            let zst_key = format!("{ws_a}/{node_1}/docker-api/2026-12-01T11-01-00Z.log.zst");
            s3_store.put("k8sagents-logs", &zst_key, zst_bytes.clone());

            // Node 2 archive for RBAC scope isolation verification.
            let n2_key = format!("{ws_a}/{node_2}/var-log-auth/2026-12-01T12-00-00Z.log.gz");
            let n2_gz = compress_log_archive_gzip(b"2026-12-01T12:00:00Z INFO node2\n").unwrap();
            let n2_sha = sha256_hex(&n2_gz);
            s3_store.put("k8sagents-logs", &n2_key, n2_gz.clone());

            // 2. Compromised agent spoofing prefix or bucket via FrameKind::LogArchiveManifest = 9 MUST NOT persist.
            let spoofed_manifest = LogArchiveManifestFrame {
                source: "/var/log/syslog".to_owned(),
                bucket: "k8sagents-logs".to_owned(),
                object_key: format!("{ws_b}/{node_1}/spoofed.log.gz"),
                codec: LogArchiveCodec::Gzip,
                min_ts: now - ChronoDuration::minutes(30),
                max_ts: now - ChronoDuration::minutes(20),
                line_count: 1,
                raw_bytes: 100,
                compressed_bytes: 50,
                sha256_hex: gz_sha.clone(),
            };
            let spoof_bytes = TunnelFrame::encode_log_archive_manifest(&spoofed_manifest)
                .unwrap()
                .encode()
                .unwrap();
            tunnel_tx.send(spoof_bytes).await.unwrap();

            let wrong_bucket_manifest = LogArchiveManifestFrame {
                bucket: "evil-attacker-bucket".to_owned(),
                object_key: format!("{ws_a}/{node_1}/evil-bucket.log.gz"),
                ..spoofed_manifest
            };
            let wrong_bucket_bytes = TunnelFrame::encode_log_archive_manifest(&wrong_bucket_manifest)
                .unwrap()
                .encode()
                .unwrap();
            tunnel_tx.send(wrong_bucket_bytes).await.unwrap();

            // 3. Valid + duplicate concurrent FrameKind::LogArchiveManifest = 9 upsert idempotently.
            let gz_manifest = LogArchiveManifestFrame {
                source: "/var/log/syslog".to_owned(),
                bucket: "k8sagents-logs".to_owned(),
                object_key: gz_key.clone(),
                codec: LogArchiveCodec::Gzip,
                min_ts: now - ChronoDuration::minutes(20),
                max_ts: now - ChronoDuration::minutes(10),
                line_count: 4,
                raw_bytes: raw_gz_logs.len() as u64,
                compressed_bytes: gz_bytes.len() as u64,
                sha256_hex: gz_sha.clone(),
            };
            let valid_frame = TunnelFrame::encode_log_archive_manifest(&gz_manifest)
                .unwrap()
                .encode()
                .unwrap();
            tunnel_tx.send(valid_frame.clone()).await.unwrap();
            tunnel_tx.send(valid_frame).await.unwrap();

            let archive_gz_id: Uuid = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let (st, v) = send_authed_req(
                        &app,
                        "GET",
                        "/api/v1/logs/archives?limit=10",
                        &admin_a_jwt,
                        ws_a,
                        None,
                    )
                    .await;
                    if st == StatusCode::OK && !v["data"].as_array().unwrap().is_empty() {
                        break Uuid::parse_str(v["data"][0]["id"].as_str().unwrap()).unwrap();
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .map_err(|_| "FrameKind::LogArchiveManifest did not persist into PG16".to_owned())?;

            // Confirm spoofed object_key was NOT stored.
            let (_, after_spoof) = send_authed_req(
                &app,
                "GET",
                "/api/v1/logs/archives?limit=50",
                &admin_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(after_spoof["data"].as_array().unwrap().len(), 1);

            // 4. Live RPC endpoints: /logs/sources, /logs/query, /logs/histogram (+ inverted time range -> 400).
            let (inv_st, _) = send_authed_req(
                &app,
                "GET",
                &format!(
                    "/api/v1/logs/query?node_id={node_1}&since=2026-12-01T12:00:00Z&until=2026-12-01T10:00:00Z"
                ),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(inv_st, StatusCode::BAD_REQUEST);

            let (src_st, src_val) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/logs/sources?node_id={node_1}"),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(src_st, StatusCode::OK);
            assert_eq!(src_val["data"][0]["path"], "/var/log/syslog");

            let (q_st, _) = send_authed_req(
                &app,
                "GET",
                &format!(
                    "/api/v1/logs/query?node_id={node_1}&source=%2Fvar%2Flog%2Fsyslog&include_rotated=true&since=2026-12-01T10:00:00Z&until=2026-12-01T12:00:00Z&limit=25"
                ),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(q_st, StatusCode::OK);

            let (h_st, _) = send_authed_req(
                &app,
                "GET",
                &format!(
                    "/api/v1/logs/histogram?node_id={node_1}&source=%2Fvar%2Flog%2Fsyslog&include_rotated=true&since=2026-12-01T10:00:00Z&until=2026-12-01T12:00:00Z&window_secs=60&bucket_secs=10"
                ),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(h_st, StatusCode::OK);
            {
                let cmds = recorded_cmds.lock().unwrap();
                assert!(cmds.iter().any(|c| matches!(c, AgentCommand::ListLogSources)));
                assert!(cmds.iter().any(|c| matches!(
                    c,
                    AgentCommand::QueryLogs {
                        source: Some(s),
                        since: Some(_),
                        until: Some(_),
                        include_rotated: true,
                        ..
                    } if s == "/var/log/syslog"
                )));
                assert!(cmds.iter().any(|c| matches!(
                    c,
                    AgentCommand::QueryLogHistogram {
                        source: Some(s),
                        since: Some(_),
                        until: Some(_),
                        include_rotated: true,
                        ..
                    } if s == "/var/log/syslog"
                )));
            }

            // 5. POST /api/v1/logs/archives/ship: Viewer -> 403; spoofed agent reply -> 400; valid -> 200 + audit_events.
            let (v_ship_st, _) = send_authed_req(
                &app,
                "POST",
                "/api/v1/logs/archives/ship",
                &viewer_a_jwt,
                ws_a,
                Some(json!({"node_id": node_1})),
            )
            .await;
            assert_eq!(v_ship_st, StatusCode::FORBIDDEN);

            ship_responses.lock().unwrap().push(vec![LogArchiveManifestFrame {
                source: "docker:api".to_owned(),
                bucket: "k8sagents-logs".to_owned(),
                object_key: format!("{ws_a}/{node_2}/wrong-node.log.zst"),
                codec: LogArchiveCodec::Zstd,
                min_ts: now - ChronoDuration::minutes(5),
                max_ts: now,
                line_count: 1,
                raw_bytes: 10,
                compressed_bytes: 10,
                sha256_hex: zst_sha.clone(),
            }]);
            let (spoof_ship_st, spoof_ship_val) = send_authed_req(
                &app,
                "POST",
                "/api/v1/logs/archives/ship",
                &scoped_op_jwt,
                ws_a,
                Some(json!({"node_id": node_1})),
            )
            .await;
            assert_eq!(spoof_ship_st, StatusCode::FORBIDDEN);
            assert_eq!(spoof_ship_val["error"]["code"], ErrorCode::Forbidden.as_str());

            // Mismatched bucket in ShipLogArchives response MUST also fail closed (403 FORBIDDEN).
            ship_responses.lock().unwrap().push(vec![LogArchiveManifestFrame {
                source: "docker:api".to_owned(),
                bucket: "evil-other-bucket".to_owned(),
                object_key: zst_key.clone(),
                codec: LogArchiveCodec::Zstd,
                min_ts: now - ChronoDuration::minutes(5),
                max_ts: now,
                line_count: 2,
                raw_bytes: raw_zst_logs.len() as u64,
                compressed_bytes: zst_bytes.len() as u64,
                sha256_hex: zst_sha.clone(),
            }]);
            let (bad_bkt_ship_st, _) = send_authed_req(
                &app,
                "POST",
                "/api/v1/logs/archives/ship",
                &scoped_op_jwt,
                ws_a,
                Some(json!({"node_id": node_1})),
            )
            .await;
            assert_eq!(bad_bkt_ship_st, StatusCode::FORBIDDEN);

            let zst_manifest = LogArchiveManifestFrame {
                source: "docker:api".to_owned(),
                bucket: "k8sagents-logs".to_owned(),
                object_key: zst_key.clone(),
                codec: LogArchiveCodec::Zstd,
                min_ts: now - ChronoDuration::minutes(5),
                max_ts: now,
                line_count: 2,
                raw_bytes: raw_zst_logs.len() as u64,
                compressed_bytes: zst_bytes.len() as u64,
                sha256_hex: zst_sha.clone(),
            };
            ship_responses.lock().unwrap().push(vec![zst_manifest]);
            let (ok_ship_st, ship_val) = send_authed_req(
                &app,
                "POST",
                "/api/v1/logs/archives/ship",
                &scoped_op_jwt,
                ws_a,
                Some(json!({"node_id": node_1})),
            )
            .await;
            assert_eq!(ok_ship_st, StatusCode::OK);
            assert!(recorded_cmds.lock().unwrap().iter().any(|c| matches!(
                c,
                AgentCommand::ShipLogArchives { s3_uri } if s3_uri == "s3://k8sagents-logs"
            )));
            let archive_zst_id = Uuid::parse_str(ship_val["data"][0]["id"].as_str().unwrap()).unwrap();

            let mut audit_tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let audit_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'logs.archive.ship'",
            )
            .bind(ws_a.as_uuid())
            .fetch_one(&mut *audit_tx)
            .await
            .unwrap();
            audit_tx.commit().await.unwrap();
            assert_eq!(audit_count, 1);

            // Seed node_2 archive row directly inside workspace TX to test MemberRbacScope isolation.
            let mut n2_tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let n2_archive_id: Uuid = sqlx::query_scalar(
                "INSERT INTO log_archives (workspace_id, node_id, source, bucket, object_key, codec, min_ts, max_ts, line_count, raw_bytes, compressed_bytes, sha256_hex) \
                 VALUES ($1, $2, '/var/log/auth.log', 'k8sagents-logs', $3, 'gzip', $4, $5, 1, $6, $7, $8) \
                 RETURNING id",
            )
            .bind(ws_a.as_uuid())
            .bind(node_2.as_uuid())
            .bind(&n2_key)
            .bind(now - ChronoDuration::minutes(2))
            .bind(now)
            .bind(30_i64)
            .bind(n2_gz.len() as i64)
            .bind(&n2_sha)
            .fetch_one(&mut *n2_tx)
            .await
            .unwrap();
            n2_tx.commit().await.unwrap();

            // 6. RBAC Scope + Cross-Workspace + Cursor Pagination checks.
            let (scoped_list_st, scoped_list_val) = send_authed_req(
                &app,
                "GET",
                "/api/v1/logs/archives?limit=1",
                &scoped_op_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(scoped_list_st, StatusCode::OK);
            assert!(scoped_list_val["meta"]["has_more"].as_bool().unwrap());
            let cursor_1 = scoped_list_val["meta"]["next_cursor"].as_str().unwrap();
            let (_, scoped_p2) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/logs/archives?limit=10&cursor={cursor_1}"),
                &scoped_op_jwt,
                ws_a,
                None,
            )
            .await;
            // Restricted operator ONLY sees node_1's 2 archives (never node_2's).
            let mut seen_ids = vec![
                scoped_list_val["data"][0]["id"].as_str().unwrap().to_owned(),
            ];
            for item in scoped_p2["data"].as_array().unwrap() {
                seen_ids.push(item["id"].as_str().unwrap().to_owned());
            }
            assert_eq!(seen_ids.len(), 2);
            assert!(!seen_ids.contains(&n2_archive_id.to_string()));

            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/archives/{n2_archive_id}/query"),
                    &scoped_op_jwt,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/sources?node_id={node_2}"),
                    &scoped_op_jwt,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                send_authed_req(
                    &app,
                    "POST",
                    "/api/v1/logs/archives/ship",
                    &scoped_op_jwt,
                    ws_a,
                    Some(json!({"node_id": node_2})),
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );
            // Cross-workspace isolation (ws_b cannot see or query ws_a archives).
            let (ws_b_list_st, ws_b_list_val) = send_authed_req(
                &app,
                "GET",
                "/api/v1/logs/archives",
                &admin_b_jwt,
                ws_b,
                None,
            )
            .await;
            assert_eq!(ws_b_list_st, StatusCode::OK);
            assert!(ws_b_list_val["data"].as_array().unwrap().is_empty());
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/archives/{archive_gz_id}/query"),
                    &admin_b_jwt,
                    ws_b,
                    None,
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );

            // 7. S3 Cold Archive Query (.gz + .zst), filtering, secret redaction, SHA-256 tamper & 16 MiB bomb.
            let (gz_q_st, gz_q_val) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/logs/archives/{archive_gz_id}/query?level=error&limit=10"),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(gz_q_st, StatusCode::OK);
            assert_eq!(gz_q_val["data"]["total_matched"], 3);
            let lines_str = serde_json::to_string(&gz_q_val["data"]["items"]).unwrap();
            assert!(!lines_str.contains("SuperSecretToken_999"));
            assert!(!lines_str.contains("SecretDbPass"));
            assert!(!lines_str.contains("PEM_SECRET_BODY_LINE_1"));
            assert!(!lines_str.contains("PEM_SECRET_BODY_LINE_2"));
            assert!(lines_str.contains("Bearer [REDACTED]"));

            // Querying for PEM body inside archive MUST return 0 matches (scrubbed BEFORE search).
            let (pem_oracle_st, pem_oracle_val) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/logs/archives/{archive_gz_id}/query?q=PEM_SECRET_BODY_LINE_2"),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(pem_oracle_st, StatusCode::OK);
            assert_eq!(pem_oracle_val["data"]["total_matched"], 0);
            assert!(pem_oracle_val["data"]["items"].as_array().unwrap().is_empty());

            // Pre-existing/stale PG archive row pointing to an unpinned bucket MUST be blocked (403).
            let mut evil_bkt_tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let evil_bkt_id: Uuid = sqlx::query_scalar(
                "INSERT INTO log_archives (workspace_id, node_id, source, bucket, object_key, codec, min_ts, max_ts, line_count, raw_bytes, compressed_bytes, sha256_hex) \
                 VALUES ($1, $2, 'evil', 'evil-other-bucket', $3, 'gzip', $4, $5, 1, 10, 10, $6) \
                 RETURNING id",
            )
            .bind(ws_a.as_uuid())
            .bind(node_1.as_uuid())
            .bind(format!("{ws_a}/{node_1}/evil-other.log.gz"))
            .bind(now - ChronoDuration::minutes(1))
            .bind(now)
            .bind(&gz_sha)
            .fetch_one(&mut *evil_bkt_tx)
            .await
            .unwrap();
            evil_bkt_tx.commit().await.unwrap();
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/archives/{evil_bkt_id}/query"),
                    &viewer_a_jwt,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::FORBIDDEN
            );

            let (zst_q_st, zst_q_val) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/logs/archives/{archive_zst_id}/query?q=oom-killer"),
                &viewer_a_jwt,
                ws_a,
                None,
            )
            .await;
            assert_eq!(zst_q_st, StatusCode::OK);
            assert_eq!(zst_q_val["data"]["total_matched"], 1);
            assert!(
                zst_q_val["data"]["items"][0]["line"]
                    .as_str()
                    .unwrap()
                    .contains("oom-killer")
            );

            // Tamper S3 bytes -> 409 CONFLICT.
            s3_store.put("k8sagents-logs", &zst_key, b"tampered".to_vec());
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/archives/{archive_zst_id}/query"),
                    &viewer_a_jwt,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::CONFLICT
            );

            // >16 MiB gzip bomb stored in S3 with matching sha256 -> aborted cleanly (400 BAD_REQUEST).
            let bomb_payload = vec![b'B'; 17 * 1024 * 1024];
            let bomb_gz = compress_log_archive_gzip(&bomb_payload).unwrap();
            let bomb_sha = sha256_hex(&bomb_gz);
            let bomb_key = format!("{ws_a}/{node_1}/bomb.log.gz");
            s3_store.put("k8sagents-logs", &bomb_key, bomb_gz.clone());
            let mut b_tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let bomb_id: Uuid = sqlx::query_scalar(
                "INSERT INTO log_archives (workspace_id, node_id, source, bucket, object_key, codec, min_ts, max_ts, line_count, raw_bytes, compressed_bytes, sha256_hex) \
                 VALUES ($1, $2, 'bomb', 'k8sagents-logs', $3, 'gzip', $4, $5, 1, $6, $7, $8) \
                 RETURNING id",
            )
            .bind(ws_a.as_uuid())
            .bind(node_1.as_uuid())
            .bind(&bomb_key)
            .bind(now - ChronoDuration::minutes(1))
            .bind(now)
            .bind(bomb_payload.len() as i64)
            .bind(bomb_gz.len() as i64)
            .bind(&bomb_sha)
            .fetch_one(&mut *b_tx)
            .await
            .unwrap();
            b_tx.commit().await.unwrap();

            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/archives/{bomb_id}/query"),
                    &viewer_a_jwt,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );

            // Fail closed (503 SERVICE_UNAVAILABLE) when LOG_ARCHIVE_S3_URI is unconfigured.
            let (_tx2, rx2) = watch::channel(ReadinessSnapshot::initial());
            let state_unconfigured = AppState::try_new(
                app_pool.clone(),
                base_test_config(&app_url, Some(&migrator_url)),
                rx2,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                bg_stop.child_token(),
            )
            .unwrap();
            let app_unconfigured = build_router(state_unconfigured);
            assert_eq!(
                send_authed_req(
                    &app_unconfigured,
                    "POST",
                    "/api/v1/logs/archives/ship",
                    &admin_a_jwt,
                    ws_a,
                    Some(json!({"node_id": node_1})),
                )
                .await
                .0,
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                send_authed_req(
                    &app_unconfigured,
                    "GET",
                    &format!("/api/v1/logs/archives/{archive_gz_id}/query"),
                    &viewer_a_jwt,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::SERVICE_UNAVAILABLE
            );

            Ok(())
        },
        || async {
            bg_stop.cancel();
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b],
                vec![admin_a, viewer_a, scoped_op_a, admin_b],
            )
            .await;
        },
    )
    .await;
}

#[tokio::test]
async fn stage3_m4_otel_spans_pg_sink_waterfall_rls_and_backpressure() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));

    let suffix = Uuid::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("ws-otel-a-{suffix}"),
                Some((user_a, &format!("otel-a-{suffix}@example.test"))),
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("ws-otel-b-{suffix}"),
                Some((user_b, &format!("otel-b-{suffix}@example.test"))),
            )
            .await?;

            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let otel_pg_sink = Arc::new(OtelPgSink::new());
            let state = AppState::try_new_with_telemetry(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                stop.child_token(),
                None,
                otel_pg_sink.clone(),
            )
            .unwrap();
            let worker_handle = state
                .otel_pg_sink
                .spawn_worker(app_pool.clone(), stop.child_token())
                .unwrap();

            let dispatch = tracing::Dispatch::new(
                tracing_subscriber::registry().with(state.otel_pg_sink.layer()),
            );
            let app = build_router(state.clone());
            let jwt_a =
                create_test_session_jwt(&migrator_pool, &state, user_a, ws_a, false).await?;
            let jwt_b =
                create_test_session_jwt(&migrator_pool, &state, user_b, ws_b, false).await?;

            // Execute two real HTTP requests wrapped in our isolated tracing subscriber so
            // `request_context_middleware` emits parent `http_request` + child handler spans.
            for _ in 0..2 {
                let req = Request::builder()
                    .method("GET")
                    .uri("/api/v1/logs/archives?limit=5")
                    .header("authorization", format!("Bearer {jwt_a}"))
                    .header("x-workspace-id", ws_a.to_string())
                    .body(Body::empty())
                    .unwrap();
                let resp = app
                    .clone()
                    .oneshot(req)
                    .with_subscriber(dispatch.clone())
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
            }

            // Unauthenticated /healthz, 401 bogus JWT, and 403 Tenant-A cross-tenant attempts sending
            // `X-Workspace-Id: <existing ws_b>` MUST emit ZERO spans into `ws_b`!
            let forged_healthz = Request::builder()
                .method("GET")
                .uri("/healthz")
                .header("x-workspace-id", ws_b.to_string())
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone()
                    .oneshot(forged_healthz)
                    .with_subscriber(dispatch.clone())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            let unauth_req = Request::builder()
                .method("GET")
                .uri("/api/v1/logs/archives?limit=5")
                .header("authorization", "Bearer invalid.jwt.token")
                .header("x-workspace-id", ws_b.to_string())
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone()
                    .oneshot(unauth_req)
                    .with_subscriber(dispatch.clone())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::UNAUTHORIZED
            );
            let cross_tenant_req = Request::builder()
                .method("GET")
                .uri("/api/v1/logs/archives?limit=5")
                .header("authorization", format!("Bearer {jwt_a}"))
                .header("x-workspace-id", ws_b.to_string())
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone()
                    .oneshot(cross_tenant_req)
                    .with_subscriber(dispatch.clone())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::FORBIDDEN
            );
            state.otel_pg_sink.flush().await;
            let mut ws_b_check_tx = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
            let ws_b_unauth_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM otel_spans WHERE workspace_id = $1")
                    .bind(ws_b.as_uuid())
                    .fetch_one(&mut *ws_b_check_tx)
                    .await
                    .unwrap();
            ws_b_check_tx.commit().await.unwrap();
            assert_eq!(
                ws_b_unauth_count, 0,
                "unauthenticated/401/403 requests must emit zero otel_spans into target workspace"
            );

            // Emit an error span with sensitive attribute to verify redaction + error status filter.
            {
                let ws_str = ws_a.to_string();
                async {
                    let s = tracing::info_span!(
                        "child_fail_op",
                        workspace_id = %ws_str,
                        secret_token = "never_leak_token_123"
                    );
                    let _g = s.enter();
                    tracing::error!("simulated upstream failure");
                }
                .with_subscriber(dispatch.clone())
                .await;
            }

            state.otel_pg_sink.flush().await;
            assert!(state.otel_pg_sink.flushed_spans_total() >= 5);

            // List via both Group 6 and Observability aliases + pagination + filters.
            let (lt_st, lt_val) = send_authed_req(
                &app,
                "GET",
                "/api/v1/logs/traces?route=%2Fapi%2Fv1%2Flogs%2Farchives&limit=1",
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(lt_st, StatusCode::OK);
            let traces_1 = lt_val["data"].as_array().unwrap();
            assert_eq!(traces_1.len(), 1);
            assert!(lt_val["meta"]["has_more"].as_bool().unwrap());
            let next_cur = lt_val["meta"]["next_cursor"].as_str().unwrap();

            let (lt2_st, lt2_val) = send_authed_req(
                &app,
                "GET",
                &format!(
                    "/api/v1/observability/traces?route=%2Fapi%2Fv1%2Flogs%2Farchives&limit=10&cursor={next_cur}"
                ),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(lt2_st, StatusCode::OK);
            assert!(!lt2_val["data"].as_array().unwrap().is_empty());

            let trace_id = traces_1[0]["trace_id"].as_str().unwrap();
            let (wf_st, wf_val) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/logs/traces/{trace_id}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(wf_st, StatusCode::OK);
            let spans = wf_val["data"]["spans"].as_array().unwrap();
            assert!(spans.len() >= 2, "expected parent + child waterfall spans: {spans:?}");
            assert_eq!(spans[0]["span_name"], "http_request");
            assert_eq!(spans[0]["http_method"], "GET");
            assert_eq!(spans[0]["http_route"], "/api/v1/logs/archives");
            assert_eq!(spans[0]["http_status"], 200);
            assert!(spans.iter().any(|s| s["parent_span_id"].is_string()));

            // Verify error span redaction on Observability trace detail endpoint.
            let (err_st, err_list) = send_authed_req(
                &app,
                "GET",
                "/api/v1/observability/traces?status=error&q=child_fail_op",
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(err_st, StatusCode::OK);
            assert_eq!(err_list["data"].as_array().unwrap().len(), 1);
            let err_trace_id = err_list["data"][0]["trace_id"].as_str().unwrap();
            let (err_wf_st, err_wf_val) = send_authed_req(
                &app,
                "GET",
                &format!("/api/v1/observability/traces/{err_trace_id}"),
                &jwt_a,
                ws_a,
                None,
            )
            .await;
            assert_eq!(err_wf_st, StatusCode::OK);
            let err_attrs_str = err_wf_val.to_string();
            assert!(!err_attrs_str.contains("never_leak_token_123"));
            assert!(err_attrs_str.contains("[REDACTED]"));

            // Cross-workspace RLS isolation & adversarial validation.
            let (b_list_st, b_list_val) = send_authed_req(
                &app,
                "GET",
                "/api/v1/logs/traces",
                &jwt_b,
                ws_b,
                None,
            )
            .await;
            assert_eq!(b_list_st, StatusCode::OK);
            assert!(b_list_val["data"].as_array().unwrap().is_empty());
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/traces/{trace_id}"),
                    &jwt_b,
                    ws_b,
                    None,
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );

            // Authorized Tenant-B request MUST emit verified root + child spans into `ws_b`.
            let authed_b_req = Request::builder()
                .method("GET")
                .uri("/api/v1/logs/archives?limit=5")
                .header("authorization", format!("Bearer {jwt_b}"))
                .header("x-workspace-id", ws_b.to_string())
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                app.clone()
                    .oneshot(authed_b_req)
                    .with_subscriber(dispatch.clone())
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            state.otel_pg_sink.flush().await;
            let (b_verified_st, b_verified_val) = send_authed_req(
                &app,
                "GET",
                "/api/v1/logs/traces",
                &jwt_b,
                ws_b,
                None,
            )
            .await;
            assert_eq!(b_verified_st, StatusCode::OK);
            let b_traces = b_verified_val["data"].as_array().unwrap();
            assert_eq!(b_traces.len(), 1);
            assert!(b_traces[0]["span_count"].as_i64().unwrap() >= 2);
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    &format!("/api/v1/logs/traces/{trace_id}"),
                    &jwt_b,
                    ws_b,
                    None,
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    "/api/v1/logs/traces/not-32-hex",
                    &jwt_a,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    "/api/v1/logs/traces?status=bogus",
                    &jwt_a,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                send_authed_req(
                    &app,
                    "GET",
                    "/api/v1/logs/traces?since=2026-12-01T12:00:00Z&until=2026-12-01T10:00:00Z",
                    &jwt_a,
                    ws_a,
                    None,
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );

            // Check Prometheus /metrics exposes control_plane_otel_pg_spans_dropped_total.
            let metrics_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("GET")
                        .uri("/metrics")
                        .header("authorization", "Bearer test-metrics-scrape-token-32bytes!")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(metrics_resp.status(), StatusCode::OK);
            let metrics_body = to_bytes(metrics_resp.into_body(), 1_048_576).await.unwrap();
            assert!(
                String::from_utf8_lossy(&metrics_body)
                    .contains("control_plane_otel_pg_spans_dropped_total")
            );

            stop.cancel();
            let _ = worker_handle.await;
            Ok(())
        },
        || async {
            stop.cancel();
            teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![user_a, user_b]).await;
        },
    )
    .await;
}
