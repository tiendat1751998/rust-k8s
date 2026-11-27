#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;
#[allow(dead_code)]
mod pg_test_helpers;
mod wave13b_helpers;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::put;
use chrono::{Duration as ChronoDuration, Utc};
use common::{BackupRunId, NodeId, PolicyId, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::automation::AuditSiemExporter;
use control_plane::backups::scheduler::prune_policy_retention;
use control_plane::config::AppConfig;
use control_plane::db::{
    AuditEventInsert, begin_workspace_tx, build_pg_pool, record_audit_event, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::http::server::{
    HTTP1_HEADER_READ_TIMEOUT, MAX_TCP_CONNECTIONS, serve_with_hardened_hyper_config,
};
use control_plane::{AppState, build_router, build_router_with};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Clone, Default)]
struct MockSiemS3 {
    puts: Arc<Mutex<Vec<(String, HeaderMap, String)>>>,
}

async fn mock_s3_put_handler(
    AxumState(store): AxumState<MockSiemS3>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let text = String::from_utf8(body.to_vec()).unwrap_or_default();
    store
        .puts
        .lock()
        .unwrap()
        .push((format!("{bucket}/{key}"), headers, text));
    StatusCode::OK
}

async fn spawn_mock_siem_s3(shutdown: CancellationToken) -> (SocketAddr, MockSiemS3) {
    let store = MockSiemS3::default();
    let app = Router::new()
        .route("/{bucket}/{*key}", put(mock_s3_put_handler))
        .with_state(store.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, store)
}

#[tokio::test]
async fn pg16_audit_hash_chain_tamper_detection_siem_s3_and_s3_worm_archived() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let node_id = NodeId::new_v4();
    let policy_id = PolicyId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("w13b-aud-{suffix}"), Some((uid, &format!("aud-{suffix}@ex.test")))).await?;
            let siem_cancel = CancellationToken::new();
            let (s3_addr, s3_store) = spawn_mock_siem_s3(siem_cancel.child_token()).await;
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", "postgres://app_user:secret@127.0.0.1:5432/k8sagents"),
                    ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    ("MASTER_ENCRYPTION_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
                    ("APP_CORS_ORIGINS", "https://console.example.com"),
                    ("AWS_REGION", "us-east-1"),
                    ("AWS_ACCESS_KEY_ID", "AKIATESTSIEMKEY12345"),
                    ("AWS_SECRET_ACCESS_KEY", "test-siem-secret-access-key-0123456789abcdef"),
                    ("AUDIT_SIEM_S3_URI", "s3://siem-audit-bucket/logs"),
                    ("AUDIT_SIEM_ENDPOINT_URL", &format!("http://{s3_addr}")),
                ])
                .unwrap(),
            );
            let state = AppState::try_new(
                app_pool.clone(),
                cfg,
                watch::channel(ReadinessSnapshot::initial()).1,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());
            let jwt = create_test_session_jwt(&migrator_pool, &state, uid, ws, false).await?;

            // Emit 3 hash-chained audit events in PG16
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            for i in 1..=3 {
                record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: ws,
                        actor_user_id: Some(uid),
                        request_id: Some(Uuid::new_v4()),
                        step_up: i == 2,
                        action: &format!("wave13b.chain.evt{i}"),
                        target_type: "workspace",
                        target_id: &ws.to_string(),
                        metadata: json!({ "idx": i }),
                        ip_addr: None,
                    },
                )
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();

            // Verify valid hash chain via HTTP API
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/audit/verify-chain")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let v_json: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 65_536).await.unwrap()).unwrap();
            assert_eq!(v_json["data"]["verified"].as_bool(), Some(true));
            assert_eq!(v_json["data"]["checked_events"].as_i64(), Some(3));

            // Background S3 Object Lock NDJSON SIEM exporter cycle + dedup watermark
            let exporter = AuditSiemExporter::from_state(&state, "s3://siem-audit-bucket/logs").unwrap();
            let mut watermarks: HashMap<WorkspaceId, i64> = HashMap::new();
            let exported = exporter.export_cycle_once(&state, &mut watermarks).await.unwrap();
            assert!(exported >= 3);
            assert_eq!(exporter.export_cycle_once(&state, &mut watermarks).await.unwrap(), 0);
            {
                let puts = s3_store.puts.lock().unwrap();
                assert!(!puts.is_empty());
                let (path, hdrs, ndjson) = puts.iter().find(|(_, _, body)| body.contains("wave13b.chain.evt3")).unwrap();
                assert!(path.starts_with("siem-audit-bucket/logs/audit/"));
                assert!(hdrs.get("authorization").unwrap().to_str().unwrap().starts_with("AWS4-HMAC-SHA256"));
                assert_eq!(hdrs.get("x-amz-object-lock-mode").unwrap(), "COMPLIANCE");
                assert!(hdrs.get("x-amz-object-lock-retain-until-date").is_some());
                assert_eq!(hdrs.get("content-type").unwrap(), "application/x-ndjson");
                assert!(ndjson.contains("entry_hash_hex"));
            }

            // Tamper test: insert forged entry_hash into audit_events -> /audit/verify-chain reports valid == false
            let mut tx_tamper = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let bad_hash = vec![0xAA_u8; 32];
            sqlx::query(
                "INSERT INTO audit_events (workspace_id, actor_user_id, step_up, action, target_type, target_id, metadata, chain_seq, prev_hash, entry_hash) \
                 VALUES ($1, $2, false, 'forged.tamper', 'workspace', 'tamper', '{}'::jsonb, 4, $3, $3)",
            )
            .bind(ws.as_uuid())
            .bind(uid.as_uuid())
            .bind(&bad_hash)
            .execute(&mut *tx_tamper)
            .await
            .unwrap();
            tx_tamper.commit().await.unwrap();

            let resp_t = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/audit/verify-chain")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let t_json: Value = serde_json::from_slice(&to_bytes(resp_t.into_body(), 65_536).await.unwrap()).unwrap();
            assert_eq!(t_json["data"]["verified"].as_bool(), Some(false));

            // S3Worm retention marks expired backup_runs as 'archived' instead of deleting
            let mut tx_w = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, agent_token_hash, runtime_kind, status) VALUES ($1, $2, 'worm-n', $3, 'bare_metal', 'online')")
                .bind(node_id.as_uuid()).bind(ws.as_uuid()).bind(format!("wh-{suffix}"))
                .execute(&mut *tx_w).await.unwrap();
            sqlx::query(
                "INSERT INTO backup_policies (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, next_run_at, retention_count) \
                 VALUES ($1, $2, $3, 'worm-p', $4, '/var/lib', 'env:W', 'pk', $5, 's3://worm-bkt/p', '0 * * * *', now(), 1)",
            )
            .bind(policy_id.as_uuid()).bind(ws.as_uuid()).bind(node_id.as_uuid())
            .bind("volume_dir").bind("s3_worm")
            .execute(&mut *tx_w).await.unwrap();
            let (r_old, r_new) = (BackupRunId::new_v4(), BackupRunId::new_v4());
            for (rid, offset_hrs) in [(r_old, 2), (r_new, 0)] {
                sqlx::query(
                    "INSERT INTO backup_runs (id, workspace_id, policy_id, node_id, trigger_kind, status, started_at) \
                     VALUES ($1, $2, $3, $4, 'manual', 'succeeded', $5)",
                )
                .bind(rid.as_uuid()).bind(ws.as_uuid()).bind(policy_id.as_uuid()).bind(node_id.as_uuid())
                .bind(Utc::now() - ChronoDuration::hours(offset_hrs))
                .execute(&mut *tx_w).await.unwrap();
            }
            tx_w.commit().await.unwrap();

            prune_policy_retention(&app_pool, ws, policy_id, 0).await.unwrap();
            let mut tx_chk = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let old_status: String = sqlx::query_scalar("SELECT status FROM backup_runs WHERE id = $1 AND workspace_id = $2")
                .bind(r_old.as_uuid()).bind(ws.as_uuid()).fetch_one(&mut *tx_chk).await.unwrap();
            let new_status: String = sqlx::query_scalar("SELECT status FROM backup_runs WHERE id = $1 AND workspace_id = $2")
                .bind(r_new.as_uuid()).bind(ws.as_uuid()).fetch_one(&mut *tx_chk).await.unwrap();
            tx_chk.commit().await.unwrap();
            assert_eq!((old_status.as_str(), new_status.as_str()), ("archived", "succeeded"));

            siem_cancel.cancel();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn http_hardening_slowloris_body_limit_csp_csrf_metrics_and_ws_subprotocol() {
    assert_eq!(HTTP1_HEADER_READ_TIMEOUT, Duration::from_secs(5));
    assert_eq!(MAX_TCP_CONNECTIONS, 4096);

    let cfg = Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:1/k8sagents",
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            (
                "METRICS_SCRAPE_TOKEN",
                "scrape-secret-token-32bytes-minimum",
            ),
        ])
        .unwrap(),
    );
    let pool = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let shutdown = CancellationToken::new();
    let mut state = AppState::try_new(
        pool,
        cfg,
        watch::channel(ReadinessSnapshot::initial()).1,
        Arc::new(AtomicBool::new(true)),
        shutdown.clone(),
    )
    .unwrap();
    state.ephemeral_tokens = Arc::new(control_plane::EphemeralTokenStore::new());
    let app = build_router(state.clone());

    // 1. Slowloris header timeout via hardened Hyper server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_tok = shutdown.child_token();
    let app_srv = app.clone();
    tokio::spawn(async move {
        let _ = serve_with_hardened_hyper_config(
            listener,
            app_srv,
            srv_tok,
            Duration::from_millis(250),
            64,
        )
        .await;
    });

    let mut slow = TcpStream::connect(addr).await.unwrap();
    slow.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    let mut buf = [0_u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        n, 0,
        "expected Slowloris socket to close on header_read_timeout"
    );

    // 2. Global 64 KiB body limit vs 384 KiB /api/v1/workloads/k8s/apply
    let big_70k =
        json!({ "email": format!("{}@example.com", "x".repeat(70 * 1024)), "password": "secret" });
    let r_big = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&big_70k).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let body_ws = WorkspaceId::new_v4();
    let body_uid = UserId::new_v4();
    let body_app = build_router_with(
        state.clone(),
        control_plane::workloads::rest_router()
            .layer(axum::Extension(WorkspaceContext {
                workspace_id: body_ws,
                role: WorkspaceRole::Operator,
            }))
            .layer(axum::Extension(AuthUser {
                user_id: body_uid,
                is_superadmin: false,
                session_id: Some(Uuid::new_v4()),
                token_session_id: None,
            })),
        Router::new(),
    );
    let r_scale_over = body_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workloads/k8s/default:web/scale")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "replicas": 2, "namespace": "a".repeat(70 * 1024) }),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_scale_over.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let apply_120k = json!({ "manifest": "a".repeat(120 * 1024) });
    let r_apply_ok = body_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workloads/k8s/apply")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&apply_120k).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_apply_ok.status(), StatusCode::BAD_REQUEST);

    let apply_400k = json!({ "manifest": "a".repeat(400 * 1024) });
    let r_apply_over = body_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/workloads/k8s/apply")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&apply_400k).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_apply_over.status(), StatusCode::PAYLOAD_TOO_LARGE);

    wave13b_helpers::verify_csp_csrf_metrics_and_ws_protocol(&app, addr, &state, &shutdown).await;

    shutdown.cancel();
}
