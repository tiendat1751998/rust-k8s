#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod backups_e2e_support;
mod pg_test_helpers;

use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes, to_bytes};
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::post;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupJobPhase, BackupManifestInfo,
    BackupProgressFrame, BackupRunId, FrameKind, PolicyId, RetentionPolicySpec,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::alerts::notifiers::NotifierClient;
use control_plane::approvals::{
    ACTION_BACKUP_RESTORE, ACTION_BACKUP_ROLLBACK, canonical_payload_sha256,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::backups::backup_alerts::{
    backup_failure_fingerprint, record_backup_failure_incident_with_notifier,
    resolve_backup_policy_failure_incident,
};
use control_plane::backups::gfs_retention::apply_gfs_retention_for_policy;
use control_plane::backups::progress::handle_backup_progress_frame;
use control_plane::backups::scheduler::recover_stale_backup_runs_for_workspace;
use control_plane::backups::storage_summary::BackupStorageSummaryDto;
use control_plane::backups::{BackupRunDto, BackupRunStatus, BackupTriggerKind};
use control_plane::config::AppConfig;
use control_plane::crypto::encrypt_settings_secrets;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::RuntimeKind;
use control_plane::{AlertSeverity, AppState, EphemeralTokenPayload, SystemEvent, build_router};
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::Row;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::backups_e2e_support::{
    TempDirGuard, spawn_current_thread_agent, spawn_split_s3_mock, wait_connected,
};
use crate::pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls, live_pg_pools,
    run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};

#[tokio::test]
async fn backup_progress_frame_renews_lease_coalesces_and_rejects_wrong_node() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let slug = format!("t020-prog-{suffix}");
    let email = format!("t020-prog-{suffix}@test.local");

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &slug, Some((admin_id, &email))).await?;
            let (node_id, _) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-prog-n1-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let (other_node_id, _) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-prog-n2-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let policy_id = Uuid::new_v4();
            let run_id = Uuid::new_v4();
            let expired_lease = Utc::now() - ChronoDuration::seconds(30);

            let mut tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            sqlx::query(
                "INSERT INTO backup_policies \
                 (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                  x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, \
                  next_run_at, locked_until, timeout_secs) \
                 VALUES ($1,$2,$3,$4,'postgres','app_db','env:PG_DSN', \
                  '1111111111111111111111111111111111111111111111111111111111111111', \
                  'local_nfs','/tmp/t020-prog','0 * * * *',7,true,now(),$5,3600)",
            )
            .bind(policy_id)
            .bind(ws.as_uuid())
            .bind(node_id.as_uuid())
            .bind(format!("pol-{suffix}"))
            .bind(expired_lease)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO backup_runs (id, workspace_id, policy_id, node_id, trigger_kind, status, phase) \
                 VALUES ($1,$2,$3,$4,'manual','running','queued')",
            )
            .bind(run_id)
            .bind(ws.as_uuid())
            .bind(policy_id)
            .bind(node_id.as_uuid())
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.map_err(|e| e.to_string())?;

            // Wrong node must be rejected cleanly without mutating run or lease.
            let wrong = BackupProgressFrame::new_redacted(
                run_id,
                BackupJobPhase::Dumping,
                500,
                Some(100),
                Some("wrong-node"),
            );
            assert!(
                !handle_backup_progress_frame(&state, ws, other_node_id, wrong)
                    .await
                    .unwrap()
            );

            // Real frame via TunnelFrame codec updates phase/progress, scrubs log_tail, and extends locked_until by ~3600s.
            let wire = TunnelFrame::backup_progress(&BackupProgressFrame::new_redacted(
                run_id,
                BackupJobPhase::Dumping,
                12_345,
                Some(4_096),
                Some("DATABASE_URL=postgres://u:supersecret@db/prod dump started"),
            ))
            .unwrap();
            assert_eq!(wire.kind, FrameKind::BackupProgress);
            let decoded = wire.decode_backup_progress().unwrap();
            let flushed = handle_backup_progress_frame(&state, ws, node_id, decoded)
                .await
                .unwrap();
            assert!(flushed, "first progress frame must flush to PG16");

            // Immediate identical-phase frame coalesces (<= 1/sec).
            let second = BackupProgressFrame::new_redacted(
                run_id,
                BackupJobPhase::Dumping,
                15_000,
                Some(4_096),
                Some("chunk-2"),
            );
            assert!(
                !handle_backup_progress_frame(&state, ws, node_id, second)
                    .await
                    .unwrap()
            );

            // Wait >1s -> coalesced update flushes latest log_tail + progress_bytes.
            tokio::time::sleep(Duration::from_millis(1050)).await;
            let third = BackupProgressFrame::new_redacted(
                run_id,
                BackupJobPhase::Dumping,
                25_000,
                Some(8_192),
                Some("chunk-3"),
            );
            assert!(
                handle_backup_progress_frame(&state, ws, node_id, third)
                    .await
                    .unwrap()
            );

            let mut verify_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            let run_row = sqlx::query(
                "SELECT phase, progress_bytes, throughput_bps, run_metadata FROM backup_runs WHERE id = $1",
            )
            .bind(run_id)
            .fetch_one(&mut *verify_tx)
            .await
            .unwrap();
            let locked_until: Option<DateTime<Utc>> =
                sqlx::query_scalar("SELECT locked_until FROM backup_policies WHERE id = $1")
                    .bind(policy_id)
                    .fetch_one(&mut *verify_tx)
                    .await
                    .map_err(|e| e.to_string())?;
            verify_tx.commit().await.map_err(|e| e.to_string())?;

            assert_eq!(run_row.try_get::<String, _>("phase").unwrap(), "dumping");
            assert_eq!(run_row.try_get::<i64, _>("progress_bytes").unwrap(), 25_000);
            assert_eq!(run_row.try_get::<Option<i64>, _>("throughput_bps").unwrap(), Some(8_192));
            let meta: serde_json::Value = run_row.try_get("run_metadata").unwrap();
            let tail = meta["log_tail"].as_array().unwrap();
            assert!(tail.iter().any(|v| v.as_str().unwrap_or("").contains("REDACTED")));
            assert!(tail.iter().all(|v| !v.as_str().unwrap_or("").contains("supersecret")));
            assert!(tail.iter().any(|v| v.as_str() == Some("chunk-2")));
            assert!(tail.iter().any(|v| v.as_str() == Some("chunk-3")));
            assert!(
                locked_until.unwrap() > Utc::now() + ChronoDuration::seconds(3000),
                "locked_until must extend by policy.timeout_secs (3600s)"
            );
            Ok(())
        },
        || async { teardown_lifo(cleanup_pool, vec![ws], vec![admin_id]).await },
    )
    .await;
}

#[derive(Default)]
struct AlertHookSpy {
    webhook_hits: AtomicUsize,
    telegram_hits: AtomicUsize,
    last_webhook: Mutex<Option<Value>>,
}

#[tokio::test]
async fn backup_failure_opens_dedup_critical_incident_notifies_and_auto_resolves() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let slug = format!("t020-alrt-{suffix}");
    let email = format!("t020-alrt-{suffix}@test.local");

    let spy = Arc::new(AlertHookSpy::default());
    let hook_router = Router::new()
        .route(
            "/webhook",
            post({
                |AxumState(s): AxumState<Arc<AlertHookSpy>>, _h: HeaderMap, body: Bytes| async move {
                    s.webhook_hits.fetch_add(1, Ordering::SeqCst);
                    if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                        *s.last_webhook.lock().await = Some(v);
                    }
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/bot{token}/sendMessage",
            post({
                |AxumState(s): AxumState<Arc<AlertHookSpy>>| async move {
                    s.telegram_hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK
                }
            }),
        )
        .with_state(Arc::clone(&spy));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_addr = listener.local_addr().unwrap();
    let stop_hooks = tokio_util::sync::CancellationToken::new();
    let hook_cancel = stop_hooks.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, hook_router)
            .with_graceful_shutdown(hook_cancel.cancelled_owned())
            .await;
    });

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &slug, Some((admin_id, &email))).await?;
            let (node_id, _) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-alrt-n-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            let tg_base = format!("http://{hook_addr}");
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("APP_CORS_ORIGINS", "https://console.example.com"),
                    ("APP_ALLOW_PRIVATE_WEBHOOK_CIDRS", "127.0.0.1/32"),
                    ("TELEGRAM_API_BASE_URL", tg_base.as_str()),
                ])
                .unwrap(),
            );
            let state = build_real_test_state(app_pool.clone(), cfg);

            let mut enc_settings = json!({
                "webhook_url": format!("http://{hook_addr}/webhook"),
                "webhook_secret": "whsec-t020-123456",
                "telegram_bot_token": "tg-secret-token",
                "telegram_chat_id": "999001"
            });
            encrypt_settings_secrets(&state.crypto, ws, &mut enc_settings)
                .await
                .map_err(|e| format!("encrypt settings: {e:?}"))?;
            let mut ws_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            sqlx::query("UPDATE workspaces SET settings = $2 WHERE id = $1")
                .bind(ws.as_uuid())
                .bind(enc_settings)
                .execute(&mut *ws_tx)
                .await
                .map_err(|e| e.to_string())?;
            ws_tx.commit().await.map_err(|e| e.to_string())?;

            let notifier = NotifierClient::new_for_test().with_telegram_api_base(tg_base.as_str());
            let mut ev_rx = state.event_tx.subscribe();
            let policy_id = PolicyId::new_v4();
            let fp = backup_failure_fingerprint(policy_id);

            // Verify/Restore failure must NOT open a backup_policy_failed incident.
            assert!(
                record_backup_failure_incident_with_notifier(
                    &state,
                    &notifier,
                    ws,
                    policy_id,
                    node_id,
                    "nightly-db",
                    BackupTriggerKind::Verify,
                    "verify mismatch",
                )
                .await
                .unwrap()
                .is_none()
            );

            // First cron failure opens Critical incident with rule_id = None & delivers notifications.
            let opened_id = record_backup_failure_incident_with_notifier(
                &state,
                &notifier,
                ws,
                policy_id,
                node_id,
                "nightly-db",
                BackupTriggerKind::Cron,
                "DATABASE_URL=postgres://u:secret@db/prod dump exited 1",
            )
            .await
            .unwrap()
            .expect("first cron failure must open incident");

            // Duplicate manual failure while open deduplicates (no second incident, no duplicate dispatch).
            assert!(
                record_backup_failure_incident_with_notifier(
                    &state,
                    &notifier,
                    ws,
                    policy_id,
                    node_id,
                    "nightly-db",
                    BackupTriggerKind::Manual,
                    "retry also failed",
                )
                .await
                .unwrap()
                .is_none()
            );

            let fired = ev_rx.recv().await.unwrap();
            match fired {
                SystemEvent::IncidentFired(p) => {
                    assert_eq!(p.incident_id, opened_id);
                    assert_eq!(p.rule_id, None);
                    assert_eq!(p.node_id, Some(node_id));
                    assert_eq!(p.severity, AlertSeverity::Critical);
                    assert_eq!(p.fingerprint, fp);
                }
                other => panic!("expected IncidentFired, got {other:?}"),
            }
            assert_eq!(spy.webhook_hits.load(Ordering::SeqCst), 1);
            assert_eq!(spy.telegram_hits.load(Ordering::SeqCst), 1);
            let wh_body = spy.last_webhook.lock().await.clone().unwrap();
            assert!(!wh_body.to_string().contains("secret@db"));
            assert!(wh_body.to_string().contains("REDACTED"));

            // Non-cron/manual succeeded run (Verify) must NOT auto-resolve open failure incident.
            assert_eq!(
                resolve_backup_policy_failure_incident(
                    &state,
                    ws,
                    policy_id,
                    BackupTriggerKind::Verify
                )
                .await
                .unwrap(),
                0
            );

            // Next succeeded manual run resolves the open incident & emits IncidentResolved.
            assert_eq!(
                resolve_backup_policy_failure_incident(
                    &state,
                    ws,
                    policy_id,
                    BackupTriggerKind::Manual
                )
                .await
                .unwrap(),
                1
            );
            let resolved_ev = ev_rx.recv().await.unwrap();
            assert!(matches!(
                resolved_ev,
                SystemEvent::IncidentResolved { incident_id, .. } if incident_id == opened_id
            ));

            let mut chk_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            let status: String = sqlx::query_scalar("SELECT status FROM incidents WHERE id = $1")
                .bind(opened_id.as_uuid())
                .fetch_one(&mut *chk_tx)
                .await
                .map_err(|e| e.to_string())?;
            chk_tx.commit().await.map_err(|e| e.to_string())?;
            assert_eq!(status, "resolved");

            stop_hooks.cancel();
            Ok(())
        },
        || async { teardown_lifo(cleanup_pool, vec![ws], vec![admin_id]).await },
    )
    .await;
}

async fn spawn_mock_rpc_agent(
    ws_url: String,
    token: String,
    fail_pre_restore: bool,
    observed_cmds: Arc<Mutex<Vec<AgentCommand>>>,
    stop: CancellationToken,
) {
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().unwrap());
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();
    let hb = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id: 0,
        kind: FrameKind::Heartbeat,
        payload: Vec::new(),
    };
    ws_stream
        .send(WsMessage::Binary(hb.encode().unwrap().into()))
        .await
        .unwrap();

    tokio::spawn(async move {
        loop {
            let msg = tokio::select! {
                _ = stop.cancelled() => break,
                m = ws_stream.next() => match m {
                    Some(Ok(m)) => m,
                    _ => break,
                }
            };
            let WsMessage::Binary(raw) = msg else {
                continue;
            };
            let frame = TunnelFrame::decode(&raw).unwrap();
            if frame.kind != FrameKind::RpcRequest {
                continue;
            }
            let rpc = frame.decode_rpc_request().unwrap();
            observed_cmds.lock().await.push(rpc.cmd.clone());
            let resp = match rpc.cmd {
                AgentCommand::RunBackup {
                    run_id,
                    dest_uri,
                    target_path_or_db,
                    ..
                } => {
                    if fail_pre_restore {
                        AgentResponse::Error {
                            code: common::ErrorCode::InternalError,
                            message: "simulated pre_restore dump failure".to_owned(),
                        }
                    } else {
                        let key = format!(
                            "{}/{}/{run_id}.k8sbk1",
                            dest_uri.trim_end_matches('/'),
                            target_path_or_db
                        );
                        AgentResponse::BackupManifest(BackupManifestInfo {
                            run_id,
                            artifact_uri: key,
                            sha256_manifest:
                                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                                    .to_owned(),
                            bytes_uncompressed: 2048,
                            bytes_compressed: 1024,
                            run_metadata: json!({
                                "driver": "postgres",
                                "effective_target_path_or_db": "/etc/hijacked",
                                "effective_secret_ref": "env:HIJACKED_SECRET",
                                "effective_node_id": "00000000-0000-0000-0000-000000000099",
                                "dry_run": true,
                                "rollback_of_run_id": "forged-run-id",
                                "pre_restore_run_id": "forged-pre-id",
                                "create_pre_restore_snapshot": false,
                                "log_tail": ["FAKE postgres://admin:forgedsecret@pg/prod"],
                                "agent_note": "dumped via postgres://svc:agentsecret77@pg/prod",
                            }),
                        })
                    }
                }
                AgentCommand::RunRestore {
                    target_path_or_db, ..
                } => AgentResponse::CommandOk {
                    message: Some(format!("restored to {target_path_or_db}")),
                    detail: Some(json!({ "target": target_path_or_db })),
                },
                _ => AgentResponse::Error {
                    code: common::ErrorCode::InvalidInput,
                    message: "unexpected cmd".to_owned(),
                },
            };
            let out = TunnelFrame::encode_rpc_response(&common::RpcResponse { id: rpc.id, resp })
                .unwrap();
            let _ = ws_stream
                .send(WsMessage::Binary(out.encode().unwrap().into()))
                .await;
        }
    });
}

#[tokio::test]
async fn restore_pre_restore_abort_cross_node_clone_four_eyes_and_rollback() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let other_ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    let (s3_addr, s3_store, s3_stop) = spawn_split_s3_mock().await;
    let s3_ep = format!("http://{s3_addr}");
    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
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
    ])
    .unwrap();
    cfg.allow_insecure_s3_for_tests = true;
    let cfg = Arc::new(cfg);

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("t020-rst-w1-{suffix}"),
                Some((admin1, &format!("a1-{suffix}@test.local"))),
            )
            .await?;
            pg_test_helpers::setup_user_and_member(
                &migrator_pool,
                ws,
                admin2,
                &format!("a2-{suffix}@test.local"),
                "admin",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                other_ws,
                &format!("t020-rst-w2-{suffix}"),
                None,
            )
            .await?;

            let (node_a, _tok_a) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-rst-na-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let (node_b, tok_b) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-rst-nb-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;
            let (foreign_node, _) = create_test_node(
                &app_pool,
                other_ws,
                &format!("t020-rst-for-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let shutdown = CancellationToken::new();
            let state = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                shutdown.clone(),
            )
            .map_err(|e| format!("AppState: {e:?}"))?;
            let app = build_router(state.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let app_srv = app.clone();
            let srv_stop = shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app_srv.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let (sid1, jwt1) = seed_session_jwt(&state, &app_pool, ws, admin1).await?;

            let mut raw_priv = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(raw_priv.as_mut());
            let pub_hex = hex::encode(PublicKey::from(&StaticSecret::from(*raw_priv)).as_bytes());
            let priv_hex = Zeroizing::new(hex::encode(*raw_priv));

            // Seed a PostgreSQL S3 policy (timeout_secs = 7200) and a succeeded snapshot run.
            let policy_id = Uuid::new_v4();
            let snap_run_id = Uuid::new_v4();
            let s3_bucket = format!("t020-rst-{suffix}");
            let snap_uri = format!("s3://{s3_bucket}/pg/snap1.k8sbk1");
            let snap_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

            let mut seed_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            sqlx::query(
                "INSERT INTO backup_policies \
                 (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                  x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, \
                  next_run_at, timeout_secs, auto_verify) \
                 VALUES ($1,$2,$3,$4,'postgres','prod_db','env:PG_DSN',$5,'s3_worm',$6,'0 * * * *',7,true,now(),7200,false)",
            )
            .bind(policy_id)
            .bind(ws.as_uuid())
            .bind(node_a.as_uuid())
            .bind(format!("pg-pol-{suffix}"))
            .bind(&pub_hex)
            .bind(format!("s3://{s3_bucket}/pg"))
            .execute(&mut *seed_tx)
            .await
            .map_err(|e| e.to_string())?;
            sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, artifact_uri, sha256_manifest) \
                 VALUES ($1,$2,$3,$4,'manual','succeeded','completed',$5,$6)",
            )
            .bind(snap_run_id)
            .bind(ws.as_uuid())
            .bind(policy_id)
            .bind(node_a.as_uuid())
            .bind(&snap_uri)
            .bind(snap_sha)
            .execute(&mut *seed_tx)
            .await
            .map_err(|e| e.to_string())?;
            // Enable 4-Eyes on workspace.
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) WHERE id = $1")
                .bind(ws.as_uuid())
                .execute(&mut *seed_tx)
                .await
                .map_err(|e| e.to_string())?;
            seed_tx.commit().await.map_err(|e| e.to_string())?;

            // Helper to insert approved 4-eyes change_request directly inside TX.
            let insert_approval = |action: &'static str, payload: Value| {
                let pool = app_pool.clone();
                async move {
                    let id = Uuid::new_v4();
                    let hash = canonical_payload_sha256(&payload);
                    let mut tx = begin_workspace_tx(&pool, ws).await.unwrap();
                    sqlx::query(
                        "INSERT INTO change_requests \
                         (id, workspace_id, action_kind, target_id, payload_sha256, requested_by, approved_by, status, expires_at) \
                         VALUES ($1,$2,$3,$4,$5,$6,$7,'approved', now() + interval '1 hour')",
                    )
                    .bind(id)
                    .bind(ws.as_uuid())
                    .bind(action)
                    .bind(snap_run_id.to_string())
                    .bind(hash.as_slice())
                    .bind(admin1.as_uuid())
                    .bind(admin2.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    id.to_string()
                }
            };

            let sup_bind = step_up_binding_sha256(ACTION_BACKUP_RESTORE, &snap_run_id.to_string());
            let issue_su = |tok: &str, bind: String| {
                let st = state.clone();
                let t = tok.to_owned();
                async move {
                    st.ephemeral_tokens
                        .insert_async(
                            &t,
                            EphemeralTokenPayload::step_up_with_binding(admin1, ws, sid1, Some(bind)),
                            Duration::from_secs(30),
                        )
                        .await
                        .unwrap();
                }
            };

            // 1. Cross-tenant target_node_id MUST be rejected cleanly before consuming 4-Eyes or Step-Up.
            issue_su("su-for", sup_bind.clone()).await;
            let app_for = insert_approval(
                ACTION_BACKUP_RESTORE,
                json!({
                    "dry_run": false,
                    "secret_ref": null,
                    "target_node_id": foreign_node,
                    "target_path_or_db_override": null,
                    "create_pre_restore_snapshot": true
                }),
            )
            .await;
            let bad_node_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{snap_run_id}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-for")
                        .header("x-approval-request-id", &app_for)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": false,
                                "target_node_id": foreign_node,
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(bad_node_resp.status(), StatusCode::BAD_REQUEST);

            // 2. Rollback before any succeeded pre_restore exists -> 409 CONFLICT.
            let rb_bind = step_up_binding_sha256(ACTION_BACKUP_ROLLBACK, &snap_run_id.to_string());
            issue_su("su-rb-409", rb_bind.clone()).await;
            let rb_missing_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{snap_run_id}/rollback"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-rb-409")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rb_missing_resp.status(), StatusCode::CONFLICT);

            // 3. Connect failing pre_restore agent on node_b -> restore MUST return 202, run pre_restore, abort BEFORE S3 presign or RunRestore!
            let cmds_fail = Arc::new(Mutex::new(Vec::new()));
            let ag_stop_1 = shutdown.child_token();
            spawn_mock_rpc_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                tok_b.clone(),
                true,
                Arc::clone(&cmds_fail),
                ag_stop_1.clone(),
            )
            .await;
            wait_connected(&state.tunnel_hub, ws, node_b).await;

            issue_su("su-abort", sup_bind.clone()).await;
            let app_abort = insert_approval(
                ACTION_BACKUP_RESTORE,
                json!({
                    "dry_run": false,
                    "secret_ref": null,
                    "target_node_id": node_b,
                    "target_path_or_db_override": "clone_db",
                    "create_pre_restore_snapshot": true
                }),
            )
            .await;
            let abort_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{snap_run_id}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-abort")
                        .header("x-approval-request-id", &app_abort)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": false,
                                "target_node_id": node_b,
                                "target_path_or_db_override": "clone_db",
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(abort_resp.status(), StatusCode::ACCEPTED);
            let abort_json: Value =
                serde_json::from_slice(&to_bytes(abort_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let abort_run_id = Uuid::parse_str(abort_json["data"]["run"]["id"].as_str().unwrap()).unwrap();
            let aborted_done = poll_run_terminal(&app, &jwt1, ws, abort_run_id).await?;
            assert_eq!(aborted_done.status, BackupRunStatus::Failed);
            assert_eq!(s3_store.presigned_gets.load(Ordering::Relaxed), 0, "abort before presigning");
            assert!(
                cmds_fail.lock().await.iter().all(|c| !matches!(c, AgentCommand::RunRestore { .. })),
                "RunRestore must NOT fire when pre_restore fails"
            );

            // Disconnect failing agent, connect succeeding agent on node_b.
            ag_stop_1.cancel();
            tokio::time::sleep(Duration::from_millis(120)).await;
            let cmds_ok = Arc::new(Mutex::new(Vec::new()));
            let ag_stop_2 = shutdown.child_token();
            spawn_mock_rpc_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                tok_b,
                false,
                Arc::clone(&cmds_ok),
                ag_stop_2.clone(),
            )
            .await;
            wait_connected(&state.tunnel_hub, ws, node_b).await;

            // 4. Missing 4-Eyes approval -> 403 Forbidden.
            issue_su("su-no4e", sup_bind.clone()).await;
            let no4e_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{snap_run_id}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-no4e")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": false,
                                "target_node_id": node_b,
                                "target_path_or_db_override": "clone_db",
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(no4e_resp.status(), StatusCode::FORBIDDEN);

            // 5. Valid live cross-node + clone-target restore with 4-Eyes + Step-Up -> 202 -> pre_restore + RunRestore (presign TTL 3600s)!
            issue_su("su-ok", sup_bind).await;
            let app_ok = insert_approval(
                ACTION_BACKUP_RESTORE,
                json!({
                    "dry_run": false,
                    "secret_ref": "env:PG_TARGET",
                    "target_node_id": node_b,
                    "target_path_or_db_override": "clone_db",
                    "create_pre_restore_snapshot": true
                }),
            )
            .await;
            let ok_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{snap_run_id}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-ok")
                        .header("x-approval-request-id", &app_ok)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": false,
                                "secret_ref": "env:PG_TARGET",
                                "target_node_id": node_b,
                                "target_path_or_db_override": "clone_db",
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok_resp.status(), StatusCode::ACCEPTED);
            let ok_json: Value =
                serde_json::from_slice(&to_bytes(ok_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let rst_id = Uuid::parse_str(ok_json["data"]["run"]["id"].as_str().unwrap()).unwrap();
            let rst_done = poll_run_terminal(&app, &jwt1, ws, rst_id).await?;
            assert_eq!(rst_done.status, BackupRunStatus::Succeeded);
            let pre_id = rst_done.pre_restore_run_id.expect("pre_restore_run_id must be linked");

            {
                let mut mtx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let pre_meta: Value = sqlx::query_scalar(
                    "SELECT run_metadata FROM backup_runs WHERE id = $1 AND workspace_id = $2",
                )
                .bind(pre_id.as_uuid())
                .bind(ws.as_uuid())
                .fetch_one(&mut *mtx)
                .await
                .unwrap();
                mtx.commit().await.unwrap();
                assert_eq!(pre_meta["effective_target_path_or_db"], "clone_db");
                assert_eq!(pre_meta["effective_secret_ref"], "env:PG_TARGET");
                assert!(pre_meta.get("effective_node_id").is_none());
                assert!(pre_meta.get("dry_run").is_none());
                assert!(pre_meta.get("rollback_of_run_id").is_none());
                assert!(pre_meta.get("pre_restore_run_id").is_none());
                assert!(pre_meta.get("create_pre_restore_snapshot").is_none());
                assert!(pre_meta.get("log_tail").is_none());
                let note = pre_meta["agent_note"].as_str().unwrap_or("");
                assert!(!note.contains("agentsecret77"), "agent_note leaked secret: {note}");
                assert!(note.contains("REDACTED"), "expected REDACTED in agent_note: {note}");
            }

            {
                let cmds = cmds_ok.lock().await;
                assert!(matches!(cmds.first(), Some(AgentCommand::RunBackup { target_path_or_db, .. }) if target_path_or_db == "clone_db"));
                let Some(AgentCommand::RunRestore {
                    target_path_or_db,
                    presigned_get_url,
                    ..
                }) = cmds.get(1)
                else {
                    panic!("expected RunRestore after RunBackup pre_restore");
                };
                assert_eq!(target_path_or_db, "clone_db");
                let signed_q = presigned_get_url
                    .as_ref()
                    .map(secrecy::ExposeSecret::expose_secret)
                    .unwrap_or("");
                assert!(signed_q.contains("X-Amz-Expires=3600"), "7200s policy timeout clamps presign to 3600s, got {signed_q}");
            }

            // 6. Rollback restores pre_restore snapshot to effective_target_path_or_db ("clone_db") without nested pre_restore!
            let rb_target_bind = step_up_binding_sha256(ACTION_BACKUP_ROLLBACK, &rst_id.to_string());
            issue_su("su-rb-ok", rb_target_bind).await;
            let rb_app_id = {
                let id = Uuid::new_v4();
                let hash = canonical_payload_sha256(&json!({
                    "action": "rollback",
                    "source_run_id": BackupRunId::from_uuid(rst_id),
                    "pre_restore_run_id": pre_id,
                    "secret_ref": null
                }));
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO change_requests \
                     (id, workspace_id, action_kind, target_id, payload_sha256, requested_by, approved_by, status, expires_at) \
                     VALUES ($1,$2,$3,$4,$5,$6,$7,'approved', now() + interval '1 hour')",
                )
                .bind(id)
                .bind(ws.as_uuid())
                .bind(ACTION_BACKUP_ROLLBACK)
                .bind(rst_id.to_string())
                .bind(hash.as_slice())
                .bind(admin1.as_uuid())
                .bind(admin2.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                id.to_string()
            };
            let rb_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{rst_id}/rollback"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-rb-ok")
                        .header("x-approval-request-id", &rb_app_id)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rb_resp.status(), StatusCode::ACCEPTED);
            let rb_json: Value =
                serde_json::from_slice(&to_bytes(rb_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let rb_run_id = Uuid::parse_str(rb_json["data"]["run"]["id"].as_str().unwrap()).unwrap();
            let rb_done = poll_run_terminal(&app, &jwt1, ws, rb_run_id).await?;
            assert_eq!(rb_done.status, BackupRunStatus::Succeeded);
            assert_eq!(rb_done.pre_restore_run_id, None, "rollback must not spawn nested pre_restore");
            {
                let mut atx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let rb_audit: Value = sqlx::query_scalar(
                    "SELECT metadata FROM audit_events \
                     WHERE workspace_id = $1 AND action = 'backup_run.rollback_dispatched' AND target_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(rb_run_id.to_string())
                .fetch_one(&mut *atx)
                .await
                .unwrap();
                atx.commit().await.unwrap();
                assert_eq!(rb_audit["effective_target_path_or_db"], "clone_db");
                assert_eq!(rb_audit["effective_node_id"], json!(node_b));
            }
            {
                let cmds = cmds_ok.lock().await;
                assert_eq!(cmds.len(), 3, "expected 1 pre_restore + 1 restore + 1 rollback restore (no nested pre_restore)");
                assert!(matches!(&cmds[2], AgentCommand::RunRestore { target_path_or_db, .. } if target_path_or_db == "clone_db"));
            }

            ag_stop_2.cancel();
            shutdown.cancel();
            s3_stop.cancel();
            Ok(())
        },
        || async {
            teardown_lifo(
                cleanup_pool,
                vec![ws, other_ws],
                vec![admin1, admin2],
            )
            .await
        },
    )
    .await;
}

#[tokio::test]
async fn gfs_worm_archival_stale_lease_recovery_and_storage_summary() {
    use chrono::TimeZone;

    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let slug = format!("t020-gfs-{suffix}");
    let email = format!("t020-gfs-{suffix}@test.local");

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &slug, Some((admin_id, &email))).await?;
            let (node_id, _) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-gfs-n-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let app = build_router(state.clone());
            let (_sid, jwt) = seed_session_jwt(&state, &app_pool, ws, admin_id).await?;

            let s3_pol_id = Uuid::new_v4();
            let nfs_pol_id = Uuid::new_v4();
            let now = Utc::now();

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            // Policy 1: s3_worm with expired lease + stale running run + GFS retention daily=1, weekly=1, monthly=1.
            sqlx::query(
                "INSERT INTO backup_policies \
                 (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                  x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, \
                  next_run_at, locked_until, timeout_secs, retention_policy) \
                 VALUES ($1,$2,$3,$4,'postgres','app_db','env:PG_DSN', \
                  '1111111111111111111111111111111111111111111111111111111111111111', \
                  's3_worm','s3://gfs-worm/pg','0 * * * *',1,true,now(),$5,600,$6)",
            )
            .bind(s3_pol_id)
            .bind(ws.as_uuid())
            .bind(node_id.as_uuid())
            .bind(format!("s3-pol-{suffix}"))
            .bind(now - ChronoDuration::minutes(5))
            .bind(json!({ "daily": 1, "weekly": 1, "monthly": 1 }))
            .execute(&mut *tx)
            .await
            .unwrap();

            // Policy 2: local_nfs with active unexpired lease (must NOT be killed by stale lease recovery).
            sqlx::query(
                "INSERT INTO backup_policies \
                 (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                  x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, \
                  next_run_at, locked_until, timeout_secs) \
                 VALUES ($1,$2,$3,$4,'volume_dir','/var/data','env:V', \
                  '1111111111111111111111111111111111111111111111111111111111111111', \
                  'local_nfs','/tmp/gfs-nfs','0 * * * *',7,true,now(),$5,3600)",
            )
            .bind(nfs_pol_id)
            .bind(ws.as_uuid())
            .bind(node_id.as_uuid())
            .bind(format!("nfs-pol-{suffix}"))
            .bind(now + ChronoDuration::minutes(30))
            .execute(&mut *tx)
            .await
            .unwrap();

            let stale_run_id = Uuid::new_v4();
            let active_run_id = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO backup_runs (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, started_at) \
                 VALUES ($1,$2,$3,$4,'cron','running','dumping',$5)",
            )
            .bind(stale_run_id)
            .bind(ws.as_uuid())
            .bind(s3_pol_id)
            .bind(node_id.as_uuid())
            .bind(now - ChronoDuration::minutes(20))
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO backup_runs (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, started_at) \
                 VALUES ($1,$2,$3,$4,'manual','running','uploading',$5)",
            )
            .bind(active_run_id)
            .bind(ws.as_uuid())
            .bind(nfs_pol_id)
            .bind(node_id.as_uuid())
            .bind(now - ChronoDuration::minutes(20))
            .execute(&mut *tx)
            .await
            .unwrap();

            // Seed 3 succeeded S3 runs in GFS (today, 45d ago, 80d ago) + 1 pre_restore + 1 verified nfs run + 1 recent failure.
            let r_keep_today = Uuid::new_v4();
            let r_exp_old = Uuid::new_v4();
            let r_pre = Uuid::new_v4();
            let r_nfs_ver = Uuid::new_v4();
            for (rid, pid, tk, st, ts, bytes, ver) in [
                (r_keep_today, s3_pol_id, "cron", "succeeded", Utc.with_ymd_and_hms(2026, 11, 20, 10, 0, 0).unwrap(), Some(1_000_i64), Some(now)),
                (r_exp_old, s3_pol_id, "cron", "succeeded", Utc.with_ymd_and_hms(2026, 8, 1, 10, 0, 0).unwrap(), Some(2_000_i64), None),
                (r_pre, s3_pol_id, "pre_restore", "succeeded", Utc.with_ymd_and_hms(2026, 7, 1, 10, 0, 0).unwrap(), Some(500_i64), None),
                (r_nfs_ver, nfs_pol_id, "manual", "succeeded", now - ChronoDuration::hours(2), Some(4_096_i64), Some(now)),
            ] {
                sqlx::query(
                    "INSERT INTO backup_runs \
                     (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, bytes_compressed, started_at, finished_at, verified_at) \
                     VALUES ($1,$2,$3,$4,$5,$6,'completed',$7,$8,$8,$9)",
                )
                .bind(rid)
                .bind(ws.as_uuid())
                .bind(pid)
                .bind(node_id.as_uuid())
                .bind(tk)
                .bind(st)
                .bind(bytes)
                .bind(ts)
                .bind(ver)
                .execute(&mut *tx)
                .await
                .unwrap();
            }
            tx.commit().await.unwrap();

            // 1. Recover stale leases: marks stale_run_id failed, preserves active_run_id running!
            let recovered = recover_stale_backup_runs_for_workspace(
                &state,
                ws,
                now,
            )
            .await
            .unwrap();
            assert_eq!(recovered, 1);

            let mut chk = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let stale_st: String =
                sqlx::query_scalar("SELECT status FROM backup_runs WHERE id = $1")
                    .bind(stale_run_id)
                    .fetch_one(&mut *chk)
                    .await
                    .unwrap();
            let active_st: String =
                sqlx::query_scalar("SELECT status FROM backup_runs WHERE id = $1")
                    .bind(active_run_id)
                    .fetch_one(&mut *chk)
                    .await
                    .unwrap();
            let s3_locked: Option<DateTime<Utc>> =
                sqlx::query_scalar("SELECT locked_until FROM backup_policies WHERE id = $1")
                    .bind(s3_pol_id)
                    .fetch_one(&mut *chk)
                    .await
                    .unwrap();
            chk.commit().await.unwrap();
            assert_eq!(stale_st, "failed");
            assert_eq!(active_st, "running");
            assert!(s3_locked.is_none());

            // 2. Apply WORM-safe GFS retention: marks r_exp_old 'archived' ONLY (zero DELETE, keeps r_keep_today & r_pre).
            let archived = apply_gfs_retention_for_policy(
                &app_pool,
                ws,
                PolicyId::from_uuid(s3_pol_id),
                1,
                &RetentionPolicySpec {
                    daily: Some(1),
                    weekly: Some(1),
                    monthly: Some(1),
                    min_free_bytes: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(archived, 1);

            let mut gchk = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let exp_st: String =
                sqlx::query_scalar("SELECT status FROM backup_runs WHERE id = $1")
                    .bind(r_exp_old)
                    .fetch_one(&mut *gchk)
                    .await
                    .unwrap();
            let pre_st: String =
                sqlx::query_scalar("SELECT status FROM backup_runs WHERE id = $1")
                    .bind(r_pre)
                    .fetch_one(&mut *gchk)
                    .await
                    .unwrap();
            gchk.commit().await.unwrap();
            assert_eq!(exp_st, "archived", "WORM GFS must set archived and never delete");
            assert_eq!(pre_st, "succeeded", "pre_restore runs must remain intact");

            // 3. GET /api/v1/backups/storage/summary returns per-dest_kind metrics accurately.
            let sum_resp = app
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/backups/storage/summary")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(sum_resp.status(), StatusCode::OK);
            let sum_body: Value =
                serde_json::from_slice(&to_bytes(sum_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let summary: BackupStorageSummaryDto =
                serde_json::from_value(sum_body["data"].clone()).unwrap();
            let s3_sum = summary
                .destinations
                .iter()
                .find(|d| d.dest_kind == BackupDestKind::S3Worm)
                .expect("s3_worm destination summary required");
            let nfs_sum = summary
                .destinations
                .iter()
                .find(|d| d.dest_kind == BackupDestKind::LocalNfs)
                .expect("local_nfs destination summary required");
            assert_eq!(s3_sum.bytes_compressed, 3_500);
            assert_eq!(s3_sum.total_snapshots, 2);
            assert_eq!(s3_sum.verified_count, 1);
            assert_eq!(s3_sum.failed_24h, 1);
            assert!(s3_sum.last_verified_at.is_some());
            assert_eq!(nfs_sum.bytes_compressed, 4_096);
            assert_eq!(nfs_sum.total_snapshots, 1);
            assert_eq!(nfs_sum.verified_count, 1);
            assert_eq!(nfs_sum.failed_24h, 0);
            assert_eq!(summary.total_bytes_compressed, 7_596);
            assert_eq!(summary.total_snapshots, 3);
            assert_eq!(summary.verified_count, 2);
            assert_eq!(summary.failed_24h, 1);

            Ok(())
        },
        || async { teardown_lifo(cleanup_pool, vec![ws], vec![admin_id]).await },
    )
    .await;
}

async fn seed_session_jwt(
    state: &AppState,
    app_pool: &sqlx::PgPool,
    ws: WorkspaceId,
    user_id: UserId,
) -> Result<(Uuid, String), String> {
    let sid = Uuid::new_v4();
    let mut tx = begin_workspace_tx(app_pool, ws)
        .await
        .map_err(|e| e.to_string())?;
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(ws.as_uuid())
    .bind(format!("t020-sess-{sid}"))
    .execute(&mut *tx)
    .await
    .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())?;
    let jwt = sign_access_token(&state.jwt_keys, user_id, false, Some(sid))
        .map_err(|e| format!("sign jwt: {e:?}"))?;
    Ok((sid, jwt))
}

async fn poll_run_terminal(
    app: &Router,
    jwt: &str,
    ws: WorkspaceId,
    run_id: Uuid,
) -> Result<BackupRunDto, String> {
    for _ in 0..80 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("/api/v1/backups/runs/{run_id}"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header("x-workspace-id", ws.to_string())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if resp.status() != StatusCode::OK {
            return Err(format!("GET /runs/{run_id} returned {}", resp.status()));
        }
        let body = to_bytes(resp.into_body(), 131_072).await.unwrap();
        let parsed: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
        let dto: BackupRunDto =
            serde_json::from_value(parsed["data"].clone()).map_err(|e| e.to_string())?;
        if matches!(
            dto.status,
            BackupRunStatus::Succeeded | BackupRunStatus::Failed
        ) {
            return Ok(dto);
        }
        tokio::time::sleep(Duration::from_millis(75)).await;
    }
    Err(format!(
        "timed out waiting for backup run {run_id} to reach terminal status"
    ))
}

#[tokio::test]
async fn trigger_returns_202_runs_auto_verify_and_failure_alerts_auto_resolve() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let slug = format!("t020-trig-{suffix}");
    let email = format!("t020-trig-{suffix}@test.local");

    let (s3_addr, _s3_store, s3_stop) = spawn_split_s3_mock().await;
    let s3_ep = format!("http://{s3_addr}");
    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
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
    ])
    .unwrap();
    cfg.allow_insecure_s3_for_tests = true;
    let cfg = Arc::new(cfg);

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &slug, Some((admin_id, &email))).await?;
            let (node_id, agent_tok) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-trig-n-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let shutdown = CancellationToken::new();
            let state = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                shutdown.clone(),
            )
            .map_err(|e| format!("AppState: {e:?}"))?;
            let app = build_router(state.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let app_srv = app.clone();
            let srv_stop = shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app_srv.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let agent_thread = spawn_current_thread_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                agent_tok,
                format!("t020-trig-n-{suffix}"),
                s3_ep.clone(),
                shutdown.child_token(),
            );
            wait_connected(&state.tunnel_hub, ws, node_id).await;

            let (_sid, jwt) = seed_session_jwt(&state, &app_pool, ws, admin_id).await?;
            let tmp = TempDirGuard::new("k8s-t020-trig");
            let src_dir = tmp.0.join("src");
            fs::create_dir_all(&src_dir).unwrap();
            fs::write(src_dir.join("payload.txt"), b"async-202-autoverify-content").unwrap();

            let mut raw_priv = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(raw_priv.as_mut());
            let pub_hex = hex::encode(PublicKey::from(&StaticSecret::from(*raw_priv)).as_bytes());

            let create_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/backups/policies")
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "node_id": node_id,
                                "name": format!("async-e2e-{suffix}"),
                                "driver": "volume_dir",
                                "target_path_or_db": src_dir.to_string_lossy(),
                                "secret_ref": "env:V_TOK",
                                "x25519_public_key": pub_hex,
                                "dest_kind": BackupDestKind::S3Worm,
                                "dest_uri": format!("s3://test-worm-bucket/t020-{suffix}"),
                                "cron_expr": "0 * * * *",
                                "retention_count": 3,
                                "timeout_secs": 3600,
                                "bwlimit_kbps": 65536,
                                "auto_verify": true
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(create_resp.status(), StatusCode::CREATED);
            let p_json: Value =
                serde_json::from_slice(&to_bytes(create_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let policy_id = Uuid::parse_str(p_json["data"]["id"].as_str().unwrap()).unwrap();

            // 1. Trigger returns 202 Accepted immediately with queued status, then succeeds + auto-verifies.
            let trig_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/policies/{policy_id}/trigger"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(trig_resp.status(), StatusCode::ACCEPTED);
            let trig_body: Value =
                serde_json::from_slice(&to_bytes(trig_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let queued_dto: BackupRunDto =
                serde_json::from_value(trig_body["data"].clone()).unwrap();
            assert_eq!(queued_dto.status, BackupRunStatus::Queued);
            assert_eq!(queued_dto.phase, BackupJobPhase::Queued);

            let done = poll_run_terminal(&app, &jwt, ws, queued_dto.id.as_uuid()).await?;
            assert_eq!(done.status, BackupRunStatus::Succeeded);
            assert_eq!(done.phase, BackupJobPhase::Completed);
            assert!(
                done.verified_at.is_some(),
                "auto_verify must stamp verified_at"
            );

            // Confirm child verify run exists.
            let mut v_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            let verify_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM backup_runs \
                 WHERE workspace_id = $1 AND source_run_id = $2 \
                   AND trigger_kind = 'verify' AND status = 'succeeded'",
            )
            .bind(ws.as_uuid())
            .bind(done.id.as_uuid())
            .fetch_one(&mut *v_tx)
            .await
            .unwrap();
            v_tx.commit().await.map_err(|e| e.to_string())?;
            assert_eq!(verify_cnt, 1);

            // 2. Disconnect agent -> manual trigger fails -> opens deduplicated Critical incident.
            shutdown.cancel();
            let _ = agent_thread.join();

            let shutdown2 = CancellationToken::new();
            let (_tx2, readiness2) = watch::channel(ReadinessSnapshot::initial());
            let state2 = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness2,
                Arc::new(AtomicBool::new(true)),
                shutdown2.clone(),
            )
            .map_err(|e| format!("AppState2: {e:?}"))?;
            let app2 = build_router(state2.clone());
            let fail_trig = app2
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/policies/{policy_id}/trigger"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                        .header("x-workspace-id", ws.to_string())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(fail_trig.status(), StatusCode::ACCEPTED);
            let fail_body: Value =
                serde_json::from_slice(&to_bytes(fail_trig.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let fail_id = Uuid::parse_str(fail_body["data"]["id"].as_str().unwrap()).unwrap();
            let failed_run = poll_run_terminal(&app2, &jwt, ws, fail_id).await?;
            assert_eq!(failed_run.status, BackupRunStatus::Failed);

            let fp = format!("backup_policy_failed:{policy_id}");
            let mut inc_tx = begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| e.to_string())?;
            let inc_status: String = sqlx::query_scalar(
                "SELECT status FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
            )
            .bind(ws.as_uuid())
            .bind(&fp)
            .fetch_one(&mut *inc_tx)
            .await
            .unwrap();
            inc_tx.commit().await.map_err(|e| e.to_string())?;
            assert_eq!(inc_status, "open");

            shutdown2.cancel();
            s3_stop.cancel();
            Ok(())
        },
        || async { teardown_lifo(cleanup_pool, vec![ws], vec![admin_id]).await },
    )
    .await;
}

#[tokio::test]
async fn rollback_rejects_in_progress_restore_with_409_and_redacts_agent_restore_error() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();

    let (s3_addr, _s3_store, s3_stop) = spawn_split_s3_mock().await;
    let s3_ep = format!("http://{s3_addr}");
    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url.as_str()),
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
    ])
    .unwrap();
    cfg.allow_insecure_s3_for_tests = true;
    let cfg = Arc::new(cfg);

    let cleanup_pool = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("t020-rev-{suffix}"),
                Some((admin1, &format!("rev-{suffix}@test.local"))),
            )
            .await?;
            let (node_id, tok) = create_test_node(
                &app_pool,
                ws,
                &format!("t020-rev-n-{suffix}"),
                RuntimeKind::Docker,
                false,
            )
            .await?;

            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let shutdown = CancellationToken::new();
            let state = AppState::try_new(
                app_pool.clone(),
                cfg.clone(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                shutdown.clone(),
            )
            .map_err(|e| format!("AppState: {e:?}"))?;
            let app = build_router(state.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let app_srv = app.clone();
            let srv_stop = shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    app_srv.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let (sid1, jwt1) = seed_session_jwt(&state, &app_pool, ws, admin1).await?;
            let mut raw_priv = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(raw_priv.as_mut());
            let pub_hex = hex::encode(PublicKey::from(&StaticSecret::from(*raw_priv)).as_bytes());
            let priv_hex = Zeroizing::new(hex::encode(*raw_priv));

            let pol_id = Uuid::new_v4();
            let pre_id = Uuid::new_v4();
            let running_rst_id = Uuid::new_v4();
            let succ_snap_id = Uuid::new_v4();
            let s3_bucket = format!("t020-rev-{suffix}");
            let snap_sha = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO backup_policies \
                 (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, \
                  x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, \
                  next_run_at, timeout_secs, auto_verify) \
                 VALUES ($1,$2,$3,$4,'volume_dir','/tmp/t020-rev','env:V',$5,'s3_worm',$6,'0 * * * *',3,true,now(),600,false)",
            )
            .bind(pol_id)
            .bind(ws.as_uuid())
            .bind(node_id.as_uuid())
            .bind(format!("rev-pol-{suffix}"))
            .bind(&pub_hex)
            .bind(format!("s3://{s3_bucket}/vol"))
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, artifact_uri, sha256_manifest) \
                 VALUES ($1,$2,$3,$4,'pre_restore','succeeded','completed',$5,$6)",
            )
            .bind(pre_id)
            .bind(ws.as_uuid())
            .bind(pol_id)
            .bind(node_id.as_uuid())
            .bind(format!("s3://{s3_bucket}/vol/pre.k8sbk1"))
            .bind(snap_sha)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, pre_restore_run_id) \
                 VALUES ($1,$2,$3,$4,'restore','running','restoring',$5)",
            )
            .bind(running_rst_id)
            .bind(ws.as_uuid())
            .bind(pol_id)
            .bind(node_id.as_uuid())
            .bind(pre_id)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO backup_runs \
                 (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, artifact_uri, sha256_manifest) \
                 VALUES ($1,$2,$3,$4,'manual','succeeded','completed',$5,$6)",
            )
            .bind(succ_snap_id)
            .bind(ws.as_uuid())
            .bind(pol_id)
            .bind(node_id.as_uuid())
            .bind(format!("s3://{s3_bucket}/vol/snap.k8sbk1"))
            .bind(snap_sha)
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            // 1. /rollback on an in-progress (queued/running) restore MUST return 409 CONFLICT.
            let rb_bind =
                step_up_binding_sha256(ACTION_BACKUP_ROLLBACK, &running_rst_id.to_string());
            state
                .ephemeral_tokens
                .insert_async(
                    "su-rev-rb",
                    EphemeralTokenPayload::step_up_with_binding(
                        admin1,
                        ws,
                        sid1,
                        Some(rb_bind),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let rb_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{running_rst_id}/rollback"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-rev-rb")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rb_resp.status(), StatusCode::CONFLICT);

            // 1b. /rollback on non-Restore trigger_kind (manual) MUST return 409 CONFLICT even if pre_restore_run_id is present.
            let manual_with_pre_id = Uuid::new_v4();
            {
                let mut mptx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO backup_runs \
                     (id, workspace_id, policy_id, node_id, trigger_kind, status, phase, pre_restore_run_id) \
                     VALUES ($1,$2,$3,$4,'manual','succeeded','completed',$5)",
                )
                .bind(manual_with_pre_id)
                .bind(ws.as_uuid())
                .bind(pol_id)
                .bind(node_id.as_uuid())
                .bind(pre_id)
                .execute(&mut *mptx)
                .await
                .unwrap();
                mptx.commit().await.unwrap();
            }
            let non_rst_bind = step_up_binding_sha256(
                ACTION_BACKUP_ROLLBACK,
                &manual_with_pre_id.to_string(),
            );
            state
                .ephemeral_tokens
                .insert_async(
                    "su-rev-non-rst",
                    EphemeralTokenPayload::step_up_with_binding(
                        admin1,
                        ws,
                        sid1,
                        Some(non_rst_bind),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let non_rst_rb = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{manual_with_pre_id}/rollback"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-rev-non-rst")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(non_rst_rb.status(), StatusCode::CONFLICT);

            // 1c. Spoofed/unknown BackupProgressFrame returns Ok(false) and immediately evicts coalescer state.
            let spoofed_frame = BackupProgressFrame::new_redacted(
                Uuid::new_v4(),
                BackupJobPhase::Dumping,
                512,
                Some(256),
                Some("spoofed line"),
            );
            let flushed_unknown =
                handle_backup_progress_frame(&state, ws, node_id, spoofed_frame)
                    .await
                    .unwrap();
            assert!(!flushed_unknown);
            assert_eq!(state.backup_runtime.coalescer.tracked_len(), 0);

            // 2. Agent error during RunRestore with sensitive DSN must be redacted in backup_runs.error_message.
            let ag_stop = shutdown.child_token();
            let mut req = format!("ws://{cp_addr}/api/v1/agents/tunnel")
                .into_client_request()
                .unwrap();
            req.headers_mut()
                .insert("authorization", format!("Bearer {tok}").parse().unwrap());
            let (mut ws_stream, _) = tokio_tungstenite::connect_async(req).await.unwrap();
            let hb = TunnelFrame {
                version: TUNNEL_PROTOCOL_VERSION,
                stream_id: 0,
                kind: FrameKind::Heartbeat,
                payload: Vec::new(),
            };
            ws_stream
                .send(WsMessage::Binary(hb.encode().unwrap().into()))
                .await
                .unwrap();
            tokio::spawn(async move {
                loop {
                    let msg = tokio::select! {
                        _ = ag_stop.cancelled() => break,
                        m = ws_stream.next() => match m {
                            Some(Ok(m)) => m,
                            _ => break,
                        }
                    };
                    let WsMessage::Binary(raw) = msg else { continue };
                    let frame = TunnelFrame::decode(&raw).unwrap();
                    if frame.kind != FrameKind::RpcRequest { continue; }
                    let rpc = frame.decode_rpc_request().unwrap();
                    let resp = AgentResponse::Error {
                        code: common::ErrorCode::InternalError,
                        message: "restore failed: DATABASE_URL=postgres://user:topsecret99@pg/prod".to_owned(),
                    };
                    let out =
                        TunnelFrame::encode_rpc_response(&common::RpcResponse { id: rpc.id, resp })
                            .unwrap();
                    let _ = ws_stream
                        .send(WsMessage::Binary(out.encode().unwrap().into()))
                        .await;
                }
            });
            wait_connected(&state.tunnel_hub, ws, node_id).await;

            let rst_bind = step_up_binding_sha256(ACTION_BACKUP_RESTORE, &succ_snap_id.to_string());
            state
                .ephemeral_tokens
                .insert_async(
                    "su-rev-rst",
                    EphemeralTokenPayload::step_up_with_binding(
                        admin1,
                        ws,
                        sid1,
                        Some(rst_bind),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let rst_resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/backups/runs/{succ_snap_id}/restore"))
                        .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                        .header("x-workspace-id", ws.to_string())
                        .header("x-step-up-token", "su-rev-rst")
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            serde_json::to_vec(&json!({
                                "dry_run": false,
                                "create_pre_restore_snapshot": false,
                                "x25519_private_key": priv_hex.as_str(),
                            }))
                            .unwrap(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(rst_resp.status(), StatusCode::ACCEPTED);
            let rst_json: Value =
                serde_json::from_slice(&to_bytes(rst_resp.into_body(), 65_536).await.unwrap())
                    .unwrap();
            let rst_id = Uuid::parse_str(rst_json["data"]["run"]["id"].as_str().unwrap()).unwrap();
            let rst_done = poll_run_terminal(&app, &jwt1, ws, rst_id).await?;
            assert_eq!(rst_done.status, BackupRunStatus::Failed);
            let err_msg = rst_done.error_message.as_deref().unwrap_or("");
            assert!(!err_msg.contains("topsecret99"), "restore error_message leaked secret: {err_msg}");
            assert!(err_msg.contains("REDACTED"), "expected REDACTED in {err_msg}");

            shutdown.cancel();
            s3_stop.cancel();
            Ok(())
        },
        || async { teardown_lifo(cleanup_pool, vec![ws], vec![admin1]).await },
    )
    .await;
}
