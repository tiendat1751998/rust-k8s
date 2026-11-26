#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::sync::{Arc, atomic::AtomicBool};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::post;
use chrono::{Duration as ChronoDuration, Utc};
use common::{NodeId, NodeMetricsSample, UserId, WorkspaceId};
use control_plane::alerts::{NotifierClient, evaluate_workspace_alerts_at};
use control_plane::config::{AppConfig, IpCidr, RetentionConfig};
use control_plane::crypto::{decrypt_json_secret, is_encrypted_json_secret};
use control_plane::db::{
    begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::telemetry::ingest::{QueuedMetricSample, flush_workspace_samples};
use control_plane::{AppState, build_router};
use hmac::{Hmac, Mac};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
            ("DATABASE_URL", "postgres://app:secret@127.0.0.1:5432/k8s"),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
        ])
        .unwrap(),
    )
}

#[tokio::test]
async fn pg16_jsonb_secrets_encrypt_dispatch_mask_and_migrate_legacy_plaintext() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let (suffix, ws, uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("sec-jsonb-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("jsec-{suffix}"),
                Some((uid, &email)),
            )
            .await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;

            type CapturedHook = Arc<tokio::sync::Mutex<Option<(String, Vec<u8>)>>>;
            let captured: CapturedHook = Arc::new(tokio::sync::Mutex::new(None));
            let hook_app = Router::new()
                .route(
                    "/hook",
                    post(
                        |AxumState(cap): AxumState<CapturedHook>,
                         headers: HeaderMap,
                         body: axum::body::Bytes| async move {
                            let sig = headers
                                .get("x-signature-256")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            *cap.lock().await = Some((sig, body.to_vec()));
                            StatusCode::OK
                        },
                    ),
                )
                .with_state(captured.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hook_addr = listener.local_addr().unwrap();
            let hook_srv = tokio::spawn(async move {
                let _ = axum::serve(listener, hook_app).await;
            });

            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());
            let jwt = create_test_session_jwt(&app_pool, &state, uid, ws, false).await?;
            let ws_s = ws.to_string();

            let rule_req = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/alerts/rules")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header("x-workspace-id", &ws_s)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "name": "enc-rule",
                        "metric_name": "cpu_pct",
                        "operator": "gt",
                        "threshold": 80.0,
                        "window_secs": 30,
                        "severity": "critical",
                        "notify_channels": [
                            { "kind": "webhook", "url": format!("http://{hook_addr}/hook"), "secret": "whsec_pg_enc_9988" },
                            { "kind": "telegram", "chat_id": "-1001122", "bot_token": "12345:TG_SECRET_XYZ" }
                        ]
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let rule_resp = app.clone().oneshot(rule_req).await.unwrap();
            assert_eq!(rule_resp.status(), StatusCode::CREATED);
            let rule_json: Value =
                serde_json::from_slice(&to_bytes(rule_resp.into_body(), 1_048_576).await.unwrap())
                    .unwrap();
            assert_eq!(rule_json["data"]["notify_channels"][0]["secret"], "[CONFIGURED]");
            assert_eq!(rule_json["data"]["notify_channels"][1]["bot_token"], "[CONFIGURED]");

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let db_channels: sqlx::types::Json<Value> = sqlx::query_scalar(
                "SELECT notify_channels FROM alert_rules WHERE workspace_id = $1 AND name = 'enc-rule'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let node_id = NodeId::new_v4();
            sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash, status) VALUES ($1, $2, 'enc-n1', 'docker', $3, 'online')")
                .bind(node_id.as_uuid()).bind(ws.as_uuid()).bind(format!("tok-jsec-{suffix}"))
                .execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();

            let raw_wh = db_channels.0[0]["secret"].as_str().unwrap();
            let raw_tg = db_channels.0[1]["bot_token"].as_str().unwrap();
            assert!(is_encrypted_json_secret(raw_wh) && !raw_wh.contains("whsec_pg_enc_9988"));
            assert!(is_encrypted_json_secret(raw_tg) && !raw_tg.contains("TG_SECRET_XYZ"));
            assert_eq!(
                decrypt_json_secret(&state.crypto, ws, "alert_channel.secret", raw_wh)
                    .await
                    .unwrap()
                    .as_str(),
                "whsec_pg_enc_9988"
            );

            let now = Utc::now();
            let mk_s = |dt, cpu| NodeMetricsSample {
                node_id,
                recorded_at: dt,
                cpu_pct: cpu,
                mem_used_bytes: 1,
                mem_total_bytes: 2,
                disk_used_bytes: 1,
                disk_total_bytes: 2,
                net_rx_bytes_sec: 0,
                net_tx_bytes_sec: 0,
                load_1m: 1.0,
                dropped_logs_total: 0,
            };
            flush_workspace_samples(
                &app_pool,
                ws,
                &[
                    QueuedMetricSample {
                        workspace_id: ws,
                        checked_at: now,
                        sample: mk_s(now - ChronoDuration::seconds(20), 95.0),
                    },
                    QueuedMetricSample {
                        workspace_id: ws,
                        checked_at: now,
                        sample: mk_s(now - ChronoDuration::seconds(5), 96.0),
                    },
                ],
            )
            .await
            .unwrap();

            let notifier = NotifierClient::new_for_test_with_private_cidrs(vec![
                IpCidr::parse("127.0.0.1/32").unwrap(),
            ]);
            let ev = evaluate_workspace_alerts_at(&state, &notifier, ws, now)
                .await
                .unwrap();
            assert_eq!(ev.notifications_sent, 1);
            let (got_sig, got_body) = captured.lock().await.take().unwrap();
            type HmacSha256 = Hmac<Sha256>;
            let mut mac = HmacSha256::new_from_slice(b"whsec_pg_enc_9988").unwrap();
            mac.update(&got_body);
            assert_eq!(
                got_sig,
                format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
            );

            sqlx::query("UPDATE workspaces SET settings = $2 WHERE id = $1")
                .bind(ws.as_uuid())
                .bind(sqlx::types::Json(json!({
                    "webhook_url": format!("http://{hook_addr}/hook"),
                    "webhook_secret": "legacy-plaintext-whsec-123"
                })))
                .execute(&migrator_pool)
                .await
                .unwrap();
            let put_req = Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/settings")
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header("x-workspace-id", &ws_s)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "name": "Migrated Secret WS",
                        "webhook_secret": "[CONFIGURED]"
                    }))
                    .unwrap(),
                ))
                .unwrap();
            let put_resp = app.oneshot(put_req).await.unwrap();
            assert_eq!(put_resp.status(), StatusCode::OK);
            let upgraded: String =
                sqlx::query_scalar("SELECT settings->>'webhook_secret' FROM workspaces WHERE id = $1")
                    .bind(ws.as_uuid())
                    .fetch_one(&app_pool)
                    .await
                    .unwrap();
            assert!(is_encrypted_json_secret(&upgraded));
            assert_eq!(
                decrypt_json_secret(&state.crypto, ws, "ws_settings.webhook_secret", &upgraded)
                    .await
                    .unwrap()
                    .as_str(),
                "legacy-plaintext-whsec-123"
            );

            hook_srv.abort();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
