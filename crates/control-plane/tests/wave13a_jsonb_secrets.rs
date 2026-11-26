#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State as AxumState;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chrono::{Duration as ChronoDuration, Utc};
use common::{NodeId, NodeMetricsSample, UserId, WorkspaceId};
use control_plane::alerts::{NotifierClient, evaluate_workspace_alerts_at};
use control_plane::auth::jwt::sign_access_token_with_config;
use control_plane::auth::rbac::sha256_hex;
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

async fn send_json_req(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: Option<&str>,
    body: Option<Value>,
) -> StatusCode {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"));
    if let Some(w) = ws {
        b = b.header("x-workspace-id", w);
    }
    let payload = match body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    app.clone()
        .oneshot(b.body(payload).unwrap())
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn pg16_api_key_session_rejected_and_optimistic_conflict_returns_409() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let (migrator_pool, app_pool) = (
        build_pg_pool(&migrator_url).await.unwrap(),
        build_pg_pool(&app_url).await.unwrap(),
    );
    let (suffix, ws, uid) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("conc-409-{suffix}@example.test");
    let rule_id_slot = Arc::new(tokio::sync::Mutex::new(None::<Uuid>));

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("c409-{suffix}"), Some((uid, &email))).await?;
            let (dek, bump_armed) = ([0x42u8; 32], Arc::new(AtomicBool::new(false)));
            let kms_app = Router::new().route("/", post({
                let (pool, bump, rid_slot) = (migrator_pool.clone(), bump_armed.clone(), rule_id_slot.clone());
                move |headers: HeaderMap, raw_body: axum::body::Bytes| {
                    let (pool, bump, rid_slot) = (pool.clone(), bump.clone(), rid_slot.clone());
                    async move {
                        let body: Value = serde_json::from_slice(&raw_body).unwrap();
                        let target = headers.get("x-amz-target").and_then(|v| v.to_str().ok()).unwrap_or("");
                        if target == "TrentService.GenerateDataKey" && bump.load(Ordering::SeqCst) {
                            let mut tx = begin_workspace_tx(&pool, ws).await.unwrap();
                            match body["EncryptionContext"]["purpose"].as_str().unwrap_or("") {
                                "alert_channel.secret" => if let Some(rid) = *rid_slot.lock().await {
                                    let res = sqlx::query("UPDATE alert_rules SET updated_at = updated_at + interval '2 seconds' WHERE id = $1")
                                        .bind(rid).execute(&mut *tx).await.unwrap();
                                    assert_eq!(res.rows_affected(), 1);
                                }
                                "ws_settings.webhook_secret" => {
                                    let res = sqlx::query("UPDATE workspaces SET updated_at = updated_at + interval '2 seconds' WHERE id = $1")
                                        .bind(ws.as_uuid()).execute(&mut *tx).await.unwrap();
                                    assert_eq!(res.rows_affected(), 1);
                                }
                                _ => {}
                            }
                            tx.commit().await.unwrap();
                        }
                        if target == "TrentService.GenerateDataKey" {
                            axum::Json(json!({"CiphertextBlob": BASE64_STD.encode(b"mock-kms-dek"), "Plaintext": BASE64_STD.encode(dek)}))
                        } else {
                            axum::Json(json!({ "Plaintext": BASE64_STD.encode(dek) }))
                        }
                    }
                }
            }));
            let kms_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let kms_addr = kms_listener.local_addr().unwrap();
            let kms_srv = tokio::spawn(async move { let _ = axum::serve(kms_listener, kms_app).await; });

            let mut kms_cfg = AppConfig::from_vars([
                ("DATABASE_URL", "postgres://app:secret@127.0.0.1:5432/k8s"),
                ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                ("CRYPTO_BACKEND", "kms"), ("KMS_KEY_ID", "alias/k8s-test"),
                ("AWS_REGION", "us-east-1"), ("AWS_ACCESS_KEY_ID", "AKIAKMSTESTCONC1"),
                ("AWS_SECRET_ACCESS_KEY", "kms-conc-secret-key"), ("APP_CORS_ORIGINS", "https://console.example.com"),
            ]).unwrap();
            kms_cfg.aws.kms_endpoint_override = Some(format!("http://{kms_addr}"));
            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(app_pool.clone(), Arc::new(kms_cfg), readiness, Arc::new(AtomicBool::new(true)), CancellationToken::new()).unwrap();
            let app = build_router(state.clone());

            // 1. Access JWT referencing an API key session must be rejected (401).
            let api_sid = Uuid::new_v4();
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) VALUES ($1, $2, $3, 'api_key', $4, now() + interval '1 hour')")
                .bind(api_sid).bind(uid.as_uuid()).bind(ws.as_uuid()).bind(sha256_hex(&format!("k8s_mock_api_{suffix}"))).execute(&mut *tx).await.unwrap();
            tx.commit().await.unwrap();
            let api_jwt = sign_access_token_with_config(&state.jwt_keys, &state.config.jwt_and_totp, uid, false, Some(api_sid)).unwrap();
            assert_eq!(send_json_req(&app, Method::GET, "/api/v1/auth/me", &api_jwt, None, None).await, StatusCode::UNAUTHORIZED);

            // 2. Concurrent KMS update races must fail with 409 Conflict on both alert rules & workspace settings.
            let (jwt, ws_s) = (create_test_session_jwt(&app_pool, &state, uid, ws, false).await?, ws.to_string());
            let create_resp = app.clone().oneshot(
                Request::builder().method(Method::POST).uri("/api/v1/alerts/rules")
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}")).header("x-workspace-id", &ws_s).header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&json!({"name": "conc-rule", "metric_name": "cpu_pct", "operator": "gt", "threshold": 80.0, "window_secs": 30, "severity": "warning", "notify_channels": []})).unwrap()))
                    .unwrap(),
            ).await.unwrap();
            assert_eq!(create_resp.status(), StatusCode::CREATED);
            let created: Value = serde_json::from_slice(&to_bytes(create_resp.into_body(), 1_048_576).await.unwrap()).unwrap();
            let rid: Uuid = created["data"]["id"].as_str().unwrap().parse().unwrap();
            *rule_id_slot.lock().await = Some(rid);

            bump_armed.store(true, Ordering::SeqCst);
            assert_eq!(
                send_json_req(&app, Method::PUT, &format!("/api/v1/alerts/rules/{rid}"), &jwt, Some(&ws_s), Some(json!({
                    "notify_channels": [{ "kind": "webhook", "url": "https://hooks.example.com/a", "secret": "whsec_conc_1" }]
                }))).await,
                StatusCode::CONFLICT
            );
            assert_eq!(
                send_json_req(&app, Method::PUT, "/api/v1/settings", &jwt, Some(&ws_s), Some(json!({
                    "webhook_url": "https://hooks.example.com/ws", "webhook_secret": "whsec_ws_conc_1"
                }))).await,
                StatusCode::CONFLICT
            );

            kms_srv.abort();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    ).await;
}
