#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State as AxumState;
use axum::http::{Method, Request, StatusCode, header};
use axum::routing::post;
use chrono::{Duration as ChronoDuration, Utc};
use common::{NodeId, NodeMetricsSample, UserId, WorkspaceId};
use control_plane::alerts::{NotifierClient, evaluate_workspace_alerts_at};
use control_plane::auth::jwt::sign_access_token;
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{
    begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::telemetry::ingest::{QueuedMetricSample, flush_workspace_samples};
use control_plane::{AppState, SystemEvent, build_router};
use pg_test_helpers::{live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
            ),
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

async fn authed_req(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header("x-workspace-id", ws);
    let body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn qm(ws: WorkspaceId, nid: NodeId, ts: chrono::DateTime<Utc>, cpu: f32) -> QueuedMetricSample {
    QueuedMetricSample {
        workspace_id: ws,
        checked_at: ts,
        sample: NodeMetricsSample {
            node_id: nid,
            recorded_at: ts,
            cpu_pct: cpu,
            mem_used_bytes: 2_000,
            mem_total_bytes: 4_000,
            disk_used_bytes: 5_000,
            disk_total_bytes: 10_000,
            net_rx_bytes_sec: 100,
            net_tx_bytes_sec: 100,
            load_1m: 1.0,
            dropped_logs_total: 0,
        },
    }
}

async fn webhook_counter(AxumState(hits): AxumState<Arc<AtomicUsize>>) -> StatusCode {
    hits.fetch_add(1, Ordering::SeqCst);
    StatusCode::OK
}

#[tokio::test]
async fn pg16_alerts_hysteresis_dedup_terminal_lifecycle_silence_and_slo() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let (suffix, ws, user_id) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("alerts-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("alerts-{suffix}"), Some((user_id, &email))).await?;
            let now = Utc::now();
            ensure_upcoming_partitions(&migrator_pool, now, &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("parts: {e}"))?;

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hook_addr = listener.local_addr().unwrap();
            let hook_hits = Arc::new(AtomicUsize::new(0));
            let hook_stop = CancellationToken::new();
            let hook_app = Router::new().route("/hook", post(webhook_counter)).with_state(hook_hits.clone());
            let srv_stop = hook_stop.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(listener, hook_app).with_graceful_shutdown(srv_stop.cancelled_owned()).await;
            });

            sqlx::query("UPDATE workspaces SET settings = $2 WHERE id = $1")
                .bind(ws.as_uuid())
                .bind(sqlx::types::Json(json!({
                    "webhook_url": format!("http://{hook_addr}/hook"),
                    "webhook_secret": "pg-test-webhook-secret"
                })))
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("ws settings: {e}"))?;

            let node_id = NodeId::new_v4();
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash, status) VALUES ($1, $2, 'alert-node-01', 'docker', $3, 'online')")
                .bind(node_id.as_uuid()).bind(ws.as_uuid()).bind(format!("tok-alert-{suffix}"))
                .execute(&mut *tx).await.map_err(|e| format!("insert node: {e}"))?;
            tx.commit().await.unwrap();

            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::new(app_pool.clone(), test_config(), readiness, Arc::new(AtomicBool::new(true)), CancellationToken::new());
            let app = build_router(state.clone());
            let jwt = sign_access_token(state.config.jwt_secret(), user_id, false, None).unwrap();
            let ws_s = ws.to_string();

            // Empty SLO must report measured_samples: 0, actual_pct: null and reflect updated workspace SLO
            let (st_slo, slo_empty) = authed_req(&app, Method::GET, "/api/v1/alerts/slos", &jwt, &ws_s, None).await;
            assert_eq!(st_slo, StatusCode::OK);
            assert_eq!(slo_empty["data"][0]["window_days"], 30);
            assert_eq!(slo_empty["data"][0]["measured_samples"], 0);
            assert!(slo_empty["data"][0]["actual_pct"].is_null());

            let (st_put_slo, put_slo_res) = authed_req(&app, Method::PUT, "/api/v1/settings", &jwt, &ws_s, Some(json!({
                "slo_target_pct": 99.95,
                "slo_window_days": 14
            }))).await;
            assert_eq!(st_put_slo, StatusCode::OK);
            assert_eq!(put_slo_res["data"]["slo_target_pct"], 99.95);
            assert_eq!(put_slo_res["data"]["slo_window_days"], 14);
            assert_eq!(put_slo_res["data"]["retention"]["raw_metrics_days"], 7);

            let (st_slo2, slo_updated) = authed_req(&app, Method::GET, "/api/v1/alerts/slos", &jwt, &ws_s, None).await;
            assert_eq!(st_slo2, StatusCode::OK);
            assert!((slo_updated["data"][0]["target_pct"].as_f64().unwrap() - 99.95).abs() < 1e-6);
            assert_eq!(slo_updated["data"][0]["window_days"], 14);

            let (st_bad_slo, err_bad_slo) = authed_req(&app, Method::PUT, "/api/v1/settings", &jwt, &ws_s, Some(json!({
                "slo_target_pct": 101.0
            }))).await;
            assert_eq!((st_bad_slo, err_bad_slo["error"]["code"].as_str()), (StatusCode::BAD_REQUEST, Some("INVALID_INPUT")));

            // Create rule via API
            let (st_rule, created_rule) = authed_req(&app, Method::POST, "/api/v1/alerts/rules", &jwt, &ws_s, Some(json!({
                "name": "sustained-cpu",
                "metric_name": "cpu_pct",
                "operator": "gt",
                "threshold": 90.0,
                "window_secs": 60,
                "severity": "critical",
                "notify_channels": ["webhook"]
            }))).await;
            assert_eq!(st_rule, StatusCode::CREATED);
            let rule_id = created_rule["data"]["id"].as_str().unwrap().to_owned();

            // Insert [95%, 40%, 96%] across 60s -> dip breaks continuity -> 0 incidents
            let t_eval1 = now - ChronoDuration::seconds(120);
            flush_workspace_samples(&app_pool, ws, &[
                qm(ws, node_id, t_eval1 - ChronoDuration::seconds(45), 95.0),
                qm(ws, node_id, t_eval1 - ChronoDuration::seconds(20), 40.0),
                qm(ws, node_id, t_eval1, 96.0),
            ]).await.unwrap();

            let notifier = NotifierClient::new_for_test();
            let mut event_rx = state.event_tx.subscribe();
            let sum1 = evaluate_workspace_alerts_at(&state, &notifier, ws, t_eval1).await.unwrap();
            assert_eq!(sum1.incidents_opened, 0);
            assert_eq!(hook_hits.load(Ordering::SeqCst), 0);

            // Insert continuous [95%, 96%, 94%] -> 5 consecutive cycles -> 1 incident, 1 event_tx, 1 webhook
            let t_eval2 = now;
            flush_workspace_samples(&app_pool, ws, &[
                qm(ws, node_id, t_eval2 - ChronoDuration::seconds(45), 95.0),
                qm(ws, node_id, t_eval2 - ChronoDuration::seconds(20), 96.0),
                qm(ws, node_id, t_eval2, 94.0),
            ]).await.unwrap();

            for cycle in 0..5 {
                let res = evaluate_workspace_alerts_at(&state, &notifier, ws, t_eval2).await.unwrap();
                assert_eq!(res.incidents_opened, usize::from(cycle == 0));
            }
            let ev = tokio::time::timeout(Duration::from_secs(1), event_rx.recv()).await.unwrap().unwrap();
            assert!(matches!(ev, SystemEvent::IncidentFired(_)));
            assert!(event_rx.try_recv().is_err());
            assert_eq!(hook_hits.load(Ordering::SeqCst), 1);

            // List incidents & verify open -> acknowledged -> resolved -> 409 CONFLICT on terminal
            let (st_list, inc_list) = authed_req(&app, Method::GET, "/api/v1/incidents?status=open&severity=critical", &jwt, &ws_s, None).await;
            assert_eq!(st_list, StatusCode::OK);
            let inc_id = inc_list["data"][0]["id"].as_str().unwrap().to_owned();

            let (st_ack, acked) = authed_req(&app, Method::POST, &format!("/api/v1/incidents/{inc_id}/ack"), &jwt, &ws_s, None).await;
            assert_eq!((st_ack, acked["data"]["status"].as_str()), (StatusCode::OK, Some("acknowledged")));
            assert_eq!(authed_req(&app, Method::POST, &format!("/api/v1/incidents/{inc_id}/ack"), &jwt, &ws_s, None).await.0, StatusCode::CONFLICT);

            let (st_res, resolved) = authed_req(&app, Method::POST, &format!("/api/v1/incidents/{inc_id}/resolve"), &jwt, &ws_s, None).await;
            assert_eq!((st_res, resolved["data"]["status"].as_str()), (StatusCode::OK, Some("resolved")));
            assert!(!resolved["data"]["resolved_at"].is_null());
            assert_eq!(authed_req(&app, Method::POST, &format!("/api/v1/incidents/{inc_id}/ack"), &jwt, &ws_s, None).await.0, StatusCode::CONFLICT);
            assert_eq!(authed_req(&app, Method::POST, &format!("/api/v1/incidents/{inc_id}/resolve"), &jwt, &ws_s, None).await.0, StatusCode::CONFLICT);

            // Silence rule -> next evaluation suppresses creating a second incident
            let future = (now + ChronoDuration::hours(1)).to_rfc3339();
            let (st_sil, _) = authed_req(&app, Method::PUT, &format!("/api/v1/alerts/rules/{rule_id}"), &jwt, &ws_s, Some(json!({ "silenced_until": future }))).await;
            assert_eq!(st_sil, StatusCode::OK);
            let sum_sil = evaluate_workspace_alerts_at(&state, &notifier, ws, t_eval2).await.unwrap();
            assert_eq!(sum_sil.incidents_opened, 0);
            assert_eq!(hook_hits.load(Ordering::SeqCst), 1);

            // Unsilence -> recurrence after terminal resolved opens a brand-new incident row
            let (st_unsil, _) = authed_req(&app, Method::PUT, &format!("/api/v1/alerts/rules/{rule_id}"), &jwt, &ws_s, Some(json!({ "silenced_until": null }))).await;
            assert_eq!(st_unsil, StatusCode::OK);
            let sum_reopen = evaluate_workspace_alerts_at(&state, &notifier, ws, t_eval2).await.unwrap();
            assert_eq!(sum_reopen.incidents_opened, 1);
            assert_eq!(hook_hits.load(Ordering::SeqCst), 2);

            let mut tx_aud = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action IN ('alert_rule.created','alert_rule.updated','incident.acknowledged','incident.resolved')")
                .bind(ws.as_uuid()).fetch_one(&mut *tx_aud).await.unwrap();
            tx_aud.commit().await.unwrap();
            assert_eq!(audit_cnt, 5);

            hook_stop.cancel();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![user_id]),
    ).await;
}
