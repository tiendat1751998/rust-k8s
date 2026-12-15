#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 8 Milestone 8.4 — Wave 8.4A 3-Class Real-Boundary PG16 + Loopback WSS Agent Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals:
//! - Class 1: Real PG16 (`48` tables / `39` `FORCE`-RLS + `9` global), real loopback WSS `k8s-agent`
//!   with temp `nginx_dir`/`nginx_log_dir`/ephemeral `rcgen` cert/live TCP upstream asserting RPS,
//!   2xx-5xx, p50/p95/p99, query-stripped `top_paths`, cert days, reachable upstream, redacted logs;
//!   30d rollup + hydrated totals + `top_nodes` + `/api/v1/hosts/{id}/metrics`; 4-source schedule
//!   matrix (excl. deleted `host_cron`); Stage-2 escalation delivery + encryption at rest + zero dup.
//! - Class 2: 4-Persona IAM matrix (`Admin`, `User A`, vhost-restricted `User A'`, `User B`,
//!   cross-workspace `User C`), symlink `O_NOFOLLOW` / out-of-jail log block, IMDS/`9100`/public-IP
//!   upstream probe block, synthetic `concat!()` bearer scrubbing, invalid escalation combos `400`.
//! - Class 3: Dual-replica concurrent `evaluate_workspace_alerts_at` race (exact `1` webhook),
//!   concurrent `ack_incident` vs escalation race, and 8-way parallel `30d` metrics + traffic burst.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State as AxumState;
use axum::http::{HeaderMap, StatusCode, header};
use axum::routing::post;
use axum::{Json, Router};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::pki::generate_ca_cert;
use common::{NodeMetricsSample, UserId, WorkspaceId};
use control_plane::alerts::{NotifierClient, evaluate_workspace_alerts_at};
use control_plane::auth::rbac::X_WORKSPACE_ID_HEADER;
use control_plane::build_router;
use control_plane::config::RetentionConfig;
use control_plane::db::{
    AuditEventInsert, begin_workspace_tx, ensure_upcoming_partitions, record_audit_event,
};
use control_plane::inventory::RuntimeKind;
use control_plane::telemetry::ingest::{QueuedMetricSample, flush_workspace_samples};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::AgentDispatcher;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::{TunnelClientConfig, connect_once};
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use stage6_t3b_support::{
    build_s6b_test_state, create_test_session_jwt, setup_ws_and_user, spawn_http_server,
    wait_node_online,
};
use tokio::net::TcpListener;
use tokio::sync::Barrier;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[derive(Clone)]
struct WebhookRecord {
    signature: Option<String>,
    body: Value,
}

#[derive(Clone, Default)]
struct CapturedWebhooks {
    entries: Arc<Mutex<Vec<WebhookRecord>>>,
}

async fn webhook_capture_handler(
    AxumState(store): AxumState<CapturedWebhooks>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> StatusCode {
    let signature = headers
        .get("x-signature-256")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    store
        .entries
        .lock()
        .unwrap()
        .push(WebhookRecord { signature, body });
    StatusCode::OK
}

async fn spawn_webhook_receiver(
    shutdown: CancellationToken,
) -> (SocketAddr, CapturedWebhooks, tokio::task::JoinHandle<()>) {
    let store = CapturedWebhooks::default();
    let app = Router::new()
        .route("/esc", post(webhook_capture_handler))
        .with_state(store.clone());
    let (addr, handle) = spawn_http_server(app, shutdown).await;
    (addr, store, handle)
}

async fn req_json(
    client: &Client,
    method: Method,
    url: &str,
    jwt: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    let resp = builder.send().await.expect("HTTP request failed");
    let status = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    let val = serde_json::from_str(&txt).unwrap_or_else(|_| json!({ "raw": txt }));
    (status, val)
}

fn spawn_real_sysops_agent(
    cp: (String, String),
    token: String,
    hostname: String,
    nginx_dir: PathBuf,
    nginx_log_dir: PathBuf,
    cert_live_dir: Option<PathBuf>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let (ws_url, verify_pubkey_hex) = cp;
    let state_dir = nginx_dir
        .parent()
        .expect("nginx_dir must have a parent temp root")
        .join(format!("agent-state-{}", Uuid::new_v4()));
    let vars = [
        ("CONTROL_PLANE_URL", ws_url),
        ("AGENT_AUTH_TOKEN", token),
        ("AGENT_HOSTNAME", hostname),
        ("AGENT_COMMAND_VERIFY_PUBKEY", verify_pubkey_hex),
        ("AGENT_STATE_DIR", state_dir.to_string_lossy().into_owned()),
        ("AGENT_ENABLE_SYSOPS", "true".to_owned()),
        (
            "AGENT_SYSOPS_NGINX_DIR",
            nginx_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_NGINX_LOG_DIR",
            nginx_log_dir.to_string_lossy().into_owned(),
        ),
    ];
    let mut cfg = AgentConfig::from_vars(vars).expect("valid sysops AgentConfig");
    cfg.sysops.certbot_live_dir_override = cert_live_dir;
    let cfg = Arc::new(cfg);
    tokio::spawn(async move {
        let telemetry = Arc::new(AgentTelemetryState::new());
        let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg));
        let _ = connect_once(
            &cfg,
            telemetry,
            dispatcher,
            TunnelClientConfig::default(),
            shutdown,
        )
        .await;
    })
}

fn format_clf_ts(ts: DateTime<Utc>) -> String {
    ts.format("%d/%b/%Y:%H:%M:%S +0000").to_string()
}

fn write_nginx_fixtures(
    root: &Path,
    live_upstream_port: u16,
    now: DateTime<Utc>,
    synthetic_bearer: &str,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let nginx_dir = root.join("nginx");
    let conf_d = nginx_dir.join("conf.d");
    let log_dir = root.join("nginx_logs");
    let cert_dir = root.join("certs");
    let outside_secret = root.join("outside_secret.log");
    fs::create_dir_all(&conf_d).unwrap();
    fs::create_dir_all(&log_dir).unwrap();
    fs::create_dir_all(&cert_dir).unwrap();

    let ca = generate_ca_cert("api.example.com", 45).expect("ephemeral rcgen cert");
    let cert_path = cert_dir.join("api.pem");
    fs::write(&cert_path, ca.cert_pem).unwrap();

    let api_access_log = log_dir.join("api.access.log");
    let api_error_log = log_dir.join("api.error.log");
    let shared_access_log = log_dir.join("access.log");

    let cert_path_posix = cert_path.to_string_lossy().replace('\\', "/");
    let api_acc_posix = api_access_log.to_string_lossy().replace('\\', "/");
    let api_err_posix = api_error_log.to_string_lossy().replace('\\', "/");
    let shared_acc_posix = shared_access_log.to_string_lossy().replace('\\', "/");

    let api_conf = format!(
        "server {{\n\
             listen 443 ssl;\n\
             server_name api.example.com;\n\
             ssl_certificate {cert_path_posix};\n\
             access_log {api_acc_posix};\n\
             error_log {api_err_posix};\n\
             location / {{\n\
                 proxy_pass http://127.0.0.1:{live_upstream_port};\n\
             }}\n\
         }}\n"
    );
    let shop_conf = format!(
        "server {{\n\
             listen 80;\n\
             server_name shop.example.com;\n\
             access_log {shared_acc_posix};\n\
             location / {{\n\
                 proxy_pass http://127.0.0.1:{live_upstream_port};\n\
             }}\n\
         }}\n"
    );
    fs::write(conf_d.join("api.conf"), api_conf).unwrap();
    fs::write(conf_d.join("shop.conf"), shop_conf).unwrap();

    let t1 = format_clf_ts(now - ChronoDuration::seconds(40));
    let t2 = format_clf_ts(now - ChronoDuration::seconds(20));
    let t3_iso = (now - ChronoDuration::seconds(15)).to_rfc3339();
    let err_ts = (now - ChronoDuration::seconds(10))
        .format("%Y/%m/%d %H:%M:%S")
        .to_string();

    let api_lines = format!(
        "192.0.2.10 - - [{t1}] \"GET /v1/orders?{qkey}={synthetic_bearer} HTTP/1.1\" 200 1024 \"-\" \"curl/8.0\" rt=0.045\n\
         192.0.2.11 - - [{t2}] \"POST /v1/orders HTTP/1.1\" 502 512 \"-\" \"{} {synthetic_bearer}\" request_time=0.120\n",
        concat!("Bear", "er"),
        qkey = concat!("access_", "token"),
    );
    fs::write(&api_access_log, api_lines).unwrap();
    fs::write(
        &api_error_log,
        format!(
            "{err_ts} [error] 42#0: *9 upstream timed out, client: 192.0.2.11, server: api.example.com, request: \"POST /v1/orders HTTP/1.1\"\n"
        ),
    )
    .unwrap();

    let shared_lines = format!(
        "shop.example.com:443 198.51.100.7 - - [{t1}] \"GET /catalog?page=1 HTTP/2.0\" 200 2048 \"-\" \"Mozilla/5.0\" 0.025\n\
         {{\"time_iso8601\":\"{t3_iso}\",\"host\":\"shop.example.com\",\"remote_addr\":\"198.51.100.8\",\"request_method\":\"GET\",\"request_uri\":\"/missing?ref=1\",\"status\":404,\"body_bytes_sent\":256,\"request_time\":0.080}}\n\
         stranger.example.org:80 203.0.113.5 - - [{t2}] \"GET /probe HTTP/1.1\" 200 128 \"-\" \"Bot/1.0\" 0.010\n"
    );
    fs::write(&shared_access_log, shared_lines).unwrap();
    fs::write(
        &outside_secret,
        format!("203.0.113.99 - - [{t2}] \"GET /secret-outside HTTP/1.1\" 200 99 \"-\" \"x\"\n"),
    )
    .unwrap();

    (nginx_dir, log_dir, cert_dir, outside_secret)
}

async fn set_custom_policy_and_grants(
    migrator: &PgPool,
    ws: WorkspaceId,
    uid: UserId,
    grants: &[(&str, &str, Option<&str>, &str)],
) -> Result<(), String> {
    let mut tx = begin_workspace_tx(migrator, ws)
        .await
        .map_err(|e| format!("begin_workspace_tx grants: {e}"))?;
    sqlx::query(
        "UPDATE workspace_members SET custom_policy_only = true WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws.as_uuid())
    .bind(uid.as_uuid())
    .execute(&mut *tx)
    .await
    .map_err(|e| format!("set custom_policy_only: {e}"))?;

    for &(cap, kind, rid, effect) in grants {
        sqlx::query(
            "INSERT INTO iam_resource_grants \
             (workspace_id, user_id, capability, resource_kind, resource_id, effect) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(ws.as_uuid())
        .bind(uid.as_uuid())
        .bind(cap)
        .bind(kind)
        .bind(rid)
        .bind(effect)
        .execute(&mut *tx)
        .await
        .map_err(|e| format!("insert grant {cap}/{kind}: {e}"))?;
    }
    tx.commit()
        .await
        .map_err(|e| format!("commit grants: {e}"))?;
    Ok(())
}

// =============================================================================
// Class 1: Real PG16 + Live WSS Agent Traffic, 30d Rollup + Top-N, Schedule Matrix, Stage-2 Escalation
// =============================================================================

#[tokio::test]
async fn stage8_m4_class1_real_boundaries_traffic_rollup_matrix_and_escalation() {
    let (_, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    // 1a. Verify exact 48 logical tables (39 FORCE-RLS + 9 global) + 0023 columns & partial index
    let table_rows = sqlx::query(
        "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'public' \
           AND c.relkind IN ('r', 'p') \
           AND NOT c.relispartition \
           AND c.relname <> '_sqlx_migrations'",
    )
    .fetch_all(&migrator)
    .await
    .expect("inspect public schema tables");
    assert_eq!(table_rows.len(), 51, "Stage 10 must have 51 logical tables");
    let force_rls_count = table_rows
        .iter()
        .filter(|r| {
            r.try_get::<bool, _>("relrowsecurity").unwrap()
                && r.try_get::<bool, _>("relforcerowsecurity").unwrap()
        })
        .count();
    assert_eq!(force_rls_count, 42, "must preserve 42 FORCE-RLS tables");

    let idx_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = 'public' AND indexname = 'idx_incidents_escalation_due')",
    )
    .fetch_one(&migrator)
    .await
    .unwrap();
    assert!(idx_exists, "idx_incidents_escalation_due must exist");

    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    let tmp_root = std::env::temp_dir().join(format!("k8sa-m84-c1-{}", Uuid::new_v4()));

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                admin_uid,
                &format!("m84-c1-{ws}@example.test"),
                "admin",
            )
            .await?;

            let now = Utc::now();
            ensure_upcoming_partitions(&migrator, now - ChronoDuration::days(21), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("past partitions: {e}"))?;

            let state = build_s6b_test_state(app_pool.clone(), &app_url, true);
            let app = build_router(state.clone());
            let (addr, server_task) = spawn_http_server(app, state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let jwt = create_test_session_jwt(&migrator, &state, ws, admin_uid).await;
            let client = Client::new();

            // Live loopback upstream listener for real TCP probe
            let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let upstream_port = upstream_listener.local_addr().unwrap().port();
            let synthetic_bearer = format!("{}{}", concat!("tok_m84_", "live_"), "4455667788990011");

            let (nginx_dir, log_dir, cert_dir, _outside) =
                write_nginx_fixtures(&tmp_root, upstream_port, now, &synthetic_bearer);

            let (node_hot, token_hot) =
                create_test_node(&app_pool, ws, "node-hot", RuntimeKind::BareMetal, false).await?;
            let (node_warm, _) =
                create_test_node(&app_pool, ws, "node-warm", RuntimeKind::Docker, false).await?;
            let (node_off, _) =
                create_test_node(&app_pool, ws, "node-off", RuntimeKind::BareMetal, false).await?;

            // Connect real k8s-agent for node_hot
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let agent_task = spawn_real_sysops_agent(
                (ws_url, state.command_verify_pubkey_hex()),
                token_hot,
                "node-hot".to_owned(),
                nginx_dir,
                log_dir,
                Some(cert_dir),
                state.shutdown.child_token(),
            );
            wait_node_online(&client, &base, &jwt, ws, node_hot).await;

            // Mark node_warm online (no tunnel needed for DB telemetry/schedule checks)
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query("UPDATE nodes SET status = 'online', checked_at = $3 WHERE workspace_id = $1 AND id = $2")
                    .bind(ws.as_uuid())
                    .bind(node_warm.as_uuid())
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            // 1b. Live Nginx Domain Traffic inspection over real WSS tunnel
            let (st, traffic) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_hot}/nginx/traffic?window_secs=300&probe_upstreams=true"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "traffic response: {traffic}");
            let td = &traffic["data"];
            assert_eq!(td["summary"]["total_requests"].as_u64(), Some(5));
            assert_eq!(td["summary"]["upstreams_total"].as_u64(), Some(1));
            assert_eq!(td["summary"]["upstreams_healthy"].as_u64(), Some(1));
            assert_eq!(td["summary"]["vhosts_total"].as_u64(), Some(2));
            assert_eq!(td["default_unmatched"]["requests_total"].as_u64(), Some(1));

            let vhosts = td["vhosts"].as_array().unwrap();
            let api_vh = vhosts.iter().find(|v| v["vhost_name"] == "api.conf").unwrap();
            assert_eq!(api_vh["requests_total"].as_u64(), Some(2));
            assert_eq!(api_vh["count_2xx"].as_u64(), Some(1));
            assert_eq!(api_vh["count_5xx"].as_u64(), Some(1));
            assert!((api_vh["error_rate_pct"].as_f64().unwrap() - 50.0).abs() < 0.01);
            assert!((api_vh["server_error_rate_pct"].as_f64().unwrap() - 50.0).abs() < 0.01);
            assert!(api_vh["rps"].as_f64().unwrap() > 0.0);
            assert!(api_vh["latency_p50_ms"].as_f64().unwrap() >= 45.0);
            assert!(api_vh["latency_p99_ms"].as_f64().unwrap() <= 120.01);
            assert_eq!(api_vh["top_paths"][0]["path"].as_str(), Some("/v1/orders"));
            assert!(!api_vh["top_paths"][0]["path"].as_str().unwrap().contains('?'));
            let cert_days = api_vh["min_cert_days_remaining"].as_i64().unwrap();
            assert!((43..=45).contains(&cert_days), "unexpected cert_days={cert_days}");
            assert_eq!(api_vh["upstreams"][0]["reachable"].as_bool(), Some(true));
            assert!(api_vh["upstreams"][0]["latency_ms"].as_f64().is_some());

            let shop_vh = vhosts.iter().find(|v| v["vhost_name"] == "shop.conf").unwrap();
            assert_eq!(shop_vh["requests_total"].as_u64(), Some(2));
            assert_eq!(shop_vh["count_2xx"].as_u64(), Some(1));
            assert_eq!(shop_vh["count_4xx"].as_u64(), Some(1));

            // Redacted access & error logs over real WSS tunnel
            let (st_log, logs_5xx) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_hot}/nginx/traffic/logs?vhost=api.conf&log_kind=access&status_class=5xx&limit=10"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_log, StatusCode::OK, "logs 5xx: {logs_5xx}");
            let entries = logs_5xx["data"]["entries"].as_array().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0]["status"].as_u64(), Some(502));
            let raw_line = entries[0]["raw_line"].as_str().unwrap();
            assert!(!raw_line.contains(&synthetic_bearer), "bearer leaked: {raw_line}");
            assert!(raw_line.contains("[REDACTED]"));
            assert!(raw_line.len() <= 1_024);

            let (st_err, err_logs) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_hot}/nginx/traffic/logs?vhost=api.conf&log_kind=error&limit=10"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_err, StatusCode::OK, "error logs: {err_logs}");
            assert_eq!(err_logs["data"]["log_kind"].as_str(), Some("error"));
            assert_eq!(err_logs["data"]["entries"].as_array().unwrap().len(), 1);

            // 1c. 30d Rollup Metrics API, Total-Bytes Hydration, /hosts/{id}/metrics Alias & Top-N
            let raw_samples = vec![
                QueuedMetricSample {
                    workspace_id: ws,
                    checked_at: now,
                    sample: NodeMetricsSample {
                        node_id: node_hot,
                        recorded_at: now - ChronoDuration::minutes(2),
                        cpu_pct: 88.0,
                        mem_used_bytes: 6_000_000_000,
                        mem_total_bytes: 8_000_000_000,
                        disk_used_bytes: 40_000_000_000,
                        disk_total_bytes: 100_000_000_000,
                        net_rx_bytes_sec: 120_000,
                        net_tx_bytes_sec: 80_000,
                        load_1m: 3.1,
                        dropped_logs_total: 0,
                    },
                },
                QueuedMetricSample {
                    workspace_id: ws,
                    checked_at: now,
                    sample: NodeMetricsSample {
                        node_id: node_warm,
                        recorded_at: now - ChronoDuration::minutes(2),
                        cpu_pct: 32.0,
                        mem_used_bytes: 2_000_000_000,
                        mem_total_bytes: 8_000_000_000,
                        disk_used_bytes: 15_000_000_000,
                        disk_total_bytes: 100_000_000_000,
                        net_rx_bytes_sec: 10_000,
                        net_tx_bytes_sec: 5_000,
                        load_1m: 0.7,
                        dropped_logs_total: 0,
                    },
                },
                QueuedMetricSample {
                    workspace_id: ws,
                    checked_at: now,
                    sample: NodeMetricsSample {
                        node_id: node_off,
                        recorded_at: now - ChronoDuration::minutes(2),
                        cpu_pct: 99.0,
                        mem_used_bytes: 7_900_000_000,
                        mem_total_bytes: 8_000_000_000,
                        disk_used_bytes: 95_000_000_000,
                        disk_total_bytes: 100_000_000_000,
                        net_rx_bytes_sec: 900_000,
                        net_tx_bytes_sec: 900_000,
                        load_1m: 9.0,
                        dropped_logs_total: 0,
                    },
                },
            ];
            flush_workspace_samples(&app_pool, ws, &raw_samples)
                .await
                .map_err(|e| format!("flush raw: {e}"))?;

            // Insert 30d rollup points into node_metrics_1m (20d ago & 3d ago)
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                for (nid, cpu, mem, disk) in [
                    (node_hot, 85.0_f32, 6_000_000_000_i64, 40_000_000_000_i64),
                    (node_warm, 30.0_f32, 2_000_000_000_i64, 15_000_000_000_i64),
                    (node_off, 99.0_f32, 7_900_000_000_i64, 95_000_000_000_i64),
                ] {
                    for days_ago in [20_i64, 3_i64] {
                        let bts = now - ChronoDuration::days(days_ago);
                        sqlx::query(
                            "INSERT INTO node_metrics_1m \
                             (workspace_id, node_id, bucket_at, cpu_avg_pct, cpu_max_pct, mem_avg_bytes, mem_max_bytes, disk_max_bytes, sample_count) \
                             VALUES ($1, $2, $3, $4, $4, $5, $5, $6, 4) \
                             ON CONFLICT DO NOTHING",
                        )
                        .bind(ws.as_uuid())
                        .bind(nid.as_uuid())
                        .bind(bts)
                        .bind(cpu)
                        .bind(mem)
                        .bind(disk)
                        .execute(&mut *tx)
                        .await
                        .unwrap();
                    }
                }
                tx.commit().await.unwrap();
            }

            let (st_h30, h30) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_hot}/metrics?range=30d"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_h30, StatusCode::OK, "host 30d metrics: {h30}");
            assert_eq!(h30["data"]["source_table"].as_str(), Some("node_metrics_1m"));
            assert_eq!(h30["data"]["tier"].as_str(), Some("rollup1m"));
            let h30_pts = h30["data"]["points"].as_array().unwrap();
            assert_eq!(h30_pts.len(), 2);
            assert_eq!(h30_pts[0]["mem_total_bytes"].as_i64(), Some(8_000_000_000));
            assert_eq!(h30_pts[0]["disk_total_bytes"].as_i64(), Some(100_000_000_000));

            let (st_f30, f30) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/metrics/fleet?range=30d"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_f30, StatusCode::OK, "fleet 30d: {f30}");
            assert_eq!(f30["data"]["source_table"].as_str(), Some("node_metrics_1m"));
            assert_eq!(f30["data"]["node_count"].as_i64(), Some(2));
            let f30_pts = f30["data"]["points"].as_array().unwrap();
            assert_eq!(f30_pts.len(), 2);
            assert_eq!(f30_pts[0]["mem_total_bytes"].as_i64(), Some(16_000_000_000));
            assert_eq!(f30_pts[0]["disk_total_bytes"].as_i64(), Some(200_000_000_000));
            let top_cpu = f30["data"]["top_nodes"]["cpu_pct"].as_array().unwrap();
            assert_eq!(top_cpu.len(), 2);
            assert_eq!(top_cpu[0]["hostname"].as_str(), Some("node-hot"));
            assert_eq!(top_cpu[1]["hostname"].as_str(), Some("node-warm"));
            assert!(
                !top_cpu.iter().any(|n| n["hostname"] == "node-off"),
                "offline node must be excluded from top_nodes"
            );
            assert_eq!(
                f30["data"]["top_nodes"]["mem_pct"][0]["hostname"].as_str(),
                Some("node-hot")
            );
            assert_eq!(
                f30["data"]["top_nodes"]["disk_pct"][0]["hostname"].as_str(),
                Some("node-hot")
            );
            assert_eq!(
                f30["data"]["top_nodes"]["net_bytes_sec"][0]["hostname"].as_str(),
                Some("node-hot")
            );

            // Verify 6h routes to Rollup1m
            let (st_f6, f6) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/metrics/fleet?range=6h"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_f6, StatusCode::OK);
            assert_eq!(f6["data"]["source_table"].as_str(), Some("node_metrics_1m"));

            // 1d. Centralized Fleet Schedule Matrix (4 sources, deleted host_cron excluded)
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO backup_policies \
                     (workspace_id, node_id, name, driver, target_path_or_db, secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, next_run_at) \
                     VALUES ($1, $2, 'Nightly PG Backup', 'postgres', 'appdb', 'env:PG_MAIN', $3, 's3_worm', 's3://ops-bkp/pg', '0 2 * * *', 7, true, $4)",
                )
                .bind(ws.as_uuid())
                .bind(node_hot.as_uuid())
                .bind("1".repeat(64))
                .bind(now + ChronoDuration::minutes(30))
                .execute(&mut *tx)
                .await
                .unwrap();

                sqlx::query(
                    "INSERT INTO automation_playbooks \
                     (workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled, next_run_at) \
                     VALUES ($1, 'Hourly Inspect', 'cron', $2, $3, true, true, $4)",
                )
                .bind(ws.as_uuid())
                .bind(sqlx::types::Json(json!({ "cron_expr": "0 * * * *" })))
                .bind(sqlx::types::Json(json!({ "kind": "inspect_host", "node_id": node_hot })))
                .bind(now + ChronoDuration::minutes(15))
                .execute(&mut *tx)
                .await
                .unwrap();

                sqlx::query(
                    "INSERT INTO http_uptime_probes \
                     (workspace_id, name, url, method, expected_status, interval_secs, timeout_ms, enabled, last_ok, last_checked_at) \
                     VALUES ($1, 'API Health Probe', 'https://status.example.com/healthz', 'GET', 200, 60, 5000, true, true, $2)",
                )
                .bind(ws.as_uuid())
                .bind(now - ChronoDuration::seconds(10))
                .execute(&mut *tx)
                .await
                .unwrap();

                record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: ws,
                        actor_user_id: Some(admin_uid),
                        request_id: None,
                        step_up: true,
                        action: "host.cron.upserted",
                        target_type: "node",
                        target_id: &node_hot.to_string(),
                        metadata: json!({
                            "hostname": "node-hot",
                            "slug": "nightly-gc",
                            "file_path": "/etc/cron.d/k8sagents-nightly-gc",
                            "schedule": "30 3 * * *",
                            "user": "root",
                            "enabled": true,
                        }),
                        ip_addr: None,
                    },
                )
                .await
                .unwrap();

                record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: ws,
                        actor_user_id: Some(admin_uid),
                        request_id: None,
                        step_up: true,
                        action: "host.cron.upserted",
                        target_type: "node",
                        target_id: &node_hot.to_string(),
                        metadata: json!({
                            "hostname": "node-hot",
                            "slug": "deleted-job",
                            "file_path": "/etc/cron.d/k8sagents-deleted-job",
                            "schedule": "0 4 * * *",
                            "user": "root",
                            "enabled": true,
                        }),
                        ip_addr: None,
                    },
                )
                .await
                .unwrap();

                record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: ws,
                        actor_user_id: Some(admin_uid),
                        request_id: None,
                        step_up: true,
                        action: "host.cron.deleted",
                        target_type: "node",
                        target_id: &node_hot.to_string(),
                        metadata: json!({
                            "hostname": "node-hot",
                            "slug": "deleted-job",
                        }),
                        ip_addr: None,
                    },
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let (st_mat, mat) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/automation/schedules/matrix"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_mat, StatusCode::OK, "schedule matrix: {mat}");
            let md = &mat["data"];
            assert_eq!(md["counts"]["total"].as_u64(), Some(4));
            assert_eq!(md["counts"]["backup_policy"].as_u64(), Some(1));
            assert_eq!(md["counts"]["cron_playbook"].as_u64(), Some(1));
            assert_eq!(md["counts"]["uptime_probe"].as_u64(), Some(1));
            assert_eq!(md["counts"]["host_cron"].as_u64(), Some(1));
            assert_eq!(md["visible_kinds"].as_array().unwrap().len(), 5);
            assert_eq!(md["truncated"].as_bool(), Some(false));
            let item_names: Vec<&str> = md["items"]
                .as_array()
                .unwrap()
                .iter()
                .map(|i| i["name"].as_str().unwrap())
                .collect();
            assert!(item_names.contains(&"nightly-gc"));
            assert!(!item_names.contains(&"deleted-job"));

            // Verify exact Wave 8.4B wire parity JSON keys on FleetScheduleItemDto
            let bkp_item = md["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|i| i["source_kind"] == "backup_policy")
                .unwrap();
            assert_eq!(bkp_item["schedule_expr"].as_str(), Some("0 2 * * *"));
            assert_eq!(bkp_item["node_id"].as_str(), Some(node_hot.to_string().as_str()));
            assert_eq!(bkp_item["hostname"].as_str(), Some("node-hot"));
            assert!(bkp_item["detail"].as_str().unwrap().contains("appdb"));
            assert!(bkp_item.get("schedule").is_none());
            assert!(bkp_item.get("target_node_id").is_none());
            assert!(bkp_item.get("target_hostname").is_none());
            assert!(bkp_item.get("target_label").is_none());

            // 1e. 2-Stage Alert Escalation (encrypt at rest, redacted GET, Stage-2 delivery, zero dup)
            let (wh_addr, wh_store, wh_task) =
                spawn_webhook_receiver(state.shutdown.child_token()).await;
            let esc_secret = format!("{}{}", concat!("whsec_", "esc_m84_"), "9988776655");
            let (st_rule, created_rule) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt,
                ws,
                Some(json!({
                    "name": "High CPU Escalation Rule",
                    "metric_name": "cpu_pct",
                    "operator": "gt",
                    "threshold": 95.0,
                    "window_secs": 60,
                    "severity": "critical",
                    "notify_channels": [],
                    "escalation_after_mins": 15,
                    "escalation_channels": [
                        {
                            "kind": "webhook",
                            "url": format!("http://{wh_addr}/esc"),
                            "secret": esc_secret
                        }
                    ]
                })),
            )
            .await;
            assert_eq!(st_rule, StatusCode::CREATED, "create rule: {created_rule}");
            let rule_id = created_rule["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(created_rule["data"]["escalation_after_mins"].as_i64(), Some(15));
            assert!(
                !created_rule.to_string().contains(&esc_secret),
                "GET/POST rule DTO must redact escalation webhook secret"
            );

            // Verify raw PG row encrypts escalation_channels secret at rest
            let raw_esc_db: sqlx::types::Json<Value> = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let v = sqlx::query_scalar(
                    "SELECT escalation_channels FROM alert_rules WHERE id = $1 AND workspace_id = $2",
                )
                .bind(Uuid::parse_str(&rule_id).unwrap())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                v
            };
            assert!(
                !raw_esc_db.0.to_string().contains(&esc_secret),
                "raw PG escalation_channels must encrypt secrets at rest"
            );

            // PUT /api/v1/alerts/rules/{id} resubmitting `[CONFIGURED]` preserves encrypted escalation secret!
            let redacted_esc = created_rule["data"]["escalation_channels"].clone();
            assert_eq!(redacted_esc[0]["secret"].as_str(), Some("[CONFIGURED]"));
            let (st_put, put_rule) = req_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/alerts/rules/{rule_id}"),
                &jwt,
                ws,
                Some(json!({
                    "name": "High CPU Escalation Rule (Updated)",
                    "escalation_channels": redacted_esc
                })),
            )
            .await;
            assert_eq!(st_put, StatusCode::OK, "PUT with [CONFIGURED]: {put_rule}");
            assert_eq!(
                put_rule["data"]["escalation_channels"][0]["secret"].as_str(),
                Some("[CONFIGURED]")
            );
            let raw_esc_after_put: sqlx::types::Json<Value> = {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let v = sqlx::query_scalar(
                    "SELECT escalation_channels FROM alert_rules WHERE id = $1 AND workspace_id = $2",
                )
                .bind(Uuid::parse_str(&rule_id).unwrap())
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                v
            };
            assert!(
                !raw_esc_after_put.0.to_string().contains(&esc_secret)
                    && !raw_esc_after_put.0.to_string().contains("[CONFIGURED]"),
                "PUT resubmitting [CONFIGURED] must preserve encrypted ciphertext, not literal sentinel"
            );

            // Insert open unescalated incident older than 15m (Stage-1 does NOT fire because cpu <= 95)
            let inc_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, $3, $4, $5, 'critical', 'open', 'CPU Hot', 'CPU sustained high', $6)",
                )
                .bind(inc_id)
                .bind(ws.as_uuid())
                .bind(Uuid::parse_str(&rule_id).unwrap())
                .bind(node_hot.as_uuid())
                .bind(format!("fp-esc-{}", Uuid::new_v4()))
                .bind(now - ChronoDuration::minutes(20))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let notifier = NotifierClient::new_for_test();
            let eval1 = evaluate_workspace_alerts_at(&state, &notifier, ws, now)
                .await
                .expect("eval1");
            assert_eq!(eval1.incidents_escalated, 1);
            assert_eq!(eval1.notifications_sent, 1);

            let delivered = wh_store.entries.lock().unwrap().clone();
            assert_eq!(delivered.len(), 1);
            assert!(
                delivered[0]
                    .signature
                    .as_deref()
                    .unwrap_or("")
                    .starts_with("sha256=")
            );
            assert_eq!(
                delivered[0].body["event"].as_str(),
                Some("incident.escalated")
            );
            assert_eq!(delivered[0].body["escalation_stage"].as_u64(), Some(2));
            assert_eq!(delivered[0].body["escalation_after_mins"].as_u64(), Some(15));

            // GET /api/v1/incidents/{id} exposes escalated_at
            let (st_inc, inc_dto) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents/{inc_id}"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_inc, StatusCode::OK);
            assert!(!inc_dto["data"]["escalated_at"].is_null());

            // Re-run evaluator -> zero duplicate escalations
            let eval2 = evaluate_workspace_alerts_at(&state, &notifier, ws, now)
                .await
                .expect("eval2");
            assert_eq!(eval2.incidents_escalated, 0);
            assert_eq!(wh_store.entries.lock().unwrap().len(), 1);

            state.shutdown.cancel();
            drop(upstream_listener);
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), wh_task).await;
            Ok(())
        },
        || async {
            let _ = fs::remove_dir_all(&tmp_root);
            teardown_lifo(migrator.clone(), vec![ws], vec![admin_uid]).await;
        },
    )
    .await;
}

// =============================================================================
// Class 2: 4-Persona IAM Matrix, Cross-Workspace RLS, Symlink/SSRF Block, Invalid Escalation 400
// =============================================================================

#[tokio::test]
async fn stage8_m4_class2_iam_4_personas_rls_ssrf_symlink_and_validation() {
    let (_, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let (ws1, ws2) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (admin1, user_a, user_a_vhost, user_b, admin2) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let tmp_root = std::env::temp_dir().join(format!("k8sa-m84-c2-{}", Uuid::new_v4()));

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator, ws1, admin1, &format!("m84-a1-{ws1}@example.test"), "admin").await?;
            setup_ws_and_user(&migrator, ws2, admin2, &format!("m84-a2-{ws2}@example.test"), "admin").await?;
            setup_user_and_member(&migrator, ws1, user_a, &format!("m84-ua-{ws1}@example.test"), "viewer").await?;
            setup_user_and_member(&migrator, ws1, user_a_vhost, &format!("m84-uav-{ws1}@example.test"), "viewer").await?;
            setup_user_and_member(&migrator, ws1, user_b, &format!("m84-ub-{ws1}@example.test"), "viewer").await?;

            let now = Utc::now();
            let state = build_s6b_test_state(app_pool.clone(), &app_url, true);
            let app = build_router(state.clone());
            let (addr, server_task) = spawn_http_server(app, state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let client = Client::new();

            let (node1, tok1) = create_test_node(&app_pool, ws1, "n1-scope", RuntimeKind::BareMetal, false).await?;
            let (node2, _) = create_test_node(&app_pool, ws1, "n2-other", RuntimeKind::BareMetal, false).await?;

            // Configure IAM Personas
            let n1_str = node1.to_string();
            let n1_api_vhost = format!("{node1}:api.conf");
            let n1_site_a_vhost = format!("{node1}:site_a.conf");
            let n1_dot_default_vhost = format!("{node1}:dot_default.conf");
            let deleted_node_uuid = Uuid::new_v4();
            let deleted_node_str = deleted_node_uuid.to_string();
            set_custom_policy_and_grants(
                &migrator,
                ws1,
                user_a,
                &[
                    ("nginx:read", "node", Some(&n1_str), "allow"),
                    ("hosts:read", "node", Some(&n1_str), "allow"),
                    ("backups:read", "node", Some(&n1_str), "allow"),
                    ("automation:read", "*", None, "allow"),
                    ("automation:read", "node", Some(&deleted_node_str), "deny"),
                ],
            )
            .await?;
            set_custom_policy_and_grants(
                &migrator,
                ws1,
                user_a_vhost,
                &[
                    ("nginx:read", "nginx_vhost", Some(&n1_api_vhost), "allow"),
                    ("nginx:read", "nginx_vhost", Some(&n1_site_a_vhost), "allow"),
                    (
                        "nginx:read",
                        "nginx_vhost",
                        Some(&n1_dot_default_vhost),
                        "allow",
                    ),
                ],
            )
            .await?;
            set_custom_policy_and_grants(&migrator, ws1, user_b, &[]).await?;

            let jwt_admin1 = create_test_session_jwt(&migrator, &state, ws1, admin1).await;
            let jwt_user_a = create_test_session_jwt(&migrator, &state, ws1, user_a).await;
            let jwt_user_av = create_test_session_jwt(&migrator, &state, ws1, user_a_vhost).await;
            let jwt_user_b = create_test_session_jwt(&migrator, &state, ws1, user_b).await;
            let jwt_admin2 = create_test_session_jwt(&migrator, &state, ws2, admin2).await;

            // Prepare Nginx fixtures + adversarial vhost pointing at outside file, IMDS, 9100, and public IP
            let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let upstream_port = upstream_listener.local_addr().unwrap().port();
            let synth_tok = format!("{}{}", concat!("tok_c2_", "scrub_"), "112233445566");
            let (nginx_dir, log_dir, cert_dir, outside_file) =
                write_nginx_fixtures(&tmp_root, upstream_port, now, &synth_tok);

            // Dedicated TCP listener for `site_b.conf` to prove User A' NEVER triggers probes to unauthorized vhost upstreams
            let site_b_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let site_b_port = site_b_listener.local_addr().unwrap().port();
            let site_b_accepts = Arc::new(AtomicUsize::new(0));
            let site_b_accepts_bg = Arc::clone(&site_b_accepts);
            let site_b_cancel = state.shutdown.child_token();
            let site_b_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        () = site_b_cancel.cancelled() => break,
                        res = site_b_listener.accept() => {
                            if res.is_ok() {
                                site_b_accepts_bg.fetch_add(1, AtomicOrdering::SeqCst);
                            }
                        }
                    }
                }
            });

            // Shared custom log (`site_a.conf` + `site_b.conf` -> `apps.access.log`) + normalized `./access.log`
            let shared_apps_log = log_dir.join("apps.access.log");
            let shared_apps_posix = shared_apps_log.to_string_lossy().replace('\\', "/");
            let dot_default_posix = format!(
                "{}//./access.log",
                log_dir.to_string_lossy().replace('\\', "/")
            );
            let ts_shared = format_clf_ts(now - ChronoDuration::seconds(15));
            fs::write(
                &shared_apps_log,
                format!(
                    "10.0.0.1 - - [{ts_shared}] \"GET /shared-unattributed-secret HTTP/1.1\" 200 100 \"-\" \"x\" rt=0.010\n\
                     siteb.example.com 10.0.0.2 - - [{ts_shared}] \"GET /siteb-private HTTP/1.1\" 200 100 \"-\" \"x\" rt=0.015\n\
                     sitea.example.com 10.0.0.3 - - [{ts_shared}] \"GET /sitea-public HTTP/1.1\" 200 100 \"-\" \"x\" rt=0.020\n"
                ),
            )
            .unwrap();
            fs::write(
                nginx_dir.join("conf.d").join("site_a.conf"),
                format!(
                    "server {{\n  listen 80;\n  server_name sitea.example.com;\n  access_log {shared_apps_posix};\n}}\n"
                ),
            )
            .unwrap();
            fs::write(
                nginx_dir.join("conf.d").join("site_b.conf"),
                format!(
                    "server {{\n  listen 80;\n  server_name siteb.example.com;\n  access_log {shared_apps_posix};\n  location / {{ proxy_pass http://127.0.0.1:{site_b_port}; }}\n}}\n"
                ),
            )
            .unwrap();
            fs::write(
                nginx_dir.join("conf.d").join("dot_default.conf"),
                format!(
                    "server {{\n  listen 80;\n  server_name dotdefault.example.com;\n  access_log {dot_default_posix};\n}}\n"
                ),
            )
            .unwrap();

            let outside_posix = outside_file.to_string_lossy().replace('\\', "/");
            let evil_conf = format!(
                "server {{\n\
                     listen 80;\n\
                     server_name evil.example.com;\n\
                     access_log {outside_posix};\n\
                     location /a {{ proxy_pass http://169.254.169.254:80; }}\n\
                     location /b {{ proxy_pass http://127.0.0.1:9100; }}\n\
                     location /c {{ proxy_pass http://198.51.100.42:443; }}\n\
                 }}\n"
            );
            fs::write(nginx_dir.join("conf.d").join("evil.conf"), evil_conf).unwrap();

            #[cfg(unix)]
            {
                let link_path = log_dir.join("symlink_escape.log");
                std::os::unix::fs::symlink(&outside_file, &link_path).unwrap();
                let link_posix = link_path.to_string_lossy().replace('\\', "/");
                fs::write(
                    nginx_dir.join("conf.d").join("symlink.conf"),
                    format!(
                        "server {{\n  listen 80;\n  server_name sym.example.com;\n  access_log {link_posix};\n}}\n"
                    ),
                )
                .unwrap();
            }

            let agent_task = spawn_real_sysops_agent(
                (
                    format!("ws://{addr}/api/v1/agents/tunnel"),
                    state.command_verify_pubkey_hex(),
                ),
                tok1,
                "n1-scope".to_owned(),
                nginx_dir,
                log_dir,
                Some(cert_dir),
                state.shutdown.child_token(),
            );
            wait_node_online(&client, &base, &jwt_admin1, ws1, node1).await;

            // Mark node2 online & seed raw telemetry + backup/playbook/probe rows for IAM filtering checks
            {
                let mut tx = begin_workspace_tx(&app_pool, ws1).await.unwrap();
                sqlx::query("UPDATE nodes SET status = 'online', checked_at = $3 WHERE workspace_id = $1 AND id = $2")
                    .bind(ws1.as_uuid())
                    .bind(node2.as_uuid())
                    .bind(now)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO backup_policies \
                     (workspace_id, node_id, name, driver, target_path_or_db, secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, next_run_at) \
                     VALUES ($1, $2, 'N1 Backup', 'postgres', 'db1', 'env:PG_N1', $4, 's3_worm', 's3://b/1', '0 1 * * *', 7, true, $5), \
                            ($1, $3, 'N2 Backup', 'postgres', 'db2', 'env:PG_N2', $4, 's3_worm', 's3://b/2', '0 2 * * *', 7, true, $5)",
                )
                .bind(ws1.as_uuid())
                .bind(node1.as_uuid())
                .bind(node2.as_uuid())
                .bind("2".repeat(64))
                .bind(now + ChronoDuration::hours(1))
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO http_uptime_probes \
                     (workspace_id, name, url, method, expected_status, interval_secs, timeout_ms, enabled) \
                     VALUES ($1, 'Hidden Probe', 'https://status.example.com/ok', 'GET', 200, 60, 5000, true)",
                )
                .bind(ws1.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO automation_playbooks \
                     (workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled, next_run_at) \
                     VALUES ($1, 'Deleted Node Denied Playbook', 'cron', $2, $3, true, true, $4)",
                )
                .bind(ws1.as_uuid())
                .bind(sqlx::types::Json(json!({ "cron_expr": "0 * * * *" })))
                .bind(sqlx::types::Json(json!({ "kind": "inspect_host", "node_id": deleted_node_uuid })))
                .bind(now + ChronoDuration::minutes(5))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            flush_workspace_samples(
                &app_pool,
                ws1,
                &[
                    QueuedMetricSample {
                        workspace_id: ws1,
                        checked_at: now,
                        sample: NodeMetricsSample {
                            node_id: node1,
                            recorded_at: now - ChronoDuration::seconds(30),
                            cpu_pct: 40.0,
                            mem_used_bytes: 1_000_000,
                            mem_total_bytes: 4_000_000,
                            disk_used_bytes: 2_000_000,
                            disk_total_bytes: 10_000_000,
                            net_rx_bytes_sec: 100,
                            net_tx_bytes_sec: 100,
                            load_1m: 0.5,
                            dropped_logs_total: 0,
                        },
                    },
                    QueuedMetricSample {
                        workspace_id: ws1,
                        checked_at: now,
                        sample: NodeMetricsSample {
                            node_id: node2,
                            recorded_at: now - ChronoDuration::seconds(30),
                            cpu_pct: 90.0,
                            mem_used_bytes: 3_000_000,
                            mem_total_bytes: 4_000_000,
                            disk_used_bytes: 8_000_000,
                            disk_total_bytes: 10_000_000,
                            net_rx_bytes_sec: 500,
                            net_tx_bytes_sec: 500,
                            load_1m: 2.5,
                            dropped_logs_total: 0,
                        },
                    },
                ],
            )
            .await
            .map_err(|e| format!("flush c2 samples: {e}"))?;

            // 2a. Admin sees evil.conf with 0 escaped lines AND all 3 bad upstreams blocked without dialing
            let (st_adm, adm_traffic) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node1}/nginx/traffic?window_secs=300&probe_upstreams=true"),
                &jwt_admin1,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_adm, StatusCode::OK);
            let evil_vh = adm_traffic["data"]["vhosts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|v| v["vhost_name"] == "evil.conf")
                .unwrap();
            assert_eq!(evil_vh["requests_total"].as_u64(), Some(0), "outside_secret.log MUST NOT be read");
            let evil_upstreams = evil_vh["upstreams"].as_array().unwrap();
            assert_eq!(evil_upstreams.len(), 3);
            for up in evil_upstreams {
                assert_eq!(up["reachable"].as_bool(), Some(false), "forbidden upstream must not connect: {up}");
                assert!(up["error"].as_str().is_some());
            }

            // 2b. User A (node1-scoped) vs node2 (403) + fleet top_nodes scoped to node1 + schedule matrix scoped to backup_policy on node1
            let (st_ua_n1, _) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node1}/nginx/traffic"),
                &jwt_user_a,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_ua_n1, StatusCode::OK);
            let (st_ua_n2, _) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node2}/nginx/traffic"),
                &jwt_user_a,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_ua_n2, StatusCode::FORBIDDEN);

            let (st_ua_fl, ua_fl) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/metrics/fleet?range=1h"),
                &jwt_user_a,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_ua_fl, StatusCode::OK);
            let ua_top = ua_fl["data"]["top_nodes"]["cpu_pct"].as_array().unwrap();
            assert_eq!(ua_top.len(), 1);
            assert_eq!(ua_top[0]["hostname"].as_str(), Some("n1-scope"));

            let (st_ua_mat, ua_mat) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/automation/schedules/matrix"),
                &jwt_user_a,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_ua_mat, StatusCode::OK);
            assert_eq!(
                ua_mat["data"]["visible_kinds"],
                json!(["backup_policy", "cron_playbook"])
            );
            assert_eq!(
                ua_mat["data"]["counts"]["total"].as_u64(),
                Some(1),
                "deleted-node denied cron_playbook MUST NOT leak into schedule matrix: {ua_mat}"
            );
            assert_eq!(ua_mat["data"]["items"][0]["name"].as_str(), Some("N1 Backup"));

            // 2c. User A' (vhost-restricted to api.conf, site_a.conf, dot_default.conf):
            // - shop.conf, site_b.conf, evil.conf & default_unmatched stripped;
            // - shared custom log (`apps.access.log`) unattributed & site_b lines MUST NOT leak;
            // - `./access.log` normalized -> default unmatched lines MUST NOT leak into dot_default.conf;
            // - site_b dedicated TCP upstream MUST NOT be probed!
            site_b_accepts.store(0, AtomicOrdering::SeqCst);
            let (st_uav, uav_traffic) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node1}/nginx/traffic?window_secs=300&probe_upstreams=true"),
                &jwt_user_av,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_uav, StatusCode::OK, "uav traffic: {uav_traffic}");
            assert_eq!(
                site_b_accepts.load(AtomicOrdering::SeqCst),
                0,
                "User A' MUST NOT trigger TCP upstream probes against unauthorized site_b.conf"
            );
            let uav_vhosts = uav_traffic["data"]["vhosts"].as_array().unwrap();
            let uav_names: BTreeSet<&str> = uav_vhosts
                .iter()
                .map(|v| v["vhost_name"].as_str().unwrap())
                .collect();
            assert_eq!(
                uav_names,
                BTreeSet::from(["api.conf", "dot_default.conf", "site_a.conf"])
            );
            assert!(uav_traffic["data"]["default_unmatched"].is_null());
            let uav_site_a = uav_vhosts
                .iter()
                .find(|v| v["vhost_name"] == "site_a.conf")
                .unwrap();
            assert_eq!(
                uav_site_a["requests_total"].as_u64(),
                Some(1),
                "site_a must ONLY see sitea.example.com (never site_b or unattributed lines)"
            );
            let uav_dot = uav_vhosts
                .iter()
                .find(|v| v["vhost_name"] == "dot_default.conf")
                .unwrap();
            assert_eq!(
                uav_dot["requests_total"].as_u64(),
                Some(0),
                "dot_default.conf (`./access.log`) must NOT claim default unmatched traffic"
            );
            assert_eq!(uav_traffic["data"]["summary"]["total_requests"].as_u64(), Some(3));
            assert_eq!(uav_traffic["data"]["lines_parsed"].as_u64(), Some(3));
            assert_eq!(uav_traffic["data"]["summary"]["vhosts_total"].as_u64(), Some(3));

            let (st_uav_deny, _) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node1}/nginx/traffic/logs?vhost=shop.conf"),
                &jwt_user_av,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_uav_deny, StatusCode::FORBIDDEN);

            let (st_uav_logs, uav_logs) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node1}/nginx/traffic/logs"),
                &jwt_user_av,
                ws1,
                None,
            )
            .await;
            assert_eq!(st_uav_logs, StatusCode::OK);
            let uav_log_entries = uav_logs["data"]["entries"].as_array().unwrap();
            assert_eq!(uav_log_entries.len(), 3);
            for e in uav_log_entries {
                let raw = e["raw_line"].as_str().unwrap();
                assert!(!raw.contains("/siteb-private"), "site_b log leaked: {raw}");
                assert!(
                    !raw.contains("/shared-unattributed-secret"),
                    "shared unattributed line leaked: {raw}"
                );
            }
            let log_vhosts: BTreeSet<&str> = uav_log_entries
                .iter()
                .map(|e| e["vhost_name"].as_str().unwrap())
                .collect();
            assert_eq!(log_vhosts, BTreeSet::from(["api.conf", "site_a.conf"]));

            // 2d. User B (0 grants) -> 403 everywhere
            for path in [
                format!("/api/v1/hosts/{node1}/nginx/traffic"),
                format!("/api/v1/hosts/{node1}/nginx/traffic/logs"),
                "/api/v1/metrics/fleet?range=30d".to_owned(),
                "/api/v1/automation/schedules/matrix".to_owned(),
            ] {
                let (st_ub, _) = req_json(&client, Method::GET, &format!("{base}{path}"), &jwt_user_b, ws1, None).await;
                assert_eq!(st_ub, StatusCode::FORBIDDEN, "User B must get 403 on {path}");
            }

            // 2e. User C (ws2 Admin) cross-workspace RLS isolation
            let (st_c_tr, _) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node1}/nginx/traffic"),
                &jwt_admin2,
                ws2,
                None,
            )
            .await;
            assert_eq!(st_c_tr, StatusCode::NOT_FOUND);
            let (st_c_mat, c_mat) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/automation/schedules/matrix"),
                &jwt_admin2,
                ws2,
                None,
            )
            .await;
            assert_eq!(st_c_mat, StatusCode::OK);
            assert_eq!(c_mat["data"]["counts"]["total"].as_u64(), Some(0));

            // 2f. Invalid Alert Escalation combinations -> 400 + Double-Option clear on PUT -> 200
            for bad_payload in [
                json!({
                    "name": "Bad1", "metric_name": "cpu_pct", "operator": "gt", "threshold": 80.0,
                    "window_secs": 60, "severity": "warning",
                    "escalation_after_mins": 10, "escalation_channels": []
                }),
                json!({
                    "name": "Bad2", "metric_name": "cpu_pct", "operator": "gt", "threshold": 80.0,
                    "window_secs": 60, "severity": "warning",
                    "escalation_channels": ["webhook"]
                }),
                json!({
                    "name": "Bad3", "metric_name": "cpu_pct", "operator": "gt", "threshold": 80.0,
                    "window_secs": 60, "severity": "warning",
                    "escalation_after_mins": 0, "escalation_channels": ["webhook"]
                }),
                json!({
                    "name": "Bad4", "metric_name": "cpu_pct", "operator": "gt", "threshold": 80.0,
                    "window_secs": 60, "severity": "warning",
                    "escalation_after_mins": 1441, "escalation_channels": ["webhook"]
                }),
            ] {
                let (st_bad, _) = req_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/alerts/rules"),
                    &jwt_admin1,
                    ws1,
                    Some(bad_payload),
                )
                .await;
                assert_eq!(st_bad, StatusCode::BAD_REQUEST);
            }

            let (st_ok_r, ok_r) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt_admin1,
                ws1,
                Some(json!({
                    "name": "Clearable Escalation", "metric_name": "cpu_pct", "operator": "gt",
                    "threshold": 80.0, "window_secs": 60, "severity": "warning",
                    "escalation_after_mins": 10, "escalation_channels": ["webhook"]
                })),
            )
            .await;
            assert_eq!(st_ok_r, StatusCode::CREATED);
            let rid = ok_r["data"]["id"].as_str().unwrap();
            let (st_clr, clr) = req_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/alerts/rules/{rid}"),
                &jwt_admin1,
                ws1,
                Some(json!({
                    "escalation_after_mins": null,
                    "escalation_channels": []
                })),
            )
            .await;
            assert_eq!(st_clr, StatusCode::OK, "double-option clear: {clr}");
            assert!(clr["data"]["escalation_after_mins"].is_null());
            assert_eq!(clr["data"]["escalation_channels"], json!([]));

            state.shutdown.cancel();
            drop(upstream_listener);
            let _ = tokio::time::timeout(Duration::from_secs(3), site_b_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
            Ok(())
        },
        || async {
            let _ = fs::remove_dir_all(&tmp_root);
            teardown_lifo(
                migrator.clone(),
                vec![ws1, ws2],
                vec![admin1, user_a, user_a_vhost, user_b, admin2],
            )
            .await;
        },
    )
    .await;
}

// =============================================================================
// Class 3: Dual-Replica Escalation Race, Concurrent Ack vs Escalation, 8-Way Parallel 30d/Traffic
// =============================================================================

#[tokio::test]
async fn stage8_m4_class3_concurrency_dual_replica_escalation_and_parallel_30d() {
    let (_, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;

    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    let tmp_root = std::env::temp_dir().join(format!("k8sa-m84-c3-{}", Uuid::new_v4()));

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator,
                ws,
                admin_uid,
                &format!("m84-c3-{ws}@example.test"),
                "admin",
            )
            .await?;

            let now = Utc::now();
            let state = build_s6b_test_state(app_pool.clone(), &app_url, true);
            let app = build_router(state.clone());
            let (addr, server_task) = spawn_http_server(app, state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let jwt = create_test_session_jwt(&migrator, &state, ws, admin_uid).await;
            let client = Client::new();

            let (wh_addr, wh_store, wh_task) =
                spawn_webhook_receiver(state.shutdown.child_token()).await;

            // Create escalation rule
            let (st_r, r_json) = req_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/rules"),
                &jwt,
                ws,
                Some(json!({
                    "name": "Race Rule",
                    "metric_name": "cpu_pct",
                    "operator": "gt",
                    "threshold": 99.0,
                    "window_secs": 60,
                    "severity": "critical",
                    "escalation_after_mins": 5,
                    "escalation_channels": [
                        { "kind": "webhook", "url": format!("http://{wh_addr}/esc") }
                    ]
                })),
            )
            .await;
            assert_eq!(st_r, StatusCode::CREATED);
            let rule_uuid = Uuid::parse_str(r_json["data"]["id"].as_str().unwrap()).unwrap();

            // 3a. Dual-replica concurrent evaluate_workspace_alerts_at race -> EXACTLY 1 webhook
            let inc_race1 = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, $3, $4, 'critical', 'open', 'Dual Replica Race', 'Due now', $5)",
                )
                .bind(inc_race1)
                .bind(ws.as_uuid())
                .bind(rule_uuid)
                .bind(format!("fp-race1-{}", Uuid::new_v4()))
                .bind(now - ChronoDuration::minutes(10))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let barrier2 = Arc::new(Barrier::new(2));
            let notifier = NotifierClient::new_for_test();
            let (res_a, res_b) = tokio::join!(
                {
                    let b = Arc::clone(&barrier2);
                    let st = state.clone();
                    let n = notifier.clone();
                    async move {
                        b.wait().await;
                        evaluate_workspace_alerts_at(&st, &n, ws, now).await
                    }
                },
                {
                    let b = Arc::clone(&barrier2);
                    let st = state.clone();
                    let n = notifier.clone();
                    async move {
                        b.wait().await;
                        evaluate_workspace_alerts_at(&st, &n, ws, now).await
                    }
                }
            );
            let sa = res_a.expect("replica A");
            let sb = res_b.expect("replica B");
            assert_eq!(sa.incidents_escalated + sb.incidents_escalated, 1);
            assert_eq!(sa.notifications_sent + sb.notifications_sent, 1);
            assert_eq!(wh_store.entries.lock().unwrap().len(), 1);

            // 3b. Concurrent ack_incident vs escalation race -> strictly linearizable, zero deadlock
            wh_store.entries.lock().unwrap().clear();
            let inc_race2 = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, $3, $4, 'critical', 'open', 'Ack Race', 'Due now', $5)",
                )
                .bind(inc_race2)
                .bind(ws.as_uuid())
                .bind(rule_uuid)
                .bind(format!("fp-race2-{}", Uuid::new_v4()))
                .bind(now - ChronoDuration::minutes(10))
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let barrier_ack = Arc::new(Barrier::new(2));
            let (ack_res, esc_res) = tokio::join!(
                {
                    let b = Arc::clone(&barrier_ack);
                    let c = client.clone();
                    let url = format!("{base}/api/v1/incidents/{inc_race2}/ack");
                    let j = jwt.clone();
                    async move {
                        b.wait().await;
                        req_json(&c, Method::POST, &url, &j, ws, None).await
                    }
                },
                {
                    let b = Arc::clone(&barrier_ack);
                    let st = state.clone();
                    let n = notifier.clone();
                    async move {
                        b.wait().await;
                        evaluate_workspace_alerts_at(&st, &n, ws, now).await
                    }
                }
            );
            assert_eq!(ack_res.0, StatusCode::OK);
            let esc_summary = esc_res.expect("escalation during ack race");
            let delivered_after_ack = wh_store.entries.lock().unwrap().len();
            assert_eq!(esc_summary.incidents_escalated, delivered_after_ack);
            assert!(delivered_after_ack <= 1);
            let (st_final, final_inc) = req_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/incidents/{inc_race2}"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_final, StatusCode::OK);
            assert_eq!(final_inc["data"]["status"].as_str(), Some("acknowledged"));
            assert_eq!(
                !final_inc["data"]["escalated_at"].is_null(),
                delivered_after_ack == 1
            );

            // 3c. 8-way parallel 30d fleet metrics + live Nginx traffic burst
            let upstream_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let upstream_port = upstream_listener.local_addr().unwrap().port();
            let synth_tok = format!("{}{}", concat!("tok_c3_", "burst_"), "0011223344");
            let (nginx_dir, log_dir, cert_dir, _) =
                write_nginx_fixtures(&tmp_root, upstream_port, now, &synth_tok);
            let (node_burst, tok_burst) =
                create_test_node(&app_pool, ws, "burst-node", RuntimeKind::BareMetal, false).await?;
            let agent_task = spawn_real_sysops_agent(
                (
                    format!("ws://{addr}/api/v1/agents/tunnel"),
                    state.command_verify_pubkey_hex(),
                ),
                tok_burst,
                "burst-node".to_owned(),
                nginx_dir,
                log_dir,
                Some(cert_dir),
                state.shutdown.child_token(),
            );
            wait_node_online(&client, &base, &jwt, ws, node_burst).await;

            let barrier8 = Arc::new(Barrier::new(8));
            let mut handles = Vec::with_capacity(8);
            for i in 0..8 {
                let b = Arc::clone(&barrier8);
                let c = client.clone();
                let j = jwt.clone();
                let url = if i % 2 == 0 {
                    format!("{base}/api/v1/metrics/fleet?range=30d")
                } else {
                    format!("{base}/api/v1/hosts/{node_burst}/nginx/traffic?window_secs=300&probe_upstreams=true")
                };
                handles.push(tokio::spawn(async move {
                    b.wait().await;
                    req_json(&c, Method::GET, &url, &j, ws, None).await
                }));
            }
            for h in handles {
                let (st_p, body_p) = h.await.unwrap();
                assert_eq!(st_p, StatusCode::OK, "parallel 8-way burst failed: {body_p}");
            }

            state.shutdown.cancel();
            drop(upstream_listener);
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), wh_task).await;
            Ok(())
        },
        || async {
            let _ = fs::remove_dir_all(&tmp_root);
            teardown_lifo(migrator.clone(), vec![ws], vec![admin_uid]).await;
        },
    )
    .await;
}
