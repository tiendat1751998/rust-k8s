#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::{
    net::SocketAddr,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use axum::{Extension, Router};
use chrono::{DateTime, Datelike, Duration as ChronoDuration, TimeZone, Timelike, Utc};
use common::{NodeId, NodeMetricsSample, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{
    begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::inventory::{
    HeartbeatTiming, InMemoryNodeRecord, InMemoryNodeStore, NodeStatus, RuntimeKind,
};
use control_plane::telemetry::ingest::{
    QueuedMetricSample, TelemetryIngestBuffer, flush_workspace_samples,
};
use control_plane::telemetry::queries::{
    MetricsRange, NodeMetricsSummary, OverviewMetricsResponse, TelemetryTier,
    aggregate_overview_metrics, query_node_window_at,
};
use control_plane::telemetry::rollup::{rollup_and_maintain_once, rollup_workspace_window};
use control_plane::{AppState, EphemeralTokenStore, TunnelHub, build_router, build_router_with};
use k8s_agent::config::AgentConfig;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::telemetry_proc::{ProcCollector, parse_df_posix_output};
use k8s_agent::tunnel_client::{AgentDispatcher, TunnelClientConfig, connect_once};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> Arc<AppConfig> {
    let vars = [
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
    ];
    Arc::new(AppConfig::from_vars(vars).unwrap())
}

fn make_in_memory_state(store: Arc<InMemoryNodeStore>) -> (AppState, Arc<TunnelHub>) {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(200))
        .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")
        .unwrap();
    let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let (event_tx, _rx) = broadcast::channel(32);
    let hub = Arc::new(TunnelHub::new_in_memory(store, HeartbeatTiming::default()));
    let cfg = test_config();
    let state = AppState {
        pool,
        config: cfg.clone(),
        crypto: Arc::new(control_plane::EnvelopeCipher::from_config(&cfg).unwrap()),
        jwt_keys: Arc::new(control_plane::auth::JwtKeys::from_config(&cfg).unwrap()),
        audit_chain_key: Arc::new(control_plane::db::AuditChainKey::derive_from_config(&cfg)),
        readiness,
        tunnel_liveness: Arc::new(AtomicBool::new(true)),
        tunnel_hub: hub.clone(),
        ephemeral_tokens: Arc::new(EphemeralTokenStore::new()),
        active_ws: Arc::new(control_plane::ws_registry::ActiveWsRegistry::new()),
        event_tx,
        telemetry_ingest: TelemetryIngestBuffer::new(),
        shutdown: CancellationToken::new(),
    };
    (state, hub)
}

fn mk_sample(
    node_id: NodeId,
    recorded_at: DateTime<Utc>,
    cpu_pct: f32,
    mem: i64,
) -> NodeMetricsSample {
    NodeMetricsSample {
        node_id,
        recorded_at,
        cpu_pct,
        mem_used_bytes: mem,
        mem_total_bytes: 8_000_000,
        disk_used_bytes: 12_000_000,
        disk_total_bytes: 50_000_000,
        net_rx_bytes_sec: 400,
        net_tx_bytes_sec: 500,
        load_1m: 0.9,
        dropped_logs_total: 1,
    }
}

fn qm(
    ws: WorkspaceId,
    checked_at: DateTime<Utc>,
    nid: NodeId,
    ts: DateTime<Utc>,
    cpu: f32,
    mem: i64,
) -> QueuedMetricSample {
    QueuedMetricSample {
        workspace_id: ws,
        checked_at,
        sample: mk_sample(nid, ts, cpu, mem),
    }
}

fn mk_summary(
    hostname: &str,
    status: &str,
    cpu: Option<f32>,
    chk: Option<DateTime<Utc>>,
) -> NodeMetricsSummary {
    let on = cpu.is_some();
    NodeMetricsSummary {
        node_id: NodeId::new_v4(),
        hostname: hostname.to_owned(),
        runtime_kind: "docker".to_owned(),
        status: status.to_owned(),
        cpu_pct: cpu,
        mem_used_bytes: on.then_some(2_000),
        mem_total_bytes: on.then_some(8_000),
        disk_used_bytes: on.then_some(5_000),
        disk_total_bytes: on.then_some(10_000),
        net_rx_bytes_sec: on.then_some(100),
        net_tx_bytes_sec: on.then_some(200),
        load_1m: on.then_some(0.5),
        tunnel_rtt_ms: on.then_some(2),
        checked_at: chk,
    }
}

async fn get_json_authed(app: &Router, uri: &str, jwt: &str, ws: &str) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header("x-workspace-id", ws)
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn write_proc_fixtures(dir: &std::path::Path, cpu: &str, mem: &str, net: &str, load: &str) {
    std::fs::create_dir_all(dir.join("net")).unwrap();
    std::fs::write(dir.join("stat"), format!("{cpu}\nintr 0\n")).unwrap();
    std::fs::write(dir.join("meminfo"), mem).unwrap();
    std::fs::write(dir.join("net").join("dev"), net).unwrap();
    std::fs::write(dir.join("loadavg"), load).unwrap();
}

#[test]
fn proc_collector_parses_fixtures_clamps_deltas_excludes_lo_and_reuses_buffers() {
    let base = std::env::temp_dir().join(format!("k8sagent-proc-test-{}", Uuid::new_v4()));
    write_proc_fixtures(
        &base,
        "cpu  100 10 50 800 40 0 0 0 0 0",
        "MemTotal: 8000000 kB\nMemFree: 500000 kB\nMemAvailable: 3000000 kB\nBuffers: 200000 kB\nCached: 800000 kB\n",
        "Inter-|\n face |\n  lo: 99999999 100 0 0 0 0 0 0 99999999 100 0 0 0 0 0 0\n  eth0: 1000 10 0 0 0 0 0 0 2000 10 0 0 0 0 0 0\n  eth1: 500 5 0 0 0 0 0 0 1000 5 0 0 0 0 0 0\n",
        "1.25 0.90 0.75 2/300 4211\n",
    );

    let mut collector =
        ProcCollector::with_disk_reader(base.clone(), std::path::PathBuf::from("/"), |_| {
            (25_000_000_000, 100_000_000_000)
        });
    let (t0, w0) = (Instant::now(), Utc::now());
    let s0 = collector.collect_sample_at(w0, t0, 3).unwrap();
    assert_eq!(s0.cpu_pct, 0.0);
    assert_eq!(s0.mem_total_bytes, 8_000_000 * 1024);
    assert_eq!(s0.mem_used_bytes, 5_000_000 * 1024);
    assert_eq!(
        (s0.disk_used_bytes, s0.disk_total_bytes),
        (25_000_000_000, 100_000_000_000)
    );
    assert_eq!((s0.net_rx_bytes_sec, s0.net_tx_bytes_sec), (0, 0));
    assert!((s0.load_1m - 1.25).abs() < 0.001);
    assert_eq!(s0.dropped_logs_total, 3);

    write_proc_fixtures(
        &base,
        "cpu  280 20 100 1500 90 5 5 0 50 10",
        "MemTotal: 8000000 kB\nMemFree: 1000000 kB\nBuffers: 500000 kB\nCached: 1500000 kB\n",
        "Inter-|\n face |\n  lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n  eth0: 5000 20 0 0 0 0 0 0 10000 20 0 0 0 0 0 0\n  eth1: 1500 10 0 0 0 0 0 0 3000 10 0 0 0 0 0 0\n",
        "2.50 1.40 1.10 3/310 4299\n",
    );
    let (sec10, u10) = (ChronoDuration::seconds(10), Duration::from_secs(10));
    let s1 = collector
        .collect_sample_at(w0 + sec10, t0 + u10, 7)
        .unwrap();
    assert!((s1.cpu_pct - 25.0).abs() < 0.01);
    assert_eq!(s1.mem_used_bytes, 5_000_000 * 1024);
    assert_eq!((s1.net_rx_bytes_sec, s1.net_tx_bytes_sec), (500, 1000));

    let s2 = collector
        .collect_sample_at(w0 + sec10 * 2, t0 + u10 * 2, 7)
        .unwrap();
    assert_eq!(s2.cpu_pct, 0.0);

    write_proc_fixtures(
        &base,
        "cpu  10 0 5 100 0 0 0 0",
        "MemTotal: 8000000 kB\nMemAvailable: 4000000 kB\n",
        "Inter-|\n face |\n  eth0: 100 1 0 0 0 0 0 0 200 1 0 0 0 0 0 0\n",
        "0.10 0.10 0.10 1/100 10\n",
    );
    let s3 = collector
        .collect_sample_at(w0 + sec10 * 3, t0 + u10 * 3, 7)
        .unwrap();
    assert_eq!(
        (s3.cpu_pct, s3.net_rx_bytes_sec, s3.net_tx_bytes_sec),
        (0.0, 0, 0)
    );

    let df_out = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/nvme0n1p2 104857600 41943040 57671680 43% /\n";
    assert_eq!(
        parse_df_posix_output(df_out),
        Some((41_943_040 * 1024, 104_857_600 * 1024))
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn overview_honest_nulls_and_range_routing_unit_invariants() {
    for raw in ["15m", "1h", "6h"] {
        assert_eq!(MetricsRange::parse(raw).unwrap().tier(), TelemetryTier::Raw);
    }
    for raw in ["24h", "7d", "30d"] {
        assert_eq!(
            MetricsRange::parse(raw).unwrap().tier(),
            TelemetryTier::Rollup1m
        );
    }
    assert!(MetricsRange::parse("invalid").is_err());

    let t1 = Utc::now();
    let ov: OverviewMetricsResponse = aggregate_overview_metrics(vec![
        mk_summary("online-a", "online", Some(40.0), Some(t1)),
        mk_summary(
            "offline-b",
            "offline",
            None,
            Some(t1 - ChronoDuration::minutes(10)),
        ),
    ]);
    assert_eq!(
        (ov.total_nodes, ov.online_nodes, ov.offline_nodes),
        (2, 1, 1)
    );
    assert_eq!(ov.avg_cpu_pct, Some(40.0));
    assert_eq!(
        (ov.total_mem_used_bytes, ov.total_mem_total_bytes),
        (Some(2_000), Some(8_000))
    );
    let json_val = serde_json::to_value(&ov).unwrap();
    assert!(
        json_val["nodes"][0]["cpu_pct"].is_null(),
        "offline sorted first"
    );

    let all_offline = aggregate_overview_metrics(vec![ov.nodes[0].clone()]);
    assert_eq!(all_offline.avg_cpu_pct, None);
    assert_eq!(all_offline.total_mem_used_bytes, None);
    assert_eq!(all_offline.total_mem_total_bytes, None);
    assert_eq!(all_offline.checked_at, None);
}

#[tokio::test]
async fn agent_watch_overwrites_when_disconnected_and_forwards_metrics_batch_over_tunnel() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let token = generate_agent_token(ws);
    store.insert(InMemoryNodeRecord {
        id: node_id,
        workspace_id: ws,
        cluster_id: None,
        hostname: "edge-telemetry-01".into(),
        runtime_kind: RuntimeKind::BareMetal,
        agent_token_hash: hex::encode(Sha256::digest(token.as_bytes())),
        agent_version: None,
        os_arch: None,
        status: NodeStatus::Offline,
        host_shell_enabled: false,
        last_heartbeat_at: None,
        checked_at: None,
        metadata: json!({}),
    });

    let (state, hub) = make_in_memory_state(store);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let srv_shutdown = state.shutdown.child_token();
    let srv_app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, srv_app)
            .with_graceful_shutdown(srv_shutdown.cancelled_owned())
            .await;
    });

    let telemetry = Arc::new(AgentTelemetryState::new());
    let dummy_id = NodeId::from_uuid(Uuid::nil());
    telemetry.publish_metrics_sample(mk_sample(dummy_id, Utc::now(), 10.0, 100));
    telemetry.publish_metrics_sample(mk_sample(dummy_id, Utc::now(), 62.5, 200));
    assert_eq!(telemetry.latest_metrics_sample().unwrap().cpu_pct, 62.5);

    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let vars = [
        ("CONTROL_PLANE_URL", ws_url),
        ("AGENT_AUTH_TOKEN", token),
        ("AGENT_HOSTNAME", "edge-telemetry-01".into()),
    ];
    let agent_cfg = Arc::new(AgentConfig::from_vars(vars).unwrap());
    let (cfg, tel, shut) = (
        agent_cfg.clone(),
        telemetry.clone(),
        state.shutdown.child_token(),
    );
    let client_task = tokio::spawn(async move {
        let d = Arc::new(AgentDispatcher::from_config(&cfg));
        connect_once(&cfg, tel, d, TunnelClientConfig::default(), shut).await
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while !hub.is_connected_in_workspace(ws, node_id) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    telemetry.publish_metrics_sample(mk_sample(NodeId::new_v4(), Utc::now(), 77.5, 400));

    let mut rx = state.telemetry_ingest.take_receiver().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(item) = rx.recv().await {
            assert_eq!((item.workspace_id, item.sample.node_id), (ws, node_id));
            if (item.sample.cpu_pct - 77.5).abs() < 0.01 {
                break;
            }
        }
    })
    .await
    .unwrap();

    let authed_app = build_router_with(
        state.clone(),
        control_plane::telemetry::router()
            .layer(Extension(WorkspaceContext {
                workspace_id: ws,
                role: WorkspaceRole::Viewer,
            }))
            .layer(Extension(AuthUser {
                user_id: UserId::new_v4(),
                is_superadmin: false,
                session_id: None,
            })),
        Router::new(),
    );
    let bad_range = authed_app
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/metrics/nodes/{node_id}?range=invalid"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_range.status(), StatusCode::BAD_REQUEST);
    let err_json: Value =
        serde_json::from_slice(&to_bytes(bad_range.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(err_json["error"]["code"], "INVALID_INPUT");

    state.shutdown.cancel();
    let _ = client_task.await;
}

#[tokio::test]
async fn pg16_unnest_ingest_idempotent_rollup_overview_nulls_and_range_tiers() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let (suffix, ws, user_id) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("tel-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("tel-{suffix}"), Some((user_id, &email))).await?;

            let now = Utc::now();
            ensure_upcoming_partitions(&migrator_pool, now, &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;

            let (n_online, n_offline) = (NodeId::new_v4(), NodeId::new_v4());
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash, status, checked_at) \
                 VALUES ($1, $2, 'online-01', 'docker', $3, 'online', $5), \
                        ($4, $2, 'offline-02', 'bare_metal', $6, 'offline', $7)",
            )
            .bind(n_online.as_uuid()).bind(ws.as_uuid()).bind(format!("tok-on-{suffix}"))
            .bind(n_offline.as_uuid()).bind(now).bind(format!("tok-off-{suffix}"))
            .bind(now - ChronoDuration::minutes(15))
            .execute(&mut *tx).await.map_err(|e| format!("insert nodes: {e}"))?;
            tx.commit().await.unwrap();

            let completed_min = Utc.with_ymd_and_hms(now.year(), now.month(), now.day(), now.hour(), now.minute(), 0).unwrap()
                - ChronoDuration::minutes(2);
            let samples = vec![
                qm(ws, now, n_online, completed_min + ChronoDuration::seconds(10), 30.0, 2_000_000),
                qm(ws, now, n_online, completed_min + ChronoDuration::seconds(40), 50.0, 4_000_000),
                qm(ws, now, n_offline, now - ChronoDuration::seconds(30), 99.0, 7_000_000),
                qm(ws, now, n_online, now - ChronoDuration::seconds(10), 60.0, 3_000_000),
            ];
            assert_eq!(flush_workspace_samples(&app_pool, ws, &samples).await.map_err(|e| format!("unnest: {e}"))?, 4);

            for _ in 0..2 {
                rollup_workspace_window(&app_pool, ws, completed_min - ChronoDuration::minutes(5), completed_min + ChronoDuration::minutes(1))
                    .await.map_err(|e| format!("rollup: {e}"))?;
            }
            rollup_and_maintain_once(&app_pool, Some(&migrator_pool), now, &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("maintain: {e}"))?;

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let r1m = sqlx::query("SELECT cpu_avg_pct, cpu_max_pct, mem_avg_bytes, sample_count FROM node_metrics_1m WHERE workspace_id = $1 AND node_id = $2 AND bucket_at = $3")
                .bind(ws.as_uuid()).bind(n_online.as_uuid()).bind(completed_min)
                .fetch_one(&mut *tx).await.map_err(|e| format!("fetch 1m: {e}"))?;
            tx.commit().await.unwrap();
            assert!((r1m.try_get::<f32, _>("cpu_avg_pct").unwrap() - 40.0).abs() < 0.01);
            assert!((r1m.try_get::<f32, _>("cpu_max_pct").unwrap() - 50.0).abs() < 0.01);
            assert_eq!(r1m.try_get::<i64, _>("mem_avg_bytes").unwrap(), 3_000_000);
            assert_eq!(r1m.try_get::<i32, _>("sample_count").unwrap(), 2);

            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(app_pool.clone(), test_config(), readiness, Arc::new(AtomicBool::new(true)), CancellationToken::new()).unwrap();
            let app = build_router(state.clone());
            let jwt = create_test_session_jwt(&app_pool, &state, user_id, ws, false).await?;

            let (ov_st, ov_json) = get_json_authed(&app, "/api/v1/metrics/overview", &jwt, &ws.to_string()).await;
            assert_eq!((ov_st, ov_json["data"]["total_nodes"].as_i64(), ov_json["data"]["online_nodes"].as_i64()), (StatusCode::OK, Some(2), Some(1)));
            assert_eq!(ov_json["data"]["avg_cpu_pct"], 60.0);
            let off_row = ov_json["data"]["nodes"].as_array().unwrap().iter().find(|n| n["hostname"] == "offline-02").unwrap();
            assert!(off_row["cpu_pct"].is_null() && off_row["mem_used_bytes"].is_null() && !off_row["checked_at"].is_null());

            let (st1, r1h) = get_json_authed(&app, &format!("/api/v1/metrics/nodes/{n_online}?range=1h"), &jwt, &ws.to_string()).await;
            assert_eq!((st1, r1h["data"]["source_table"].as_str()), (StatusCode::OK, Some("node_metrics_raw")));
            assert_eq!(r1h["data"]["points"].as_array().unwrap().len(), 3);

            let (st7, r7d) = get_json_authed(&app, &format!("/api/v1/metrics/nodes/{n_online}?range=7d"), &jwt, &ws.to_string()).await;
            assert_eq!((st7, r7d["data"]["source_table"].as_str()), (StatusCode::OK, Some("node_metrics_1m")));
            assert!(!r7d["data"]["points"].as_array().unwrap().is_empty());

            let win = query_node_window_at(&app_pool, ws, n_online, now, 3600).await.unwrap();
            assert_eq!(win.len(), 3);

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![user_id]),
    )
    .await;
}
