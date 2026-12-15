#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod logs_test_helpers;
mod pg_test_helpers;

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{ErrorCode, LogBatchItem, LogLevel, UserId, WorkspaceId};
use control_plane::auth::WsScope;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::build_router;
use control_plane::inventory::RuntimeKind;
use futures_util::StreamExt;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::AgentDispatcher;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::logs_query::query_files_reverse_8kb;
use k8s_agent::logs_ring::{LOG_RING_SLAB_BYTES, LogRingSlab};
use k8s_agent::logs_watcher::{LogCoalescer, LogProducer, LogSourceSpec, LogTailWatcher};
use k8s_agent::tunnel_client::{TunnelClientConfig, run_tunnel_client};
use logs_test_helpers::{
    TempDirGuard, append_line, assert_ws_rejected, assert_ws_rejected_with_ticket, authed_logs_app,
    get_json, spawn_server,
};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls, live_pg_pools,
    run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::Value;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;

#[test]
fn slab_wraparound_8mib_preserves_intact_utf8_records_and_redacts_secrets() {
    let mut slab = LogRingSlab::new("edge-slab-01").unwrap();
    assert_eq!(slab.raw_slab_bytes().len(), LOG_RING_SLAB_BYTES);

    let base_ts = Utc::now() - ChronoDuration::seconds(120);
    let (mut seq, mut total_written) = (0usize, 0usize);
    let (secret, dsn_pass) = ("SuperSecretToken_998877", "MySecretPgPass_4455");

    while total_written < 8 * 1024 * 1024 + 512 * 1024 {
        let ts = base_ts + ChronoDuration::milliseconds(seq as i64);
        let raw = format!(
            "seq={seq:06} 🚀 Authorization: Bearer {secret} dsn=postgres://svc:{dsn_pass}@10.0.0.5:5432/k8 pad={}",
            "X".repeat(380)
        );
        total_written += raw.len();
        slab.push_and_redact(ts, LogLevel::Warn, "docker:api", &raw);
        seq += 1;
    }

    assert!(slab.len_bytes() <= LOG_RING_SLAB_BYTES && slab.record_count() > 100);
    let raw_mem = String::from_utf8_lossy(slab.raw_slab_bytes());
    assert!(!raw_mem.contains(secret) && !raw_mem.contains(dsn_pass));

    let (items, has_more) = slab.query(None, None, 100);
    assert!(has_more && items.len() == 100);
    for (idx, item) in items.iter().enumerate() {
        let expected_seq = seq - 100 + idx;
        assert!(item.line.starts_with(&format!("seq={expected_seq:06} 🚀 ")));
        assert!(item.line.contains("Bearer [REDACTED]"));
        assert!(
            item.line
                .contains("postgres://svc:[REDACTED]@10.0.0.5:5432/k8")
        );
        assert!(!item.line.contains(secret) && !item.line.contains(dsn_pass));
    }
}

#[test]
fn logrotate_drains_old_fd_tail_before_new_file_and_handles_truncation() {
    let tmp = TempDirGuard::new("k8sagents-logrotate");
    let (log_a, log_a1) = (tmp.path().join("api.log"), tmp.path().join("api.log.1"));
    append_line(&log_a, "2026-11-23T08:00:01Z INFO boot complete");

    let spec = LogSourceSpec {
        path: log_a.clone(),
        source: "docker:api".into(),
    };
    let mut watcher = LogTailWatcher::new("edge-rot-01", vec![spec]).unwrap();
    let mut initial = Vec::new();
    watcher.poll_lines(&mut initial).unwrap();
    assert_eq!(initial.len(), 1);
    assert!(initial[0].line.contains("boot complete"));

    // Append >8KB tail with split secret right before rename A -> A.1, then create new A
    append_line(
        &log_a,
        &format!(
            "2026-11-23T08:00:02Z ERROR tail-before-rotate pad={} Bearer secret_tail_split_8kb",
            "P".repeat(8170)
        ),
    );
    fs::rename(&log_a, &log_a1).unwrap();
    append_line(&log_a, "2026-11-23T08:00:03Z INFO post-rotate-new-file");

    let mut rotated = Vec::new();
    watcher.poll_lines(&mut rotated).unwrap();
    assert_eq!(
        rotated.len(),
        2,
        "expected old tail + new line, got {rotated:?}"
    );
    assert!(
        rotated[0].line.contains("tail-before-rotate")
            && rotated[0].line.contains("Bearer [REDACTED]")
    );
    assert!(
        !rotated[0].line.contains("secret_tail_split_8kb") && rotated[0].level == LogLevel::Error
    );
    assert!(rotated[1].line.contains("post-rotate-new-file"));

    // Truncation reset (copytruncate)
    drop(
        OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&log_a)
            .unwrap(),
    );
    append_line(&log_a, "2026-11-23T08:00:04Z WARN after-truncate");
    let mut after_trunc = Vec::new();
    watcher.poll_lines(&mut after_trunc).unwrap();
    assert_eq!(after_trunc.len(), 1);
    assert!(after_trunc[0].line.contains("after-truncate"));
}

#[test]
fn storm_coalescing_repeated_xn_and_bounded_512_channel_try_send_backpressure() {
    let mut coalescer = LogCoalescer::new();
    let (t0, ts) = (Instant::now(), Utc::now());
    let mk = |off: i64, level: LogLevel, line: String| LogBatchItem {
        ts: ts + ChronoDuration::milliseconds(off),
        node: "edge-storm-01".into(),
        source: "docker:api".into(),
        level,
        line,
    };

    for i in 0..2000 {
        assert!(
            coalescer
                .push(
                    mk(i, LogLevel::Warn, "connection refused to 10.0.0.9".into()),
                    t0
                )
                .is_none()
        );
    }
    let flushed = coalescer
        .push(
            mk(3000, LogLevel::Info, "recovered".into()),
            t0 + Duration::from_millis(500),
        )
        .unwrap();
    assert_eq!(
        flushed.line,
        "connection refused to 10.0.0.9 [repeated x2000]"
    );
    assert_eq!(coalescer.flush_all().unwrap().line, "recovered");

    let telemetry = Arc::new(AgentTelemetryState::new());
    let (producer, mut rx) = LogProducer::new(telemetry.clone());
    for i in 0..1200 {
        let _sent = producer.try_send(mk(i, LogLevel::Info, format!("burst-{i}")));
    }
    assert_eq!(telemetry.dropped_logs_total(), 1200 - 512);
    assert!(
        telemetry
            .render_prometheus_metrics()
            .contains("agent_dropped_logs_total 688")
    );

    let mut drained = 0usize;
    while rx.try_recv().is_ok() {
        drained += 1;
    }
    assert_eq!(drained, 512);
}

#[test]
fn reverse_8kb_memchr_scan_kway_merge_limit_100_and_split_secret_redaction() {
    let tmp = TempDirGuard::new("k8sagents-kway");
    let paths = [
        tmp.path().join("svc.log.2"),
        tmp.path().join("svc.log.1"),
        tmp.path().join("svc.log"),
    ];
    let base = DateTime::parse_from_rfc3339("2026-11-23T08:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let mut files: Vec<_> = paths
        .iter()
        .map(|p| {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(p)
                .unwrap()
        })
        .collect();

    for idx in 0..150usize {
        let ts = (base + ChronoDuration::seconds(idx as i64)).to_rfc3339();
        let line = if idx == 140 {
            format!(
                "{ts} ERROR idx={idx:03} Authorization: Bearer split_8kb_secret_xyz pad={}\n",
                "Z".repeat(260)
            )
        } else {
            format!("{ts} INFO idx={idx:03} pad={}\n", "A".repeat(260))
        };
        files[idx % 3].write_all(line.as_bytes()).unwrap();
    }
    for f in &mut files {
        f.flush().unwrap();
    }

    let sources: Vec<_> = paths
        .into_iter()
        .map(|path| LogSourceSpec {
            path,
            source: "svc".into(),
        })
        .collect();
    let (items, has_more) =
        query_files_reverse_8kb(&sources, None, None, 100, "edge-kway-01").unwrap();
    assert!(has_more && items.len() == 100);
    for (i, item) in items.iter().enumerate() {
        assert!(item.line.contains(&format!("idx={:03}", 50 + i)));
        assert!(!item.line.contains("split_8kb_secret_xyz"));
    }
    assert!(items[140 - 50].line.contains("Bearer [REDACTED]"));
}

#[tokio::test]
async fn live_ws_logs_stream_ticket_gates_query_histogram_and_100ms_200_line_batches() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let uid = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("logs-ws-a-{ws_a}"),
                Some((uid, &format!("logs-u-{ws_a}@example.test"))),
            )
            .await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("logs-ws-b-{ws_b}"), None).await?;
            pg_test_helpers::setup_user_and_member(
                &migrator_pool,
                ws_b,
                uid,
                &format!("logs-u-{ws_a}@example.test"),
                "viewer",
            )
            .await?;
            let (node_id, agent_token) =
                create_test_node(&app_pool, ws_a, "edge-ws-logs", RuntimeKind::Docker, false)
                    .await?;
            let state = build_real_test_state(app_pool.clone(), base_test_config(&app_url, None));
            let hub = Arc::clone(&state.tunnel_hub);
            let addr =
                spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;

            let verify_pk = state.command_verify_pubkey_hex();
            let agent_cfg = Arc::new(
                AgentConfig::from_vars([
                    (
                        "CONTROL_PLANE_URL",
                        format!("ws://{addr}/api/v1/agents/tunnel").as_str(),
                    ),
                    ("AGENT_AUTH_TOKEN", agent_token.as_str()),
                    ("AGENT_HOSTNAME", "edge-ws-logs"),
                    ("AGENT_COMMAND_VERIFY_PUBKEY", verify_pk.as_str()),
                ])
                .unwrap(),
            );
            let telemetry = Arc::new(AgentTelemetryState::new());
            let dispatcher = Arc::new(
                AgentDispatcher::try_from_config(&agent_cfg, telemetry.clone(), vec![]).unwrap(),
            );
            let agent_task = tokio::spawn(run_tunnel_client(
                agent_cfg,
                telemetry.clone(),
                dispatcher.clone(),
                TunnelClientConfig::default(),
                state.shutdown.child_token(),
            ));
            tokio::time::timeout(Duration::from_secs(3), async {
                while !hub.is_connected_in_workspace(ws_a, node_id) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();

            let now = Utc::now();
            dispatcher.ingest_raw_log(
                now - ChronoDuration::seconds(10),
                LogLevel::Error,
                "docker:api",
                "Bearer leak_01",
            );
            dispatcher.ingest_raw_log(
                now - ChronoDuration::seconds(5),
                LogLevel::Warn,
                "docker:api",
                "disk 85%",
            );
            dispatcher.ingest_raw_log(
                now - ChronoDuration::seconds(1),
                LogLevel::Info,
                "docker:api",
                "healthy",
            );

            let app_a = authed_logs_app(&state, uid, ws_a);
            assert_eq!(
                get_json(
                    &app_a,
                    format!("/api/v1/logs/query?node_id={node_id}&limit=101")
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
            assert_eq!(
                get_json(
                    &app_a,
                    format!(
                        "/api/v1/logs/histogram?node_id={node_id}&window_secs=3600&bucket_secs=10"
                    )
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );

            let (cross_st, cross_json) = get_json(
                &authed_logs_app(&state, uid, ws_b),
                format!("/api/v1/logs/query?node_id={node_id}"),
            )
            .await;
            assert_eq!(
                (cross_st, cross_json["error"]["code"].as_str()),
                (StatusCode::NOT_FOUND, Some(ErrorCode::NotFound.as_str()))
            );

            let (ok_st, q_json) = get_json(
                &app_a,
                format!("/api/v1/logs/query?node_id={node_id}&limit=50"),
            )
            .await;
            assert_eq!(ok_st, StatusCode::OK);
            assert_eq!(q_json["data"].as_array().unwrap().len(), 3);
            assert!(
                q_json["data"][0]["line"]
                    .as_str()
                    .unwrap()
                    .contains("Bearer [REDACTED]")
            );

            let (hist_st, h_json) = get_json(
                &app_a,
                format!("/api/v1/logs/histogram?node_id={node_id}&window_secs=60&bucket_secs=10"),
            )
            .await;
            assert_eq!(hist_st, StatusCode::OK);
            let err_sum: u64 = h_json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| b["error_count"].as_u64().unwrap())
                .sum();
            assert_eq!(err_sum, 1);

            let exec_t = issue_ws_ticket(
                &state,
                uid,
                false,
                ws_a,
                None,
                WsScope::Exec,
                false,
                Some("c1"),
            )
            .await
            .unwrap();
            let ws_b_t = issue_ws_ticket(&state, uid, false, ws_b, None, WsScope::Logs, false, None)
                .await
                .unwrap();
            let logs_t = issue_ws_ticket(&state, uid, false, ws_a, None, WsScope::Logs, false, None)
                .await
                .unwrap();

            assert_ws_rejected(
                format!("ws://{addr}/api/v1/logs/stream?node_id={node_id}"),
                401,
            )
            .await;
            assert_ws_rejected(
                format!("ws://{addr}/api/v1/logs/stream?node_id={node_id}&token=fake.jwt.tok"),
                401,
            )
            .await;
            assert_ws_rejected(
                format!(
                    "ws://{addr}/api/v1/logs/stream?node_id={node_id}&ticket={logs_t}&workspace_id={ws_a}"
                ),
                401,
            )
            .await;
            assert_ws_rejected_with_ticket(
                format!("ws://{addr}/api/v1/logs/stream?node_id={node_id}"),
                &logs_t,
                400,
            )
            .await;
            assert_ws_rejected_with_ticket(
                format!("ws://{addr}/api/v1/logs/stream?node_id={node_id}&workspace_id={ws_a}"),
                &exec_t,
                403,
            )
            .await;
            assert_ws_rejected_with_ticket(
                format!("ws://{addr}/api/v1/logs/stream?node_id={node_id}&workspace_id={ws_a}"),
                &ws_b_t,
                403,
            )
            .await;

            let ws_url = format!(
                "ws://{addr}/api/v1/logs/stream?node_id={node_id}&workspace_id={ws_a}&tail_lines=0"
            );
            let mut ws_req = ws_url.clone().into_client_request().unwrap();
            ws_req.headers_mut().insert(
                "sec-websocket-protocol",
                format!("k8sagents-v1, k8sagents-ticket.{logs_t}")
                    .parse()
                    .unwrap(),
            );
            let (mut ws_stream, ws_resp) = connect_async(ws_req).await.unwrap();
            assert_eq!(
                ws_resp
                    .headers()
                    .get("sec-websocket-protocol")
                    .and_then(|v| v.to_str().ok()),
                Some("k8sagents-v1")
            );
            assert_ws_rejected_with_ticket(ws_url, &logs_t, 401).await;

            for i in 0..250 {
                dispatcher.ingest_raw_log(
                    Utc::now(),
                    LogLevel::Info,
                    "docker:api",
                    &format!("stream-{i:03}"),
                );
            }
            let (mut received_items, mut saw_batch) = (0usize, false);
            while received_items < 250 {
                let msg = tokio::time::timeout(Duration::from_secs(2), ws_stream.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                if let Message::Text(txt) = msg {
                    let v: Value = serde_json::from_str(&txt).unwrap();
                    assert_eq!(v["type"], "log_batch");
                    let count = v["items"].as_array().unwrap().len();
                    assert!((1..=200).contains(&count));
                    saw_batch = true;
                    received_items += count;
                }
            }
            assert!(saw_batch && received_items == 250);

            telemetry.inc_dropped_logs(17);
            dispatcher.ingest_raw_log(Utc::now(), LogLevel::Warn, "docker:api", "after-drop");
            let drop_msg = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(Ok(Message::Text(txt))) = ws_stream.next().await {
                        let v: Value = serde_json::from_str(&txt).unwrap();
                        if v["dropped"].as_u64().unwrap_or(0) > 0 {
                            break v;
                        }
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(drop_msg["dropped"].as_u64().unwrap(), 17);

            drop(ws_stream);
            tokio::time::sleep(Duration::from_millis(60)).await;
            let before = telemetry.dropped_logs_total();
            for i in 0..700 {
                dispatcher.ingest_raw_log(
                    Utc::now(),
                    LogLevel::Info,
                    "docker:api",
                    &format!("post-close-{i}"),
                );
            }
            assert_eq!(telemetry.dropped_logs_total(), before);
            state.shutdown.cancel();
            agent_task.await.unwrap();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws_a, ws_b], vec![uid]),
    )
    .await;
}
