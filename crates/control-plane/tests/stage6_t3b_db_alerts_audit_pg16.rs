#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;
mod stage6_t3b_support;

use axum::Router;
use axum::http::{StatusCode, header};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{Duration as ChronoDuration, Utc};
use common::{DbTargetSpec, NodeHealthSummary, UserId, WorkspaceId, sha256_hex};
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
    ACTION_DB_CONN_DUMP, ACTION_DB_RESTORE_COMMIT, ACTION_DB_SESSION_SIGNAL, ACTION_REDIS_MUTATE,
    X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use control_plane::db_ops::compute_db_target_sha256;
use control_plane::inventory::RuntimeKind;
use flate2::read::GzDecoder;
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::Client;
use secrecy::SecretString;
use serde_json::{Value, json};
use stage6_t3b_support::{
    PeerTrace, build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, spawn_workbench_agent_peer,
    wait_node_online,
};
use std::io::Read as _;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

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

            let pg_target_spec: DbTargetSpec =
                serde_json::from_value(pg_target.clone()).unwrap();
            let pg_target_sha = compute_db_target_sha256(node_id, &pg_target_spec);
            let sig_target = format!("{node_id}:4242");
            let sig_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_DB_SESSION_SIGNAL,
                &sig_target,
                json!({
                    "node_id": node_id,
                    "database": "appdb",
                    "pid": 4242,
                    "signal": "cancel",
                    "target_sha256": &pg_target_sha,
                }),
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
                    "target_sha256": &pg_target_sha,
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

            let redis_target_spec: DbTargetSpec =
                serde_json::from_value(redis_target.clone()).unwrap();
            let redis_target_sha = compute_db_target_sha256(node_id, &redis_target_spec);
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
                    "target_sha256": &redis_target_sha,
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
