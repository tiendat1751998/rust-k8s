#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;
mod wave14a_ha_helpers;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, IncidentId, MetricsBatch, NodeId, NodeMetricsSample, RuleId,
    UserId, WorkspaceId,
};
use control_plane::automation::handle_system_event;
use control_plane::config::RetentionConfig;
use control_plane::db::{
    begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::ha::advisory_leader::{ALL_ADVISORY_LOCKS, AdvisoryLeaderElection};
use control_plane::ha::drain::execute_graceful_drain;
use control_plane::ha::event_bus::publish_system_event;
use control_plane::ha::mesh::{
    HDR_INTERNAL_GENERATION, HDR_INTERNAL_NONCE, HDR_INTERNAL_SIG, HDR_INTERNAL_TS,
    HDR_INTERNAL_WORKSPACE_ID, MeshServerState, MeshVerifier, internal_mesh_router,
};
use control_plane::{AlertSeverity, IncidentEventPayload, SystemEvent, build_router};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use secrecy::SecretString;
use serde_json::json;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use wave14a_ha_helpers::{
    HaReplicaNode, TEST_MESH_SECRET, assert_cross_replica_logs_ws, authed_router_json,
    connect_ha_agent_through_alb, replica_exists, route_row, sign_internal_delete_headers,
    spawn_tcp_alb_proxy,
};

#[tokio::test]
async fn wave14a_two_replica_mesh_rpc_ws_stream_and_chaos_drain() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let email = format!("ha-admin-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("ha-{suffix}"), Some((admin_id, &email))).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;

            let mut rep_a = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            let mut rep_b = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            let jwt = create_test_session_jwt(&migrator_pool, &rep_b.state, admin_id, ws, false).await?;

            // Enroll node via Replica B and connect live k8s-agent through ALB simulator to Replica A
            let router_b = build_router(rep_b.state.clone());
            let (alb_addr, alb_target, alb_shutdown) = spawn_tcp_alb_proxy(rep_a.ext_addr).await;
            let (node_id, dispatcher, agent_cancel, agent_handle) =
                connect_ha_agent_through_alb(&router_b, &jwt, ws, alb_addr).await;

            // Wait until k8s-agent registers route on Replica A
            let gen_a = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some((owner, generation)) = route_row(&app_pool, node_id).await
                        && owner == rep_a.state.replica_id
                    {
                        return generation;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("agent must attach to Replica A");

            // Fleet APIs on Replica B must show connected agent across cluster routes
            let (st_agents, body_agents) = authed_router_json(&router_b, Method::GET, "/api/v1/agents", &jwt, ws, None).await;
            assert_eq!(st_agents, StatusCode::OK);
            assert_eq!(body_agents["data"].as_array().unwrap().len(), 1);
            let (st_hosts, body_hosts) = authed_router_json(&router_b, Method::GET, "/api/v1/hosts", &jwt, ws, None).await;
            assert_eq!(st_hosts, StatusCode::OK);
            assert_eq!(body_hosts["data"][0]["tunnel_connected"], true);
            let (st_ov, body_ov) = authed_router_json(&router_b, Method::GET, "/api/v1/metrics/overview", &jwt, ws, None).await;
            assert_eq!(st_ov, StatusCode::OK);
            assert_eq!(body_ov["data"]["nodes"].as_array().unwrap().len(), 1);

            // Cross-replica RPC from Replica B -> Replica A (:8081 mesh) -> k8s-agent
            let inspect_res = rep_b
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(ws, node_id, AgentCommand::InspectHost {}, Duration::from_secs(5))
                .await
                .expect("HostInspect RPC via Replica B -> Replica A mesh");
            assert!(matches!(inspect_res, AgentResponse::HostInspect(ref info) if info.hostname == "ha-edge-01"));

            // Cross-replica Logs WS stream via Replica B HTTP -> :8081 mesh -> Replica A -> k8s-agent
            assert_cross_replica_logs_ws(rep_b.ext_addr, &jwt, ws, node_id, &dispatcher).await;
            let http = reqwest::Client::new();

            // Push telemetry samples into Replica A ingest buffer before Chaos Drain
            let samples: Vec<NodeMetricsSample> = (0..3)
                .map(|i| NodeMetricsSample {
                    node_id,
                    recorded_at: Utc::now() - chrono::Duration::seconds(i),
                    cpu_pct: 25.0 + i as f32,
                    mem_used_bytes: 1024,
                    mem_total_bytes: 4096,
                    disk_used_bytes: 2048,
                    disk_total_bytes: 8192,
                    net_rx_bytes_sec: 100,
                    net_tx_bytes_sec: 200,
                    load_1m: 0.4,
                    dropped_logs_total: 0,
                })
                .collect();
            rep_a.state.telemetry_ingest.try_enqueue_batch(ws, node_id, MetricsBatch { samples });

            // Switch ALB upstream to Replica B and start graceful drain on Replica A;
            // verify draining peer WS stream termination works before :8081 mesh closes.
            let c_draining = rep_a.state.shutdown.child_token();
            let (drain_stream_id, _drain_guard) =
                rep_a
                    .state
                    .active_ws
                    .register_with_session(ws, admin_id, None, c_draining.clone());
            control_plane::ha::mark_replica_draining(&app_pool, rep_a.state.replica_id)
                .await
                .unwrap();
            let non_draining =
                control_plane::ha::list_active_non_draining_peers(&app_pool, rep_b.state.replica_id)
                    .await
                    .unwrap();
            assert!(!non_draining.iter().any(|p| p.replica_id == rep_a.state.replica_id));
            let active_peers = control_plane::ha::list_active_peers(
                &app_pool,
                rep_b.state.replica_id,
                control_plane::ha::STALE_REPLICA_CLEANUP_SECS,
            )
            .await
            .unwrap();
            assert!(active_peers.iter().any(|p| p.replica_id == rep_a.state.replica_id));
            let (st_term_drain, _) = authed_router_json(
                &router_b,
                Method::DELETE,
                &format!("/api/v1/sessions/terminals/{drain_stream_id}"),
                &jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_term_drain, StatusCode::OK);
            assert!(c_draining.is_cancelled());

            *alb_target.write().unwrap() = rep_b.ext_addr;
            let handles_a = rep_a.drain_handles.take().unwrap();
            let drain_task = tokio::spawn(execute_graceful_drain(handles_a));

            // Immediately: Replica A /readyz == 503 AND /api/v1/agents/tunnel == 503 Retry-After: 2
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let r = http.get(format!("http://{}/readyz", rep_a.ext_addr)).send().await;
                    if let Ok(resp) = r && resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("Replica A /readyz must flip to 503 immediately");

            let reject_tunnel = http
                .get(format!("http://{}/api/v1/agents/tunnel", rep_a.ext_addr))
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .send()
                .await
                .unwrap();
            assert_eq!(reject_tunnel.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
            assert_eq!(reject_tunnel.headers().get("retry-after").unwrap(), "2");

            // Wait for k8s-agent fast-reconnect (Close 1001) to Replica B with generation > gen_a
            let gen_b = tokio::time::timeout(Duration::from_secs(6), async {
                loop {
                    if let Some((owner, generation)) = route_row(&app_pool, node_id).await
                        && owner == rep_b.state.replica_id
                        && generation > gen_a
                    {
                        return generation;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("k8s-agent must fast-reconnect to Replica B");
            assert!(gen_b > gen_a);

            // Wait for Replica A drain to finish cleanly, then verify zero route clobber & zero dropped metrics
            drain_task.await.unwrap();
            assert!(!replica_exists(&app_pool, rep_a.state.replica_id).await);
            assert_eq!(route_row(&app_pool, node_id).await, Some((rep_b.state.replica_id, gen_b)));

            let rpc_after = rep_b
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(ws, node_id, AgentCommand::InspectHost {}, Duration::from_secs(5))
                .await
                .expect("HostInspect RPC on Replica B after Replica A drain");
            assert!(matches!(rpc_after, AgentResponse::HostInspect(_)));

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let metric_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM node_metrics_raw WHERE node_id = $1")
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            let node_status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            assert_eq!(metric_count, 3, "TelemetryIngestBuffer must flush all 3 samples without drops");
            assert_eq!(node_status, "online");

            agent_cancel.cancel();
            let _ = agent_handle.await;
            alb_shutdown.cancel();
            rep_b.shutdown_quietly().await;
            Ok(())
        },
        || async { teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]).await },
    )
    .await;
}

#[tokio::test]
async fn wave14a_mesh_8081_rejects_bad_hmac_expired_ts_and_replayed_nonces() {
    let secret = SecretString::from(TEST_MESH_SECRET.to_owned());
    let hub = Arc::new(control_plane::TunnelHub::new());
    let app = internal_mesh_router(MeshServerState {
        tunnel_hub: hub,
        active_ws: Arc::new(control_plane::ActiveWsRegistry::new()),
        pool: sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused")
            .unwrap(),
        verifier: MeshVerifier::new(Some(secret)),
        shutdown: CancellationToken::new(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();
    let pq = format!("/internal/v1/nodes/{node}?max_generation=1");
    let url = format!("http://{addr}{pq}");
    let client = reqwest::Client::new();

    // 1. Missing headers -> 401
    assert_eq!(
        client.delete(&url).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // 2. Bad HMAC -> 401
    let (ts_ok, ws_s, bad_sig) =
        sign_internal_delete_headers(ws, &pq, Utc::now().timestamp(), "nonce-bad-hmac", true);
    let r2 = client
        .delete(&url)
        .header(HDR_INTERNAL_TS, &ts_ok)
        .header(HDR_INTERNAL_NONCE, "nonce-bad-hmac")
        .header(HDR_INTERNAL_SIG, &bad_sig)
        .header(HDR_INTERNAL_WORKSPACE_ID, &ws_s)
        .header(HDR_INTERNAL_GENERATION, "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);

    // 3. Expired timestamp (-120s) -> 401
    let (ts_old, ws_s, old_sig) = sign_internal_delete_headers(
        ws,
        &pq,
        Utc::now().timestamp() - 120,
        "nonce-expired",
        false,
    );
    let r3 = client
        .delete(&url)
        .header(HDR_INTERNAL_TS, &ts_old)
        .header(HDR_INTERNAL_NONCE, "nonce-expired")
        .header(HDR_INTERNAL_SIG, &old_sig)
        .header(HDR_INTERNAL_WORKSPACE_ID, &ws_s)
        .header(HDR_INTERNAL_GENERATION, "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::UNAUTHORIZED);

    // 4. Valid signed request -> 200, replay with identical nonce -> 401
    let (ts_now, ws_s, good_sig) =
        sign_internal_delete_headers(ws, &pq, Utc::now().timestamp(), "nonce-replay-01", false);
    let r4 = client
        .delete(&url)
        .header(HDR_INTERNAL_TS, &ts_now)
        .header(HDR_INTERNAL_NONCE, "nonce-replay-01")
        .header(HDR_INTERNAL_SIG, &good_sig)
        .header(HDR_INTERNAL_WORKSPACE_ID, &ws_s)
        .header(HDR_INTERNAL_GENERATION, "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status(), StatusCode::OK);

    let r5 = client
        .delete(&url)
        .header(HDR_INTERNAL_TS, &ts_now)
        .header(HDR_INTERNAL_NONCE, "nonce-replay-01")
        .header(HDR_INTERNAL_SIG, &good_sig)
        .header(HDR_INTERNAL_WORKSPACE_ID, &ws_s)
        .header(HDR_INTERNAL_GENERATION, "1")
        .send()
        .await
        .unwrap();
    assert_eq!(r5.status(), StatusCode::UNAUTHORIZED);
    srv.abort();
}

#[tokio::test]
async fn wave14a_advisory_leader_single_leader_and_failover() {
    let Some((_, app_url)) = live_db_urls() else {
        return;
    };
    let pool = build_pg_pool(&app_url).await.unwrap();
    let opts = pool.connect_options().as_ref().clone();

    let el_a = AdvisoryLeaderElection::cluster();
    let el_b = AdvisoryLeaderElection::cluster();
    let tok_a = CancellationToken::new();
    let tok_b = CancellationToken::new();
    let h_a = el_a.spawn_with_interval(opts.clone(), Duration::from_millis(80), tok_a.clone());
    let h_b = el_b.spawn_with_interval(opts, Duration::from_millis(80), tok_b.clone());

    let leader_is_a = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let all_a = ALL_ADVISORY_LOCKS.iter().all(|&id| el_a.is_leader(id));
            let none_b = ALL_ADVISORY_LOCKS.iter().all(|&id| !el_b.is_leader(id));
            if all_a && none_b {
                return true;
            }
            let all_b = ALL_ADVISORY_LOCKS.iter().all(|&id| el_b.is_leader(id));
            let none_a = ALL_ADVISORY_LOCKS.iter().all(|&id| !el_a.is_leader(id));
            if all_b && none_a {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("strictly 1 replica must win all advisory locks");

    // Kill current leader and verify standby fails over automatically
    if leader_is_a {
        tok_a.cancel();
        h_a.await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !ALL_ADVISORY_LOCKS.iter().all(|&id| el_b.is_leader(id)) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("Replica B must acquire advisory leadership on failover");
        tok_b.cancel();
        h_b.await.unwrap();
    } else {
        tok_b.cancel();
        h_b.await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !ALL_ADVISORY_LOCKS.iter().all(|&id| el_a.is_leader(id)) {
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .expect("Replica A must acquire advisory leadership on failover");
        tok_a.cancel();
        h_a.await.unwrap();
    }
}

#[tokio::test]
async fn wave14a_cross_replica_event_bus_and_automation_xact_dedup() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let email = format!("bus-admin-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("bus-{suffix}"), Some((admin_id, &email))).await?;
            let mut rep_a = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            let mut rep_b = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;

            // HaReplicaNode already spawned PgListener on rep_a & rep_b; verify remote delivery & no self-echo
            let mut rx_a = rep_a.state.event_tx.subscribe();
            let mut rx_b = rep_b.state.event_tx.subscribe();
            tokio::time::sleep(Duration::from_millis(200)).await;

            let node_id = NodeId::new_v4();
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash, status) VALUES ($1, $2, 'bus-node', 'bare_metal', $3, 'online')")
                .bind(node_id.as_uuid())
                .bind(ws.as_uuid())
                .bind(format!("tok-bus-{suffix}"))
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();

            let jwt = create_test_session_jwt(&migrator_pool, &rep_a.state, admin_id, ws, false).await?;
            let router_a = build_router(rep_a.state.clone());
            let (st, _) = authed_router_json(
                &router_a,
                Method::POST,
                "/api/v1/automation/playbooks",
                &jwt,
                ws,
                Some(json!({
                    "name": "ha-dedup-inspect",
                    "trigger_kind": "incident",
                    "trigger_filter": { "severity": "critical", "cooldown_secs": 300 },
                    "compiled_command": { "kind": "inspect_host", "node_id": node_id },
                    "pre_approved": true,
                    "enabled": true
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);

            let ev = SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id: ws,
                incident_id: IncidentId::new_v4(),
                rule_id: RuleId::new_v4(),
                node_id: Some(node_id),
                severity: AlertSeverity::Critical,
                fingerprint: format!("ha-fp-{suffix}"),
            });
            publish_system_event(
                &app_pool,
                &rep_a.state.event_tx,
                rep_a.state.replica_id,
                rep_a.state.config.ha.internal_mesh_secret(),
                true,
                ev.clone(),
            )
            .await;

            let got = tokio::time::timeout(Duration::from_secs(3), rx_b.recv())
                .await
                .expect("Replica B must receive pg_notify SystemEvent")
                .unwrap();
            assert_eq!(got, ev);

            // Origin Replica A got the single local send, and skips self-echo from PostgreSQL NOTIFY
            assert_eq!(rx_a.recv().await.unwrap(), ev);
            assert!(
                tokio::time::timeout(Duration::from_millis(250), rx_a.recv())
                    .await
                    .is_err(),
                "Replica A must skip self-echoed pg_notify envelope"
            );

            // Concurrent automation dispatch across Replica A & Replica B fires strictly ONCE
            let (ra, rb) = tokio::join!(
                handle_system_event(&rep_a.state, &ev),
                handle_system_event(&rep_b.state, &ev),
            );
            assert_eq!(ra.unwrap() + rb.unwrap(), 1);

            let mut audit_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let fired_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action IN ('automation.playbook.executed', 'automation.playbook.failed')",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *audit_tx)
            .await
            .unwrap();
            audit_tx.commit().await.unwrap();
            assert_eq!(fired_cnt, 1);

            rep_a.shutdown_quietly().await;
            rep_b.shutdown_quietly().await;
            Ok(())
        },
        || async { teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]).await },
    )
    .await;
}
