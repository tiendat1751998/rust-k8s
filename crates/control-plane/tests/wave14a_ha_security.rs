#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;
mod wave14a_ha_helpers;

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::http::{Method, StatusCode};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, IncidentId, NodeId,
    RuleId, SecretRefName, UserId, WorkspaceId,
};
use control_plane::automation::handle_system_event;
use control_plane::db::{begin_workspace_tx, build_pg_pool, run_migrations};
use control_plane::ha::advisory_leader::{
    ALL_ADVISORY_LOCKS, AdvisoryLeaderElection, LOCK_AUDIT_SIEM,
};
use control_plane::ha::drain::execute_graceful_drain;
use control_plane::ha::mesh::{
    HDR_INTERNAL_GENERATION, HDR_INTERNAL_NONCE, HDR_INTERNAL_SIG, HDR_INTERNAL_TS,
    HDR_INTERNAL_WORKSPACE_ID, MeshClient, MeshServerState, MeshVerifier, bind_mesh_listener,
    serve_mesh,
};
use control_plane::ha::try_claim_event_xact_lock;
use control_plane::{AlertSeverity, IncidentEventPayload, SystemEvent, build_router};
use k8s_agent::config::AgentConfig;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::{
    CommandHandler, SessionEndReason, TunnelClientConfig, connect_once,
};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use wave14a_ha_helpers::{
    HaReplicaNode, TEST_MESH_SECRET, authed_router_json, route_row, sign_internal_delete_headers,
};

struct CaptureRestoreHandler {
    captured: StdMutex<Option<(String, Option<String>)>>,
}

impl CommandHandler for CaptureRestoreHandler {
    async fn handle_command(
        &self,
        _stream_id: u64,
        cmd: AgentCommand,
        _outbound: mpsc::Sender<common::TunnelFrame>,
    ) -> AgentResponse {
        match cmd {
            AgentCommand::RunRestore {
                x25519_private_key,
                presigned_get_url,
                ..
            } => {
                *self.captured.lock().unwrap() = Some((
                    x25519_private_key.expose_secret().to_owned(),
                    presigned_get_url
                        .as_ref()
                        .map(|u| u.expose_secret().to_owned()),
                ));
                AgentResponse::CommandOk {
                    message: Some("restore-ok".into()),
                    detail: None,
                }
            }
            other => AgentResponse::CommandOk {
                message: Some(format!("unexpected:{other:?}")),
                detail: None,
            },
        }
    }
}

async fn spawn_capture_agent(
    ext_addr: std::net::SocketAddr,
    token: &str,
    hostname: &str,
    handler: Arc<CaptureRestoreHandler>,
) -> (
    CancellationToken,
    tokio::task::JoinHandle<Result<SessionEndReason, k8s_agent::tunnel_client::TunnelConnectError>>,
) {
    let cfg = Arc::new(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                format!("ws://{ext_addr}/api/v1/agents/tunnel").as_str(),
            ),
            ("AGENT_AUTH_TOKEN", token),
            ("AGENT_HOSTNAME", hostname),
        ])
        .unwrap(),
    );
    let cancel = CancellationToken::new();
    let cancel_bg = cancel.clone();
    let h = tokio::spawn(async move {
        connect_once(
            &cfg,
            Arc::new(AgentTelemetryState::new()),
            handler,
            TunnelClientConfig::default(),
            cancel_bg,
        )
        .await
    });
    (cancel, h)
}

async fn send_signed_del(
    http: &reqwest::Client,
    addr: std::net::SocketAddr,
    ws: WorkspaceId,
    pq: &str,
    ts: i64,
    nonce: &str,
) -> StatusCode {
    let (ts_s, ws_s, sig) = sign_internal_delete_headers(ws, pq, ts, nonce, false);
    http.delete(format!("http://{addr}{pq}"))
        .header(HDR_INTERNAL_TS, &ts_s)
        .header(HDR_INTERNAL_NONCE, nonce)
        .header(HDR_INTERNAL_SIG, &sig)
        .header(HDR_INTERNAL_WORKSPACE_ID, &ws_s)
        .header(HDR_INTERNAL_GENERATION, "1")
        .send()
        .await
        .unwrap()
        .status()
}

#[tokio::test]
async fn wave14a_security_mesh_8081_hardening_skew_overflow_and_limits() {
    let secret = SecretString::from(TEST_MESH_SECRET.to_owned());
    let hub = Arc::new(control_plane::TunnelHub::new());
    let shutdown = CancellationToken::new();
    let (listener, addr) = bind_mesh_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let state = MeshServerState {
        tunnel_hub: hub,
        active_ws: Arc::new(control_plane::ActiveWsRegistry::new()),
        pool: sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1/unused")
            .unwrap(),
        verifier: MeshVerifier::new(Some(secret)),
        shutdown: shutdown.clone(),
    };
    let srv = tokio::spawn(serve_mesh(
        listener,
        state,
        shutdown.clone(),
        Duration::from_secs(5),
    ));

    let (ws, node, http) = (
        WorkspaceId::new_v4(),
        NodeId::new_v4(),
        reqwest::Client::new(),
    );
    let pq_del = format!("/internal/v1/nodes/{node}?max_generation=1");

    // 1. i64::MIN timestamp must reject cleanly (401, no arithmetic overflow panic)
    assert_eq!(
        send_signed_del(&http, addr, ws, &pq_del, i64::MIN, "nonce-i64-min").await,
        StatusCode::UNAUTHORIZED
    );

    // 2. +28s future-skewed request succeeds once and replay rejects with 401
    let future_ts = Utc::now().timestamp() + 28;
    assert_eq!(
        send_signed_del(&http, addr, ws, &pq_del, future_ts, "nonce-fut-28").await,
        StatusCode::OK
    );
    assert_eq!(
        send_signed_del(&http, addr, ws, &pq_del, future_ts, "nonce-fut-28").await,
        StatusCode::UNAUTHORIZED
    );

    // 3. Invalid query BEFORE HMAC returns 401 (no pre-auth parser leak)
    let bad_q = http
        .delete(format!(
            "http://{addr}/internal/v1/nodes/{node}?max_generation=not_an_int"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_q.status(), StatusCode::UNAUTHORIZED);

    // 4. Signed generation header mismatch against ?max_generation=99 returns 401
    let pq_mismatch = format!("/internal/v1/nodes/{node}?max_generation=99");
    assert_eq!(
        send_signed_del(
            &http,
            addr,
            ws,
            &pq_mismatch,
            Utc::now().timestamp(),
            "nonce-gen-mm"
        )
        .await,
        StatusCode::UNAUTHORIZED
    );

    // 5. > 1 MiB body limit returns 413 Payload Too Large over hardened Hyper
    let r_big = http
        .post(format!("http://{addr}/internal/v1/nodes/{node}/rpc"))
        .body(vec![b'a'; 1024 * 1024 + 256])
        .send()
        .await
        .unwrap();
    assert_eq!(r_big.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 6. MeshClient validates internal_url before dialing
    let mesh_client =
        MeshClient::new(Some(SecretString::from(TEST_MESH_SECRET.to_owned()))).unwrap();
    let err = mesh_client
        .fence_node("http://user:pass@127.0.0.1:8081", ws, node, 1)
        .await
        .unwrap_err();
    assert_eq!(err.status(), StatusCode::BAD_REQUEST);

    shutdown.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn wave14a_cross_replica_run_restore_preserves_secrets_and_300s_timeout() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let email = format!("restore-ha-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("rha-{suffix}"),
                Some((admin_id, &email)),
            )
            .await?;
            let mut rep_a = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            let mut rep_b = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            let jwt =
                create_test_session_jwt(&migrator_pool, &rep_b.state, admin_id, ws, false).await?;

            let router_b = build_router(rep_b.state.clone());
            let (st, tok_resp) = authed_router_json(
                &router_b,
                Method::POST,
                "/api/v1/agents/tokens",
                &jwt,
                ws,
                Some(json!({ "hostname": "ha-restore-01", "runtime_kind": "docker" })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let node_id: NodeId = tok_resp["data"]["node_id"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let token = tok_resp["data"]["token"].as_str().unwrap().to_owned();

            let handler = Arc::new(CaptureRestoreHandler {
                captured: StdMutex::new(None),
            });
            let (agent_cancel, agent_handle) =
                spawn_capture_agent(rep_a.ext_addr, &token, "ha-restore-01", handler.clone()).await;

            tokio::time::timeout(Duration::from_secs(5), async {
                while route_row(&app_pool, node_id).await.is_none() {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
            })
            .await
            .expect("agent must register route on Replica A");

            let priv_key = "AGE-SECRET-KEY-1CROSSREPLICARESTOREKEY999";
            let presigned = "https://s3.example.com/archive.tar.zst.age?X-Amz-Signature=1234abcd";
            let cmd = AgentCommand::RunRestore {
                run_id: BackupRunId::new_v4(),
                source_run_id: BackupRunId::new_v4(),
                driver: BackupDriver::Postgres,
                target_path_or_db: "k8sagents".to_owned(),
                secret_ref: SecretRefName::parse("env:PG_DSN").unwrap(),
                dest_kind: BackupDestKind::S3Worm,
                artifact_uri: "s3://worm-bucket/archive.tar.zst.age".to_owned(),
                dry_run: true,
                x25519_private_key: SecretString::from(priv_key.to_owned()),
                presigned_get_url: Some(SecretString::from(presigned.to_owned())),
                expected_sha256_manifest: Some("b".repeat(64)),
            };

            let resp = rep_b
                .state
                .tunnel_hub
                .dispatch_rpc_in_workspace(ws, node_id, cmd, Duration::from_secs(300))
                .await
                .expect("cross-replica RunRestore over :8081 with 300s timeout must succeed");
            assert!(matches!(resp, AgentResponse::CommandOk { .. }));

            let seen = handler.captured.lock().unwrap().clone().unwrap();
            assert_eq!(seen.0, priv_key);
            assert_eq!(seen.1.as_deref(), Some(presigned));

            agent_cancel.cancel();
            let _ = agent_handle.await;
            rep_a.shutdown_quietly().await;
            rep_b.shutdown_quietly().await;
            Ok(())
        },
        || async { teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]).await },
    )
    .await;
}

#[tokio::test]
async fn wave14a_forged_pg_notify_rejected_planned_drain_no_offline_and_skipped_unapproved_dedup() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let email = format!("sec-bus-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("sbus-{suffix}"), Some((admin_id, &email))).await?;
            let mut rep_a = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            let jwt = create_test_session_jwt(&migrator_pool, &rep_a.state, admin_id, ws, false).await?;
            let mut bus_rx = rep_a.state.event_tx.subscribe();
            tokio::time::sleep(Duration::from_millis(150)).await;

            // 1. Forged pg_notify without valid HMAC must NOT be emitted on event_tx
            let forged = json!({
                "origin_replica_id": Uuid::new_v4(),
                "event": { "NodeOnline": { "workspace_id": ws, "node_id": NodeId::new_v4() } },
                "sig": "deadbeef".repeat(8)
            })
            .to_string();
            sqlx::query("SELECT pg_notify('k8sagents_events', $1)")
                .bind(&forged)
                .execute(&app_pool)
                .await
                .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(250), bus_rx.recv())
                    .await
                    .is_err(),
                "forged pg_notify envelope must be rejected fail-closed"
            );

            // 2. Advisory leader includes LOCK_AUDIT_SIEM held exclusively by rep_a until drain
            assert!(ALL_ADVISORY_LOCKS.contains(&LOCK_AUDIT_SIEM));
            tokio::time::timeout(Duration::from_secs(3), async {
                while !rep_a.state.advisory_leader.is_leader(LOCK_AUDIT_SIEM) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("rep_a must acquire LOCK_AUDIT_SIEM");
            let opts = app_pool.connect_options().as_ref().clone();
            let standby_el = AdvisoryLeaderElection::cluster();
            let el_tok = CancellationToken::new();
            let el_h = standby_el.spawn_with_interval(opts, Duration::from_millis(60), el_tok.clone());
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(!standby_el.is_leader(LOCK_AUDIT_SIEM));

            // 3. Planned drain CAS-deletes node_tunnel_routes WITHOUT false NodeOffline or status='offline'
            let router_a = build_router(rep_a.state.clone());
            let (st_tok, tok_resp) = authed_router_json(
                &router_a,
                Method::POST,
                "/api/v1/agents/tokens",
                &jwt,
                ws,
                Some(json!({ "hostname": "drain-no-offline", "runtime_kind": "docker" })),
            )
            .await;
            assert_eq!(st_tok, StatusCode::CREATED);
            let node_id: NodeId = tok_resp["data"]["node_id"].as_str().unwrap().parse().unwrap();
            let token = tok_resp["data"]["token"].as_str().unwrap().to_owned();

            let handler = Arc::new(CaptureRestoreHandler {
                captured: StdMutex::new(None),
            });
            let (agent_cancel, agent_handle) =
                spawn_capture_agent(rep_a.ext_addr, &token, "drain-no-offline", handler).await;

            tokio::time::timeout(Duration::from_secs(3), async {
                while route_row(&app_pool, node_id).await.is_none() {
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .unwrap();
            // Drain the initial NodeOnline event
            let _ = tokio::time::timeout(Duration::from_secs(2), bus_rx.recv()).await;

            execute_graceful_drain(rep_a.drain_handles.take().unwrap()).await;
            tokio::time::timeout(Duration::from_secs(3), async {
                while !standby_el.is_leader(LOCK_AUDIT_SIEM) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("standby must acquire LOCK_AUDIT_SIEM after rep_a drains");
            el_tok.cancel();
            let _ = el_h.await;
            let end_reason = agent_handle.await.unwrap().unwrap();
            assert_eq!(end_reason, SessionEndReason::ServerDraining);
            assert_eq!(route_row(&app_pool, node_id).await, None);

            let mut tx_node = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx_node)
                .await
                .unwrap();
            tx_node.commit().await.unwrap();
            assert_eq!(status, "online", "planned drain must NOT flip node offline");
            assert!(
                tokio::time::timeout(Duration::from_millis(200), bus_rx.recv())
                    .await
                    .is_err(),
                "planned drain must NOT emit false SystemEvent::NodeOffline"
            );

            // 4. automation.skipped_unapproved skips duplicate audit row when xact lock held by another replica
            let (st_pb, pb_resp) = authed_router_json(
                &router_a,
                Method::POST,
                "/api/v1/automation/playbooks",
                &jwt,
                ws,
                Some(json!({
                    "name": "unapproved-ha-dedup",
                    "trigger_kind": "incident",
                    "trigger_filter": { "severity": "critical", "cooldown_secs": 300 },
                    "compiled_command": { "kind": "inspect_host", "node_id": node_id },
                    "pre_approved": false,
                    "enabled": true
                })),
            )
            .await;
            assert_eq!(st_pb, StatusCode::CREATED);
            let pb_id = pb_resp["data"]["id"].as_str().unwrap().to_owned();
            let inc_id = IncidentId::new_v4();
            let dedup_key = format!("skip_unapproved:incident:{pb_id}:{inc_id}");

            let mut held_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            assert!(try_claim_event_xact_lock(&mut held_tx, ws, &dedup_key).await.unwrap());
            let ev = SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id: ws,
                incident_id: inc_id,
                rule_id: RuleId::new_v4(),
                node_id: Some(node_id),
                severity: AlertSeverity::Critical,
                fingerprint: format!("fp-skip-{suffix}"),
            });
            assert_eq!(handle_system_event(&rep_a.state, &ev).await.unwrap(), 0);
            held_tx.commit().await.unwrap();

            let mut tx_cnt = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let skipped_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'automation.skipped_unapproved' AND target_id = $2",
            )
            .bind(ws.as_uuid())
            .bind(&pb_id)
            .fetch_one(&mut *tx_cnt)
            .await
            .unwrap();
            tx_cnt.commit().await.unwrap();
            assert_eq!(skipped_cnt, 0, "held xact lock must suppress duplicate skipped_unapproved audit");

            agent_cancel.cancel();
            Ok(())
        },
        || async { teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]).await },
    )
    .await;
}
