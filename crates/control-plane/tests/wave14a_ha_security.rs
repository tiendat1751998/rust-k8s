#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;
mod wave14a_ha_helpers;

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupRunId, ErrorCode, IncidentId,
    NodeId, RuleId, SecretRefName, UserId, WorkspaceId,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::automation::handle_system_event;
use control_plane::automation::runner::spawn_runner_worker;
use control_plane::db::begin_workspace_tx;
use control_plane::ha::advisory_leader::{
    ALL_ADVISORY_LOCKS, AdvisoryLeaderElection, LOCK_AUDIT_SIEM,
};
use control_plane::ha::drain::execute_graceful_drain;
use control_plane::ha::mesh::{
    HDR_INTERNAL_GENERATION, HDR_INTERNAL_NONCE, HDR_INTERNAL_SIG, HDR_INTERNAL_TS,
    HDR_INTERNAL_WORKSPACE_ID, MeshClient, MeshServerState, MeshVerifier, TerminateWsStreamMeshReq,
    bind_mesh_listener, serve_mesh,
};
use control_plane::ha::try_claim_event_xact_lock;
use control_plane::inventory::{HeartbeatTiming, RuntimeKind};
use control_plane::ws_registry::{WsFencingTarget, check_ws_session_active};
use control_plane::{
    AlertSeverity, EphemeralTokenPayload, IncidentEventPayload, SystemEvent, build_router,
};
use futures_util::{FutureExt, StreamExt};
use k8s_agent::config::AgentConfig;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::{
    CommandHandler, SessionEndReason, TunnelClientConfig, connect_once,
};
use pg_test_helpers::{
    create_test_node, create_test_session_jwt, live_db_urls, live_pg_pools,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;
use wave14a_ha_helpers::{
    HaReplicaNode, TEST_MESH_SECRET, authed_router_json, authed_router_json_with_headers,
    route_row, sign_internal_delete_headers,
};

struct CaptureRestoreHandler {
    captured: StdMutex<Option<(String, Option<String>)>>,
}

impl CommandHandler for CaptureRestoreHandler {
    async fn handle_command(
        &self,
        stream_id: u64,
        cmd: AgentCommand,
        outbound: mpsc::Sender<common::TunnelFrame>,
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
            AgentCommand::StreamLogs { .. } => {
                tokio::spawn(async move {
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_secs(45)) => {}
                        () = outbound.closed() => {}
                    }
                });
                AgentResponse::StreamOpened { stream_id }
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
    let (_, app_pool) = live_pg_pools().await;
    let secret = SecretString::from(TEST_MESH_SECRET.to_owned());
    let hub = Arc::new(control_plane::TunnelHub::with_timing(
        HeartbeatTiming::default(),
    ));
    let shutdown = CancellationToken::new();
    let (listener, addr) = bind_mesh_listener("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let state = MeshServerState {
        tunnel_hub: hub,
        active_ws: Arc::new(control_plane::ActiveWsRegistry::new()),
        pool: app_pool,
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
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let email = format!("restore-ha-{suffix}@example.test");
    let owned_replicas = Arc::new(StdMutex::new(Vec::<Uuid>::new()));
    let owned_replicas_cleanup = Arc::clone(&owned_replicas);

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
            owned_replicas.lock().unwrap().push(rep_a.state.replica_id);
            let mut rep_b = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            owned_replicas.lock().unwrap().push(rep_b.state.replica_id);
            let jwt =
                create_test_session_jwt(&migrator_pool, &rep_b.state, admin_id, ws, false).await?;

            let router_b = build_router(rep_b.state.clone());
            let su_ha = pg_test_helpers::mint_bound_step_up_token(
                &rep_b.state,
                admin_id,
                ws,
                control_plane::approvals::ACTION_AGENT_TOKEN_ISSUE,
                "ha-restore-01",
            )
            .await;
            let (st, tok_resp) = authed_router_json_with_headers(
                &router_b,
                Method::POST,
                "/api/v1/agents/tokens",
                &jwt,
                ws,
                &[("x-step-up-token", &su_ha)],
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
                bwlimit_kbps: None,
                timeout_secs: None,
                driver_options: Default::default(),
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
        || async {
            let rep_ids = owned_replicas_cleanup.lock().unwrap().clone();
            let rep_del_res = if rep_ids.is_empty() {
                Ok(())
            } else {
                sqlx::query("DELETE FROM control_plane_replicas WHERE replica_id = ANY($1)")
                    .bind(&rep_ids)
                    .execute(&migrator_pool)
                    .await
                    .map(|_| ())
            };
            teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]).await;
            rep_del_res.unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn wave14a_forged_pg_notify_rejected_planned_drain_no_offline_and_skipped_unapproved_dedup() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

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
            let su_drain = pg_test_helpers::mint_bound_step_up_token(
                &rep_a.state,
                admin_id,
                ws,
                control_plane::approvals::ACTION_AGENT_TOKEN_ISSUE,
                "drain-no-offline",
            )
            .await;
            let (st_tok, tok_resp) = authed_router_json_with_headers(
                &router_a,
                Method::POST,
                "/api/v1/agents/tokens",
                &jwt,
                ws,
                &[("x-step-up-token", &su_drain)],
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
                rule_id: Some(RuleId::new_v4()),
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

#[tokio::test]
async fn wave14a_mesh_ws_terminate_authz_fail_closed_cross_pod_revocation_and_lag_reconcile() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let ws_other = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let op_id = UserId::new_v4();
    let viewer_id = UserId::new_v4();
    let outsider_id = UserId::new_v4();
    let lag_mem_id = UserId::new_v4();
    let owned_replicas = Arc::new(StdMutex::new(Vec::<Uuid>::new()));
    let owned_replicas_cleanup = Arc::clone(&owned_replicas);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("ha-ws1-{suffix}"),
                Some((admin_id, &format!("ha-adm-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                op_id,
                &format!("ha-op-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer_id,
                &format!("ha-vw-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                lag_mem_id,
                &format!("ha-lag-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_other,
                &format!("ha-ws2-{suffix}"),
                Some((outsider_id, &format!("ha-out-{suffix}@example.test"))),
            )
            .await?;

            let mut rep_a = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            owned_replicas.lock().unwrap().push(rep_a.state.replica_id);
            let mut rep_b = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            owned_replicas.lock().unwrap().push(rep_b.state.replica_id);
            tokio::time::sleep(Duration::from_millis(150)).await;

            let router_a = build_router(rep_a.state.clone());
            let admin_jwt =
                create_test_session_jwt(&migrator_pool, &rep_a.state, admin_id, ws, false).await?;

            // 1) :8081 POST /internal/ws/terminate DB actor authz (403 viewer & outsider) + 404 + cross-pod kill + 503 unreachable peer
            let tok_b = CancellationToken::new();
            let (stream_b, _guard_b) = rep_b
                .state
                .active_ws
                .register_with_session(ws, op_id, None, tok_b.clone());

            let mesh_cli =
                MeshClient::new(Some(SecretString::from(TEST_MESH_SECRET.to_owned()))).unwrap();
            let mesh_b_url = format!("http://{}", rep_b.mesh_addr);

            let err_viewer = mesh_cli
                .terminate_ws_stream(
                    &mesh_b_url,
                    ws,
                    &TerminateWsStreamMeshReq {
                        stream_id: stream_b,
                        actor_user_id: viewer_id,
                        is_superadmin: false,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err_viewer.code(), ErrorCode::Forbidden);
            assert!(!tok_b.is_cancelled());

            let err_outsider = mesh_cli
                .terminate_ws_stream(
                    &mesh_b_url,
                    ws,
                    &TerminateWsStreamMeshReq {
                        stream_id: stream_b,
                        actor_user_id: outsider_id,
                        is_superadmin: false,
                    },
                )
                .await
                .unwrap_err();
            assert_eq!(err_outsider.code(), ErrorCode::Forbidden);
            assert!(!tok_b.is_cancelled());

            let miss_resp = mesh_cli
                .terminate_ws_stream(
                    &mesh_b_url,
                    ws,
                    &TerminateWsStreamMeshReq {
                        stream_id: Uuid::new_v4(),
                        actor_user_id: op_id,
                        is_superadmin: false,
                    },
                )
                .await
                .unwrap();
            assert!(!miss_resp.terminated);

            let (st_404, _) = authed_router_json(
                &router_a,
                Method::DELETE,
                &format!("/api/v1/sessions/terminals/{}", Uuid::new_v4()),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_404, StatusCode::NOT_FOUND);

            let (st_kill, kill_body) = authed_router_json(
                &router_a,
                Method::DELETE,
                &format!("/api/v1/sessions/terminals/{stream_b}"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_kill, StatusCode::OK);
            assert_eq!(kill_body["data"]["terminated"], true);
            assert!(tok_b.is_cancelled(), "cross-pod :8081 kill must cancel stream on rep_b");

            // Unreachable active peer replica -> fail-closed 503 ServiceUnavailable
            let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let dead_addr = dead_listener.local_addr().unwrap();
            drop(dead_listener);
            let dead_rep_id = Uuid::new_v4();
            owned_replicas.lock().unwrap().push(dead_rep_id);
            sqlx::query(
                "INSERT INTO control_plane_replicas (replica_id, internal_url, draining, heartbeat_at) \
                 VALUES ($1, $2, false, now())",
            )
            .bind(dead_rep_id)
            .bind(format!("http://{dead_addr}"))
            .execute(&migrator_pool)
            .await
            .unwrap();
            let (st_503, body_503) = authed_router_json(
                &router_a,
                Method::DELETE,
                &format!("/api/v1/sessions/terminals/{}", Uuid::new_v4()),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            sqlx::query("DELETE FROM control_plane_replicas WHERE replica_id = $1")
                .bind(dead_rep_id)
                .execute(&migrator_pool)
                .await
                .unwrap();
            assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE, "body_503={body_503}");

            // 2) Cross-pod PG LISTEN/NOTIFY revocation: logout, revoke_api_key, remove_member, revoke_host_cert
            let sid_logout = Uuid::new_v4();
            let sid_keep = Uuid::new_v4();
            for sid in [sid_logout, sid_keep] {
                sqlx::query(
                    "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                     VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
                )
                .bind(sid)
                .bind(op_id.as_uuid())
                .bind(ws.as_uuid())
                .bind(format!("ha-ses-{sid}"))
                .execute(&app_pool)
                .await
                .unwrap();
            }
            let op_logout_jwt =
                sign_access_token(&rep_a.state.jwt_keys, op_id, false, Some(sid_logout)).unwrap();
            let tok_logout = CancellationToken::new();
            let tok_keep = CancellationToken::new();
            let (_s_lo, _g_lo) = rep_b.state.active_ws.register_with_session(
                ws,
                op_id,
                Some(sid_logout),
                tok_logout.clone(),
            );
            let (_s_kp, _g_kp) = rep_b.state.active_ws.register_with_session(
                ws,
                op_id,
                Some(sid_keep),
                tok_keep.clone(),
            );

            // (2a) POST /api/v1/auth/logout on rep_a -> cancels tok_logout on rep_b, leaves tok_keep alive
            let (st_lo, _) = authed_router_json(
                &router_a,
                Method::POST,
                "/api/v1/auth/logout",
                &op_logout_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_lo, StatusCode::OK);
            tokio::time::timeout(Duration::from_secs(3), tok_logout.cancelled())
                .await
                .expect("cross-pod logout must cancel rep_b WS stream");
            assert!(!tok_keep.is_cancelled());

            // (2b) DELETE /api/v1/auth/api-keys/{id} on rep_a -> cancels tok_apikey on rep_b
            let ak_label = format!("ha-key-{suffix}");
            let su_ak = pg_test_helpers::mint_bound_step_up_token(
                &rep_a.state,
                admin_id,
                ws,
                control_plane::approvals::ACTION_APIKEY_CREATE,
                &ak_label,
            )
            .await;
            let (st_key, key_body) = authed_router_json_with_headers(
                &router_a,
                Method::POST,
                "/api/v1/auth/api-keys",
                &admin_jwt,
                ws,
                &[("x-step-up-token", &su_ak)],
                Some(json!({ "label": ak_label })),
            )
            .await;
            assert_eq!(st_key, StatusCode::CREATED);
            let key_id: Uuid = key_body["data"]["id"].as_str().unwrap().parse().unwrap();
            let tok_apikey = CancellationToken::new();
            let (_s_ak, _g_ak) = rep_b.state.active_ws.register_with_session(
                ws,
                admin_id,
                Some(key_id),
                tok_apikey.clone(),
            );
            let (st_rkey, _) = authed_router_json(
                &router_a,
                Method::DELETE,
                &format!("/api/v1/auth/api-keys/{key_id}"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_rkey, StatusCode::OK);
            tokio::time::timeout(Duration::from_secs(3), tok_apikey.cancelled())
                .await
                .expect("cross-pod revoke_api_key must cancel rep_b WS stream");

            // (2c) DELETE /api/v1/workspaces/members/{op_id} on rep_a -> cancels tok_keep on rep_b
            let (st_rm, _) = authed_router_json(
                &router_a,
                Method::DELETE,
                &format!("/api/v1/workspaces/members/{op_id}"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_rm, StatusCode::OK);
            tokio::time::timeout(Duration::from_secs(3), tok_keep.cancelled())
                .await
                .expect("cross-pod remove_member must cancel rep_b WS stream");

            // (2d) POST /api/v1/hosts/{node_cert_id}/revoke-cert on rep_a -> closes live tunnel on rep_b
            let (node_cert_id, tok_cert_agent) =
                create_test_node(&app_pool, ws, "ha-cert-node", RuntimeKind::BareMetal, false)
                    .await?;
            let (cert_agent_cancel, cert_agent_handle) = spawn_capture_agent(
                rep_b.ext_addr,
                &tok_cert_agent,
                "ha-cert-node",
                Arc::new(CaptureRestoreHandler {
                    captured: StdMutex::new(None),
                }),
            )
            .await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !rep_b
                    .state
                    .tunnel_hub
                    .is_connected_in_workspace(ws, node_cert_id)
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("agent tunnel must connect to rep_b");
            let su_cert = format!("su-rcert-{suffix}");
            rep_a
                .state
                .ephemeral_tokens
                .insert_async(
                    &su_cert,
                    EphemeralTokenPayload::step_up_with_binding(
                        admin_id,
                        ws,
                        Uuid::new_v4(),
                        Some(step_up_binding_sha256(
                            "host.revoke_cert",
                            &node_cert_id.to_string(),
                        )),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let req_rcert = Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/hosts/{node_cert_id}/revoke-cert"))
                .header(header::AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .header("x-workspace-id", ws.to_string())
                .header("x-step-up-token", &su_cert)
                .body(Body::empty())
                .unwrap();
            let resp_rcert = router_a.clone().oneshot(req_rcert).await.unwrap();
            assert_eq!(resp_rcert.status(), StatusCode::OK);
            let cert_end = tokio::time::timeout(Duration::from_secs(3), cert_agent_handle)
                .await
                .expect("agent tunnel on rep_b must terminate on cross-pod revoke-cert")
                .unwrap()
                .unwrap();
            assert_eq!(cert_end, SessionEndReason::RemoteClosed);
            cert_agent_cancel.cancel();

            // 3) RecvError::Lagged PG16 reconciliation (active_ws + shell_approval + automation/runner)
            let (node_lag, _) =
                create_test_node(&app_pool, ws, "ha-lag-node", RuntimeKind::BareMetal, true)
                    .await?;
            let (node_stay, _) =
                create_test_node(&app_pool, ws, "ha-stay-node", RuntimeKind::BareMetal, true)
                    .await?;
            let mut tx_app = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("UPDATE nodes SET host_shell_approved = true WHERE id = ANY($1)")
                .bind(vec![node_lag.as_uuid(), node_stay.as_uuid()])
                .execute(&mut *tx_app)
                .await
                .unwrap();
            tx_app.commit().await.unwrap();

            let sid_lag_rev = Uuid::new_v4();
            let sid_lag_ok = Uuid::new_v4();
            for (sid, uid) in [(sid_lag_rev, admin_id), (sid_lag_ok, admin_id)] {
                sqlx::query(
                    "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                     VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
                )
                .bind(sid)
                .bind(uid.as_uuid())
                .bind(ws.as_uuid())
                .bind(format!("ha-lag-ses-{sid}"))
                .execute(&app_pool)
                .await
                .unwrap();
            }

            let tok_rev_sess = CancellationToken::new();
            let tok_mem_rem = CancellationToken::new();
            let tok_pty_unapp = CancellationToken::new();
            let tok_stay_alive = CancellationToken::new();
            let (_l1, _gl1) = rep_a.state.active_ws.register_with_session(
                ws,
                admin_id,
                Some(sid_lag_rev),
                tok_rev_sess.clone(),
            );
            let (_l2, _gl2) = rep_a.state.active_ws.register_with_session(
                ws,
                lag_mem_id,
                None,
                tok_mem_rem.clone(),
            );
            let (_l3, _gl3) = rep_a.state.active_ws.register_host_pty_with_session(
                ws,
                admin_id,
                Some(sid_lag_ok),
                node_lag,
                tok_pty_unapp.clone(),
            );
            let (_l4, _gl4) = rep_a.state.active_ws.register_host_pty_with_session(
                ws,
                admin_id,
                Some(sid_lag_ok),
                node_stay,
                tok_stay_alive.clone(),
            );

            let (st_pb, pb_body) = authed_router_json(
                &router_a,
                Method::POST,
                "/api/v1/automation/playbooks",
                &admin_jwt,
                ws,
                Some(json!({
                    "name": format!("lag-reconcile-{suffix}"),
                    "trigger_kind": "incident",
                    "trigger_filter": { "severity": "critical", "cooldown_secs": 300 },
                    "compiled_command": { "kind": "inspect_host", "node_id": node_lag },
                    "pre_approved": true,
                    "enabled": true
                })),
            )
            .await;
            assert_eq!(st_pb, StatusCode::CREATED);
            let lag_pb_id = pb_body["data"]["id"].as_str().unwrap().to_owned();

            let (st_rule, rule_body) = authed_router_json(
                &router_a,
                Method::POST,
                "/api/v1/alerts/rules",
                &admin_jwt,
                ws,
                Some(json!({
                    "name": format!("lag-rule-{suffix}"),
                    "metric_name": "cpu_pct",
                    "operator": "gt",
                    "threshold": 90.0,
                    "window_secs": 60,
                    "severity": "critical",
                    "notify_channels": []
                })),
            )
            .await;
            assert_eq!(st_rule, StatusCode::CREATED);
            let lag_rule_id: Uuid = rule_body["data"]["id"].as_str().unwrap().parse().unwrap();

            let runner_stop = CancellationToken::new();
            let runner_handle =
                spawn_runner_worker(rep_a.state.clone(), Duration::from_secs(3600), runner_stop.clone());
            tokio::time::sleep(Duration::from_millis(60)).await;

            // Direct PG mutations WITHOUT broadcasting SystemEvents
            sqlx::query("UPDATE auth_sessions SET revoked_at = now() WHERE id = $1")
                .bind(sid_lag_rev)
                .execute(&app_pool)
                .await
                .unwrap();
            let mut tx_mut = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
                .bind(ws.as_uuid())
                .bind(lag_mem_id.as_uuid())
                .execute(&mut *tx_mut)
                .await
                .unwrap();
            sqlx::query("UPDATE nodes SET host_shell_approved = false WHERE id = $1")
                .bind(node_lag.as_uuid())
                .execute(&mut *tx_mut)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO incidents (workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                 VALUES ($1, $2, $3, $4, 'critical', 'open', 'missed lag incident', 'lagged bus test', now())",
            )
            .bind(ws.as_uuid())
            .bind(lag_rule_id)
            .bind(node_lag.as_uuid())
            .bind(format!("fp-lag-{suffix}"))
            .execute(&mut *tx_mut)
            .await
            .unwrap();
            tx_mut.commit().await.unwrap();

            // Overflow broadcast capacity (1024) so both listeners hit RecvError::Lagged
            let dummy_ws = WorkspaceId::new_v4();
            for _ in 0..1100 {
                let _ = rep_a.state.event_tx.send(SystemEvent::IncidentResolved {
                    workspace_id: dummy_ws,
                    incident_id: IncidentId::new_v4(),
                });
            }

            tokio::time::timeout(Duration::from_secs(5), async {
                tok_rev_sess.cancelled().await;
                tok_mem_rem.cancelled().await;
                tok_pty_unapp.cancelled().await;
            })
            .await
            .expect("RecvError::Lagged must reconcile active_ws + shell_approval against PG16");
            assert!(!tok_stay_alive.is_cancelled());

            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let mut tx_chk = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    let cnt: i64 = sqlx::query_scalar(
                        "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 \
                         AND action IN ('automation.playbook.executed', 'automation.playbook.failed') \
                         AND target_id = $2",
                    )
                    .bind(ws.as_uuid())
                    .bind(&lag_pb_id)
                    .fetch_one(&mut *tx_chk)
                    .await
                    .unwrap();
                    tx_chk.commit().await.unwrap();
                    if cnt >= 1 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("RecvError::Lagged must reconcile missed open incidents in automation/runner");

            runner_stop.cancel();
            let _ = runner_handle.await;
            rep_a.shutdown_quietly().await;
            rep_b.shutdown_quietly().await;
            Ok(())
        },
        || async {
            let rep_ids = owned_replicas_cleanup.lock().unwrap().clone();
            let rep_del_res = if rep_ids.is_empty() {
                Ok(())
            } else {
                sqlx::query("DELETE FROM control_plane_replicas WHERE replica_id = ANY($1)")
                    .bind(&rep_ids)
                    .execute(&migrator_pool)
                    .await
                    .map(|_| ())
            };
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws, ws_other],
                vec![admin_id, op_id, viewer_id, outsider_id, lag_mem_id],
            )
            .await;
            rep_del_res.unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn wave14a_db_fencing_15s_ws_and_30s_tunnel_loops_plus_direct_fencing_checks() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let member_id = UserId::new_v4();
    let owned_replicas = Arc::new(StdMutex::new(Vec::<Uuid>::new()));
    let owned_replicas_cleanup = Arc::clone(&owned_replicas);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("ha-fence-{suffix}"),
                Some((admin_id, &format!("ha-fadm-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                member_id,
                &format!("ha-fmem-{suffix}@example.test"),
                "operator",
            )
            .await?;

            // 1) Fast direct check_ws_session_active assertions
            let sid_direct = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
            )
            .bind(sid_direct)
            .bind(member_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("ha-dfence-{sid_direct}"))
            .execute(&app_pool)
            .await
            .unwrap();
            let (node_pty, _) =
                create_test_node(&app_pool, ws, "ha-fence-pty", RuntimeKind::BareMetal, true)
                    .await?;
            let mut tx_ap = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("UPDATE nodes SET host_shell_approved = true WHERE id = $1")
                .bind(node_pty.as_uuid())
                .execute(&mut *tx_ap)
                .await
                .unwrap();
            tx_ap.commit().await.unwrap();

            let target = WsFencingTarget {
                pool: app_pool.clone(),
                workspace_id: ws,
                user_id: member_id,
                session_id: Some(sid_direct),
                host_pty_node_id: Some(node_pty),
                policy_check: None,
            };
            assert!(check_ws_session_active(&target).await.unwrap());

            let mut tx_dis = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("UPDATE nodes SET host_shell_approved = false WHERE id = $1")
                .bind(node_pty.as_uuid())
                .execute(&mut *tx_dis)
                .await
                .unwrap();
            tx_dis.commit().await.unwrap();
            assert!(!check_ws_session_active(&target).await.unwrap());

            let no_pty_target = WsFencingTarget {
                host_pty_node_id: None,
                ..target.clone()
            };
            assert!(check_ws_session_active(&no_pty_target).await.unwrap());
            let mut tx_rm = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("DELETE FROM workspace_members WHERE workspace_id = $1 AND user_id = $2")
                .bind(ws.as_uuid())
                .bind(member_id.as_uuid())
                .execute(&mut *tx_rm)
                .await
                .unwrap();
            tx_rm.commit().await.unwrap();
            assert!(!check_ws_session_active(&no_pty_target).await.unwrap());

            sqlx::query("UPDATE auth_sessions SET revoked_at = now() WHERE id = $1")
                .bind(sid_direct)
                .execute(&app_pool)
                .await
                .unwrap();
            assert!(!check_ws_session_active(&no_pty_target).await.unwrap());

            // 2) Concurrent live 15s Logs WS loop + 30s Tunnel loop DB fencing (no broadcast events)
            let mut rep = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            owned_replicas.lock().unwrap().push(rep.state.replica_id);
            let (node_ws, tok_ws) =
                create_test_node(&app_pool, ws, "ha-live-ws", RuntimeKind::Docker, false).await?;
            let (node_tun, tok_tun) =
                create_test_node(&app_pool, ws, "ha-live-tun", RuntimeKind::BareMetal, false)
                    .await?;
            let (ws_agent_cancel, ws_agent_handle) = spawn_capture_agent(
                rep.ext_addr,
                &tok_ws,
                "ha-live-ws",
                Arc::new(CaptureRestoreHandler {
                    captured: StdMutex::new(None),
                }),
            )
            .await;
            let (_tun_agent_cancel, tun_agent_handle) = spawn_capture_agent(
                rep.ext_addr,
                &tok_tun,
                "ha-live-tun",
                Arc::new(CaptureRestoreHandler {
                    captured: StdMutex::new(None),
                }),
            )
            .await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !rep.state.tunnel_hub.is_connected_in_workspace(ws, node_ws)
                    || !rep.state.tunnel_hub.is_connected_in_workspace(ws, node_tun)
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("both fencing test agents must connect");

            let sid_ws_live = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
            )
            .bind(sid_ws_live)
            .bind(admin_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("ha-lws-{sid_ws_live}"))
            .execute(&app_pool)
            .await
            .unwrap();
            let ws_jwt =
                sign_access_token(&rep.state.jwt_keys, admin_id, false, Some(sid_ws_live))
                    .unwrap();
            let (st_tkt, tkt_body) = authed_router_json(
                &build_router(rep.state.clone()),
                Method::POST,
                "/api/v1/auth/ws-ticket",
                &ws_jwt,
                ws,
                Some(json!({ "scope": "logs", "target_id": node_ws.to_string() })),
            )
            .await;
            assert_eq!(st_tkt, StatusCode::OK, "tkt_body={tkt_body}");
            let ticket = tkt_body["data"]["ticket"].as_str().unwrap().to_owned();

            let mut ws_req = format!(
                "ws://{}/api/v1/logs/stream?workspace_id={ws}&node_id={node_ws}",
                rep.ext_addr
            )
            .into_client_request()
            .unwrap();
            ws_req.headers_mut().insert(
                "sec-websocket-protocol",
                format!("k8sagents-v1, k8sagents-ticket.{ticket}")
                    .parse()
                    .unwrap(),
            );
            let (mut ws_cli, _) = connect_async(ws_req).await.unwrap();

            // Mutate PG16 ONLY (zero SystemEvent notifications published)
            let start = std::time::Instant::now();
            sqlx::query("UPDATE auth_sessions SET revoked_at = now() WHERE id = $1")
                .bind(sid_ws_live)
                .execute(&app_pool)
                .await
                .unwrap();
            let mut tx_del = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("DELETE FROM nodes WHERE id = $1 AND workspace_id = $2")
                .bind(node_tun.as_uuid())
                .bind(ws.as_uuid())
                .execute(&mut *tx_del)
                .await
                .unwrap();
            tx_del.commit().await.unwrap();

            let (ws_elapsed, tun_res) = tokio::join!(
                async move {
                    tokio::time::timeout(Duration::from_secs(22), async {
                        while let Some(Ok(msg)) = ws_cli.next().await {
                            if matches!(
                                msg,
                                tokio_tungstenite::tungstenite::protocol::Message::Close(_)
                            ) {
                                break;
                            }
                        }
                    })
                    .await
                    .expect("15s DB fencing loop must terminate Logs WS after session revocation");
                    start.elapsed()
                },
                async move {
                    let end = tokio::time::timeout(Duration::from_secs(38), tun_agent_handle)
                        .await
                        .expect("30s DB fencing loop must terminate tunnel after node deletion")
                        .unwrap()
                        .unwrap();
                    (end, start.elapsed())
                }
            );
            assert!(
                ws_elapsed >= Duration::from_secs(12),
                "Logs WS closed too early ({ws_elapsed:?})"
            );
            assert_eq!(tun_res.0, SessionEndReason::RemoteClosed);
            assert!(
                tun_res.1 >= Duration::from_secs(27),
                "Tunnel closed too early ({:?})",
                tun_res.1
            );

            ws_agent_cancel.cancel();
            let _ = ws_agent_handle.await;
            rep.shutdown_quietly().await;
            Ok(())
        },
        || async {
            let rep_ids = owned_replicas_cleanup.lock().unwrap().clone();
            let rep_del_res = if rep_ids.is_empty() {
                Ok(())
            } else {
                sqlx::query("DELETE FROM control_plane_replicas WHERE replica_id = ANY($1)")
                    .bind(&rep_ids)
                    .execute(&migrator_pool)
                    .await
                    .map(|_| ())
            };
            teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id, member_id]).await;
            rep_del_res.unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn wave14a_deactivated_non_superadmin_member_terminates_ws_via_fencing_and_lag_reconcile() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let direct_uid = UserId::new_v4();
    let lag_uid = UserId::new_v4();
    let fence_uid = UserId::new_v4();
    let stay_uid = UserId::new_v4();
    let owned_replicas = Arc::new(StdMutex::new(Vec::<Uuid>::new()));
    let owned_replicas_cleanup = Arc::clone(&owned_replicas);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("ha-deact-{suffix}"),
                Some((direct_uid, &format!("ha-ddir-{suffix}@example.test"))),
            )
            .await?;
            for (uid, tag) in [
                (lag_uid, "lag"),
                (fence_uid, "fnc"),
                (stay_uid, "sty"),
            ] {
                setup_user_and_member(
                    &migrator_pool,
                    ws,
                    uid,
                    &format!("ha-d{tag}-{suffix}@example.test"),
                    "operator",
                )
                .await?;
            }

            // 1) Direct check_ws_session_active must fail immediately when non-superadmin user is deactivated
            let sid_direct = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
            )
            .bind(sid_direct)
            .bind(direct_uid.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("ha-ddir-ses-{sid_direct}"))
            .execute(&app_pool)
            .await
            .unwrap();

            let target_with_sid = WsFencingTarget {
                pool: app_pool.clone(),
                workspace_id: ws,
                user_id: direct_uid,
                session_id: Some(sid_direct),
                host_pty_node_id: None,
                policy_check: None,
            };
            let target_no_sid = WsFencingTarget {
                session_id: None,
                ..target_with_sid.clone()
            };
            assert!(check_ws_session_active(&target_with_sid).await.unwrap());
            assert!(check_ws_session_active(&target_no_sid).await.unwrap());

            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(direct_uid.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            assert!(
                !check_ws_session_active(&target_with_sid).await.unwrap(),
                "deactivated non-superadmin member with active session must fail check_ws_session_active"
            );
            assert!(
                !check_ws_session_active(&target_no_sid).await.unwrap(),
                "deactivated non-superadmin member without session must fail check_ws_session_active"
            );

            // 2) Live Logs WS termination via both RecvError::Lagged reconciliation and 15s DB fencing
            let mut rep = HaReplicaNode::spawn(app_pool.clone(), &app_url).await;
            owned_replicas.lock().unwrap().push(rep.state.replica_id);

            let (node_ws, tok_ws) =
                create_test_node(&app_pool, ws, "ha-deact-ws", RuntimeKind::Docker, false).await?;
            let (agent_cancel, agent_handle) = spawn_capture_agent(
                rep.ext_addr,
                &tok_ws,
                "ha-deact-ws",
                Arc::new(CaptureRestoreHandler {
                    captured: StdMutex::new(None),
                }),
            )
            .await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !rep.state.tunnel_hub.is_connected_in_workspace(ws, node_ws) {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await
            .expect("agent must connect to replica");

            let router = build_router(rep.state.clone());
            let open_logs_ws = |uid: UserId| {
                let router_c = router.clone();
                let pool_c = app_pool.clone();
                let state_c = rep.state.clone();
                let ext_addr = rep.ext_addr;
                async move {
                    let jwt = create_test_session_jwt(&pool_c, &state_c, uid, ws, false)
                        .await
                        .unwrap();
                    let (st, body) = authed_router_json(
                        &router_c,
                        Method::POST,
                        "/api/v1/auth/ws-ticket",
                        &jwt,
                        ws,
                        Some(json!({ "scope": "logs", "target_id": node_ws.to_string() })),
                    )
                    .await;
                    assert_eq!(st, StatusCode::OK, "ws-ticket body={body}");
                    let ticket = body["data"]["ticket"].as_str().unwrap();
                    let mut req = format!(
                        "ws://{ext_addr}/api/v1/logs/stream?workspace_id={ws}&node_id={node_ws}"
                    )
                    .into_client_request()
                    .unwrap();
                    req.headers_mut().insert(
                        "sec-websocket-protocol",
                        format!("k8sagents-v1, k8sagents-ticket.{ticket}")
                            .parse()
                            .unwrap(),
                    );
                    let (ws_cli, _) = connect_async(req).await.unwrap();
                    ws_cli
                }
            };

            let mut ws_lag = open_logs_ws(lag_uid).await;
            let mut ws_fence = open_logs_ws(fence_uid).await;
            let mut ws_stay = open_logs_ws(stay_uid).await;

            let tok_lag_sessionless = CancellationToken::new();
            let (_s_lag, _g_lag) = rep.state.active_ws.register_with_session(
                ws,
                lag_uid,
                None,
                tok_lag_sessionless.clone(),
            );

            // Deactivate lag_uid ONLY in PG16 (zero SystemEvent published) and overflow broadcast -> RecvError::Lagged
            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(lag_uid.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();
            let dummy_ws = WorkspaceId::new_v4();
            for _ in 0..1100 {
                let _ = rep.state.event_tx.send(SystemEvent::IncidentResolved {
                    workspace_id: dummy_ws,
                    incident_id: IncidentId::new_v4(),
                });
            }

            tokio::time::timeout(Duration::from_secs(5), async {
                tok_lag_sessionless.cancelled().await;
                while let Some(msg_res) = ws_lag.next().await {
                    if matches!(
                        msg_res,
                        Ok(tokio_tungstenite::tungstenite::protocol::Message::Close(_)) | Err(_)
                    ) {
                        break;
                    }
                }
            })
            .await
            .expect("RecvError::Lagged must terminate deactivated non-superadmin WS stream");

            if let Ok(Some(msg_res)) =
                tokio::time::timeout(Duration::from_millis(250), ws_stay.next()).await
            {
                assert!(
                    !matches!(
                        msg_res,
                        Ok(tokio_tungstenite::tungstenite::protocol::Message::Close(_)) | Err(_)
                    ),
                    "active non-superadmin WS stream must remain open after RecvError::Lagged"
                );
            }

            // Deactivate fence_uid ONLY in PG16 (zero SystemEvent published) -> 15s fencing tick closes ws_fence
            let fence_start = std::time::Instant::now();
            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(fence_uid.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            tokio::time::timeout(Duration::from_secs(22), async {
                while let Some(msg_res) = ws_fence.next().await {
                    if matches!(
                        msg_res,
                        Ok(tokio_tungstenite::tungstenite::protocol::Message::Close(_)) | Err(_)
                    ) {
                        break;
                    }
                }
            })
            .await
            .expect("15s DB fencing must terminate deactivated non-superadmin Logs WS stream");
            let fence_elapsed = fence_start.elapsed();
            assert!(
                fence_elapsed >= Duration::from_secs(12),
                "Logs WS closed too early ({fence_elapsed:?})"
            );

            if let Ok(Some(msg_res)) =
                tokio::time::timeout(Duration::from_millis(250), ws_stay.next()).await
            {
                assert!(
                    !matches!(
                        msg_res,
                        Ok(tokio_tungstenite::tungstenite::protocol::Message::Close(_)) | Err(_)
                    ),
                    "active non-superadmin WS stream must remain open after peer deactivation"
                );
            }

            let _ = ws_stay.close(None).await;
            agent_cancel.cancel();
            let _ = agent_handle.await;
            rep.shutdown_quietly().await;
            Ok(())
        },
        || async {
            let rep_ids = owned_replicas_cleanup.lock().unwrap().clone();
            let rep_del_res = if rep_ids.is_empty() {
                Ok(())
            } else {
                sqlx::query("DELETE FROM control_plane_replicas WHERE replica_id = ANY($1)")
                    .bind(&rep_ids)
                    .execute(&migrator_pool)
                    .await
                    .map(|_| ())
            };
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws],
                vec![direct_uid, lag_uid, fence_uid, stay_uid],
            )
            .await;
            rep_del_res.unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn wave14a_teardown_lifo_collects_errors_without_aborting_remaining_cleanup() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let nid = NodeId::new_v4();

    setup_ws_and_user(
        &migrator_pool,
        ws,
        &format!("ha-td-{suffix}"),
        Some((uid, &format!("ha-td-{suffix}@example.test"))),
    )
    .await
    .unwrap();
    pg_test_helpers::seed_tenant_rows(&app_pool, ws, uid, nid, suffix, "td")
        .await
        .unwrap();

    // `app_user` lacks DELETE on `audit_events` & `audit_chain_state`; `teardown_lifo` must still
    // clean remaining RLS tables (like `nodes`) via SAVEPOINT and then panic with collected errors.
    let err = std::panic::AssertUnwindSafe(teardown_lifo(app_pool.clone(), vec![ws], vec![uid]))
        .catch_unwind()
        .await
        .expect_err("teardown_lifo with app_pool must panic when audit_events DELETE is denied");

    let msg = err
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| err.downcast_ref::<&str>().copied())
        .unwrap_or("");
    assert!(
        msg.contains("teardown_lifo failed:") && msg.contains("audit_events"),
        "expected teardown_lifo panic with audit_events error, got: {msg}"
    );

    let mut tx_chk = begin_workspace_tx(&migrator_pool, ws).await.unwrap();
    let remaining_nodes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes WHERE id = $1")
        .bind(nid.as_uuid())
        .fetch_one(&mut *tx_chk)
        .await
        .unwrap();
    tx_chk.commit().await.unwrap();
    assert_eq!(
        remaining_nodes, 0,
        "SAVEPOINT must isolate DELETE failures so remaining tables still clean up"
    );

    teardown_lifo(migrator_pool, vec![ws], vec![uid]).await;
}
