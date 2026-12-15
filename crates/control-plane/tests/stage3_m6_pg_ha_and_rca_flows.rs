#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post;
use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, ClusterId, ErrorCode, FrameKind, NodeId, PgReplicaPeerStat,
    PgReplicationSnapshot, PromotePgStandbyResult, RpcResponse, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::AppState;
use control_plane::SystemEvent;
use control_plane::alerts::notifiers::encode_telegram_callback_data;
use control_plane::alerts::rca::spawn_rca_worker;
use control_plane::approvals::{
    ACTION_GITOPS_DELETE_WEBHOOK, ACTION_GITOPS_SYNC, ACTION_MEMBER_BIND_TELEGRAM,
    ACTION_PG_PROMOTE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::config::AppConfig;
use control_plane::db::{AuditEventInsert, begin_workspace_tx, record_audit_event};
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct HttpHarness {
    client: reqwest::Client,
    base_url: String,
    ws: WorkspaceId,
}

impl HttpHarness {
    async fn call_ws(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        ws_id: WorkspaceId,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.expect("HTTP request failed");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read HTTP body");
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_ws(method, path, bearer, self.ws, extra_headers, body)
            .await
    }

    async fn call_public(
        &self,
        path: &str,
        extra_headers: Vec<(&str, String)>,
        raw_body: Vec<u8>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .post(format!("{}{}", self.base_url, path))
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        let resp = req.body(raw_body).send().await.expect("public POST failed");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read public body");
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    async fn approve_four_eyes(
        &self,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st_c, create_body) = self
            .call(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage3 m6 security flow test",
                })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED, "create approval: {create_body}");
        let approval_id = create_body["data"]["id"].as_str().unwrap().to_owned();
        let (st_a, approve_body) = self
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{approval_id}/approve"),
                approver_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_a, StatusCode::OK, "approve 4-eyes: {approve_body}");
        approval_id
    }
}

async fn mint_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    pg_test_helpers::mint_bound_step_up_token(state, user_id, ws, action, target_id).await
}

async fn spawn_http_router(state: AppState) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop.cancelled().await;
        })
        .await;
    });
    (addr, shutdown, handle)
}

#[derive(Clone)]
struct LoopbackPgAgentState {
    inspect_snapshot: Arc<Mutex<PgReplicationSnapshot>>,
    promote_result: Arc<Mutex<Result<PromotePgStandbyResult, String>>>,
    saw_dsn_refs: Arc<Mutex<Vec<String>>>,
}

fn spawn_loopback_pg_agent(
    cp_addr: SocketAddr,
    agent_token: String,
    agent_state: LoopbackPgAgentState,
    stop: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = format!("ws://{cp_addr}/api/v1/agents/tunnel")
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req).await.expect("agent ws connect");
        let (mut write, mut read) = ws_stream.split();
        let hb = TunnelFrame::encode_heartbeat(&common::TunnelHeartbeat {
            agent_version: "0.2.0-test".to_owned(),
            os_arch: "x86_64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(false),
            swarm_active: Some(false),
            script_runner_enabled: false,
            file_manager_enabled: false,
            sysops_enabled: false,
            health_summary: None,
            agent_x25519_pubkey_hex: None,
            discovered_capabilities: None,
        })
        .unwrap();
        let _ = write
            .send(WsMessage::Binary(hb.encode().unwrap().into()))
            .await;

        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                frame_opt = read.next() => {
                    let bin = match frame_opt {
                        Some(Ok(WsMessage::Binary(bin))) => bin,
                        Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => continue,
                        _ => break,
                    };
                    let frame = TunnelFrame::decode(&bin).unwrap();
                    match frame.kind {
                        FrameKind::Heartbeat => {
                            let pong = TunnelFrame::encode_heartbeat(&common::TunnelHeartbeat {
                                agent_version: "0.2.0-test".to_owned(),
                                os_arch: "x86_64".to_owned(),
                                host_shell_enabled: false,
                                dropped_logs_total: 0,
                                sent_at_ms: Some(Utc::now().timestamp_millis()),
                                docker_available: Some(false),
                                swarm_active: Some(false),
                                script_runner_enabled: false,
                                file_manager_enabled: false,
                                sysops_enabled: false,
                                health_summary: None,
                                agent_x25519_pubkey_hex: None,
                                discovered_capabilities: None,
                            }).unwrap();
                            let _ = write.send(WsMessage::Binary(pong.encode().unwrap().into())).await;
                        }
                        FrameKind::RpcRequest => {
                            let rpc = frame.decode_rpc_request().unwrap();
                            let resp = match rpc.cmd {
                                AgentCommand::InspectPgReplication(req) => {
                                    agent_state.saw_dsn_refs.lock().await.push(req.dsn_secret_ref.as_str().to_owned());
                                    let snap = agent_state.inspect_snapshot.lock().await.clone();
                                    AgentResponse::PgReplication(snap)
                                }
                                AgentCommand::PromotePgStandby(req) => {
                                    agent_state.saw_dsn_refs.lock().await.push(req.dsn_secret_ref.as_str().to_owned());
                                    match agent_state.promote_result.lock().await.clone() {
                                        Ok(res) => AgentResponse::PgStandbyPromoted(res),
                                        Err(msg) => AgentResponse::Error {
                                            code: ErrorCode::InternalError,
                                            message: msg,
                                        },
                                    }
                                }
                                _ => AgentResponse::Error {
                                    code: ErrorCode::AgentUnreachable,
                                    message: "unsupported test command".to_owned(),
                                },
                            };
                            let resp_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
                                id: rpc.id,
                                resp,
                            }).unwrap();
                            let _ = write.send(WsMessage::Binary(resp_frame.encode().unwrap().into())).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
}

async fn wait_for_node_online(pool: &sqlx::PgPool, ws: WorkspaceId, node_id: NodeId) {
    for _ in 0..40 {
        let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
        let status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
            .bind(node_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if status == "online" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("node {node_id} did not come online within 2s");
}

type CapturedLlmRequests = Arc<Mutex<Vec<(Option<String>, Value)>>>;

#[derive(Clone)]
struct CapturedLlmState {
    requests: CapturedLlmRequests,
}

async fn llm_mock_handler(
    State(st): State<CapturedLlmState>,
    headers: axum::http::HeaderMap,
    axum::Json(body): axum::Json<Value>,
) -> axum::Json<Value> {
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    st.requests.lock().await.push((auth, body));
    axum::Json(json!({
        "choices": [{
            "message": {
                "content": "Correlated CPU saturation and database connection exhaustion preceding incident onset; check token=[REDACTED]."
            }
        }]
    }))
}

async fn spawn_loopback_llm_server(
    st: CapturedLlmState,
) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_srv = stop.clone();
    let app = Router::new()
        .route("/v1/chat/completions", post(llm_mock_handler))
        .with_state(st);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                stop_srv.cancelled().await;
            })
            .await;
    });
    (addr, stop, handle)
}

#[tokio::test]
async fn pg_ha_streaming_topology_inspect_mandatory_four_eyes_promote_and_cas_lock() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (adm1, adm2, op_a, adm_b) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("pgha-a-{suffix}"),
                Some((adm1, &format!("pgha-adm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                adm2,
                &format!("pgha-adm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_a,
                &format!("pgha-op-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("pgha-b-{suffix}"),
                Some((adm_b, &format!("pgha-admb-{suffix}@example.test"))),
            )
            .await?;

            // Keep require_four_eyes FALSE in workspace settings to prove pg.promote enforces MANDATORY 4-Eyes!
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'false'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;

            let jwt_adm1 = create_test_session_jwt(&migrator_pool, &state, adm1, ws_a, false).await?;
            let jwt_adm2 = create_test_session_jwt(&migrator_pool, &state, adm2, ws_a, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, adm_b, ws_b, false).await?;

            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let (pri_id, pri_tok) =
                create_test_node(&app_pool, ws_a, "pg-primary-01", RuntimeKind::BareMetal, false)
                    .await?;
            let (stb_id, stb_tok) =
                create_test_node(&app_pool, ws_a, "pg-standby-01", RuntimeKind::BareMetal, false)
                    .await?;
            let (wsb_node_id, _) =
                create_test_node(&app_pool, ws_b, "pg-wsb-01", RuntimeKind::BareMetal, false)
                    .await?;

            let pri_agent_st = LoopbackPgAgentState {
                inspect_snapshot: Arc::new(Mutex::new(PgReplicationSnapshot {
                    is_in_recovery: false,
                    pg_version: "PostgreSQL 16.4".to_owned(),
                    current_or_receive_lsn: "0/2000000".to_owned(),
                    replay_lsn: None,
                    replay_lag_bytes: 0,
                    wal_receiver_status: None,
                    replicas: vec![PgReplicaPeerStat {
                        application_name: "standby_01".to_owned(),
                        client_addr: Some("10.10.1.12".to_owned()),
                        state: "streaming".to_owned(),
                        sync_state: "async".to_owned(),
                        replay_lag_bytes: 32_000_000,
                    }],
                    captured_at: Utc::now(),
                })),
                promote_result: Arc::new(Mutex::new(Err("primary does not promote".to_owned()))),
                saw_dsn_refs: Arc::new(Mutex::new(Vec::new())),
            };
            let stb_agent_st = LoopbackPgAgentState {
                inspect_snapshot: Arc::new(Mutex::new(PgReplicationSnapshot {
                    is_in_recovery: true,
                    pg_version: "PostgreSQL 16.4".to_owned(),
                    current_or_receive_lsn: "0/1800000".to_owned(),
                    replay_lsn: Some("0/1800000".to_owned()),
                    replay_lag_bytes: 32_000_000,
                    wal_receiver_status: Some("streaming".to_owned()),
                    replicas: Vec::new(),
                    captured_at: Utc::now(),
                })),
                promote_result: Arc::new(Mutex::new(Err(concat!(
                    "failed promoting standby using postgres",
                    "://repl:TopSecret99@10.0.0.8:5432/pg",
                )
                .to_owned()))),
                saw_dsn_refs: Arc::new(Mutex::new(Vec::new())),
            };

            let agent_stop = CancellationToken::new();
            let h_pri = spawn_loopback_pg_agent(addr, pri_tok, pri_agent_st.clone(), agent_stop.clone());
            let h_stb = spawn_loopback_pg_agent(addr, stb_tok, stb_agent_st.clone(), agent_stop.clone());
            wait_for_node_online(&app_pool, ws_a, pri_id).await;
            wait_for_node_online(&app_pool, ws_a, stb_id).await;

            // Class 2: operator cannot create (403); missing step-up rejected (403); cross-workspace node rejected (404) without burning step-up
            let su_create = mint_bound_step_up(&state, adm1, ws_a, "pg.create_cluster", "prod-pg").await;
            let (st_op_cr, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/pg-ha",
                    &jwt_op,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_create.clone())],
                    Some(json!({
                        "name": "prod-pg",
                        "primary_node_id": pri_id,
                        "standby_node_ids": [stb_id],
                        "dsn_secret_ref": "env:PG_HA_DSN",
                        "pg_data_dir": "/var/lib/postgresql/16/main",
                        "max_lag_bytes": 16777216
                    })),
                )
                .await;
            assert_eq!(st_op_cr, StatusCode::FORBIDDEN);

            let (st_no_su, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/pg-ha",
                    &jwt_adm1,
                    vec![],
                    Some(json!({
                        "name": "prod-pg",
                        "primary_node_id": pri_id,
                        "standby_node_ids": [stb_id],
                        "dsn_secret_ref": "env:PG_HA_DSN",
                    })),
                )
                .await;
            assert_eq!(st_no_su, StatusCode::FORBIDDEN);

            let (st_xnode, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/pg-ha",
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_create.clone())],
                    Some(json!({
                        "name": "prod-pg",
                        "primary_node_id": pri_id,
                        "standby_node_ids": [wsb_node_id],
                        "dsn_secret_ref": "env:PG_HA_DSN",
                    })),
                )
                .await;
            assert_eq!(st_xnode, StatusCode::NOT_FOUND);

            // Reusing SAME unconsumed su_create succeeds!
            let (st_cr, cr_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/pg-ha",
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_create)],
                    Some(json!({
                        "name": "prod-pg",
                        "primary_node_id": pri_id,
                        "standby_node_ids": [stb_id],
                        "dsn_secret_ref": "env:PG_HA_DSN",
                        "pg_data_dir": "/var/lib/postgresql/16/main",
                        "max_lag_bytes": 16777216
                    })),
                )
                .await;
            assert_eq!(st_cr, StatusCode::CREATED, "create pg-ha: {cr_body}");
            let cluster_id = cr_body["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(cr_body["data"]["primary_hostname"], "pg-primary-01");

            // Class 2: ws_b RLS isolation
            let (st_b_list, b_list) = tc
                .call_ws(reqwest::Method::GET, "/api/v1/hosts/pg-ha", &jwt_b, ws_b, vec![], None)
                .await;
            assert_eq!(st_b_list, StatusCode::OK);
            assert!(b_list["data"].as_array().unwrap().is_empty());

            let (st_b_get, _) = tc
                .call_ws(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}"),
                    &jwt_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_b_get, StatusCode::NOT_FOUND);

            let su_b_del =
                mint_bound_step_up(&state, adm_b, ws_b, "pg.delete_cluster", &cluster_id).await;
            let (st_b_del, _) = tc
                .call_ws(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}"),
                    &jwt_b,
                    ws_b,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_b_del)],
                    None,
                )
                .await;
            assert_eq!(st_b_del, StatusCode::NOT_FOUND);

            // PUT requires Step-Up (`pg.update_cluster`) -> 403 without, 200 OK with
            let (st_put_no_su, _) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}"),
                    &jwt_adm1,
                    vec![],
                    Some(json!({ "max_lag_bytes": 16777216 })),
                )
                .await;
            assert_eq!(st_put_no_su, StatusCode::FORBIDDEN);
            let su_upd =
                mint_bound_step_up(&state, adm1, ws_a, "pg.update_cluster", &cluster_id).await;
            let (st_put_ok, _) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_upd)],
                    Some(json!({ "max_lag_bytes": 16777216 })),
                )
                .await;
            assert_eq!(st_put_ok, StatusCode::OK);

            // Inspect (operator+): high lag -> degraded + incident; low lag -> healthy + resolved
            let (st_ins1, ins1_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}/inspect"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ins1, StatusCode::OK, "inspect 1: {ins1_body}");
            assert_eq!(ins1_body["data"]["status"], "degraded");

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let inc_st: String = sqlx::query_scalar(
                    "SELECT status FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(format!("pg-ha:{cluster_id}"))
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert_eq!(inc_st, "open");
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            {
                let mut g = pri_agent_st.inspect_snapshot.lock().await;
                g.replicas[0].replay_lag_bytes = 512;
            }
            {
                let mut g = stb_agent_st.inspect_snapshot.lock().await;
                g.replay_lag_bytes = 512;
            }
            let (st_ins2, ins2_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}/inspect"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ins2, StatusCode::OK);
            assert_eq!(ins2_body["data"]["status"], "healthy");

            // Mandatory 4-Eyes gate even when workspace require_four_eyes == false
            // Approve attempt 1 and watch standby failure scrub DSN secret & clear locked_until
            let su_prom1 =
                mint_bound_step_up(&state, adm1, ws_a, ACTION_PG_PROMOTE, &cluster_id).await;
            let (st_no_4e, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}/promote"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_prom1.clone())],
                    Some(json!({ "standby_node_id": stb_id, "wait_secs": 15 })),
                )
                .await;
            assert_eq!(st_no_4e, StatusCode::FORBIDDEN);

            // Approve attempt 1 with DSN & pg_data_dir bound into payload_sha256
            let appr1 = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_PG_PROMOTE,
                    &cluster_id,
                    json!({
                        "cluster_id": cluster_id,
                        "standby_node_id": stb_id,
                        "dsn_secret_ref": "env:PG_HA_DSN",
                        "pg_data_dir": "/var/lib/postgresql/16/main"
                    }),
                )
                .await;
            let (st_fail_prom, fail_prom_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}/promote"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_prom1),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr1),
                    ],
                    Some(json!({ "standby_node_id": stb_id, "wait_secs": 15 })),
                )
                .await;
            assert_eq!(st_fail_prom, StatusCode::BAD_GATEWAY, "fail promote: {fail_prom_body}");
            let err_str = fail_prom_body["error"]["message"].as_str().unwrap_or("");
            assert!(!err_str.contains("TopSecret99"));

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let locked: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
                    "SELECT locked_until FROM pg_ha_clusters WHERE id = $1 AND workspace_id = $2",
                )
                .bind(Uuid::parse_str(&cluster_id).unwrap())
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert!(locked.is_none(), "locked_until must clear after failure");
                let crit_sev: String = sqlx::query_scalar(
                    "SELECT severity FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(format!("pg-ha:promote:{cluster_id}"))
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert_eq!(crit_sev, "critical");
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Class 3: active CAS lease (locked_until > now()) blocks DELETE & concurrent promote 409 without consuming step-up/4-eyes
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query("UPDATE pg_ha_clusters SET locked_until = now() + interval '60 seconds' WHERE id = $1")
                    .bind(Uuid::parse_str(&cluster_id).unwrap())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }
            let su_del_cluster =
                mint_bound_step_up(&state, adm1, ws_a, "pg.delete_cluster", &cluster_id).await;
            let (st_del_locked, _) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_del_cluster.clone())],
                    None,
                )
                .await;
            assert_eq!(st_del_locked, StatusCode::CONFLICT);

            let su_prom2 =
                mint_bound_step_up(&state, adm1, ws_a, ACTION_PG_PROMOTE, &cluster_id).await;
            let appr2 = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_PG_PROMOTE,
                    &cluster_id,
                    json!({
                        "cluster_id": cluster_id,
                        "standby_node_id": stb_id,
                        "dsn_secret_ref": "env:PG_HA_DSN",
                        "pg_data_dir": "/var/lib/postgresql/16/main"
                    }),
                )
                .await;
            let (st_prom_locked, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}/promote"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_prom2.clone()),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr2.clone()),
                    ],
                    Some(json!({ "standby_node_id": stb_id, "wait_secs": 15 })),
                )
                .await;
            assert_eq!(st_prom_locked, StatusCode::CONFLICT);

            // Clear lease & configure standby agent to succeed -> swaps primary & standbys cleanly reusing SAME su_prom2 + appr2!
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query("UPDATE pg_ha_clusters SET locked_until = NULL WHERE id = $1")
                    .bind(Uuid::parse_str(&cluster_id).unwrap())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }
            *stb_agent_st.promote_result.lock().await = Ok(PromotePgStandbyResult {
                promoted: true,
                post_promote_in_recovery: false,
                timeline_or_lsn: Some("0/2100080".to_owned()),
                message: "pg_promote(true, 15) completed".to_owned(),
            });
            let (st_prom_ok, prom_ok_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}/promote"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_prom2),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr2),
                    ],
                    Some(json!({ "standby_node_id": stb_id, "wait_secs": 15 })),
                )
                .await;
            assert_eq!(st_prom_ok, StatusCode::OK, "promote ok: {prom_ok_body}");
            assert_eq!(prom_ok_body["data"]["primary_node_id"], stb_id.to_string());
            assert_eq!(prom_ok_body["data"]["standby_node_ids"], json!([pri_id]));
            assert_eq!(prom_ok_body["data"]["status"], "healthy");
            assert!(prom_ok_body["data"]["locked_until"].is_null());

            // Deleting host still referenced by PG HA cluster returns 409 CONFLICT
            let pri_str = pri_id.to_string();
            let su_del_host =
                mint_bound_step_up(&state, adm1, ws_a, "host.delete", &pri_str).await;
            let (st_host_in_use, _) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/{pri_id}"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_del_host)],
                    None,
                )
                .await;
            assert_eq!(st_host_in_use, StatusCode::CONFLICT);

            // Reusing SAME unconsumed su_del_cluster after promote finishes succeeds -> 200 OK
            let (st_del_ok, _) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/pg-ha/{cluster_id}"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_del_cluster)],
                    None,
                )
                .await;
            assert_eq!(st_del_ok, StatusCode::OK);

            agent_stop.cancel();
            let _ = h_pri.await;
            let _ = h_stb.await;
            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![adm1, adm2, op_a, adm_b]),
    )
    .await;
}

#[tokio::test]
async fn incident_rca_async_queue_scrubber_and_auto_critical_enqueue() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (adm_a, op_a, adm_b) = (UserId::new_v4(), UserId::new_v4(), UserId::new_v4());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("rca-a-{suffix}"),
                Some((adm_a, &format!("rca-adm-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_a,
                &format!("rca-op-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("rca-b-{suffix}"),
                Some((adm_b, &format!("rca-b-{suffix}@example.test"))),
            )
            .await?;

            let llm_state = CapturedLlmState {
                requests: Arc::new(Mutex::new(Vec::new())),
            };
            let (llm_addr, stop_llm, llm_handle) = spawn_loopback_llm_server(llm_state.clone()).await;
            let llm_url = format!("http://{llm_addr}/v1/chat/completions");

            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("APP_CORS_ORIGINS", "https://console.example.com"),
                    ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
                    ("LLM_RCA_ENDPOINT", llm_url.as_str()),
                    ("LLM_RCA_API_KEY", "sk-rca-test-token-999"),
                    ("LLM_RCA_MODEL", "gpt-4.1-mini"),
                ])
                .expect("valid RCA test AppConfig"),
            );
            let state = build_real_test_state(app_pool.clone(), cfg);
            let rca_worker = spawn_rca_worker(&state);
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;

            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, adm_b, ws_b, false).await?;
            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let (node_id, _) =
                create_test_node(&app_pool, ws_a, "rca-node-01", RuntimeKind::Docker, false)
                    .await?;
            let inc_id = Uuid::new_v4();
            let corr_inc_id = Uuid::new_v4();
            let now = Utc::now();

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query(
                    "INSERT INTO node_metrics_raw \
                     (workspace_id, node_id, recorded_at, checked_at, cpu_pct, mem_used_bytes, mem_total_bytes, disk_used_bytes, disk_total_bytes, load_1m) \
                     VALUES ($1, $2, $3, $3, 96.5, 7500000000, 8000000000, 40000000000, 50000000000, 6.2)",
                )
                .bind(ws_a.as_uuid())
                .bind(node_id.as_uuid())
                .bind(now - ChronoDuration::minutes(2))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;

                sqlx::query(
                    "INSERT INTO otel_spans \
                     (started_at, trace_id, span_id, workspace_id, service_name, span_name, http_method, http_route, http_status, status_code, duration_us, attributes) \
                     VALUES ($1, '0123456789abcdef0123456789abcdef', '0123456789abcdef', $2, 'api-gw', 'POST /deploy', 'POST', '/api/v1/workloads/docker/stacks', 502, 'error', 1500000, $3)",
                )
                .bind(now - ChronoDuration::minutes(1))
                .bind(ws_a.as_uuid())
                .bind(json!({ "error": "upstream token=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaa.bbb failed" }))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;

                record_audit_event(
                    &mut tx,
                    state.audit_chain_key.as_bytes(),
                    AuditEventInsert {
                        workspace_id: ws_a,
                        actor_user_id: Some(adm_a),
                        request_id: None,
                        step_up: false,
                        action: "host.deploy",
                        target_type: "node",
                        target_id: &node_id.to_string(),
                        metadata: json!({
                            "dsn": concat!("postgres", "://app:SecretPass123!@10.0.0.5:5432/prod")
                        }),
                        ip_addr: None,
                    },
                )
                .await
                .map_err(|e| format!("{e:?}"))?;

                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, NULL, $3, $4, 'warning', 'open', $5, $6, $7)",
                )
                .bind(corr_inc_id)
                .bind(ws_a.as_uuid())
                .bind(node_id.as_uuid())
                .bind(format!("corr-{suffix}"))
                .bind(concat!("Sibling warning with AKIA", "IOSFODNN7EXAMPLE"))
                .bind("password=SuperSecretSiblingValue!")
                .bind(now - ChronoDuration::minutes(3))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;

                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, NULL, $3, $4, 'warning', 'open', $5, $6, $7)",
                )
                .bind(inc_id)
                .bind(ws_a.as_uuid())
                .bind(node_id.as_uuid())
                .bind(format!("rca-inc-{suffix}"))
                .bind(concat!(
                    "API CPU saturation using postgres",
                    "://app:SecretPass123!@10.0.0.5:5432/prod",
                ))
                .bind("CPU > 95% with token=SecretBearerVal99")
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Enqueue RCA via concurrent duplicate POST requests -> single row, 202 Accepted
            let p_rca = format!("/api/v1/incidents/{inc_id}/rca");
            let (r1, r2) = tokio::join!(
                tc.call(reqwest::Method::POST, &p_rca, &jwt_op, vec![], None),
                tc.call(reqwest::Method::POST, &p_rca, &jwt_op, vec![], None),
            );
            assert_eq!(r1.0, StatusCode::ACCEPTED, "rca post 1: {:?}", r1.1);
            assert_eq!(r2.0, StatusCode::ACCEPTED, "rca post 2: {:?}", r2.1);

            // Cross-tenant GET & POST denied 404 under RLS
            let (st_x_get, _) = tc
                .call_ws(reqwest::Method::GET, &p_rca, &jwt_b, ws_b, vec![], None)
                .await;
            assert_eq!(st_x_get, StatusCode::NOT_FOUND);
            let (st_x_post, _) = tc
                .call_ws(reqwest::Method::POST, &p_rca, &jwt_b, ws_b, vec![], None)
                .await;
            assert_eq!(st_x_post, StatusCode::NOT_FOUND);

            // Poll alias endpoint `/api/v1/alerts/incidents/{id}/rca` until completed
            let mut final_report = Value::Null;
            for _ in 0..40 {
                let (st_g, body_g) = tc
                    .call(
                        reqwest::Method::GET,
                        &format!("/api/v1/alerts/incidents/{inc_id}/rca"),
                        &jwt_op,
                        vec![],
                        None,
                    )
                    .await;
                assert_eq!(st_g, StatusCode::OK);
                if body_g["data"]["status"] == "completed" {
                    final_report = body_g["data"].clone();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(final_report["status"], "completed", "report={final_report}");
            assert_eq!(final_report["engine"], "llm");
            assert!(final_report["locked_until"].is_null());
            assert!(!final_report["timeline_json"].as_array().unwrap().is_empty());
            let ev_obj = final_report["evidence_json"].as_object().unwrap();
            assert!(ev_obj.contains_key("incident") && ev_obj.contains_key("signals"));
            assert!(!final_report["remediation_steps"].as_array().unwrap().is_empty());

            // Verify ALL secrets scrubbed in DB report AND in outbound LLM payload!
            let serialized_report = final_report.to_string();
            for leaked in [
                "SecretPass123!",
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                concat!("AKIA", "IOSFODNN7EXAMPLE"),
                "SuperSecretSiblingValue!",
                "SecretBearerVal99",
            ] {
                assert!(!serialized_report.contains(leaked), "leaked secret '{leaked}' in report");
            }
            {
                let captured = llm_state.requests.lock().await;
                assert_eq!(captured.len(), 1);
                assert_eq!(captured[0].0.as_deref(), Some("Bearer sk-rca-test-token-999"));
                let llm_body = captured[0].1.to_string();
                for leaked in [
                    "SecretPass123!",
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    concat!("AKIA", "IOSFODNN7EXAMPLE"),
                    "SuperSecretSiblingValue!",
                    "SecretBearerVal99",
                ] {
                    assert!(!llm_body.contains(leaked), "leaked secret '{leaked}' to LLM");
                }
            }

            // Auto-enqueue check: firing Critical SystemEvent::IncidentFired auto-runs RCA without POST /rca
            let crit_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query(
                    "INSERT INTO incidents \
                     (id, workspace_id, rule_id, node_id, fingerprint, severity, status, title, summary, opened_at) \
                     VALUES ($1, $2, NULL, $3, $4, 'critical', 'open', 'PG node down', 'Critical host failure', now())",
                )
                .bind(crit_id)
                .bind(ws_a.as_uuid())
                .bind(node_id.as_uuid())
                .bind(format!("crit-auto-{suffix}"))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }
            let _ = state.event_tx.send(SystemEvent::IncidentFired(control_plane::IncidentEventPayload {
                workspace_id: ws_a,
                incident_id: common::IncidentId::from_uuid(crit_id),
                rule_id: None,
                node_id: Some(node_id),
                severity: control_plane::AlertSeverity::Critical,
                fingerprint: format!("crit-auto-{suffix}"),
            }));

            let mut crit_done = false;
            for _ in 0..40 {
                let (st_g, body_g) = tc
                    .call(
                        reqwest::Method::GET,
                        &format!("/api/v1/incidents/{crit_id}/rca"),
                        &jwt_op,
                        vec![],
                        None,
                    )
                    .await;
                if st_g == StatusCode::OK && body_g["data"]["status"] == "completed" {
                    crit_done = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(crit_done, "critical IncidentFired must auto-enqueue & complete RCA");

            state.shutdown.cancel();
            let _ = rca_worker.await;
            stop_srv.cancel();
            let _ = srv_handle.await;
            stop_llm.cancel();
            let _ = llm_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![adm_a, op_a, adm_b]),
    )
    .await;
}

#[tokio::test]
async fn gitops_hmac_webhooks_and_telegram_interactive_four_eyes_flows() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (adm1, adm2, op_a, adm_b) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("gitops-a-{suffix}"),
                Some((adm1, &format!("go-adm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                adm2,
                &format!("go-adm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_a,
                &format!("go-op-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("gitops-b-{suffix}"),
                Some((adm_b, &format!("go-admb-{suffix}@example.test"))),
            )
            .await?;

            let tg_secret = "tg-m6-webhook-secret-token-value";
            let cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("APP_CORS_ORIGINS", "https://console.example.com"),
                    ("METRICS_SCRAPE_TOKEN", "test-metrics-scrape-token-32bytes!"),
                    ("TELEGRAM_WEBHOOK_SECRET_TOKEN", tg_secret),
                ])
                .expect("valid telegram AppConfig"),
            );
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;

            let jwt_adm1 = create_test_session_jwt(&migrator_pool, &state, adm1, ws_a, false).await?;
            let jwt_adm2 = create_test_session_jwt(&migrator_pool, &state, adm2, ws_a, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, adm_b, ws_b, false).await?;

            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let cluster_id = ClusterId::new_v4();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query(
                    "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, auth_mode, connection_mode, status) \
                     VALUES ($1, $2, 'gitops-eks', 'kubernetes', 'https://k8s.example.com', '\\x00'::bytea, 'kubeconfig', 'direct', 'healthy')",
                )
                .bind(cluster_id.as_uuid())
                .bind(ws_a.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Missing target returns 404 WITHOUT consuming Step-Up!
            let su_wh =
                mint_bound_step_up(&state, adm1, ws_a, "gitops.create_webhook", "prod-sync").await;
            let (st_bad_tgt, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/gitops/webhooks",
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_wh.clone())],
                    Some(json!({
                        "name": "prod-sync",
                        "target_kind": "k8s_cluster",
                        "target_id": Uuid::new_v4(),
                        "require_approval": true
                    })),
                )
                .await;
            assert_eq!(st_bad_tgt, StatusCode::NOT_FOUND);

            // Reusing same Step-Up token creates webhook & returns plaintext secret ONCE
            let (st_wh, wh_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/gitops/webhooks",
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_wh)],
                    Some(json!({
                        "name": "prod-sync",
                        "target_kind": "k8s_cluster",
                        "target_id": cluster_id.as_uuid(),
                        "require_approval": true
                    })),
                )
                .await;
            assert_eq!(st_wh, StatusCode::CREATED, "create webhook: {wh_body}");
            let wh_id = wh_body["data"]["id"].as_str().unwrap().to_owned();
            let wh_secret = wh_body["data"]["webhook_secret"].as_str().unwrap().to_owned();
            assert_eq!(wh_secret.len(), 64);

            // GET webhooks redacts secret
            let (st_ls, ls_body) = tc
                .call(
                    reqwest::Method::GET,
                    "/api/v1/automation/gitops/webhooks",
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ls, StatusCode::OK);
            assert!(ls_body["data"][0].get("webhook_secret").is_none());

            // Class 2: invalid / cross-tenant HMAC -> 401
            let payload_bytes = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "commit": "abc123def",
                "repository": "org/infra"
            }))
            .unwrap();
            let ingest_path = format!("/api/v1/automation/gitops/webhooks/{ws_a}/{wh_id}/ingest");
            let (st_bad_sig, _) = tc
                .call_public(
                    &ingest_path,
                    vec![(
                        "x-hub-signature-256",
                        format!("sha256={}", "0".repeat(64)),
                    )],
                    payload_bytes.clone(),
                )
                .await;
            assert_eq!(st_bad_sig, StatusCode::UNAUTHORIZED);

            let (st_wrong_ws, _) = tc
                .call_public(
                    &format!("/api/v1/automation/gitops/webhooks/{ws_b}/{wh_id}/ingest"),
                    vec![],
                    payload_bytes.clone(),
                )
                .await;
            assert_eq!(st_wrong_ws, StatusCode::UNAUTHORIZED);

            // Valid HMAC creates pending change_requests row (`ACTION_GITOPS_SYNC`, `requested_by = adm1`)
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(wh_secret.as_bytes()).unwrap();
            mac.update(&payload_bytes);
            let sig_hdr = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
            let (st_ing, ing_body) = tc
                .call_public(
                    &ingest_path,
                    vec![("x-hub-signature-256", sig_hdr)],
                    payload_bytes.clone(),
                )
                .await;
            assert_eq!(st_ing, StatusCode::ACCEPTED, "gitops ingest: {ing_body}");
            assert_eq!(ing_body["data"]["status"], "approval_pending");
            let approval_id = ing_body["data"]["approval_request_id"].as_str().unwrap().to_owned();
            let approval_uuid = Uuid::parse_str(&approval_id).unwrap();

            // Cross-member Telegram bind (`adm1` binding `adm2`) without 4-Eyes -> 403 FORBIDDEN (Step-Up NOT burned)
            let adm2_str = adm2.to_string();
            let su_tg_adm2 = mint_bound_step_up(
                &state,
                adm1,
                ws_a,
                ACTION_MEMBER_BIND_TELEGRAM,
                &adm2_str,
            )
            .await;
            let (st_cross_no4e, _) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/automation/telegram/members/{adm2}"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_tg_adm2)],
                    Some(json!({ "telegram_user_id": 9001002_i64 })),
                )
                .await;
            assert_eq!(st_cross_no4e, StatusCode::FORBIDDEN);

            // Self-binding (`adm1` = 9001001, `adm2` = 9001002) succeeds with Step-Up only
            for (uid, jwt_self, tg_id) in [
                (adm1, &jwt_adm1, 9001001_i64),
                (adm2, &jwt_adm2, 9001002_i64),
            ] {
                let uid_str = uid.to_string();
                let su_self = mint_bound_step_up(
                    &state,
                    uid,
                    ws_a,
                    ACTION_MEMBER_BIND_TELEGRAM,
                    &uid_str,
                )
                .await;
                let (st_bind, _) = tc
                    .call(
                        reqwest::Method::PUT,
                        &format!("/api/v1/automation/telegram/members/{uid}"),
                        jwt_self,
                        vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_self)],
                        Some(json!({ "telegram_user_id": tg_id })),
                    )
                    .await;
                assert_eq!(st_bind, StatusCode::OK);
            }

            // Cross-member bind (`adm1` binding `op_a` = 9001003) preserves Step-Up on 403, then succeeds with 4-Eyes from `adm2`
            let op_str = op_a.to_string();
            let su_tg_op =
                mint_bound_step_up(&state, adm1, ws_a, ACTION_MEMBER_BIND_TELEGRAM, &op_str).await;
            let (st_op_no4e, _) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/automation/telegram/members/{op_a}"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_tg_op.clone())],
                    Some(json!({ "telegram_user_id": 9001003_i64 })),
                )
                .await;
            assert_eq!(st_op_no4e, StatusCode::FORBIDDEN);

            let appr_bind_op = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_MEMBER_BIND_TELEGRAM,
                    &op_str,
                    json!({ "user_id": op_a, "telegram_user_id": 9001003_i64 }),
                )
                .await;
            let (st_bind_op, _) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/automation/telegram/members/{op_a}"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_tg_op),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_bind_op),
                    ],
                    Some(json!({ "telegram_user_id": 9001003_i64 })),
                )
                .await;
            assert_eq!(st_bind_op, StatusCode::OK);

            // Compact callback_data (<= 64 bytes) + reject oversized legacy format
            let compact_approve_cb = encode_telegram_callback_data(true, ws_a, approval_uuid);
            assert!(compact_approve_cb.len() <= 64);

            let oversize_update = serde_json::to_vec(&json!({
                "update_id": 99,
                "callback_query": {
                    "id": "cbq-oversize",
                    "from": { "id": 9001002 },
                    "data": format!("approve:{ws_a}:{approval_id}")
                }
            }))
            .unwrap();
            let (st_tg_oversize, _) = tc
                .call_public(
                    "/api/v1/automation/telegram/webhook",
                    vec![("x-telegram-bot-api-secret-token", tg_secret.to_owned())],
                    oversize_update,
                )
                .await;
            assert_eq!(st_tg_oversize, StatusCode::BAD_REQUEST);

            // Fail-closed secret check -> 401
            let approve_update = serde_json::to_vec(&json!({
                "update_id": 1,
                "callback_query": {
                    "id": "cbq-1",
                    "from": { "id": 9001002 },
                    "data": compact_approve_cb.clone()
                }
            }))
            .unwrap();
            let (st_tg_bad_sec, _) = tc
                .call_public(
                    "/api/v1/automation/telegram/webhook",
                    vec![("x-telegram-bot-api-secret-token", "wrong-secret".to_owned())],
                    approve_update.clone(),
                )
                .await;
            assert_eq!(st_tg_bad_sec, StatusCode::UNAUTHORIZED);

            // Operator (non-admin) -> 403
            let op_update = serde_json::to_vec(&json!({
                "update_id": 2,
                "callback_query": {
                    "id": "cbq-op",
                    "from": { "id": 9001003 },
                    "data": compact_approve_cb.clone()
                }
            }))
            .unwrap();
            let (st_tg_op, _) = tc
                .call_public(
                    "/api/v1/automation/telegram/webhook",
                    vec![("x-telegram-bot-api-secret-token", tg_secret.to_owned())],
                    op_update,
                )
                .await;
            assert_eq!(st_tg_op, StatusCode::FORBIDDEN);

            // Self-approval (`adm1` created webhook -> requested_by == adm1) -> 403
            let self_update = serde_json::to_vec(&json!({
                "update_id": 3,
                "callback_query": {
                    "id": "cbq-self",
                    "from": { "id": 9001001 },
                    "data": compact_approve_cb
                }
            }))
            .unwrap();
            let (st_tg_self, _) = tc
                .call_public(
                    "/api/v1/automation/telegram/webhook",
                    vec![("x-telegram-bot-api-secret-token", tg_secret.to_owned())],
                    self_update,
                )
                .await;
            assert_eq!(st_tg_self, StatusCode::FORBIDDEN);

            // Second admin (`adm2` = 9001002) approves via Telegram -> 200 OK; duplicate replay -> 409 Conflict!
            let (st_tg_ok, tg_ok_body) = tc
                .call_public(
                    "/api/v1/automation/telegram/webhook",
                    vec![("x-telegram-bot-api-secret-token", tg_secret.to_owned())],
                    approve_update.clone(),
                )
                .await;
            assert_eq!(st_tg_ok, StatusCode::OK, "telegram approve: {tg_ok_body}");
            assert_eq!(tg_ok_body["data"]["status"], "approved");
            assert_eq!(tg_ok_body["data"]["approved_by"], adm2.to_string());

            let (st_tg_replay, _) = tc
                .call_public(
                    "/api/v1/automation/telegram/webhook",
                    vec![("x-telegram-bot-api-secret-token", tg_secret.to_owned())],
                    approve_update,
                )
                .await;
            assert_eq!(st_tg_replay, StatusCode::CONFLICT);

            // Execute GitOps sync consuming Telegram-approved `ACTION_GITOPS_SYNC` -> 200 OK (`status = "executed"`)
            let exec_payload: Value = serde_json::from_slice(&payload_bytes).unwrap();
            let exec_sha = hex::encode(Sha256::digest(&payload_bytes));
            let (st_exec, exec_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/gitops/webhooks/{wh_id}/execute"),
                    &jwt_adm1,
                    vec![(X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id.clone())],
                    Some(json!({ "payload_sha256": exec_sha })),
                )
                .await;
            assert_eq!(st_exec, StatusCode::OK, "gitops execute: {exec_body} payload={exec_payload}");
            assert_eq!(exec_body["data"]["status"], "executed");

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let row = sqlx::query(
                    "SELECT action_kind, status, approved_by FROM change_requests WHERE id = $1 AND workspace_id = $2",
                )
                .bind(approval_uuid)
                .bind(ws_a.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                let ak: String = sqlx::Row::try_get(&row, "action_kind").unwrap();
                let st: String = sqlx::Row::try_get(&row, "status").unwrap();
                let ab: Option<Uuid> = sqlx::Row::try_get(&row, "approved_by").unwrap();
                assert_eq!(ak, ACTION_GITOPS_SYNC);
                assert_eq!(st, "consumed");
                assert_eq!(ab, Some(adm2.as_uuid()));
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Missing TELEGRAM_WEBHOOK_SECRET_TOKEN fails closed 503
            let cfg_nosec = base_test_config(&app_url, None);
            let st_nosec = build_real_test_state(app_pool.clone(), cfg_nosec);
            let (addr2, stop2, h2) = spawn_http_router(st_nosec).await;
            let resp_503 = reqwest::Client::new()
                .post(format!("http://{addr2}/api/v1/automation/telegram/webhook"))
                .header("content-type", "application/json")
                .body(b"{}".to_vec())
                .send()
                .await
                .unwrap();
            assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);
            stop2.cancel();
            let _ = h2.await;

            // Delete webhook cleanup (requires Step-Up + 4-Eyes in 2-admin workspace)
            let su_wh_del =
                mint_bound_step_up(&state, adm1, ws_a, ACTION_GITOPS_DELETE_WEBHOOK, &wh_id).await;
            let appr_wh_del = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_GITOPS_DELETE_WEBHOOK,
                    &wh_id,
                    json!({
                        "target_id": cluster_id.as_uuid(),
                        "target_kind": "k8s_cluster",
                        "webhook_id": &wh_id,
                    }),
                )
                .await;
            let (st_wh_del, del_body) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/automation/gitops/webhooks/{wh_id}"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_wh_del),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_wh_del),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_wh_del, StatusCode::OK, "delete webhook: {del_body}");
            let _ = jwt_b;

            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![adm1, adm2, op_a, adm_b]),
    )
    .await;
}
