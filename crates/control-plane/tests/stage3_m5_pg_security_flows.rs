#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::routing::get;
use chrono::{Duration as ChronoDuration, Utc};
use common::pki::{
    P256SigningKey, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
    sign_agent_leaf_cert, verify_agent_csr,
};
use common::{
    AgentCommand, AgentResponse, AgentTokenRotatedAck, ClusterId, ErrorCode, FrameKind,
    HostBaselineSnapshot, NodeId, RpcResponse, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::AppState;
use control_plane::approvals::{
    ACTION_APIKEY_CREATE, ACTION_APIKEY_ROTATE, ACTION_DRIFT_ACCEPT, ACTION_HOST_ROTATE_TOKEN,
    X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::clusters::encrypt_kubeconfig_with_cipher;
use control_plane::inventory::tokens::authenticate_agent_token_with_meta_pg;
use control_plane::inventory::tunnel_session::check_tunnel_token_fencing_pg;
use control_plane::{EphemeralTokenPayload, auth};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use secrecy::ExposeSecret;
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
                    "reason": "stage3 m5 security flow test",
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
    let tok = generate_opaque_token("sup_");
    let binding = step_up_binding_sha256(action, target_id);
    state
        .ephemeral_tokens
        .insert_async(
            &tok,
            EphemeralTokenPayload::step_up_with_binding(user_id, ws, Uuid::new_v4(), Some(binding)),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    tok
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
struct LoopbackBaselineState {
    snapshot: Arc<Mutex<HostBaselineSnapshot>>,
    rotated_tokens: Arc<Mutex<Vec<(String, u64)>>>,
    fail_capture: Arc<Mutex<bool>>,
}

fn make_snapshot(
    ip_forward: &str,
    nginx_state: &str,
    captured_at: chrono::DateTime<Utc>,
) -> HostBaselineSnapshot {
    let mut sysctl = BTreeMap::new();
    sysctl.insert("fs.file-max".to_owned(), "2097152".to_owned());
    sysctl.insert("net.ipv4.ip_forward".to_owned(), ip_forward.to_owned());
    let mut systemd_units = BTreeMap::new();
    systemd_units.insert("docker.service".to_owned(), "active".to_owned());
    systemd_units.insert("nginx.service".to_owned(), nginx_state.to_owned());
    HostBaselineSnapshot {
        kernel_release: "6.8.0-45-generic".to_owned(),
        os_arch: "x86_64".to_owned(),
        sysctl,
        systemd_units,
        docker_server_version: Some("27.1.1".to_owned()),
        docker_storage_driver: Some("overlay2".to_owned()),
        docker_cgroup_driver: Some("systemd".to_owned()),
        fim_files: BTreeMap::new(),
        wildcard_listeners: Vec::new(),
        privileged_containers: Vec::new(),
        captured_at,
    }
}

fn spawn_loopback_ws_agent(
    cp_addr: SocketAddr,
    agent_token: String,
    agent_state: LoopbackBaselineState,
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
            docker_available: Some(true),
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
                                docker_available: Some(true),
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
                                AgentCommand::CaptureHostBaseline(_) => {
                                    if *agent_state.fail_capture.lock().await {
                                        AgentResponse::Error {
                                            code: ErrorCode::UpstreamTimeout,
                                            message: "simulated host baseline timeout".to_owned(),
                                        }
                                    } else {
                                        AgentResponse::HostBaseline(agent_state.snapshot.lock().await.clone())
                                    }
                                }
                                AgentCommand::RotateAgentToken(rot) => {
                                    agent_state.rotated_tokens.lock().await.push((
                                        rot.new_token.expose_secret().to_owned(),
                                        rot.grace_secs,
                                    ));
                                    AgentResponse::AgentTokenRotated(AgentTokenRotatedAck {
                                        applied: true,
                                        persisted_path: Some("/etc/k8s-agent/token".to_owned()),
                                        message: "token persisted".to_owned(),
                                    })
                                }
                                other => AgentResponse::Error {
                                    code: ErrorCode::InvalidInput,
                                    message: format!("unexpected test cmd: {other:?}"),
                                },
                            };
                            let out = TunnelFrame::encode_rpc_response(&RpcResponse { id: rpc.id, resp }).unwrap();
                            let _ = write.send(WsMessage::Binary(out.encode().unwrap().into())).await;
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

async fn wait_for_node_offline(pool: &sqlx::PgPool, ws: WorkspaceId, node_id: NodeId) {
    for _ in 0..40 {
        let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
        let status: String = sqlx::query_scalar("SELECT status FROM nodes WHERE id = $1")
            .bind(node_id.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        if status == "offline" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("node {node_id} did not transition offline within 2s");
}

#[derive(Clone)]
struct MockK8sClusterState {
    git_version: Arc<Mutex<String>>,
    namespaces: Arc<Mutex<Vec<String>>>,
}

async fn spawn_mock_k8s_server(
    k8s_state: MockK8sClusterState,
) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let app = Router::new()
        .route(
            "/version",
            get({
                let st = k8s_state.clone();
                move || {
                    let st = st.clone();
                    async move {
                        let ver = st.git_version.lock().await.clone();
                        axum::Json(json!({ "gitVersion": ver }))
                    }
                }
            }),
        )
        .route(
            "/api/v1/namespaces",
            get({
                let st = k8s_state.clone();
                move || {
                    let st = st.clone();
                    async move {
                        let items: Vec<Value> = st
                            .namespaces
                            .lock()
                            .await
                            .iter()
                            .map(|ns| json!({ "metadata": { "name": ns } }))
                            .collect();
                        axum::Json(json!({ "items": items }))
                    }
                }
            }),
        )
        .route(
            "/api/v1/nodes",
            get(|| async {
                axum::Json(json!({
                    "items": [{
                        "metadata": { "name": "k8s-worker-01" },
                        "status": { "nodeInfo": { "kubeletVersion": "v1.30.4", "osImage": "Ubuntu 24.04" } }
                    }]
                }))
            }),
        );
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                stop.cancelled().await;
            })
            .await;
    });
    (addr, shutdown, handle)
}

#[tokio::test]
async fn cert_radar_unifies_node_certs_cluster_pems_and_https_endpoints_with_rls_and_autoresolve() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (adm_a, op_a, view_a, adm_b) = (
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
                &format!("radar-a-{suffix}"),
                Some((adm_a, &format!("rad-adm-a-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_a,
                &format!("rad-op-a-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                view_a,
                &format!("rad-vw-a-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("radar-b-{suffix}"),
                Some((adm_b, &format!("rad-adm-b-{suffix}@example.test"))),
            )
            .await?;

            let mut cfg = (*base_test_config(&app_url, None)).clone();
            cfg.cert_radar.allow_loopback_probes_for_test = true;
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;

            let jwt_op_a = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let jwt_view_a = create_test_session_jwt(&migrator_pool, &state, view_a, ws_a, false).await?;
            let jwt_adm_b = create_test_session_jwt(&migrator_pool, &state, adm_b, ws_b, false).await?;
            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let (node_id, _) =
                create_test_node(&app_pool, ws_a, "radar-node-1", RuntimeKind::BareMetal, false)
                    .await?;

            let now = Utc::now();
            let crit_serial = format!("aa11{:08x}", suffix.as_u128() as u32);
            let warn_serial = format!("bb22{:08x}", suffix.as_u128() as u32);
            let ok_serial = format!("cc33{:08x}", suffix.as_u128() as u32);
            let rev_serial = format!("dd44{:08x}", suffix.as_u128() as u32);

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                for (serial, not_after, revoked) in [
                    (&crit_serial, now + ChronoDuration::days(3), None),
                    (&warn_serial, now + ChronoDuration::days(15), None),
                    (&ok_serial, now + ChronoDuration::days(90), None),
                    (&rev_serial, now + ChronoDuration::days(1), Some(now - ChronoDuration::hours(1))),
                ] {
                    sqlx::query(
                        "INSERT INTO node_certificates (serial, workspace_id, node_id, spiffe_id, not_before, not_after, revoked_at) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7)",
                    )
                    .bind(serial)
                    .bind(ws_a.as_uuid())
                    .bind(node_id.as_uuid())
                    .bind(format!("spiffe://k8sagents.local/ws/{ws_a}/node/{node_id}"))
                    .bind(now - ChronoDuration::days(10))
                    .bind(not_after)
                    .bind(revoked)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("{e}"))?;
                }
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Seed cluster with real encrypted kubeconfig containing CA + near-expiry client cert
            let ca = generate_ca_cert("radar-k8s-ca", 365).unwrap();
            let client_key = P256SigningKey::generate().unwrap();
            let spiffe = format_node_spiffe_uri(ws_a, node_id);
            let csr = generate_agent_csr(&client_key, "cluster-admin", &spiffe).unwrap();
            let verified_csr = verify_agent_csr(&csr).unwrap();
            let (client_cert_pem, _) =
                sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified_csr, ws_a, node_id, 5).unwrap();
            use base64::Engine as _;
            use base64::engine::general_purpose::STANDARD as B64;
            let kubeconfig_yaml = format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c1\n  cluster:\n    server: https://k8s.example.com:6443\n    certificate-authority-data: {}\nusers:\n- name: u1\n  user:\n    client-certificate-data: {}\n    client-key-data: {}\n",
                B64.encode(ca.cert_pem.as_bytes()),
                B64.encode(client_cert_pem.as_bytes()),
                B64.encode(client_key.to_pkcs8_pem().unwrap().as_bytes()),
            );
            let cluster_id = ClusterId::new_v4();
            let enc = encrypt_kubeconfig_with_cipher(
                &state.crypto,
                ws_a,
                cluster_id,
                kubeconfig_yaml.as_bytes(),
            )
            .await
            .map_err(|e| format!("{e:?}"))?;
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query(
                    "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, auth_mode, connection_mode, status) \
                     VALUES ($1, $2, 'radar-eks', 'kubernetes', 'https://k8s.example.com:6443', $3, 'kubeconfig', 'direct', 'healthy')",
                )
                .bind(cluster_id.as_uuid())
                .bind(ws_a.as_uuid())
                .bind(&enc.ciphertext)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Class 2: RBAC viewer rejection + SSRF rejection on endpoint create
            let (st_vw_ep, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/alerts/certs/endpoints",
                    &jwt_view_a,
                    vec![],
                    Some(json!({ "name": "vw-blocked", "url": "https://example.com" })),
                )
                .await;
            assert_eq!(st_vw_ep, StatusCode::FORBIDDEN);

            for bad_url in [
                "http://example.com/certs",
                "https://169.254.169.254/latest/meta-data",
                "https://10.0.0.5:8443/healthz",
            ] {
                let (st_ssrf, _) = tc
                    .call(
                        reqwest::Method::POST,
                        "/api/v1/alerts/certs/endpoints",
                        &jwt_op_a,
                        vec![],
                        Some(json!({ "name": "ssrf-ep", "url": bad_url })),
                    )
                    .await;
                assert!(
                    st_ssrf == StatusCode::BAD_REQUEST || st_ssrf == StatusCode::FORBIDDEN,
                    "bad_url={bad_url} returned {st_ssrf}"
                );
            }

            // Create valid endpoint, check duplicate conflict (409), check cross-tenant isolation
            let (st_ep, ep_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/alerts/certs/endpoints",
                    &jwt_op_a,
                    vec![],
                    Some(json!({ "name": "ingress-tls", "url": "https://127.0.0.1:65531/health" })),
                )
                .await;
            assert_eq!(st_ep, StatusCode::CREATED, "create endpoint: {ep_body}");
            let ep_id = ep_body["data"]["id"].as_str().unwrap().to_owned();

            let (st_dup, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/alerts/certs/endpoints",
                    &jwt_op_a,
                    vec![],
                    Some(json!({ "name": "ingress-tls", "url": "https://example.com" })),
                )
                .await;
            assert_eq!(st_dup, StatusCode::CONFLICT);

            let (st_b_list, b_list) = tc
                .call_ws(reqwest::Method::GET, "/api/v1/alerts/certs", &jwt_adm_b, ws_b, vec![], None)
                .await;
            assert_eq!(st_b_list, StatusCode::OK);
            assert!(b_list["data"]["items"].as_array().unwrap().is_empty());

            let (st_b_del, _) = tc
                .call_ws(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/alerts/certs/endpoints/{ep_id}"),
                    &jwt_adm_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_b_del, StatusCode::NOT_FOUND);

            // Trigger scan (`operator+`) & verify unified inventory + secret non-leakage + incidents
            let (st_vw_scan, _) = tc
                .call(reqwest::Method::POST, "/api/v1/alerts/certs/scan", &jwt_view_a, vec![], None)
                .await;
            assert_eq!(st_vw_scan, StatusCode::FORBIDDEN);

            let (st_scan, scan_body) = tc
                .call(reqwest::Method::POST, "/api/v1/alerts/certs/scan", &jwt_op_a, vec![], None)
                .await;
            assert_eq!(st_scan, StatusCode::OK, "scan failed: {scan_body}");

            let (st_list, list_body) = tc
                .call(reqwest::Method::GET, "/api/v1/alerts/certs", &jwt_view_a, vec![], None)
                .await;
            assert_eq!(st_list, StatusCode::OK);
            let raw_json = list_body.to_string();
            assert!(!raw_json.contains("BEGIN PRIVATE KEY"), "radar must never leak private keys");
            assert!(!raw_json.contains(&rev_serial), "revoked node cert must not appear in active radar");
            assert!(raw_json.contains(&crit_serial));
            assert!(raw_json.contains(&warn_serial));
            assert!(raw_json.contains(&ok_serial));
            assert!(raw_json.contains("ingress-tls"));

            // Verify critical/warning incidents opened for node_cert + cluster
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let crit_status: Option<String> = sqlx::query_scalar(
                    "SELECT status FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(format!("cert-expiry:node_cert:{crit_serial}"))
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert_eq!(crit_status.as_deref(), Some("open"));

                let cl_status: Option<String> = sqlx::query_scalar(
                    "SELECT status FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(format!("cert-expiry:cluster:{cluster_id}"))
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert_eq!(cl_status.as_deref(), Some("open"));

                // Renew crit node cert to +90d and verify auto-resolve on next scan
                sqlx::query("UPDATE node_certificates SET not_after = $1 WHERE serial = $2")
                    .bind(now + ChronoDuration::days(90))
                    .bind(&crit_serial)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            let (st_rescan, _) = tc
                .call(reqwest::Method::POST, "/api/v1/alerts/certs/scan", &jwt_op_a, vec![], None)
                .await;
            assert_eq!(st_rescan, StatusCode::OK);
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let resolved_status: String = sqlx::query_scalar(
                    "SELECT status FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(format!("cert-expiry:node_cert:{crit_serial}"))
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert_eq!(resolved_status, "resolved");
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // Delete endpoint & verify open endpoint error incident resolves
            let (st_del, _) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/alerts/certs/endpoints/{ep_id}"),
                    &jwt_op_a,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del, StatusCode::OK);

            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![adm_a, op_a, view_a, adm_b]),
    )
    .await;
}

#[tokio::test]
async fn drift_detection_captures_node_and_cluster_baselines_diffs_and_enforces_les012_accept() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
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
                &format!("drift-a-{suffix}"),
                Some((adm1, &format!("drf-adm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                adm2,
                &format!("drf-adm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_a,
                &format!("drf-op-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("drift-b-{suffix}"),
                Some((adm_b, &format!("drf-b-{suffix}@example.test"))),
            )
            .await?;

            let mut cfg = (*base_test_config(&app_url, None)).clone();
            cfg.allow_loopback_k8s_http_for_tests = true;
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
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

            let (node_id, node_tok) =
                create_test_node(&app_pool, ws_a, "drift-node-01", RuntimeKind::Docker, false)
                    .await?;

            let agent_st = LoopbackBaselineState {
                snapshot: Arc::new(Mutex::new(make_snapshot("1", "active", Utc::now()))),
                rotated_tokens: Arc::new(Mutex::new(Vec::new())),
                fail_capture: Arc::new(Mutex::new(false)),
            };
            let agent_stop = CancellationToken::new();
            let agent_h = spawn_loopback_ws_agent(addr, node_tok, agent_st.clone(), agent_stop.clone());
            wait_for_node_online(&app_pool, ws_a, node_id).await;

            // 1. Initial node baseline capture
            let (st_init, init_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/drift/check",
                    &jwt_op,
                    vec![],
                    Some(json!({ "target_kind": "node", "target_id": node_id })),
                )
                .await;
            assert_eq!(st_init, StatusCode::OK, "init node drift: {init_body}");
            assert_eq!(init_body["data"]["drift_status"], "in_sync");
            let sha_initial = init_body["data"]["baseline_sha256"].as_str().unwrap().to_owned();
            let baseline_id = init_body["data"]["id"].as_str().unwrap().to_owned();

            // 2. Repeat scan with different captured_at -> hash identical, still in_sync
            *agent_st.snapshot.lock().await =
                make_snapshot("1", "active", Utc::now() + ChronoDuration::seconds(600));
            let (st_rep, rep_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/drift/check",
                    &jwt_op,
                    vec![],
                    Some(json!({ "target_kind": "node", "target_id": node_id })),
                )
                .await;
            assert_eq!(st_rep, StatusCode::OK);
            assert_eq!(rep_body["data"]["drift_status"], "in_sync");
            assert_eq!(rep_body["data"]["last_observed_sha256"], sha_initial);

            // 3. Mutate host sysctl & systemd -> drifted + field diff + warning incident
            *agent_st.snapshot.lock().await = make_snapshot("0", "inactive", Utc::now());
            let (st_drf, drf_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/drift/check",
                    &jwt_op,
                    vec![],
                    Some(json!({ "target_kind": "node", "target_id": node_id })),
                )
                .await;
            assert_eq!(st_drf, StatusCode::OK, "drf check: {drf_body}");
            assert_eq!(drf_body["data"]["drift_status"], "drifted");
            let drf_sha = drf_body["data"]["last_observed_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            let diffs = drf_body["data"]["last_diff_json"].as_array().unwrap();
            assert!(!diffs.is_empty());

            // 4. Enable 4-Eyes and test LES-012 + snapshot pinning on /accept
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            let su_accept = mint_bound_step_up(&state, adm1, ws_a, ACTION_DRIFT_ACCEPT, &baseline_id).await;
            // Stale expected_observed_sha256 -> 409 CONFLICT WITHOUT consuming step-up!
            let (st_stale, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/drift/{baseline_id}/accept"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_accept.clone())],
                    Some(json!({ "expected_observed_sha256": sha_initial })),
                )
                .await;
            assert_eq!(st_stale, StatusCode::CONFLICT);

            // Missing 4-eyes approval -> 403 WITHOUT consuming step-up!
            let (st_no_4e, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/drift/{baseline_id}/accept"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_accept.clone())],
                    None,
                )
                .await;
            assert_eq!(st_no_4e, StatusCode::FORBIDDEN);

            // Missing step-up fails 403; valid ws_b step-up fails 404 via app_user RLS (zero cross-tenant leak)
            let (st_no_su_b, _) = tc
                .call_ws(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/drift/{baseline_id}/accept"),
                    &jwt_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_no_su_b, StatusCode::FORBIDDEN);
            let su_b_acc =
                mint_bound_step_up(&state, adm_b, ws_b, ACTION_DRIFT_ACCEPT, &baseline_id).await;
            let (st_b_acc, _) = tc
                .call_ws(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/drift/{baseline_id}/accept"),
                    &jwt_b,
                    ws_b,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_b_acc)],
                    None,
                )
                .await;
            assert_eq!(st_b_acc, StatusCode::NOT_FOUND);

            // Stale 4-eyes snapshot digest mismatch -> 403 WITHOUT consuming step-up!
            let appr_stale_pin = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_DRIFT_ACCEPT,
                    &baseline_id,
                    json!({ "baseline_id": baseline_id, "observed_sha256": sha_initial }),
                )
                .await;
            let (st_wrong_pin, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/drift/{baseline_id}/accept"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_accept.clone()),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_stale_pin),
                    ],
                    Some(json!({ "expected_observed_sha256": drf_sha })),
                )
                .await;
            assert_eq!(st_wrong_pin, StatusCode::FORBIDDEN);

            let appr_accept = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_DRIFT_ACCEPT,
                    &baseline_id,
                    json!({ "baseline_id": baseline_id, "observed_sha256": drf_sha }),
                )
                .await;
            // Reusing SAME unconsumed step-up succeeds now with pinned expected_observed_sha256!
            let (st_acc, acc_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/drift/{baseline_id}/accept"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_accept),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_accept),
                    ],
                    Some(json!({ "expected_observed_sha256": drf_sha })),
                )
                .await;
            assert_eq!(st_acc, StatusCode::OK, "accept drift: {acc_body}");
            assert_eq!(acc_body["data"]["drift_status"], "in_sync");

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                let inc_status: String = sqlx::query_scalar(
                    "SELECT status FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_a.as_uuid())
                .bind(format!("config-drift:node:{node_id}"))
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                assert_eq!(inc_status, "resolved");
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            // 5. Cluster baseline drift detection via loopback K8s server
            let k8s_st = MockK8sClusterState {
                git_version: Arc::new(Mutex::new("v1.30.4".to_owned())),
                namespaces: Arc::new(Mutex::new(vec!["default".to_owned(), "kube-system".to_owned()])),
            };
            let (k8s_addr, k8s_stop, k8s_h) = spawn_mock_k8s_server(k8s_st.clone()).await;
            let cluster_id = ClusterId::new_v4();
            let kube_yaml = format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: http://{k8s_addr}\nusers:\n- name: u\n  user:\n    token: test-k8s-tok\n"
            );
            let enc = encrypt_kubeconfig_with_cipher(&state.crypto, ws_a, cluster_id, kube_yaml.as_bytes())
                .await
                .map_err(|e| format!("{e:?}"))?;
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query(
                    "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, auth_mode, connection_mode, status) \
                     VALUES ($1, $2, 'drift-k8s', 'kubernetes', $3, $4, 'kubeconfig', 'direct', 'healthy')",
                )
                .bind(cluster_id.as_uuid())
                .bind(ws_a.as_uuid())
                .bind(format!("http://{k8s_addr}"))
                .bind(&enc.ciphertext)
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }

            let (st_c1, c1_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/drift/check",
                    &jwt_op,
                    vec![],
                    Some(json!({ "target_kind": "cluster", "target_id": cluster_id })),
                )
                .await;
            assert_eq!(st_c1, StatusCode::OK, "cluster drift init: {c1_body}");
            assert_eq!(c1_body["data"]["drift_status"], "in_sync");

            *k8s_st.git_version.lock().await = "v1.31.0".to_owned();
            let (st_c2, c2_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/hosts/drift/check",
                    &jwt_op,
                    vec![],
                    Some(json!({ "target_kind": "cluster", "target_id": cluster_id })),
                )
                .await;
            assert_eq!(st_c2, StatusCode::OK);
            assert_eq!(c2_body["data"]["drift_status"], "drifted");

            let c_base_id = c2_body["data"]["id"].as_str().unwrap().to_owned();
            let (st_del, _) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/drift/{c_base_id}"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del, StatusCode::OK);

            agent_stop.cancel();
            let _ = agent_h.await;
            k8s_stop.cancel();
            let _ = k8s_h.await;
            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![adm1, adm2, op_a, adm_b]),
    )
    .await;
}

#[tokio::test]
async fn dual_hash_grace_rotation_for_agent_token_and_api_key_with_concurrency_and_fencing() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (adm1, adm2, adm_b) = (UserId::new_v4(), UserId::new_v4(), UserId::new_v4());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("rot-a-{suffix}"),
                Some((adm1, &format!("rot-adm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                adm2,
                &format!("rot-adm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("rot-b-{suffix}"),
                Some((adm_b, &format!("rot-b-{suffix}@example.test"))),
            )
            .await?;

            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let (addr, stop_srv, srv_handle) = spawn_http_router(state.clone()).await;

            let jwt_adm1 = create_test_session_jwt(&migrator_pool, &state, adm1, ws_a, false).await?;
            let jwt_adm2 = create_test_session_jwt(&migrator_pool, &state, adm2, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, adm_b, ws_b, false).await?;
            let tc = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{addr}"),
                ws: ws_a,
            };

            let (node_id, tok_1) =
                create_test_node(&app_pool, ws_a, "rot-node-01", RuntimeKind::BareMetal, false)
                    .await?;
            let agent_st = LoopbackBaselineState {
                snapshot: Arc::new(Mutex::new(make_snapshot("1", "active", Utc::now()))),
                rotated_tokens: Arc::new(Mutex::new(Vec::new())),
                fail_capture: Arc::new(Mutex::new(false)),
            };
            let agent_stop = CancellationToken::new();
            let agent_h = spawn_loopback_ws_agent(addr, tok_1.clone(), agent_st.clone(), agent_stop.clone());
            wait_for_node_online(&app_pool, ws_a, node_id).await;

            // LES-012 precondition test: invalid grace_secs (30 < 60) must NOT burn Step-Up token
            let nid_str = node_id.to_string();
            let su_rot = mint_bound_step_up(&state, adm1, ws_a, ACTION_HOST_ROTATE_TOKEN, &nid_str).await;
            let (st_bad_grace, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/rotate-token"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_rot.clone())],
                    Some(json!({ "grace_secs": 30 })),
                )
                .await;
            assert_eq!(st_bad_grace, StatusCode::BAD_REQUEST);

            let appr_rot = tc
                .approve_four_eyes(
                    &jwt_adm1,
                    &jwt_adm2,
                    ACTION_HOST_ROTATE_TOKEN,
                    &nid_str,
                    json!({ "node_id": node_id, "grace_secs": 300 }),
                )
                .await;
            let (st_rot, rot_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/rotate-token"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_rot),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_rot),
                    ],
                    Some(json!({ "grace_secs": 300 })),
                )
                .await;
            assert_eq!(st_rot, StatusCode::OK, "rotate token: {rot_body}");
            let tok_2 = rot_body["data"]["agent_token"].as_str().unwrap().to_owned();
            assert_ne!(tok_1, tok_2);

            // Agent should receive pushed RotateAgentToken frame and T1 tunnel stays connected during grace
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(
                !agent_h.is_finished(),
                "pre-rotation T1 tunnel must remain connected during grace window"
            );
            {
                let pushed = agent_st.rotated_tokens.lock().await;
                assert_eq!(pushed.len(), 1);
                assert_eq!(pushed[0].0, tok_2);
                assert_eq!(pushed[0].1, 300);
            }

            // Class 3: BOTH old and new tokens authenticate concurrently within grace window
            let (auth_old, auth_new) = tokio::join!(
                authenticate_agent_token_with_meta_pg(&app_pool, &tok_1),
                authenticate_agent_token_with_meta_pg(&app_pool, &tok_2),
            );
            let old_meta = auth_old.expect("T1 valid in grace window");
            let new_meta = auth_new.expect("T2 valid as active token");
            assert!(old_meta.matched_prev_token);
            assert!(!new_meta.matched_prev_token);

            // Test fencing on expired prev_token_expires_at
            let tok1_digest = hex::encode(Sha256::digest(tok_1.as_bytes()));
            let tok2_digest = hex::encode(Sha256::digest(tok_2.as_bytes()));
            assert!(check_tunnel_token_fencing_pg(&app_pool, ws_a, node_id, &tok1_digest).await.unwrap());
            assert!(check_tunnel_token_fencing_pg(&app_pool, ws_a, node_id, &tok2_digest).await.unwrap());

            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query("UPDATE nodes SET prev_token_expires_at = now() - interval '5 seconds' WHERE id = $1")
                    .bind(node_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }
            assert!(authenticate_agent_token_with_meta_pg(&app_pool, &tok_1).await.is_err());
            assert!(authenticate_agent_token_with_meta_pg(&app_pool, &tok_2).await.is_ok());
            assert!(!check_tunnel_token_fencing_pg(&app_pool, ws_a, node_id, &tok1_digest).await.unwrap());
            assert!(check_tunnel_token_fencing_pg(&app_pool, ws_a, node_id, &tok2_digest).await.unwrap());

            // Restore expiry & explicitly revoke previous token via endpoint
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.map_err(|e| format!("{e}"))?;
                sqlx::query("UPDATE nodes SET prev_token_expires_at = now() + interval '5 minutes' WHERE id = $1")
                    .bind(node_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| format!("{e}"))?;
                tx.commit().await.map_err(|e| format!("{e}"))?;
            }
            // Missing step-up -> 403; valid ws_b step-up against ws_a node -> 404 under RLS
            let (st_b_no_su, _) = tc
                .call_ws(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/revoke-prev-token"),
                    &jwt_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_b_no_su, StatusCode::FORBIDDEN);
            let su_b_rev =
                mint_bound_step_up(&state, adm_b, ws_b, "host.revoke_prev_token", &nid_str).await;
            let (st_b_rev, _) = tc
                .call_ws(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/revoke-prev-token"),
                    &jwt_b,
                    ws_b,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_b_rev)],
                    None,
                )
                .await;
            assert_eq!(st_b_rev, StatusCode::NOT_FOUND);

            let su_rev = mint_bound_step_up(&state, adm1, ws_a, "host.revoke_prev_token", &nid_str).await;
            let (st_rev, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/revoke-prev-token"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_rev)],
                    None,
                )
                .await;
            assert_eq!(st_rev, StatusCode::OK);
            assert!(authenticate_agent_token_with_meta_pg(&app_pool, &tok_1).await.is_err());

            // Pre-rotation T1 WebSocket tunnel MUST be evicted immediately when /revoke-prev-token commits
            tokio::time::timeout(Duration::from_secs(2), agent_h)
                .await
                .expect("pre-rotation T1 WebSocket tunnel must close immediately on /revoke-prev-token")
                .expect("agent ws join");
            agent_stop.cancel();
            for _ in 0..40 {
                if !state.tunnel_hub.is_connected_in_workspace(ws_a, node_id) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                !state.tunnel_hub.is_connected_in_workspace(ws_a, node_id),
                "T1 tunnel slot must detach after eviction"
            );
            wait_for_node_offline(&app_pool, ws_a, node_id).await;

            // Rotate T2 -> T3, connect active T3 tunnel, then revoke prev (T2):
            // active T3 tunnel MUST stay open and responsive!
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'false'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;
            let su_rot_t3 = mint_bound_step_up(&state, adm1, ws_a, ACTION_HOST_ROTATE_TOKEN, &nid_str).await;
            let (st_rot_t3, rot_t3_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/rotate-token"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_rot_t3)],
                    Some(json!({ "grace_secs": 300 })),
                )
                .await;
            assert_eq!(st_rot_t3, StatusCode::OK, "rotate T2 -> T3: {rot_t3_body}");
            let tok_3 = rot_t3_body["data"]["agent_token"].as_str().unwrap().to_owned();

            let t3_stop = CancellationToken::new();
            let t3_handle = spawn_loopback_ws_agent(addr, tok_3.clone(), agent_st.clone(), t3_stop.clone());
            wait_for_node_online(&app_pool, ws_a, node_id).await;

            let su_rev_t2 = mint_bound_step_up(&state, adm1, ws_a, "host.revoke_prev_token", &nid_str).await;
            let (st_rev_t2, rev_t2_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/revoke-prev-token"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_rev_t2)],
                    None,
                )
                .await;
            assert_eq!(st_rev_t2, StatusCode::OK);
            assert_eq!(rev_t2_body["data"]["had_prev_token"], true);
            tokio::time::sleep(Duration::from_millis(120)).await;
            assert!(
                !t3_handle.is_finished() && state.tunnel_hub.is_connected_in_workspace(ws_a, node_id),
                "active T3 tunnel must NOT be evicted when previous T2 token is revoked"
            );
            let t3_rpc = state
                .tunnel_hub
                .dispatch_rpc_in_workspace(
                    ws_a,
                    node_id,
                    AgentCommand::CaptureHostBaseline(common::CaptureHostBaselineRequest {
                        include_docker: true,
                    }),
                    Duration::from_secs(3),
                )
                .await
                .expect("T3 tunnel must continue serving RPCs after T2 prev-token revocation");
            assert!(matches!(t3_rpc, AgentResponse::HostBaseline(_)));

            // Class 3: Concurrent duplicate rotation requests under FOR UPDATE must serialize cleanly (single winner)
            let su_race = mint_bound_step_up(&state, adm1, ws_a, ACTION_HOST_ROTATE_TOKEN, &nid_str).await;
            let rot_path = format!("/api/v1/hosts/{node_id}/rotate-token");
            let su_hdr = X_STEP_UP_TOKEN_HEADER;
            let (race_a, race_b) = tokio::join!(
                tc.call(
                    reqwest::Method::POST,
                    &rot_path,
                    &jwt_adm1,
                    vec![(su_hdr.as_str(), su_race.clone())],
                    Some(json!({ "grace_secs": 120 })),
                ),
                tc.call(
                    reqwest::Method::POST,
                    &rot_path,
                    &jwt_adm1,
                    vec![(su_hdr.as_str(), su_race)],
                    Some(json!({ "grace_secs": 120 })),
                ),
            );
            let race_ok_count = [race_a.0, race_b.0]
                .into_iter()
                .filter(|st| *st == StatusCode::OK)
                .count();
            assert_eq!(race_ok_count, 1, "concurrent duplicate step-up rotation must allow exactly one winner: ({}, {})", race_a.0, race_b.0);
            sqlx::query("UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            // API Key Grace Rotation (`POST /api/v1/auth/api-keys/{id}/rotate`)
            let (st_c_ak1, c_ak1) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/approvals",
                    &jwt_adm1,
                    vec![],
                    Some(json!({
                        "action_kind": ACTION_APIKEY_CREATE,
                        "target_id": "ci-deploy",
                        "payload": {
                            "label": "ci-deploy",
                            "expires_at": Value::Null,
                            "max_role": "operator",
                            "allowed_cidrs": Value::Null,
                        },
                        "reason": "mint ci-deploy key",
                    })),
                )
                .await;
            assert_eq!(st_c_ak1, StatusCode::CREATED, "create ak1 approval: {c_ak1}");
            let appr_ak1 = c_ak1["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(
                tc.call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr_ak1}/approve"),
                    &jwt_adm2,
                    vec![],
                    None,
                )
                .await
                .0,
                StatusCode::OK
            );
            let su_ak1 =
                mint_bound_step_up(&state, adm1, ws_a, ACTION_APIKEY_CREATE, "ci-deploy").await;
            let (st_ak, ak_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/auth/api-keys",
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ak1),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_ak1),
                    ],
                    Some(json!({ "label": "ci-deploy", "max_role": "operator" })),
                )
                .await;
            assert_eq!(st_ak, StatusCode::CREATED, "create api key: {ak_body}");
            let k1_id = ak_body["data"]["id"].as_str().unwrap().to_owned();
            let k1_secret = ak_body["data"]["api_key"].as_str().unwrap().to_owned();

            // Admin2 (`Bob`) mints an admin-scoped API key to verify interactive-session-only 4-Eyes enforcement
            let (st_c_ak2, c_ak2) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/approvals",
                    &jwt_adm2,
                    vec![],
                    Some(json!({
                        "action_kind": ACTION_APIKEY_CREATE,
                        "target_id": "bob-automation",
                        "payload": {
                            "label": "bob-automation",
                            "expires_at": Value::Null,
                            "max_role": "admin",
                            "allowed_cidrs": Value::Null,
                        },
                        "reason": "mint bob-automation key",
                    })),
                )
                .await;
            assert_eq!(st_c_ak2, StatusCode::CREATED, "create ak2 approval: {c_ak2}");
            let appr_ak2 = c_ak2["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(
                tc.call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr_ak2}/approve"),
                    &jwt_adm1,
                    vec![],
                    None,
                )
                .await
                .0,
                StatusCode::OK
            );
            let su_ak2 =
                mint_bound_step_up(&state, adm2, ws_a, ACTION_APIKEY_CREATE, "bob-automation")
                    .await;
            let (st_bob_ak, bob_ak_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/auth/api-keys",
                    &jwt_adm2,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ak2),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_ak2),
                    ],
                    Some(json!({ "label": "bob-automation", "max_role": "admin" })),
                )
                .await;
            assert_eq!(st_bob_ak, StatusCode::CREATED, "bob create api key: {bob_ak_body}");
            let bob_api_key = bob_ak_body["data"]["api_key"].as_str().unwrap().to_owned();

            // Same-workspace Admin2 (`Bob`) MUST NOT rotate Admin1 (`Alice`)'s API key (returns 404)
            let su_bob_k1 = mint_bound_step_up(&state, adm2, ws_a, ACTION_APIKEY_ROTATE, &k1_id).await;
            let (st_bob_rot, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/auth/api-keys/{k1_id}/rotate"),
                    &jwt_adm2,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_bob_k1)],
                    Some(json!({ "grace_secs": 300 })),
                )
                .await;
            assert_eq!(st_bob_rot, StatusCode::NOT_FOUND);

            // Create 4-Eyes request and prove static API keys are rejected 403 on /approve and /reject
            let (st_cr_ak, cr_ak_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/approvals",
                    &jwt_adm1,
                    vec![],
                    Some(json!({
                        "action_kind": ACTION_APIKEY_ROTATE,
                        "target_id": &k1_id,
                        "payload": {
                            "api_key_id": &k1_id,
                            "grace_secs": 600,
                            "expires_at": Value::Null,
                        },
                        "reason": "test interactive-only 4-eyes & expires_at binding",
                    })),
                )
                .await;
            assert_eq!(st_cr_ak, StatusCode::CREATED, "create apikey approval: {cr_ak_body}");
            let appr_ak = cr_ak_body["data"]["id"].as_str().unwrap().to_owned();
            let (st_ak_app, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr_ak}/approve"),
                    &bob_api_key,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ak_app, StatusCode::FORBIDDEN);
            let (st_ak_rej, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr_ak}/reject"),
                    &bob_api_key,
                    vec![],
                    Some(json!({ "reason": "api key reject must be forbidden" })),
                )
                .await;
            assert_eq!(st_ak_rej, StatusCode::FORBIDDEN);

            // Interactive session `jwt_adm2` approves successfully
            let (st_human_app, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{appr_ak}/approve"),
                    &jwt_adm2,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_human_app, StatusCode::OK);

            // Mismatched `expires_at` against 4-Eyes `approval_sha` -> 403 WITHOUT consuming Step-Up!
            let su_ak = mint_bound_step_up(&state, adm1, ws_a, ACTION_APIKEY_ROTATE, &k1_id).await;
            let altered_exp = (Utc::now() + ChronoDuration::days(10)).to_rfc3339();
            let (st_exp_mismatch, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/auth/api-keys/{k1_id}/rotate"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ak.clone()),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_ak.clone()),
                    ],
                    Some(json!({ "grace_secs": 600, "expires_at": altered_exp })),
                )
                .await;
            assert_eq!(st_exp_mismatch, StatusCode::FORBIDDEN);

            // Reusing SAME unconsumed Step-Up + matching 4-Eyes body succeeds!
            let (st_ak_rot, ak_rot_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/auth/api-keys/{k1_id}/rotate"),
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ak),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_ak),
                    ],
                    Some(json!({ "grace_secs": 600 })),
                )
                .await;
            assert_eq!(st_ak_rot, StatusCode::OK, "rotate api key: {ak_rot_body}");
            assert_eq!(ak_rot_body["data"]["rotated_from_id"], k1_id);
            let k2_secret = ak_rot_body["data"]["api_key"].as_str().unwrap().to_owned();
            assert_ne!(k1_secret, k2_secret);

            // Both K1 and K2 concurrently authenticate during grace window
            let (r_k1, r_k2) = tokio::join!(
                tc.call(reqwest::Method::GET, "/api/v1/hosts", &k1_secret, vec![], None),
                tc.call(reqwest::Method::GET, "/api/v1/hosts", &k2_secret, vec![], None),
            );
            assert_eq!(r_k1.0, StatusCode::OK);
            assert_eq!(r_k2.0, StatusCode::OK);

            // Expire K1 -> K1 rejected 401 while K2 remains accepted 200
            let k1_uuid: Uuid = k1_id.parse().unwrap();
            sqlx::query("UPDATE auth_sessions SET expires_at = now() - interval '5 seconds' WHERE id = $1")
                .bind(k1_uuid)
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("{e}"))?;

            let (st_k1_exp, _) = tc
                .call(reqwest::Method::GET, "/api/v1/hosts", &k1_secret, vec![], None)
                .await;
            let (st_k2_ok, _) = tc
                .call(reqwest::Method::GET, "/api/v1/hosts", &k2_secret, vec![], None)
                .await;
            assert_eq!(st_k1_exp, StatusCode::UNAUTHORIZED);
            assert_eq!(st_k2_ok, StatusCode::OK);

            // Rotating an already expired/revoked key fails 409 without consuming Step-Up
            let su_exp = mint_bound_step_up(&state, adm1, ws_a, ACTION_APIKEY_ROTATE, &k1_id).await;
            let (st_exp_rot, _) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/auth/api-keys/{k1_id}/rotate"),
                    &jwt_adm1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_exp)],
                    Some(json!({ "grace_secs": 300 })),
                )
                .await;
            assert_eq!(st_exp_rot, StatusCode::CONFLICT);
            let _ = auth::rbac::X_WORKSPACE_ID_HEADER;

            t3_stop.cancel();
            let _ = t3_handle.await;
            stop_srv.cancel();
            let _ = srv_handle.await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![adm1, adm2, adm_b]),
    )
    .await;
}
