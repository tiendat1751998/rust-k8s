#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
mod pg_test_helpers;

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, ClusterId, ErrorCode, FrameKind, K8sApiProxyResponse, TunnelFrame,
    UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_CLUSTER_MUTATE, ACTION_HELM_ROLLBACK, ACTION_HELM_UNINSTALL,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use control_plane::workloads::k8s::{collect_masked_env, mask_k8s_resource_secrets};
use control_plane::workloads::k8s_client::{K8sClient, K8sEndpointPolicy, TunnelRelayAuthMode};
use control_plane::workloads::k8s_helm::{
    HelmReleaseCodec, decode_helm_release_secret, encode_helm_release_payload,
};
use control_plane::workloads::k8s_topology::build_k8s_topology_dag;
use control_plane::workloads::yaml_subset::{MAX_YAML_MULTI_DOCS, parse_yaml_documents_bounded};
use control_plane::{AppState, EphemeralTokenKind, EphemeralTokenPayload};
use flate2::Compression;
use flate2::write::GzEncoder;
use futures_util::{SinkExt, StreamExt};
use k8s_test_helpers::MockK8sState;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TestClient<'a> {
    client: &'a reqwest::Client,
    base_url: &'a str,
    ws: WorkspaceId,
}

impl<'a> TestClient<'a> {
    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        jwt: &str,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(X_WORKSPACE_ID_HEADER, self.ws.to_string());
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(v) = body {
            req = req.json(&v);
        }
        let resp = req.send().await.unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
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
                    "reason": "stage3 m3 integration test",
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
                Some(json!({ "reason": "verified by peer admin" })),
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

fn spawn_k8s_proxy_loopback_agent(
    cp_addr: SocketAddr,
    agent_token: String,
    recorded_cmds: Arc<Mutex<Vec<AgentCommand>>>,
    override_resp: Option<K8sApiProxyResponse>,
    stop: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = format!("ws://{cp_addr}/api/v1/agents/tunnel")
            .into_client_request()
            .unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req).await.expect("connect agent wss tunnel");
        let (mut write, mut read) = ws_stream.split();
        let init_hb = TunnelFrame::encode_heartbeat(&common::TunnelHeartbeat {
            agent_version: "0.1.0-test".to_owned(),
            os_arch: "x86_64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(chrono::Utc::now().timestamp_millis()),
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
            .send(WsMessage::Binary(init_hb.encode().unwrap().into()))
            .await;

        let http_client = reqwest::Client::new();
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                msg = read.next() => {
                    let Some(Ok(WsMessage::Binary(bin))) = msg else { break; };
                    let Ok(frame) = TunnelFrame::decode(&bin) else { break; };
                    if frame.kind == FrameKind::RpcRequest {
                        let rpc = frame.decode_rpc_request().unwrap();
                        recorded_cmds.lock().await.push(rpc.cmd.clone());
                        let resp = match rpc.cmd {
                            AgentCommand::K8sApiProxy(proxy_req) => {
                                if let Some(ref forced) = override_resp {
                                    AgentResponse::K8sApiProxied(forced.clone())
                                } else {
                                    let target_url = format!(
                                        "{}{}",
                                        proxy_req.api_server_url.trim_end_matches('/'),
                                        proxy_req.path_and_query
                                    );
                                    let m = reqwest::Method::from_bytes(proxy_req.method.as_bytes()).unwrap();
                                    let mut rb = http_client.request(m, target_url);
                                    if let Some(ref tok) = proxy_req.bearer_token {
                                        rb = rb.bearer_auth(tok.as_str());
                                    }
                                    if let Some(ref ct) = proxy_req.content_type {
                                        rb = rb.header(header::CONTENT_TYPE, ct.as_str());
                                    }
                                    if let Some(ref acc) = proxy_req.accept {
                                        rb = rb.header(header::ACCEPT, acc.as_str());
                                    }
                                    if let Some(ref b64) = proxy_req.body_b64
                                        && !b64.is_empty()
                                    {
                                        let decoded = B64.decode(b64).unwrap();
                                        rb = rb.body(decoded);
                                    }
                                    match rb.send().await {
                                        Ok(upstream) => {
                                            let st = upstream.status().as_u16();
                                            let ct = upstream
                                                .headers()
                                                .get(header::CONTENT_TYPE)
                                                .and_then(|h| h.to_str().ok())
                                                .map(str::to_owned);
                                            let raw_bytes = upstream.bytes().await.unwrap_or_default();
                                            let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
                                            gz.write_all(&raw_bytes).unwrap();
                                            let compressed = gz.finish().unwrap();
                                            AgentResponse::K8sApiProxied(K8sApiProxyResponse {
                                                status: st,
                                                content_type: ct,
                                                body_b64: B64.encode(compressed),
                                                is_gzip: true,
                                            })
                                        }
                                        Err(err) => AgentResponse::Error {
                                            code: ErrorCode::AgentUnreachable,
                                            message: err.to_string(),
                                        },
                                    }
                                }
                            }
                            _ => AgentResponse::Error {
                                code: ErrorCode::InvalidInput,
                                message: "unexpected command in M3 test agent".to_owned(),
                            },
                        };
                        let rf = TunnelFrame::encode_rpc_response(&common::RpcResponse {
                            id: rpc.id,
                            resp,
                        })
                        .unwrap();
                        let _ = write.send(WsMessage::Binary(rf.encode().unwrap().into())).await;
                    }
                }
            }
        }
    })
}

#[tokio::test]
async fn m3a_cluster_nat_relay_crud_constraints_and_gzip_bomb_protection() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (app_url, migrator_url) = live_db_urls();
    let mut cfg_val = (*base_test_config(&app_url, Some(&migrator_url))).clone();
    cfg_val.allow_loopback_k8s_http_for_tests = true;
    cfg_val.require_four_eyes_default = true;
    let state = build_real_test_state(app_pool.clone(), Arc::new(cfg_val));
    let state_clone = state.clone();

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_1 = UserId::new_v4();
    let admin_2 = UserId::new_v4();
    let admin_b = UserId::new_v4();
    setup_ws_and_user(
        &migrator_pool,
        ws_a,
        &format!("m3a-ra-{}", ws_a.as_uuid()),
        Some((
            admin_1,
            &format!("m3a-relaya-1-{}@test.local", admin_1.as_uuid()),
        )),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_a,
        admin_2,
        &format!("m3a-relaya-2-{}@test.local", admin_2.as_uuid()),
        "admin",
    )
    .await
    .unwrap();
    setup_ws_and_user(
        &migrator_pool,
        ws_b,
        &format!("m3a-rb-{}", ws_b.as_uuid()),
        Some((
            admin_b,
            &format!("m3a-relayb-1-{}@test.local", admin_b.as_uuid()),
        )),
    )
    .await
    .unwrap();

    let migrator_pool_cleanup = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            let (node_a, _tok_a) = create_test_node(
                &app_pool,
                ws_a,
                "relay-a-01",
                RuntimeKind::Kubernetes,
                false,
            )
            .await
            .unwrap();
            let (node_b, _) = create_test_node(
                &app_pool,
                ws_b,
                "relay-b-01",
                RuntimeKind::Kubernetes,
                false,
            )
            .await
            .unwrap();

            let router = build_router(state_clone.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let cancel = CancellationToken::new();
            let srv_stop = cancel.clone();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let jwt_1 = create_test_session_jwt(&migrator_pool, &state_clone, admin_1, ws_a, false)
                .await
                .unwrap();
            let jwt_2 = create_test_session_jwt(&migrator_pool, &state_clone, admin_2, ws_a, false)
                .await
                .unwrap();
            let _jwt_b =
                create_test_session_jwt(&migrator_pool, &state_clone, admin_b, ws_b, false)
                    .await
                    .unwrap();
            let http = reqwest::Client::new();
            let base = format!("http://{cp_addr}");
            let tc = TestClient {
                client: &http,
                base_url: &base,
                ws: ws_a,
            };

            // 1. Direct cluster cannot use in_cluster_sa or relay_node_id, nor kubernetes.default.svc.
            let (st_bad_sa, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_1,
                    vec![],
                    Some(json!({
                        "name": "bad-direct-sa",
                        "kind": "kubernetes",
                        "connection_mode": "direct",
                        "auth_mode": "in_cluster_sa",
                    })),
                )
                .await;
            assert_eq!(st_bad_sa, StatusCode::BAD_REQUEST);

            let (st_bad_svc, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_1,
                    vec![],
                    Some(json!({
                        "name": "bad-direct-svc",
                        "kind": "kubernetes",
                        "connection_mode": "direct",
                        "api_endpoint": "https://kubernetes.default.svc",
                    })),
                )
                .await;
            assert_eq!(st_bad_svc, StatusCode::BAD_REQUEST);

            // 2. Cross-workspace relay_node_id must fail cleanly WITHOUT burning Step-Up token!
            let su_create = mint_bound_step_up(
                &state_clone,
                admin_1,
                ws_a,
                ACTION_CLUSTER_MUTATE,
                "relay-cluster-01",
            )
            .await;
            let (st_cross, cross_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_1,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_create.clone())],
                    Some(json!({
                        "name": "relay-cluster-01",
                        "kind": "kubernetes",
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": node_b,
                        "auth_mode": "in_cluster_sa",
                    })),
                )
                .await;
            assert_eq!(
                st_cross,
                StatusCode::NOT_FOUND,
                "cross-ws node: {cross_body}"
            );
            assert!(
                state_clone
                    .ephemeral_tokens
                    .peek_async(&su_create, EphemeralTokenKind::StepUp)
                    .await
                    .is_some()
            );

            // 3. Create valid agent_tunnel cluster with Step-Up + 4-Eyes.
            let create_ap_id = tc
                .approve_four_eyes(
                    &jwt_1,
                    &jwt_2,
                    ACTION_CLUSTER_MUTATE,
                    "relay-cluster-01",
                    json!({
                        "name": "relay-cluster-01",
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": node_a,
                        "auth_mode": "in_cluster_sa",
                        "api_endpoint": "https://kubernetes.default.svc:443",
                    }),
                )
                .await;
            let (st_ok, created) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_create.clone()),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), create_ap_id),
                    ],
                    Some(json!({
                        "name": "relay-cluster-01",
                        "kind": "kubernetes",
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": node_a,
                        "auth_mode": "in_cluster_sa",
                    })),
                )
                .await;
            assert_eq!(
                st_ok,
                StatusCode::CREATED,
                "create relay cluster: {created}"
            );
            assert_eq!(created["data"]["connection_mode"], "agent_tunnel");
            assert_eq!(created["data"]["relay_node_id"], node_a.to_string());
            assert_eq!(created["data"]["auth_mode"], "in_cluster_sa");
            assert_eq!(
                created["data"]["api_endpoint"],
                "https://kubernetes.default.svc:443"
            );
            let cid =
                ClusterId::from_uuid(created["data"]["id"].as_str().unwrap().parse().unwrap());
            assert!(
                state_clone
                    .ephemeral_tokens
                    .peek_async(&su_create, EphemeralTokenKind::StepUp)
                    .await
                    .is_none()
            );

            // 4. Deleting relay node triggers ON DELETE SET NULL cleanly; /test returns 502 AGENT_UNREACHABLE.
            let mut del_tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            sqlx::query("DELETE FROM nodes WHERE id = $1 AND workspace_id = $2")
                .bind(node_a.as_uuid())
                .bind(ws_a.as_uuid())
                .execute(&mut *del_tx)
                .await
                .unwrap();
            del_tx.commit().await.unwrap();

            let (st_unassigned, body_unassigned) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/clusters/{cid}/test"),
                    &jwt_1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_unassigned, StatusCode::BAD_GATEWAY, "{body_unassigned}");

            // 5. Update cluster via PUT /api/v1/clusters/{id} to live mock K8s endpoint relayed by node_a2.
            let (node_a2, tok_a2) = create_test_node(
                &app_pool,
                ws_a,
                "relay-a-02",
                RuntimeKind::Kubernetes,
                false,
            )
            .await
            .unwrap();
            let mock_stop = cancel.child_token();
            let mock_state = MockK8sState::new(Some("tok-m3a-secret"));
            let mock_addr =
                k8s_test_helpers::spawn_mock_k8s_server(mock_state, mock_stop.clone()).await;
            let mock_url = format!("http://{mock_addr}");
            let su_upd = mint_bound_step_up(
                &state_clone,
                admin_1,
                ws_a,
                ACTION_CLUSTER_MUTATE,
                &cid.to_string(),
            )
            .await;
            let upd_ap_id = tc
                .approve_four_eyes(
                    &jwt_1,
                    &jwt_2,
                    ACTION_CLUSTER_MUTATE,
                    &cid.to_string(),
                    json!({
                        "cluster_id": cid,
                        "name": "relay-cluster-01",
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": node_a2,
                        "auth_mode": "kubeconfig",
                        "api_endpoint": mock_url,
                    }),
                )
                .await;
            let (st_put, put_body) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/clusters/{cid}"),
                    &jwt_1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_upd),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), upd_ap_id),
                    ],
                    Some(json!({
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": node_a2,
                        "auth_mode": "kubeconfig",
                        "api_endpoint": mock_url,
                        "bearer_token": "tok-m3a-secret",
                    })),
                )
                .await;
            assert_eq!(st_put, StatusCode::OK, "PUT /clusters/{cid}: {put_body}");
            assert_eq!(put_body["data"]["relay_node_id"], node_a2.to_string());

            // 6. Live loopback WSS agent relays /test over AgentCommand::K8sApiProxy.
            let recorded = Arc::new(Mutex::new(Vec::new()));
            let agent_handle = spawn_k8s_proxy_loopback_agent(
                cp_addr,
                tok_a2,
                recorded.clone(),
                None,
                cancel.clone(),
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (st_test, test_body) = tc
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/clusters/{cid}/test"),
                    &jwt_1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_test, StatusCode::OK, "tunnel relay /test: {test_body}");
            assert!(
                !test_body["data"]["server_version"]
                    .as_str()
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(recorded.lock().await.len(), 1);

            // 7. Gzip bomb (> 4 MiB inflated) fails closed cleanly.
            let (bomb_node, bomb_tok) = create_test_node(
                &app_pool,
                ws_a,
                "relay-bomb-01",
                RuntimeKind::Kubernetes,
                false,
            )
            .await
            .unwrap();
            let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
            gz_bomb
                .write_all(&vec![b' '; 4 * 1024 * 1024 + 4096])
                .unwrap();
            let bomb_b64 = B64.encode(gz_bomb.finish().unwrap());
            let bomb_resp = K8sApiProxyResponse {
                status: 200,
                content_type: Some("application/json".to_owned()),
                body_b64: bomb_b64,
                is_gzip: true,
            };
            let bomb_stop = cancel.child_token();
            let bomb_agent = spawn_k8s_proxy_loopback_agent(
                cp_addr,
                bomb_tok,
                Arc::new(Mutex::new(Vec::new())),
                Some(bomb_resp),
                bomb_stop.clone(),
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
            let bomb_client = K8sClient::from_tunnel_relay_spec(
                Some(&mock_url),
                None,
                K8sEndpointPolicy::allow_loopback_http_for_test(),
                &[],
                None,
                Arc::clone(&state_clone.tunnel_hub),
                ws_a,
                bomb_node,
                TunnelRelayAuthMode::Explicit,
            )
            .unwrap();
            let err = bomb_client
                .request_json(Method::GET, "/version", None, None)
                .await
                .unwrap_err();
            assert_eq!(err.code(), ErrorCode::AgentUnreachable);

            mock_stop.cancel();
            bomb_stop.cancel();
            cancel.cancel();
            let _ = agent_handle.await;
            let _ = bomb_agent.await;

            let _ = (
                ACTION_HELM_ROLLBACK,
                ACTION_HELM_UNINSTALL,
                ACTION_K8S_KUBE_SYSTEM_MUTATE,
            );
            Ok(())
        },
        move || {
            teardown_lifo(
                migrator_pool_cleanup,
                vec![ws_a, ws_b],
                vec![admin_1, admin_2, admin_b],
            )
        },
    )
    .await;
}

#[test]
fn m3a_unit_multidoc_yaml_helm_redaction_and_topology_dag() {
    // 1. Multi-doc YAML parsing preserves single doc boundary and rejects >16 docs.
    let multi = r#"# Source: chart/templates/cm.yaml
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: cfg-a
  namespace: apps
data:
  KEY: val
---
# empty comment block
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-a
  namespace: apps
"#;
    let docs = parse_yaml_documents_bounded(multi, MAX_YAML_MULTI_DOCS).unwrap();
    assert_eq!(docs.len(), 2);
    assert_eq!(docs[0]["kind"], "ConfigMap");
    assert_eq!(docs[1]["kind"], "Deployment");

    let too_many = (0..17)
        .map(|i| format!("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: cm-{i}\n"))
        .collect::<Vec<_>>()
        .join("---\n");
    assert!(parse_yaml_documents_bounded(&too_many, MAX_YAML_MULTI_DOCS).is_err());

    // 2. Helm v3 double-base64 + gzip codec, secret redaction, and 4 MiB gzip bomb guard.
    let release_json = json!({
        "name": "payments-api",
        "namespace": "prod",
        "version": 3,
        "info": {
            "status": "deployed",
            "first_deployed": "2026-12-01T00:00:00Z",
            "last_deployed": "2026-12-01T01:00:00Z",
            "description": "Upgrade complete"
        },
        "chart": {
            "metadata": {
                "name": "payments-api",
                "version": "2.4.1",
                "appVersion": "2.4.1"
            }
        },
        "config": {
            "replicaCount": 2,
            "dbPassword": "super-secret-db-password",
            "nested": {
                "api_key": "tok-should-mask",
                "endpoint": "https://user:pass@db.example.com"
            }
        },
        "manifest": r#"---
apiVersion: v1
kind: Secret
metadata:
  name: pay-secret
  namespace: prod
data:
  API_TOKEN: c2VjcmV0
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments-api
  namespace: prod
"#
    });
    let outer_b64 = encode_helm_release_payload(&release_json).unwrap();
    let k8s_secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": { "name": "sh.helm.release.v1.payments-api.v3", "namespace": "prod" },
        "data": { "release": outer_b64 }
    });
    let decoded: HelmReleaseCodec = decode_helm_release_secret(&k8s_secret, true).unwrap();
    assert_eq!(decoded.name, "payments-api");
    assert_eq!(decoded.version, 3);
    assert_eq!(decoded.sanitized_config["dbPassword"], "***");
    assert_eq!(decoded.sanitized_config["nested"]["api_key"], "***");
    assert!(!decoded.sanitized_manifest.contains("c2VjcmV0"));

    // Gzip bomb (>4 MiB inflated) inside Helm Secret must fail closed.
    let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
    gz_bomb
        .write_all(&vec![b'{'; 4 * 1024 * 1024 + 2048])
        .unwrap();
    let bomb_inner = B64.encode(gz_bomb.finish().unwrap());
    let bomb_outer = B64.encode(bomb_inner.as_bytes());
    let bomb_secret = json!({
        "type": "helm.sh/release.v1",
        "metadata": { "name": "sh.helm.release.v1.bomb.v1", "namespace": "prod" },
        "data": { "release": bomb_outer }
    });
    assert!(decode_helm_release_secret(&bomb_secret, true).is_err());

    // 2b. CronJob env secrets & kind: List items are masked recursively (both k8s & Helm manifest).
    let mut cj = json!({
        "apiVersion": "batch/v1",
        "kind": "CronJob",
        "metadata": { "name": "nightly-sync", "namespace": "prod" },
        "spec": {
            "jobTemplate": {
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [{
                                "name": "worker",
                                "env": [
                                    { "name": "DB_PASSWORD", "value": "cron-secret-pw" },
                                    { "name": "JWT_TOKEN", "value": "cron-jwt-secret" },
                                    { "name": "LOG_LEVEL", "value": "info" }
                                ]
                            }]
                        }
                    }
                }
            }
        }
    });
    mask_k8s_resource_secrets(&mut cj);
    let cj_env = collect_masked_env(&cj);
    assert!(
        cj_env.contains(&"DB_PASSWORD=***".to_owned()),
        "cron env: {cj_env:?}"
    );
    assert!(
        cj_env.contains(&"JWT_TOKEN=***".to_owned()),
        "cron env: {cj_env:?}"
    );
    assert!(
        cj_env.contains(&"LOG_LEVEL=info".to_owned()),
        "cron env: {cj_env:?}"
    );

    let mut list_doc = json!({
        "apiVersion": "v1",
        "kind": "List",
        "items": [
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": { "name": "list-sec", "namespace": "prod" },
                "data": { "API_KEY": "bGlzdC1zZWNyZXQ=" }
            },
            cj.clone()
        ]
    });
    mask_k8s_resource_secrets(&mut list_doc);
    assert_eq!(list_doc["items"][0]["data"]["API_KEY"], "***");

    let list_rel = json!({
        "name": "list-rel",
        "namespace": "prod",
        "version": 1,
        "info": { "status": "deployed" },
        "chart": { "metadata": { "name": "list-rel", "version": "1.0.0" } },
        "config": {},
        "manifest": r#"apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Secret
    metadata:
      name: nested-sec
      namespace: prod
    data:
      TOKEN: bmVzdGVkLXNlY3JldA==
  - apiVersion: batch/v1
    kind: CronJob
    metadata:
      name: nested-cron
      namespace: prod
    spec:
      jobTemplate:
        spec:
          template:
            spec:
              containers:
                - name: sync
                  env:
                    - name: API_SECRET
                      value: super-cron-secret
"#
    });
    let list_outer_b64 = encode_helm_release_payload(&list_rel).unwrap();
    let list_helm_secret = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "helm.sh/release.v1",
        "metadata": { "name": "sh.helm.release.v1.list-rel.v1", "namespace": "prod" },
        "data": { "release": list_outer_b64 }
    });
    let decoded_list = decode_helm_release_secret(&list_helm_secret, true).unwrap();
    assert!(
        !decoded_list
            .sanitized_manifest
            .contains("bmVzdGVkLXNlY3JldA=="),
        "nested Secret leaked: {}",
        decoded_list.sanitized_manifest
    );
    assert!(
        !decoded_list
            .sanitized_manifest
            .contains("super-cron-secret"),
        "nested CronJob env leaked: {}",
        decoded_list.sanitized_manifest
    );
    assert!(
        decoded_list
            .resources
            .iter()
            .any(|r| r.kind == "CronJob" && r.name == "nested-cron"),
        "expected nested List items in resource summaries: {:?}",
        decoded_list.resources
    );

    // 3. Topology DAG correlates Ingress -> Service -> Deployment -> Pod cleanly.
    let ingresses = vec![json!({
        "metadata": { "name": "api-ing", "namespace": "prod" },
        "spec": {
            "rules": [{
                "host": "api.example.com",
                "http": { "paths": [{ "path": "/", "backend": { "service": { "name": "api-svc", "port": { "number": 80 } } } }] }
            }]
        }
    })];
    let services = vec![json!({
        "metadata": { "name": "api-svc", "namespace": "prod" },
        "spec": { "type": "ClusterIP", "selector": { "app": "api" } }
    })];
    let endpoints = vec![json!({
        "metadata": { "name": "api-svc", "namespace": "prod" },
        "subsets": [{ "addresses": [{ "targetRef": { "kind": "Pod", "namespace": "prod", "name": "api-dep-1" } }] }]
    })];
    let deployments = vec![json!({
        "metadata": { "name": "api-dep", "namespace": "prod" },
        "spec": {
            "replicas": 1,
            "selector": { "matchLabels": { "app": "api" } },
            "template": { "metadata": { "labels": { "app": "api" } } }
        },
        "status": { "readyReplicas": 1 }
    })];
    let pods = vec![json!({
        "metadata": { "name": "api-dep-1", "namespace": "prod", "labels": { "app": "api" } },
        "status": { "phase": "Running" }
    })];
    let dag = build_k8s_topology_dag(&ingresses, &services, &endpoints, &deployments, &pods);
    assert_eq!(dag.nodes.len(), 4);
    assert!(
        dag.edges
            .iter()
            .any(|e| e.kind == "routes_to" && e.target == "Service/prod/api-svc")
    );
    assert!(
        dag.edges
            .iter()
            .any(|e| e.kind == "selects" && e.target == "Deployment/prod/api-dep")
    );
    assert!(
        dag.edges
            .iter()
            .any(|e| e.kind == "owns" && e.target == "Pod/prod/api-dep-1")
    );
}

#[derive(Default)]
struct FullM3MockK8s {
    objects: Mutex<std::collections::BTreeMap<String, Value>>,
    last_sar: Mutex<Option<Value>>,
    ssa_patch_calls: Mutex<Vec<String>>,
    requested_paths: Mutex<Vec<String>>,
    requested_label_selectors: Mutex<Vec<Option<String>>>,
}

impl FullM3MockK8s {
    fn key(kind: &str, ns: Option<&str>, name: &str) -> String {
        match ns {
            Some(n) => format!("{kind}:{n}:{name}"),
            None => format!("{kind}::{name}"),
        }
    }
}

async fn spawn_full_m3_mock_k8s(state: Arc<FullM3MockK8s>, stop: CancellationToken) -> SocketAddr {
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::{Path, Query, State};
    use axum::routing::{get, post};

    #[derive(serde::Deserialize)]
    struct K8sQ {
        #[serde(default, rename = "dryRun")]
        dry_run: Option<String>,
        #[serde(default, rename = "labelSelector")]
        label_selector: Option<String>,
    }

    async fn list_kind(
        State(st): State<Arc<FullM3MockK8s>>,
        req_path: String,
        kind: &str,
        list_kind_name: &str,
        ns: Option<String>,
        label_sel: Option<&str>,
    ) -> axum::Json<Value> {
        st.requested_paths.lock().await.push(req_path);
        if label_sel.is_some() {
            st.requested_label_selectors
                .lock()
                .await
                .push(label_sel.map(str::to_owned));
        }
        let target_helm_name = label_sel.and_then(|sel| {
            sel.split(',')
                .find_map(|part| part.trim().strip_prefix("name="))
                .map(str::to_owned)
        });
        let map = st.objects.lock().await;
        let items: Vec<Value> = map
            .values()
            .filter(|v| v.get("kind").and_then(Value::as_str) == Some(kind))
            .filter(|v| match ns.as_deref() {
                Some(n) => v.pointer("/metadata/namespace").and_then(Value::as_str) == Some(n),
                None => true,
            })
            .filter(|v| match label_sel {
                Some(sel) if sel.contains("owner=helm") => {
                    let owner_ok =
                        v.pointer("/metadata/labels/owner").and_then(Value::as_str) == Some("helm");
                    let name_ok = match target_helm_name.as_deref() {
                        Some(name) => {
                            v.pointer("/metadata/labels/name").and_then(Value::as_str) == Some(name)
                        }
                        None => true,
                    };
                    owner_ok && name_ok
                }
                _ => true,
            })
            .cloned()
            .collect();
        axum::Json(json!({ "kind": list_kind_name, "items": items }))
    }

    async fn upsert_obj(
        st: &FullM3MockK8s,
        kind: &str,
        ns: Option<&str>,
        name: &str,
        dry_run: Option<&str>,
        mut body: Value,
    ) -> (StatusCode, axum::Json<Value>) {
        if let Some(meta) = body.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.entry("name").or_insert_with(|| json!(name));
            if let Some(n) = ns {
                meta.entry("namespace").or_insert_with(|| json!(n));
            }
        }
        body["kind"] = json!(kind);
        if dry_run != Some("All") {
            st.objects
                .lock()
                .await
                .insert(FullM3MockK8s::key(kind, ns, name), body.clone());
        }
        (StatusCode::OK, axum::Json(body))
    }

    async fn get_obj(
        st: &FullM3MockK8s,
        kind: &str,
        ns: Option<&str>,
        name: &str,
    ) -> Result<axum::Json<Value>, StatusCode> {
        let map = st.objects.lock().await;
        map.get(&FullM3MockK8s::key(kind, ns, name))
            .cloned()
            .map(axum::Json)
            .ok_or(StatusCode::NOT_FOUND)
    }

    async fn delete_obj(
        st: &FullM3MockK8s,
        kind: &str,
        ns: Option<&str>,
        name: &str,
    ) -> Result<axum::Json<Value>, StatusCode> {
        st.objects
            .lock()
            .await
            .remove(&FullM3MockK8s::key(kind, ns, name))
            .map(|_| axum::Json(json!({ "kind": "Status", "status": "Success" })))
            .ok_or(StatusCode::NOT_FOUND)
    }

    let app = Router::new()
        .route("/version", get(|| async { axum::Json(json!({ "gitVersion": "v1.31.3-m3" })) }))
        .route(
            "/api/v1/secrets",
            get(|State(st): State<Arc<FullM3MockK8s>>, Query(q): Query<K8sQ>| async move {
                list_kind(State(st), "/api/v1/secrets".to_owned(), "Secret", "SecretList", None, q.label_selector.as_deref()).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>, Query(q): Query<K8sQ>| async move {
                let p = format!("/api/v1/namespaces/{ns}/secrets");
                list_kind(State(st), p, "Secret", "SecretList", Some(ns), q.label_selector.as_deref()).await
            })
            .post(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                let name = b.pointer("/metadata/name").and_then(Value::as_str).unwrap_or("unnamed").to_owned();
                upsert_obj(&st, "Secret", Some(&ns), &name, q.dry_run.as_deref(), b).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/secrets/{name}",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>| async move {
                get_obj(&st, "Secret", Some(&ns), &name).await
            })
            .patch(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>, Query(q): Query<K8sQ>, raw: Bytes| async move {
                let b: Value = serde_json::from_slice(&raw).unwrap();
                st.ssa_patch_calls.lock().await.push(format!("Secret:{ns}:{name}"));
                upsert_obj(&st, "Secret", Some(&ns), &name, q.dry_run.as_deref(), b).await
            })
            .put(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                upsert_obj(&st, "Secret", Some(&ns), &name, q.dry_run.as_deref(), b).await
            })
            .delete(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>| async move {
                delete_obj(&st, "Secret", Some(&ns), &name).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/configmaps",
            post(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                let name = b.pointer("/metadata/name").and_then(Value::as_str).unwrap_or("unnamed").to_owned();
                upsert_obj(&st, "ConfigMap", Some(&ns), &name, q.dry_run.as_deref(), b).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/configmaps/{name}",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>| async move {
                get_obj(&st, "ConfigMap", Some(&ns), &name).await
            })
            .patch(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>, Query(q): Query<K8sQ>, raw: Bytes| async move {
                let b: Value = serde_json::from_slice(&raw).unwrap();
                st.ssa_patch_calls.lock().await.push(format!("ConfigMap:{ns}:{name}"));
                upsert_obj(&st, "ConfigMap", Some(&ns), &name, q.dry_run.as_deref(), b).await
            })
            .put(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                upsert_obj(&st, "ConfigMap", Some(&ns), &name, q.dry_run.as_deref(), b).await
            })
            .delete(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>| async move {
                delete_obj(&st, "ConfigMap", Some(&ns), &name).await
            }),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/apis/apps/v1/namespaces/{ns}/deployments");
                list_kind(State(st), p, "Deployment", "DeploymentList", Some(ns), None).await
            })
            .post(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                let name = b.pointer("/metadata/name").and_then(Value::as_str).unwrap_or("unnamed").to_owned();
                upsert_obj(&st, "Deployment", Some(&ns), &name, q.dry_run.as_deref(), b).await
            }),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments/{name}",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>| async move {
                get_obj(&st, "Deployment", Some(&ns), &name).await
            })
            .patch(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>, Query(q): Query<K8sQ>, raw: Bytes| async move {
                let b: Value = serde_json::from_slice(&raw).unwrap();
                st.ssa_patch_calls.lock().await.push(format!("Deployment:{ns}:{name}"));
                upsert_obj(&st, "Deployment", Some(&ns), &name, q.dry_run.as_deref(), b).await
            })
            .put(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                upsert_obj(&st, "Deployment", Some(&ns), &name, q.dry_run.as_deref(), b).await
            })
            .delete(|State(st): State<Arc<FullM3MockK8s>>, Path((ns, name)): Path<(String, String)>| async move {
                delete_obj(&st, "Deployment", Some(&ns), &name).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/services",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/api/v1/namespaces/{ns}/services");
                list_kind(State(st), p, "Service", "ServiceList", Some(ns), None).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/endpoints",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/api/v1/namespaces/{ns}/endpoints");
                list_kind(State(st), p, "Endpoints", "EndpointsList", Some(ns), None).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/pods",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/api/v1/namespaces/{ns}/pods");
                list_kind(State(st), p, "Pod", "PodList", Some(ns), None).await
            }),
        )
        .route(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses");
                list_kind(State(st), p, "Ingress", "IngressList", Some(ns), None).await
            }),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(name): Path<String>| async move {
                get_obj(&st, "ClusterRole", None, &name).await
            })
            .patch(|State(st): State<Arc<FullM3MockK8s>>, Path(name): Path<String>, Query(q): Query<K8sQ>, raw: Bytes| async move {
                let b: Value = serde_json::from_slice(&raw).unwrap();
                st.ssa_patch_calls.lock().await.push(format!("ClusterRole::{name}"));
                upsert_obj(&st, "ClusterRole", None, &name, q.dry_run.as_deref(), b).await
            })
            .put(|State(st): State<Arc<FullM3MockK8s>>, Path(name): Path<String>, Query(q): Query<K8sQ>, axum::Json(b): axum::Json<Value>| async move {
                upsert_obj(&st, "ClusterRole", None, &name, q.dry_run.as_deref(), b).await
            })
            .delete(|State(st): State<Arc<FullM3MockK8s>>, Path(name): Path<String>| async move {
                delete_obj(&st, "ClusterRole", None, &name).await
            }),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/clusterroles",
            get(|State(st): State<Arc<FullM3MockK8s>>| async move {
                list_kind(State(st), "/apis/rbac.authorization.k8s.io/v1/clusterroles".to_owned(), "ClusterRole", "ClusterRoleList", None, None).await
            }),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings",
            get(|State(st): State<Arc<FullM3MockK8s>>| async move {
                list_kind(State(st), "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings".to_owned(), "ClusterRoleBinding", "ClusterRoleBindingList", None, None).await
            }),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles");
                list_kind(State(st), p, "Role", "RoleList", Some(ns), None).await
            }),
        )
        .route(
            "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings");
                list_kind(State(st), p, "RoleBinding", "RoleBindingList", Some(ns), None).await
            }),
        )
        .route(
            "/api/v1/namespaces/{ns}/serviceaccounts",
            get(|State(st): State<Arc<FullM3MockK8s>>, Path(ns): Path<String>| async move {
                let p = format!("/api/v1/namespaces/{ns}/serviceaccounts");
                list_kind(State(st), p, "ServiceAccount", "ServiceAccountList", Some(ns), None).await
            }),
        )
        .route(
            "/apis/authorization.k8s.io/v1/subjectaccessreviews",
            post(|State(st): State<Arc<FullM3MockK8s>>, axum::Json(b): axum::Json<Value>| async move {
                *st.last_sar.lock().await = Some(b.clone());
                let verb = b.pointer("/spec/resourceAttributes/verb").and_then(Value::as_str).unwrap_or("");
                let allowed = verb != "delete";
                (
                    StatusCode::CREATED,
                    axum::Json(json!({
                        "kind": "SubjectAccessReview",
                        "spec": b["spec"],
                        "status": {
                            "allowed": allowed,
                            "denied": !allowed,
                            "reason": if allowed { "RBAC: allowed by RoleBinding" } else { "denied by test policy" }
                        }
                    })),
                )
            }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await;
    });
    addr
}

#[tokio::test]
async fn m3a_tunnel_relayed_diff_apply_helm_topology_and_rbac_flows_pg() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (app_url, migrator_url) = live_db_urls();
    let mut cfg_val = (*base_test_config(&app_url, Some(&migrator_url))).clone();
    cfg_val.allow_loopback_k8s_http_for_tests = true;
    cfg_val.require_four_eyes_default = true;
    let state = build_real_test_state(app_pool.clone(), Arc::new(cfg_val));
    let state_clone = state.clone();

    let ws_id = WorkspaceId::new_v4();
    let admin_1 = UserId::new_v4();
    let admin_2 = UserId::new_v4();
    let op_scoped = UserId::new_v4();
    setup_ws_and_user(
        &migrator_pool,
        ws_id,
        &format!("m3a-e2e-{}", ws_id.as_uuid()),
        Some((
            admin_1,
            &format!("m3a-adm1-{}@test.local", admin_1.as_uuid()),
        )),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_id,
        admin_2,
        &format!("m3a-adm2-{}@test.local", admin_2.as_uuid()),
        "admin",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_id,
        op_scoped,
        &format!("m3a-op-{}@test.local", op_scoped.as_uuid()),
        "operator",
    )
    .await
    .unwrap();

    // Restrict op_scoped strictly to ["apps"] namespace.
    sqlx::query(
        "UPDATE workspace_members SET allowed_namespaces = $3 \
         WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws_id.as_uuid())
    .bind(op_scoped.as_uuid())
    .bind(vec!["apps".to_owned()])
    .execute(&migrator_pool)
    .await
    .unwrap();

    let migrator_cleanup = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            let (relay_node, relay_tok) = create_test_node(
                &app_pool,
                ws_id,
                "k8s-relay-e2e",
                RuntimeKind::Kubernetes,
                false,
            )
            .await
            .unwrap();

            let router = build_router(state_clone.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let cancel = CancellationToken::new();
            let srv_stop = cancel.clone();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let jwt_1 = create_test_session_jwt(&migrator_pool, &state_clone, admin_1, ws_id, false)
                .await
                .unwrap();
            let jwt_2 = create_test_session_jwt(&migrator_pool, &state_clone, admin_2, ws_id, false)
                .await
                .unwrap();
            let jwt_op = create_test_session_jwt(&migrator_pool, &state_clone, op_scoped, ws_id, false)
                .await
                .unwrap();
            let http = reqwest::Client::new();
            let base = format!("http://{cp_addr}");
            let tc = TestClient {
                client: &http,
                base_url: &base,
                ws: ws_id,
            };

            let mock_k8s = Arc::new(FullM3MockK8s::default());
            {
                let mut objs = mock_k8s.objects.lock().await;
                // Pre-seed ConfigMap for diff test, Topology items, RBAC items, and Helm v1+v2 releases.
                objs.insert(
                    FullM3MockK8s::key("ConfigMap", Some("apps"), "app-cfg"),
                    json!({ "apiVersion": "v1", "kind": "ConfigMap", "metadata": { "name": "app-cfg", "namespace": "apps" }, "data": { "MODE": "old" } }),
                );
                objs.insert(
                    FullM3MockK8s::key("Ingress", Some("apps"), "web-ing"),
                    json!({
                        "apiVersion": "networking.k8s.io/v1",
                        "kind": "Ingress",
                        "metadata": { "name": "web-ing", "namespace": "apps" },
                        "spec": { "rules": [{ "host": "web.local", "http": { "paths": [{ "path": "/", "backend": { "service": { "name": "web-svc", "port": { "number": 80 } } } }] } }] }
                    }),
                );
                objs.insert(
                    FullM3MockK8s::key("Service", Some("apps"), "web-svc"),
                    json!({ "apiVersion": "v1", "kind": "Service", "metadata": { "name": "web-svc", "namespace": "apps" }, "spec": { "selector": { "app": "web" } } }),
                );
                objs.insert(
                    FullM3MockK8s::key("Endpoints", Some("apps"), "web-svc"),
                    json!({ "apiVersion": "v1", "kind": "Endpoints", "metadata": { "name": "web-svc", "namespace": "apps" }, "subsets": [{ "addresses": [{ "targetRef": { "kind": "Pod", "namespace": "apps", "name": "web-pod-1" } }] }] }),
                );
                objs.insert(
                    FullM3MockK8s::key("Deployment", Some("apps"), "web"),
                    json!({ "apiVersion": "apps/v1", "kind": "Deployment", "metadata": { "name": "web", "namespace": "apps" }, "spec": { "replicas": 1, "selector": { "matchLabels": { "app": "web" } }, "template": { "metadata": { "labels": { "app": "web" } } } }, "status": { "readyReplicas": 1 } }),
                );
                objs.insert(
                    FullM3MockK8s::key("Pod", Some("apps"), "web-pod-1"),
                    json!({ "apiVersion": "v1", "kind": "Pod", "metadata": { "name": "web-pod-1", "namespace": "apps", "labels": { "app": "web" } }, "status": { "phase": "Running" } }),
                );
                objs.insert(
                    FullM3MockK8s::key("ServiceAccount", Some("apps"), "web-sa"),
                    json!({ "apiVersion": "v1", "kind": "ServiceAccount", "metadata": { "name": "web-sa", "namespace": "apps" } }),
                );
                objs.insert(
                    FullM3MockK8s::key("Role", Some("apps"), "web-reader"),
                    json!({ "apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": { "name": "web-reader", "namespace": "apps" }, "rules": [{ "apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"] }] }),
                );
                objs.insert(
                    FullM3MockK8s::key("RoleBinding", Some("apps"), "web-rb"),
                    json!({
                        "apiVersion": "rbac.authorization.k8s.io/v1",
                        "kind": "RoleBinding",
                        "metadata": { "name": "web-rb", "namespace": "apps" },
                        "roleRef": { "kind": "Role", "name": "web-reader" },
                        "subjects": [{ "kind": "ServiceAccount", "name": "web-sa", "namespace": "apps" }]
                    }),
                );

                let rel_v1 = json!({
                    "name": "demo-app",
                    "namespace": "apps",
                    "version": 1,
                    "info": { "status": "superseded", "first_deployed": "2026-12-01T00:00:00Z", "last_deployed": "2026-12-01T00:00:00Z", "description": "Initial" },
                    "chart": { "metadata": { "name": "demo-app", "version": "1.0.0", "appVersion": "1.0.0" } },
                    "config": { "dbPassword": "v1-secret-pw", "imageTag": "v1" },
                    "manifest": "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: helm-demo-cm\n  namespace: apps\ndata:\n  VER: \"v1\"\n"
                });
                let rel_v2 = json!({
                    "name": "demo-app",
                    "namespace": "apps",
                    "version": 2,
                    "info": { "status": "deployed", "first_deployed": "2026-12-01T00:00:00Z", "last_deployed": "2026-12-01T01:00:00Z", "description": "Upgrade v2" },
                    "chart": { "metadata": { "name": "demo-app", "version": "1.1.0", "appVersion": "1.1.0" } },
                    "config": { "dbPassword": "v2-secret-pw", "imageTag": "v2" },
                    "manifest": "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: helm-demo-cm\n  namespace: apps\ndata:\n  VER: \"v2\"\n"
                });
                for (ver, rel, st) in [(1, rel_v1, "superseded"), (2, rel_v2, "deployed")] {
                    objs.insert(
                        FullM3MockK8s::key("Secret", Some("apps"), &format!("sh.helm.release.v1.demo-app.v{ver}")),
                        json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "type": "helm.sh/release.v1",
                            "metadata": {
                                "name": format!("sh.helm.release.v1.demo-app.v{ver}"),
                                "namespace": "apps",
                                "labels": { "owner": "helm", "name": "demo-app", "status": st, "version": ver.to_string() }
                            },
                            "data": { "release": encode_helm_release_payload(&rel).unwrap() }
                        }),
                    );
                }
            }
            let mock_addr = spawn_full_m3_mock_k8s(mock_k8s.clone(), cancel.clone()).await;
            let mock_url = format!("http://{mock_addr}");

            // Register agent_tunnel cluster pointing to FullM3MockK8s via live loopback WSS agent!
            let su_c = mint_bound_step_up(&state_clone, admin_1, ws_id, ACTION_CLUSTER_MUTATE, "m3a-k8s").await;
            let ap_c = tc
                .approve_four_eyes(
                    &jwt_1,
                    &jwt_2,
                    ACTION_CLUSTER_MUTATE,
                    "m3a-k8s",
                    json!({
                        "name": "m3a-k8s",
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": relay_node,
                        "auth_mode": "kubeconfig",
                        "api_endpoint": mock_url,
                    }),
                )
                .await;
            let (st_cr, cr_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_c),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_c),
                    ],
                    Some(json!({
                        "name": "m3a-k8s",
                        "kind": "kubernetes",
                        "connection_mode": "agent_tunnel",
                        "relay_node_id": relay_node,
                        "auth_mode": "kubeconfig",
                        "api_endpoint": mock_url,
                        "bearer_token": "e2e-k8s-tok",
                    })),
                )
                .await;
            assert_eq!(st_cr, StatusCode::CREATED, "{cr_body}");
            let cid = ClusterId::from_uuid(cr_body["data"]["id"].as_str().unwrap().parse().unwrap());

            let recorded = Arc::new(Mutex::new(Vec::new()));
            let agent_handle =
                spawn_k8s_proxy_loopback_agent(cp_addr, relay_tok, recorded, None, cancel.clone());
            tokio::time::sleep(Duration::from_millis(200)).await;

            // 1. Multi-doc YAML Diff (/k8s/diff) + Apply (/k8s/apply)
            let multi_yaml = r#"apiVersion: v1
kind: ConfigMap
metadata:
  name: app-cfg
  namespace: apps
data:
  MODE: new
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: worker
  namespace: apps
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        seccompProfile:
          type: RuntimeDefault
      containers:
      - name: worker
        image: busybox:1.36
        securityContext:
          allowPrivilegeEscalation: false
          capabilities:
            drop:
            - ALL
"#;
            let (st_diff, diff_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/diff",
                    &jwt_op,
                    vec![],
                    Some(json!({ "cluster_id": cid, "manifest": multi_yaml })),
                )
                .await;
            assert_eq!(st_diff, StatusCode::OK, "diff: {diff_body}");
            assert_eq!(diff_body["data"]["documents"].as_array().unwrap().len(), 2);
            assert_eq!(diff_body["data"]["documents"][0]["action"], "update");
            assert_eq!(diff_body["data"]["documents"][1]["action"], "create");
            assert_eq!(diff_body["data"]["has_privileged_namespace_or_cluster_scope"], false);

            // Diff preview on a Secret must mask .data/.stringData as "***" and never echo plaintext.
            let (st_sec_diff, sec_diff_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/diff",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "manifest": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: preview-sec\n  namespace: apps\nstringData:\n  TOKEN: plaintext-secret-999\n"
                    })),
                )
                .await;
            assert_eq!(st_sec_diff, StatusCode::OK, "secret diff: {sec_diff_body}");
            assert_eq!(
                sec_diff_body["data"]["documents"][0]["after"]["stringData"]["TOKEN"],
                "***"
            );
            assert!(!sec_diff_body.to_string().contains("plaintext-secret-999"));

            // Cross-namespace scope check: op_scoped cannot apply/diff outside ["apps"].
            let (st_ns_deny, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/diff",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n  namespace: default\n"
                    })),
                )
                .await;
            assert_eq!(st_ns_deny, StatusCode::FORBIDDEN);

            // Multi-doc non-privileged apply succeeds for Operator.
            let (st_ap_ok, ap_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/apply",
                    &jwt_op,
                    vec![],
                    Some(json!({ "cluster_id": cid, "manifest": multi_yaml })),
                )
                .await;
            assert_eq!(st_ap_ok, StatusCode::OK, "apply: {ap_body}");
            assert_eq!(ap_body["data"]["applied_count"], 2);

            // Secret apply STILL fails 400 INVALID_INPUT.
            let (st_sec, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/apply",
                    &jwt_1,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "manifest": "apiVersion: v1\nkind: Secret\nmetadata:\n  name: bad\n  namespace: apps\n"
                    })),
                )
                .await;
            assert_eq!(st_sec, StatusCode::BAD_REQUEST);

            // Cluster-scoped ClusterRole apply denied for Operator (403), succeeds for Admin + StepUp + 4-Eyes!
            let cr_yaml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: m3-auditor\n";
            let (st_cr_op, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/apply",
                    &jwt_op,
                    vec![],
                    Some(json!({ "cluster_id": cid, "manifest": cr_yaml })),
                )
                .await;
            assert_eq!(st_cr_op, StatusCode::FORBIDDEN);

            let su_ks = mint_bound_step_up(
                &state_clone,
                admin_1,
                ws_id,
                "k8s.kube_system_mutate",
                &cid.to_string(),
            )
            .await;
            let ap_ks = tc
                .approve_four_eyes(
                    &jwt_1,
                    &jwt_2,
                    ACTION_K8S_KUBE_SYSTEM_MUTATE,
                    &cid.to_string(),
                    json!({ "action": "apply", "cluster_id": cid, "manifest": cr_yaml }),
                )
                .await;
            let (st_cr_adm, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/apply",
                    &jwt_1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ks),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_ks),
                    ],
                    Some(json!({ "cluster_id": cid, "manifest": cr_yaml })),
                )
                .await;
            assert_eq!(st_cr_adm, StatusCode::OK);

            // 2. Helm v3 list / inspect / diff / rollback / uninstall
            let (st_hl, hl_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/helm/releases?cluster_id={cid}&namespace=apps"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_hl, StatusCode::OK, "helm list: {hl_body}");
            assert_eq!(hl_body["data"]["releases"][0]["name"], "demo-app");
            assert_eq!(hl_body["data"]["releases"][0]["revision"], 2);

            let (st_hd, hd_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/helm/releases/apps/demo-app?cluster_id={cid}"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_hd, StatusCode::OK, "helm detail: {hd_body}");
            assert_eq!(hd_body["data"]["values"]["dbPassword"], "***");
            assert_eq!(hd_body["data"]["history"].as_array().unwrap().len(), 2);

            let (st_hdiff, hdiff_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/helm/releases/apps/demo-app/diff",
                    &jwt_op,
                    vec![],
                    Some(json!({ "cluster_id": cid, "revision": 1 })),
                )
                .await;
            assert_eq!(st_hdiff, StatusCode::OK, "helm diff: {hdiff_body}");
            assert_eq!(hdiff_body["data"]["changed"], true);

            let helm_target = format!("{cid}:apps:demo-app");
            let su_hrb = mint_bound_step_up(&state_clone, admin_1, ws_id, "helm.rollback", &helm_target).await;
            let ap_hrb = tc
                .approve_four_eyes(
                    &jwt_1,
                    &jwt_2,
                    ACTION_HELM_ROLLBACK,
                    &helm_target,
                    json!({ "cluster_id": cid, "namespace": "apps", "name": "demo-app", "target_revision": 1 }),
                )
                .await;
            let (st_hrb, hrb_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/helm/releases/apps/demo-app/rollback",
                    &jwt_1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_hrb),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_hrb),
                    ],
                    Some(json!({ "cluster_id": cid, "target_revision": 1 })),
                )
                .await;
            assert_eq!(st_hrb, StatusCode::OK, "helm rollback: {hrb_body}");
            assert_eq!(hrb_body["data"]["new_revision"], 3);
            assert!(
                mock_k8s
                    .objects
                    .lock()
                    .await
                    .contains_key(&FullM3MockK8s::key("Secret", Some("apps"), "sh.helm.release.v1.demo-app.v3"))
            );

            // 3. Topology DAG & RBAC Inspector + SubjectAccessReview
            let (st_top, top_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/topology?cluster_id={cid}&namespace=apps"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_top, StatusCode::OK, "topology: {top_body}");
            // 4 pre-seeded objects + 1 Deployment (`worker`) applied in step 1 = 5 nodes.
            assert_eq!(top_body["data"]["nodes"].as_array().unwrap().len(), 5);

            let (st_rbac, rbac_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/rbac?cluster_id={cid}&namespace=apps"),
                    &jwt_op,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rbac, StatusCode::OK, "rbac: {rbac_body}");
            assert_eq!(rbac_body["data"]["roles"].as_array().unwrap().len(), 1);
            assert_eq!(rbac_body["data"]["service_accounts"].as_array().unwrap().len(), 1);

            let (st_sar, sar_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/rbac/check",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "apps",
                        "verb": "get",
                        "resource": "configmaps",
                        "service_account": "web-sa"
                    })),
                )
                .await;
            assert_eq!(st_sar, StatusCode::OK, "sar: {sar_body}");
            assert_eq!(sar_body["data"]["allowed"], true);
            assert_eq!(
                sar_body["data"]["subject"],
                "system:serviceaccount:apps:web-sa"
            );

            // 4. Helm uninstall (DELETE keep_history=false removes release secrets + manifest resources).
            let su_hun = mint_bound_step_up(&state_clone, admin_1, ws_id, "helm.uninstall", &helm_target).await;
            let ap_hun = tc
                .approve_four_eyes(
                    &jwt_1,
                    &jwt_2,
                    ACTION_HELM_UNINSTALL,
                    &helm_target,
                    json!({ "cluster_id": cid, "namespace": "apps", "name": "demo-app", "keep_history": false }),
                )
                .await;
            let (st_hun, _) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/workloads/helm/releases/apps/demo-app?cluster_id={cid}&keep_history=false"),
                    &jwt_1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_hun),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_hun),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_hun, StatusCode::OK);
            assert!(
                !mock_k8s
                    .objects
                    .lock()
                    .await
                    .contains_key(&FullM3MockK8s::key("ConfigMap", Some("apps"), "helm-demo-cm"))
            );

            cancel.cancel();
            let _ = agent_handle.await;
            Ok(())
        },
        move || {
            teardown_lifo(
                migrator_cleanup,
                vec![ws_id],
                vec![admin_1, admin_2, op_scoped],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn m3a_review_security_regressions_pg() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (app_url, migrator_url) = live_db_urls();
    let mut cfg_val = (*base_test_config(&app_url, Some(&migrator_url))).clone();
    cfg_val.allow_loopback_k8s_http_for_tests = true;
    cfg_val.require_four_eyes_default = true;
    let state = build_real_test_state(app_pool.clone(), Arc::new(cfg_val));
    let state_clone = state.clone();

    let ws_id = WorkspaceId::new_v4();
    let admin_full = UserId::new_v4();
    let admin_peer = UserId::new_v4();
    let admin_scoped = UserId::new_v4();
    setup_ws_and_user(
        &migrator_pool,
        ws_id,
        &format!("m3a-rev-{}", ws_id.as_uuid()),
        Some((
            admin_full,
            &format!("m3a-rev1-{}@test.local", admin_full.as_uuid()),
        )),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_id,
        admin_peer,
        &format!("m3a-rev2-{}@test.local", admin_peer.as_uuid()),
        "admin",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_id,
        admin_scoped,
        &format!("m3a-revs-{}@test.local", admin_scoped.as_uuid()),
        "admin",
    )
    .await
    .unwrap();
    sqlx::query(
        "UPDATE workspace_members SET allowed_namespaces = $3 \
         WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws_id.as_uuid())
    .bind(admin_scoped.as_uuid())
    .bind(vec!["default".to_owned()])
    .execute(&migrator_pool)
    .await
    .unwrap();

    let migrator_cleanup = migrator_pool.clone();
    run_with_lifo_cleanup(
        || async {
            let router = build_router(state_clone.clone());
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let cancel = CancellationToken::new();
            let srv_stop = cancel.clone();
            tokio::spawn(async move {
                let _ = axum::serve(
                    listener,
                    router.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .with_graceful_shutdown(srv_stop.cancelled_owned())
                .await;
            });

            let jwt_full =
                create_test_session_jwt(&migrator_pool, &state_clone, admin_full, ws_id, false)
                    .await
                    .unwrap();
            let jwt_peer =
                create_test_session_jwt(&migrator_pool, &state_clone, admin_peer, ws_id, false)
                    .await
                    .unwrap();
            let jwt_scoped =
                create_test_session_jwt(&migrator_pool, &state_clone, admin_scoped, ws_id, false)
                    .await
                    .unwrap();
            let http = reqwest::Client::new();
            let base = format!("http://{cp_addr}");
            let tc = TestClient {
                client: &http,
                base_url: &base,
                ws: ws_id,
            };

            let mock_k8s = Arc::new(FullM3MockK8s::default());
            {
                let mut objs = mock_k8s.objects.lock().await;
                let cluster_rel_v1 = json!({
                    "name": "cluster-rel",
                    "namespace": "default",
                    "version": 1,
                    "info": { "status": "superseded" },
                    "chart": { "metadata": { "name": "cluster-rel", "version": "1.0.0" } },
                    "config": {},
                    "manifest": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: helm-cr\n"
                });
                let cluster_rel_v2 = json!({
                    "name": "cluster-rel",
                    "namespace": "default",
                    "version": 2,
                    "info": { "status": "deployed" },
                    "chart": { "metadata": { "name": "cluster-rel", "version": "1.1.0" } },
                    "config": {},
                    "manifest": "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: helm-cr\n"
                });
                for (ver, rel, st) in [(1, cluster_rel_v1, "superseded"), (2, cluster_rel_v2, "deployed")] {
                    objs.insert(
                        FullM3MockK8s::key("Secret", Some("default"), &format!("sh.helm.release.v1.cluster-rel.v{ver}")),
                        json!({
                            "apiVersion": "v1",
                            "kind": "Secret",
                            "type": "helm.sh/release.v1",
                            "metadata": {
                                "name": format!("sh.helm.release.v1.cluster-rel.v{ver}"),
                                "namespace": "default",
                                "labels": { "owner": "helm", "name": "cluster-rel", "status": st, "version": ver.to_string() }
                            },
                            "data": { "release": encode_helm_release_payload(&rel).unwrap() }
                        }),
                    );
                }
                // Corrupt unrelated Helm secret in default namespace (must NOT break single-release inspect/diff/rollback!).
                objs.insert(
                    FullM3MockK8s::key("Secret", Some("default"), "sh.helm.release.v1.corrupt-other.v1"),
                    json!({
                        "apiVersion": "v1",
                        "kind": "Secret",
                        "type": "helm.sh/release.v1",
                        "metadata": {
                            "name": "sh.helm.release.v1.corrupt-other.v1",
                            "namespace": "default",
                            "labels": { "owner": "helm", "name": "corrupt-other" }
                        },
                        "data": { "release": "not-valid-base64!!!" }
                    }),
                );
            }
            let mock_addr = spawn_full_m3_mock_k8s(mock_k8s.clone(), cancel.clone()).await;
            let mock_url = format!("http://{mock_addr}");

            // Item 7: Create direct cluster with placeholder endpoint, then PUT updating only kubeconfig -> derives parsed_server!
            let kc_old = "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: http://127.0.0.1:59991\nusers:\n- name: u\n  user:\n    token: t1\n";
            let kc_new = format!(
                "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: {mock_url}\nusers:\n- name: u\n  user:\n    token: t2\n"
            );
            let (st_cr, cr_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/clusters",
                    &jwt_full,
                    vec![],
                    Some(json!({ "name": "direct-rev", "kind": "kubernetes", "kubeconfig": kc_old })),
                )
                .await;
            assert_eq!(st_cr, StatusCode::CREATED, "create cluster: {cr_body}");
            let cid = ClusterId::from_uuid(cr_body["data"]["id"].as_str().unwrap().parse().unwrap());

            let su_put =
                mint_bound_step_up(&state_clone, admin_full, ws_id, ACTION_CLUSTER_MUTATE, &cid.to_string()).await;
            let ap_put = tc
                .approve_four_eyes(
                    &jwt_full,
                    &jwt_peer,
                    ACTION_CLUSTER_MUTATE,
                    &cid.to_string(),
                    json!({
                        "cluster_id": cid,
                        "name": "direct-rev",
                        "connection_mode": "direct",
                        "relay_node_id": null,
                        "auth_mode": "kubeconfig",
                        "api_endpoint": mock_url,
                    }),
                )
                .await;
            let (st_put, put_body) = tc
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/clusters/{cid}"),
                    &jwt_full,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_put),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_put),
                    ],
                    Some(json!({ "kubeconfig": kc_new })),
                )
                .await;
            assert_eq!(st_put, StatusCode::OK, "PUT kubeconfig endpoint: {put_body}");
            assert_eq!(put_body["data"]["api_endpoint"], mock_url);

            // Item 3: Single-release inspect succeeds despite unrelated corrupt-other secret, and passes name= selector.
            let (st_hi, hi_body) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/helm/releases/default/cluster-rel?cluster_id={cid}"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_hi, StatusCode::OK, "helm single inspect with corrupt sibling: {hi_body}");
            assert!(
                mock_k8s
                    .requested_label_selectors
                    .lock()
                    .await
                    .iter()
                    .flatten()
                    .any(|s| s.contains("owner=helm") && s.contains("name=cluster-rel"))
            );

            // Item 1: Namespace-scoped Admin (allowed_namespaces=["default"]) gets 403 FORBIDDEN on Helm rollback & uninstall of ClusterRole release!
            let helm_target = format!("{cid}:default:cluster-rel");
            let su_hrb =
                mint_bound_step_up(&state_clone, admin_scoped, ws_id, "helm.rollback", &helm_target).await;
            let (st_hrb, hrb_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/helm/releases/default/cluster-rel/rollback",
                    &jwt_scoped,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_hrb.clone())],
                    Some(json!({ "cluster_id": cid, "target_revision": 1 })),
                )
                .await;
            assert_eq!(st_hrb, StatusCode::FORBIDDEN, "scoped admin helm rollback: {hrb_body}");
            assert!(
                state_clone
                    .ephemeral_tokens
                    .consume_async(&su_hrb, EphemeralTokenKind::StepUp)
                    .await
                    .is_some(),
                "StepUp token must remain unconsumed after 403"
            );

            let su_hun =
                mint_bound_step_up(&state_clone, admin_scoped, ws_id, "helm.uninstall", &helm_target).await;
            let (st_hun, hun_body) = tc
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/workloads/helm/releases/default/cluster-rel?cluster_id={cid}"),
                    &jwt_scoped,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_hun.clone())],
                    None,
                )
                .await;
            assert_eq!(st_hun, StatusCode::FORBIDDEN, "scoped admin helm uninstall: {hun_body}");
            assert!(
                state_clone
                    .ephemeral_tokens
                    .consume_async(&su_hun, EphemeralTokenKind::StepUp)
                    .await
                    .is_some()
            );

            // Item 3b: Namespace-scoped list_helm_releases without ?namespace= queries /namespaces/default/secrets, NEVER /api/v1/secrets!
            mock_k8s.requested_paths.lock().await.clear();
            let (_st_hl, _) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/helm/releases?cluster_id={cid}"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            {
                let paths = mock_k8s.requested_paths.lock().await;
                assert!(
                    paths.iter().any(|p| p == "/api/v1/namespaces/default/secrets"),
                    "expected per-namespace helm secret query, got: {paths:?}"
                );
                assert!(
                    !paths.iter().any(|p| p == "/api/v1/secrets"),
                    "must NOT query cluster-wide /api/v1/secrets when namespace-scoped: {paths:?}"
                );
            }

            // Item 6a: Namespace-scoped GET /k8s/rbac skips /clusterroles and /clusterrolebindings!
            mock_k8s.requested_paths.lock().await.clear();
            let (st_rbac, _) = tc
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/workloads/k8s/rbac?cluster_id={cid}&namespace=default"),
                    &jwt_scoped,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rbac, StatusCode::OK);
            {
                let paths = mock_k8s.requested_paths.lock().await;
                assert!(
                    !paths.iter().any(|p| p.contains("clusterrole")),
                    "must NOT call clusterrole endpoints when namespace-scoped: {paths:?}"
                );
            }

            // Item 6b: SAR validation & namespace-scoped rejection of arbitrary user / groups!
            let (st_sar_bad_grp, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/rbac/check",
                    &jwt_full,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "default",
                        "verb": "get",
                        "resource": "pods",
                        "service_account": "web",
                        "group": "apps\nbad"
                    })),
                )
                .await;
            assert_eq!(st_sar_bad_grp, StatusCode::BAD_REQUEST);

            let (st_sar_user_forb, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/rbac/check",
                    &jwt_scoped,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "default",
                        "verb": "get",
                        "resource": "pods",
                        "user": "system:admin"
                    })),
                )
                .await;
            assert_eq!(st_sar_user_forb, StatusCode::FORBIDDEN);

            let (st_sar_cross_sa, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/rbac/check",
                    &jwt_scoped,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "default",
                        "verb": "get",
                        "resource": "pods",
                        "user": "system:serviceaccount:kube-system:default"
                    })),
                )
                .await;
            assert_eq!(st_sar_cross_sa, StatusCode::FORBIDDEN);

            let (st_sar_masters, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/rbac/check",
                    &jwt_scoped,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "default",
                        "verb": "get",
                        "resource": "pods",
                        "user": "system:serviceaccount:default:web",
                        "groups": ["system:masters"]
                    })),
                )
                .await;
            assert_eq!(st_sar_masters, StatusCode::FORBIDDEN);

            let (st_sar_ok, sar_ok) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/rbac/check",
                    &jwt_scoped,
                    vec![],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "default",
                        "verb": "get",
                        "resource": "pods",
                        "user": "system:serviceaccount:default:web",
                        "groups": ["system:serviceaccounts:default"]
                    })),
                )
                .await;
            assert_eq!(st_sar_ok, StatusCode::OK, "valid scoped SAR: {sar_ok}");

            // Item 5: /k8s/apply binds body.namespace in approval_sha when specified.
            let ks_manifest = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: ns-bound-cr\n---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: ns-bound-cm\n";
            let ap_ns = tc
                .approve_four_eyes(
                    &jwt_full,
                    &jwt_peer,
                    ACTION_K8S_KUBE_SYSTEM_MUTATE,
                    &cid.to_string(),
                    json!({
                        "action": "apply",
                        "cluster_id": cid,
                        "namespace": "kube-system",
                        "manifest": ks_manifest,
                    }),
                )
                .await;
            let su_ns_mismatch = mint_bound_step_up(
                &state_clone,
                admin_full,
                ws_id,
                "k8s.kube_system_mutate",
                &cid.to_string(),
            )
            .await;
            // Replaying approval approved for namespace=kube-system with namespace=default and IDENTICAL manifest MUST fail!
            let (st_ns_mismatch, _) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/apply",
                    &jwt_full,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ns_mismatch.clone()),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_ns.clone()),
                    ],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "default",
                        "manifest": ks_manifest,
                    })),
                )
                .await;
            assert_eq!(st_ns_mismatch, StatusCode::FORBIDDEN);
            let _ = state_clone
                .ephemeral_tokens
                .consume_async(&su_ns_mismatch, EphemeralTokenKind::StepUp)
                .await;

            // Clean up matched approval + step-up by executing valid namespace=kube-system apply.
            let su_ns_ok = mint_bound_step_up(
                &state_clone,
                admin_full,
                ws_id,
                "k8s.kube_system_mutate",
                &cid.to_string(),
            )
            .await;
            let (st_ns_ok, ns_ok_body) = tc
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/k8s/apply",
                    &jwt_full,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_ns_ok),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), ap_ns),
                    ],
                    Some(json!({
                        "cluster_id": cid,
                        "namespace": "kube-system",
                        "manifest": ks_manifest,
                    })),
                )
                .await;
            assert_eq!(st_ns_ok, StatusCode::OK, "namespace-bound apply: {ns_ok_body}");

            cancel.cancel();
            Ok(())
        },
        move || {
            teardown_lifo(
                migrator_cleanup,
                vec![ws_id],
                vec![admin_full, admin_peer, admin_scoped],
            )
        },
    )
    .await;
}
