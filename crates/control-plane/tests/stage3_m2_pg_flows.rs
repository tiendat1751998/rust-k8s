#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use common::{
    AgentCommand, AgentResponse, ClusterId, DockerImageDto, DockerNetworkDto, DockerPruneReport,
    DockerStackInspectReport, DockerStackServiceStatus, DockerVolumeDto, ErrorCode, FrameKind,
    TunnelFrame, UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_DOCKER_IMAGE_PRUNE, ACTION_DOCKER_IMAGE_REMOVE, ACTION_DOCKER_NETWORK_PRUNE,
    ACTION_DOCKER_STACK_BIND_MOUNT, ACTION_DOCKER_STACK_REMOVE_VOLUMES, ACTION_DOCKER_VOLUME_PRUNE,
    ACTION_DOCKER_VOLUME_REMOVE, ACTION_REGISTRY_DELETE, ACTION_REGISTRY_MUTATE,
    X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use control_plane::{AppState, EphemeralTokenPayload};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

async fn oneshot_json(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: WorkspaceId,
    extra_headers: Vec<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    for (k, v) in extra_headers {
        builder = builder.header(k, v);
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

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
                    "reason": "stage3 m2 integration test",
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

async fn http_json(
    tc: &TestClient<'_>,
    method: reqwest::Method,
    path: &str,
    jwt: &str,
    extra_headers: Vec<(&str, String)>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    tc.call(method, path, jwt, extra_headers, body).await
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

async fn approve_four_eyes_http(
    tc: &TestClient<'_>,
    requester_jwt: &str,
    approver_jwt: &str,
    action_kind: &str,
    target_id: &str,
    payload: Value,
) -> String {
    tc.approve_four_eyes(requester_jwt, approver_jwt, action_kind, target_id, payload)
        .await
}

#[derive(Default)]
struct StackBarrier {
    target_stack: String,
    entered: Notify,
    release: Notify,
}

#[derive(Clone, Default)]
struct LoopbackAgentState {
    recorded_cmds: Arc<Mutex<Vec<AgentCommand>>>,
    fail_stack_name: Arc<Mutex<Option<String>>>,
    barrier: Arc<Mutex<Option<Arc<StackBarrier>>>>,
}

fn spawn_loopback_wss_agent(
    cp_addr: SocketAddr,
    agent_token: String,
    agent_state: LoopbackAgentState,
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
            .send(WsMessage::Binary(init_hb.encode().unwrap().into()))
            .await;

        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                frame_opt = read.next() => {
                    let Some(Ok(WsMessage::Binary(bin))) = frame_opt else {
                        break;
                    };
                    let frame = TunnelFrame::decode(&bin).expect("decode tunnel frame");
                    match frame.kind {
                        FrameKind::Heartbeat => {
                            let pong = TunnelFrame::encode_heartbeat(&common::TunnelHeartbeat {
                                agent_version: "0.1.0-test".to_owned(),
                                os_arch: "x86_64".to_owned(),
                                host_shell_enabled: false,
                                dropped_logs_total: 0,
                                sent_at_ms: Some(chrono::Utc::now().timestamp_millis()),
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
                            let _ = write.send(WsMessage::Binary(pong.encode().unwrap().into())).await;
                        }
                        FrameKind::RpcRequest => {
                            let rpc = frame.decode_rpc_request().expect("decode rpc request");
                            let st = agent_state.clone();
                            let reply_cmd = rpc.cmd.clone();
                            st.recorded_cmds.lock().await.push(rpc.cmd);
                            let resp = handle_mock_agent_cmd(&st, reply_cmd).await;
                            let out_frame = TunnelFrame::encode_rpc_response(&common::RpcResponse {
                                id: rpc.id,
                                resp,
                            })
                            .unwrap();
                            let _ = write.send(WsMessage::Binary(out_frame.encode().unwrap().into())).await;
                        }
                        _ => {}
                    }
                }
            }
        }
    })
}

async fn handle_mock_agent_cmd(st: &LoopbackAgentState, cmd: AgentCommand) -> AgentResponse {
    match cmd {
        AgentCommand::DeployDockerStack {
            stack_name,
            spec_sha256,
            spec,
            ..
        } => {
            if st.fail_stack_name.lock().await.as_deref() == Some(stack_name.as_str()) {
                return AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: "simulated daemon pull timeout".to_owned(),
                };
            }
            let active_barrier = st.barrier.lock().await.clone();
            if let Some(b) = active_barrier
                && b.target_stack == stack_name
            {
                b.entered.notify_waiters();
                b.release.notified().await;
            }
            let services = spec
                .services
                .iter()
                .map(|(name, svc)| DockerStackServiceStatus {
                    name: name.clone(),
                    image: svc.image.clone(),
                    desired_replicas: svc.replicas,
                    running_replicas: svc.replicas,
                    status: "running".to_owned(),
                    container_ids: vec![format!("cnt-{stack_name}-{name}-1")],
                })
                .collect();
            AgentResponse::DockerStackDeployed(DockerStackInspectReport {
                stack_name,
                spec_sha256,
                services,
                status: "running".to_owned(),
            })
        }
        AgentCommand::InspectDockerStack { stack_name } => {
            AgentResponse::DockerStackInspected(DockerStackInspectReport {
                stack_name: stack_name.clone(),
                spec_sha256: "a".repeat(64),
                services: vec![DockerStackServiceStatus {
                    name: "api".to_owned(),
                    image: "ghcr.io/acme/api:1.0".to_owned(),
                    desired_replicas: 1,
                    running_replicas: 1,
                    status: "running".to_owned(),
                    container_ids: vec![format!("cnt-{stack_name}-api-1")],
                }],
                status: "running".to_owned(),
            })
        }
        AgentCommand::RemoveDockerStack {
            stack_name,
            remove_volumes,
        } => AgentResponse::DockerStackRemoved {
            stack_name,
            removed_containers: 2,
            removed_networks: 1,
            removed_volumes: u32::from(remove_volumes),
        },
        AgentCommand::ListDockerVolumes => AgentResponse::DockerVolumes {
            volumes: vec![DockerVolumeDto {
                name: "vol-1".to_owned(),
                driver: "local".to_owned(),
                mountpoint: "/var/lib/docker/volumes/vol-1/_data".to_owned(),
                created_at: None,
                labels: BTreeMap::new(),
                scope: "local".to_owned(),
            }],
            truncated: false,
            total_count: 1,
        },
        AgentCommand::CreateDockerVolume {
            name,
            driver,
            labels,
        } => AgentResponse::DockerVolumeCreated(DockerVolumeDto {
            name,
            driver: driver.unwrap_or_else(|| "local".to_owned()),
            mountpoint: "/var/lib/docker/volumes/created/_data".to_owned(),
            created_at: None,
            labels,
            scope: "local".to_owned(),
        }),
        AgentCommand::RemoveDockerVolume { name, .. } => {
            AgentResponse::DockerVolumeRemoved { name }
        }
        AgentCommand::PruneDockerVolumes => AgentResponse::DockerPruned(DockerPruneReport {
            removed_count: 1,
            reclaimed_bytes: 4096,
            removed_ids: vec!["vol-unused".to_owned()],
        }),
        AgentCommand::ListDockerNetworks => AgentResponse::DockerNetworks {
            networks: vec![DockerNetworkDto {
                id: "net-id-1".to_owned(),
                name: "app_net".to_owned(),
                driver: "bridge".to_owned(),
                scope: "local".to_owned(),
                internal: false,
                attachable: true,
                containers_count: 1,
                labels: BTreeMap::new(),
            }],
            truncated: false,
            total_count: 1,
        },
        AgentCommand::CreateDockerNetwork {
            name,
            driver,
            internal,
            attachable,
            labels,
        } => AgentResponse::DockerNetworkCreated(DockerNetworkDto {
            id: format!("net-{name}"),
            name,
            driver: driver.unwrap_or_else(|| "bridge".to_owned()),
            scope: "local".to_owned(),
            internal,
            attachable,
            containers_count: 0,
            labels,
        }),
        AgentCommand::RemoveDockerNetwork { id_or_name } => {
            AgentResponse::DockerNetworkRemoved { id_or_name }
        }
        AgentCommand::PruneDockerNetworks => AgentResponse::DockerPruned(DockerPruneReport {
            removed_count: 2,
            reclaimed_bytes: 0,
            removed_ids: vec!["old-net".to_owned()],
        }),
        AgentCommand::ListDockerImages => AgentResponse::DockerImages {
            images: vec![DockerImageDto {
                id: "sha256:1234".to_owned(),
                repo_tags: vec!["nginx:1.27".to_owned()],
                size_bytes: 64_000_000,
                created_at: 1_700_000_000,
            }],
            truncated: false,
            total_count: 1,
        },
        AgentCommand::PullDockerImage { image, .. } => {
            AgentResponse::DockerImagePulled(DockerImageDto {
                id: "sha256:pulled123".to_owned(),
                repo_tags: vec![image],
                size_bytes: 128_000_000,
                created_at: 1_700_000_100,
            })
        }
        AgentCommand::RemoveDockerImage { image_id, .. } => {
            AgentResponse::DockerImageRemoved { image_id }
        }
        AgentCommand::PruneDockerImages { .. } => AgentResponse::DockerPruned(DockerPruneReport {
            removed_count: 1,
            reclaimed_bytes: 8_388_608,
            removed_ids: vec!["sha256:dangling".to_owned()],
        }),
        other => AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!("unexpected command in loopback agent: {other:?}"),
        },
    }
}

#[tokio::test]
async fn pg16_rls_registry_cipher_and_rbac_node_scope_isolation() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let op_scoped = UserId::new_v4();
    let viewer_a = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_a,
                &format!("m2-a-{suffix}"),
                Some((admin_a, &format!("m2-adm-a-{suffix}@example.test"))),
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_b,
                &format!("m2-b-{suffix}"),
                Some((admin_b, &format!("m2-adm-b-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                op_scoped,
                &format!("m2-op-scoped-{suffix}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                viewer_a,
                &format!("m2-view-a-{suffix}@example.test"),
                "viewer",
            )
            .await?;

            let cluster_1 = ClusterId::new_v4();
            {
                let mut tx_c = begin_workspace_tx(&app_pool, ws_a)
                    .await
                    .map_err(|e| format!("begin tx cluster: {e}"))?;
                sqlx::query(
                    "INSERT INTO clusters (id, workspace_id, name, kind, kubeconfig_enc) VALUES ($1, $2, $3, 'docker_swarm', $4)",
                )
                .bind(cluster_1.as_uuid())
                .bind(ws_a.as_uuid())
                .bind(format!("c1-{suffix}"))
                .bind(b"enc".as_slice())
                .execute(&mut *tx_c)
                .await
                .map_err(|e| format!("insert cluster: {e}"))?;
                tx_c.commit()
                    .await
                    .map_err(|e| format!("commit cluster: {e}"))?;
            }

            let (node_a1, _) =
                create_test_node(&app_pool, ws_a, "node-a1", RuntimeKind::Docker, false).await?;
            let (node_a2, _) =
                create_test_node(&app_pool, ws_a, "node-a2", RuntimeKind::Docker, false).await?;
            {
                let mut tx_n = begin_workspace_tx(&app_pool, ws_a)
                    .await
                    .map_err(|e| format!("begin tx node cluster: {e}"))?;
                sqlx::query("UPDATE nodes SET cluster_id = $2 WHERE id = $1")
                    .bind(node_a1.as_uuid())
                    .bind(cluster_1.as_uuid())
                    .execute(&mut *tx_n)
                    .await
                    .map_err(|e| format!("attach node_a1 cluster: {e}"))?;
                tx_n.commit()
                    .await
                    .map_err(|e| format!("commit node cluster: {e}"))?;
            }

            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = $3 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(op_scoped.as_uuid())
            .bind(&[cluster_1.as_uuid()][..])
            .execute(&migrator_pool)
            .await
            .map_err(|e| format!("restrict op_scoped: {e}"))?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let app = build_router(state.clone());

            let jwt_adm_a =
                create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let jwt_adm_b =
                create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;
            let jwt_op_scoped =
                create_test_session_jwt(&migrator_pool, &state, op_scoped, ws_a, false).await?;
            let jwt_viewer_a =
                create_test_session_jwt(&migrator_pool, &state, viewer_a, ws_a, false).await?;

            // 1. SSRF blocks private/IMDS/loopback/insecure http when tls_verify=true
            for bad_addr in [
                "http://169.254.169.254",
                "https://127.0.0.1:5000",
                "https://10.20.30.40:5000",
                "http://ghcr.io",
            ] {
                let (st, _) = oneshot_json(
                    &app,
                    Method::POST,
                    "/api/v1/workloads/registries",
                    &jwt_adm_a,
                    ws_a,
                    vec![],
                    Some(json!({
                        "name": "bad-reg",
                        "server_address": bad_addr,
                        "tls_verify": true,
                    })),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "bad_addr={bad_addr}");
            }

            // 2. EnvelopeCipher v2 encrypts credentials and NEVER returns plaintext/ciphertext
            let (st_reg, body_reg) = oneshot_json(
                &app,
                Method::POST,
                "/api/v1/workloads/registries",
                &jwt_adm_a,
                ws_a,
                vec![],
                Some(json!({
                    "name": "prod-ghcr",
                    "server_address": "ghcr.io",
                    "username": "deployer",
                    "secret": "ghp_very_secret_credential_1234",
                    "tls_verify": true,
                })),
            )
            .await;
            assert_eq!(st_reg, StatusCode::CREATED, "create registry: {body_reg}");
            assert_eq!(body_reg["data"]["has_credentials"], true);
            assert!(!body_reg.to_string().contains("ghp_very_secret_credential_1234"));
            let reg_id = body_reg["data"]["id"].as_str().unwrap().to_owned();

            let (st_list_a, body_list_a) = oneshot_json(
                &app,
                Method::GET,
                "/api/v1/workloads/registries",
                &jwt_viewer_a,
                ws_a,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_list_a, StatusCode::OK);
            assert_eq!(body_list_a["data"].as_array().unwrap().len(), 1);
            assert_eq!(body_list_a["data"][0]["has_credentials"], true);
            assert!(!body_list_a.to_string().contains("ghp_very_secret_credential_1234"));

            // 3. Real PG16 app_user NOBYPASSRLS isolates container_registries and docker_stacks across workspaces & empty GUC
            let zero_guc_regs: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM container_registries")
                    .fetch_one(&app_pool)
                    .await
                    .unwrap();
            assert_eq!(zero_guc_regs, 0);

            let mut tx_b = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
            let ws_b_regs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM container_registries")
                .fetch_one(&mut *tx_b)
                .await
                .unwrap();
            assert_eq!(ws_b_regs, 0);
            let ws_b_stacks_pre: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM docker_stacks")
                .fetch_one(&mut *tx_b)
                .await
                .unwrap();
            assert_eq!(ws_b_stacks_pre, 0);
            tx_b.commit().await.unwrap();

            let (st_cross_reg, _) = oneshot_json(
                &app,
                Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm_b,
                ws_b,
                vec![],
                Some(json!({ "name": "hijack" })),
            )
            .await;
            assert_eq!(st_cross_reg, StatusCode::NOT_FOUND);

            // Seed two docker_stacks in ws_a (node_a1 in cluster_1 vs node_a2 unclustered) + enforce PG CHECK constraints
            let s1_id = Uuid::new_v4();
            let s2_id = Uuid::new_v4();
            for (sid, nid, sname) in [(s1_id, node_a1, "stack-c1"), (s2_id, node_a2, "stack-c2")] {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO docker_stacks (id, workspace_id, node_id, name, compose_yaml, normalized_spec, spec_sha256, status, services_count) \
                     VALUES ($1, $2, $3, $4, 'services:\n  web:\n    image: nginx', '{\"services\":{\"web\":{\"image\":\"nginx\",\"command\":[],\"environment\":{},\"ports\":[],\"volumes\":[],\"networks\":[],\"replicas\":1,\"labels\":{}}},\"volumes\":{},\"networks\":{}}'::jsonb, $5, 'running', 1)",
                )
                .bind(sid)
                .bind(ws_a.as_uuid())
                .bind(nid.as_uuid())
                .bind(sname)
                .bind("b".repeat(64))
                .execute(&mut *tx_a)
                .await
                .unwrap();
                tx_a.commit().await.unwrap();
            }

            {
                let mut tx_chk = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let bad_check = sqlx::query(
                    "INSERT INTO docker_stacks (workspace_id, node_id, name, compose_yaml, normalized_spec, spec_sha256, status, services_count) \
                     VALUES ($1, $2, 'bad', 'x', '{}'::jsonb, 'short', 'invalid_status', 0)",
                )
                .bind(ws_a.as_uuid())
                .bind(node_a1.as_uuid())
                .execute(&mut *tx_chk)
                .await;
                assert!(
                    bad_check.is_err(),
                    "PG CHECK constraints must reject bad status/sha"
                );
                let _ = tx_chk.rollback().await;
            }

            let zero_guc_stacks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM docker_stacks")
                .fetch_one(&app_pool)
                .await
                .unwrap();
            assert_eq!(zero_guc_stacks, 0);
            let mut tx_b_stacks = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
            let ws_b_stacks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM docker_stacks")
                .fetch_one(&mut *tx_b_stacks)
                .await
                .unwrap();
            assert_eq!(ws_b_stacks, 0);
            tx_b_stacks.commit().await.unwrap();

            let (st_cross_stack, _) = oneshot_json(
                &app,
                Method::GET,
                &format!("/api/v1/workloads/docker/stacks/{s1_id}"),
                &jwt_adm_b,
                ws_b,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_cross_stack, StatusCode::NOT_FOUND);

            // 4. check_docker_node_scope isolates node_a2 from cluster-scoped operator, while allowing node_a1
            let (st_scope_deny, _) = oneshot_json(
                &app,
                Method::POST,
                "/api/v1/workloads/docker/stacks/preview",
                &jwt_op_scoped,
                ws_a,
                vec![],
                Some(json!({
                    "node_id": node_a2,
                    "name": "denied-stack",
                    "compose_yaml": "services:\n  web:\n    image: nginx:1.27\n",
                })),
            )
            .await;
            assert_eq!(st_scope_deny, StatusCode::FORBIDDEN);

            let (st_vol_deny, _) = oneshot_json(
                &app,
                Method::GET,
                &format!("/api/v1/workloads/docker/volumes?node_id={node_a2}"),
                &jwt_op_scoped,
                ws_a,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_vol_deny, StatusCode::FORBIDDEN);

            let (st_list_scoped, body_scoped) = oneshot_json(
                &app,
                Method::GET,
                "/api/v1/workloads/docker/stacks",
                &jwt_op_scoped,
                ws_a,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_list_scoped, StatusCode::OK);
            let scoped_items = body_scoped["data"].as_array().unwrap();
            assert_eq!(scoped_items.len(), 1);
            assert_eq!(scoped_items[0]["id"], s1_id.to_string());

            let (st_view_deny, _) = oneshot_json(
                &app,
                Method::POST,
                "/api/v1/workloads/docker/stacks/preview",
                &jwt_viewer_a,
                ws_a,
                vec![],
                Some(json!({
                    "node_id": node_a1,
                    "name": "viewer-cant-preview",
                    "compose_yaml": "services:\n  web:\n    image: nginx:1.27\n",
                })),
            )
            .await;
            assert_eq!(st_view_deny, StatusCode::FORBIDDEN);

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool, vec![ws_a, ws_b], vec![admin_a, admin_b, op_scoped, viewer_a]),
    )
    .await;
}

#[tokio::test]
async fn pg16_step_up_four_eyes_and_live_wss_tunnel_stack_lifecycle_and_cas() {
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let (_, app_url) = live_db_urls();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_1 = UserId::new_v4();
    let admin_2 = UserId::new_v4();
    let operator = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("m2-e2e-{suffix}"),
                Some((admin_1, &format!("m2-e2e-adm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin_2,
                &format!("m2-e2e-adm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                operator,
                &format!("m2-e2e-op-{suffix}@example.test"),
                "operator",
            )
            .await?;

            sqlx::query(
                "UPDATE workspaces SET settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) WHERE id = $1",
            )
            .bind(ws.as_uuid())
            .execute(&migrator_pool)
            .await
            .map_err(|e| format!("enable 4-eyes: {e}"))?;

            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, "docker-host-1", RuntimeKind::Docker, false)
                    .await?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), cfg);
            let app = build_router(state.clone());

            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let listener = TcpListener::from_std(std_listener).unwrap();
            let cp_addr = listener.local_addr().unwrap();
            let srv_stop = state.shutdown.child_token();
            let srv_handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(srv_stop.cancelled_owned())
                    .await;
            });

            let agent_state = LoopbackAgentState::default();
            let agent_task = spawn_loopback_wss_agent(
                cp_addr,
                agent_token,
                agent_state.clone(),
                state.shutdown.child_token(),
            );
            tokio::time::timeout(Duration::from_secs(5), async {
                while !state
                    .tunnel_hub
                    .connected_agents_for_workspace(ws)
                    .iter()
                    .any(|a| a.node_id == node_id)
                {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .expect("agent tunnel connected");

            let jwt_adm1 =
                create_test_session_jwt(&migrator_pool, &state, admin_1, ws, false).await?;
            let jwt_adm2 =
                create_test_session_jwt(&migrator_pool, &state, admin_2, ws, false).await?;
            let jwt_op =
                create_test_session_jwt(&migrator_pool, &state, operator, ws, false).await?;

            let client = reqwest::Client::new();
            let base_url = format!("http://{cp_addr}");
            let tc = TestClient {
                client: &client,
                base_url: &base_url,
                ws,
            };

            // 1. Registry insecure create + rotate + delete gated by Step-Up + 4-Eyes
            let (st_insec_no_su, b_insec) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/registries",
                &jwt_adm1,
                vec![],
                Some(json!({
                    "name": "insecure-reg",
                    "server_address": "http://registry.example.com",
                    "tls_verify": false,
                })),
            )
            .await;
            assert_eq!(st_insec_no_su, StatusCode::FORBIDDEN);
            assert_eq!(b_insec["error"]["code"], "STEP_UP_REQUIRED");

            let (st_reg_ok, reg_body) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/registries",
                &jwt_adm1,
                vec![],
                Some(json!({
                    "name": "acme-ghcr",
                    "server_address": "ghcr.io",
                    "username": "ci-pull",
                    "secret": "initial_secret_v1",
                    "tls_verify": true,
                })),
            )
            .await;
            assert_eq!(st_reg_ok, StatusCode::CREATED);
            let reg_id: Uuid = reg_body["data"]["id"].as_str().unwrap().parse().unwrap();

            let (st_rot_no_su, b_rot_no_su) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![],
                Some(json!({ "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_rot_no_su, StatusCode::FORBIDDEN);
            assert_eq!(b_rot_no_su["error"]["code"], "STEP_UP_REQUIRED");

            let su_rot_reusable =
                mint_bound_step_up(&state, admin_1, ws, "registry.rotate", &reg_id.to_string())
                    .await;
            let (st_rot_no_4e, _) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_rot_reusable.clone())],
                Some(json!({ "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_rot_no_4e, StatusCode::FORBIDDEN);

            // Mismatched 4-Eyes payload (wrong server_address) must return 403 and MUST NOT burn Step-Up
            let appr_rot_mismatch = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_REGISTRY_MUTATE,
                &reg_id.to_string(),
                json!({
                    "registry_id": reg_id,
                    "server_address": "evil.example.com",
                    "username": "ci-pull",
                    "tls_verify": true,
                    "rotated_secret": true,
                    "cleared_credentials": false,
                }),
            )
            .await;
            let (st_rot_mismatch, _) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_rot_reusable.clone()),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_rot_mismatch),
                ],
                Some(json!({ "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_rot_mismatch, StatusCode::FORBIDDEN);

            let appr_rot = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_REGISTRY_MUTATE,
                &reg_id.to_string(),
                json!({
                    "registry_id": reg_id,
                    "server_address": "ghcr.io",
                    "username": "ci-pull",
                    "tls_verify": true,
                    "rotated_secret": true,
                    "cleared_credentials": false,
                }),
            )
            .await;
            let (st_rot_ok, _) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_rot_reusable),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_rot),
                ],
                Some(json!({ "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_rot_ok, StatusCode::OK);

            // SEC-P1-1: Changing server_address while preserving stored credentials MUST be rejected 400!
            let (st_addr_redirect, b_addr_redirect) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![],
                Some(json!({ "server_address": "quay.io" })),
            )
            .await;
            assert_eq!(
                st_addr_redirect,
                StatusCode::BAD_REQUEST,
                "changing server_address without rotating/clearing credentials must return 400: {b_addr_redirect}"
            );

            // Changing server_address WITH a new secret still requires Step-Up + 4-Eyes (anti-exfil)
            let (st_addr_no_su, b_addr_no_su) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![],
                Some(json!({ "server_address": "quay.io", "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_addr_no_su, StatusCode::FORBIDDEN);
            assert_eq!(b_addr_no_su["error"]["code"], "STEP_UP_REQUIRED");

            let su_addr =
                mint_bound_step_up(&state, admin_1, ws, "registry.rotate", &reg_id.to_string())
                    .await;
            let (st_addr_no_4e, _) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_addr.clone())],
                Some(json!({ "server_address": "quay.io", "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_addr_no_4e, StatusCode::FORBIDDEN);

            let appr_addr = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_REGISTRY_MUTATE,
                &reg_id.to_string(),
                json!({
                    "registry_id": reg_id,
                    "server_address": "quay.io",
                    "username": "ci-pull",
                    "tls_verify": true,
                    "rotated_secret": true,
                    "cleared_credentials": false,
                }),
            )
            .await;
            let (st_addr_ok, addr_body) = http_json(
                &tc,
                reqwest::Method::PUT,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_addr),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_addr),
                ],
                Some(json!({ "server_address": "quay.io", "secret": "rotated_secret_v2" })),
            )
            .await;
            assert_eq!(st_addr_ok, StatusCode::OK);
            assert_eq!(addr_body["data"]["server_address"], "quay.io");

            // 2. Non-bind Compose preview + deploy + inspect + image pull deliver decrypted EphemeralRegistryAuth over WSS
            let simple_yaml = "services:\n  api:\n    image: ghcr.io/acme/api:1.0\n    ports:\n      - \"8080:80\"\n    volumes:\n      - app_vol:/data\nvolumes:\n  app_vol:\n";
            let (st_prev, prev_body) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/preview",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "app-stack",
                    "compose_yaml": simple_yaml,
                })),
            )
            .await;
            assert_eq!(st_prev, StatusCode::OK);
            assert_eq!(prev_body["data"]["has_bind_mounts"], false);
            assert_eq!(prev_body["data"]["diff"]["added"], json!(["api"]));

            let (st_dep, dep_body) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "app-stack",
                    "compose_yaml": simple_yaml,
                    "registry_ids": [reg_id],
                })),
            )
            .await;
            assert_eq!(st_dep, StatusCode::OK, "deploy stack: {dep_body}");
            assert_eq!(dep_body["data"]["stack"]["status"], "running");
            let stack_id = dep_body["data"]["stack"]["id"].as_str().unwrap().to_owned();

            {
                let cmds = agent_state.recorded_cmds.lock().await;
                let deploy_cmd = cmds.last().expect("recorded DeployDockerStack");
                match deploy_cmd {
                    AgentCommand::DeployDockerStack { registries, .. } => {
                        assert_eq!(registries.len(), 1);
                        assert_eq!(registries[0].secret.as_str(), "rotated_secret_v2");
                    }
                    other => panic!("expected DeployDockerStack, got {other:?}"),
                }
            }

            let (st_get_live, live_body) = http_json(
                &tc,
                reqwest::Method::GET,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}?live=true"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_get_live, StatusCode::OK);
            assert_eq!(live_body["data"]["live"]["status"], "running");

            let (st_pull, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/images/pull",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "image": "ghcr.io/acme/worker:2.0",
                    "registry_id": reg_id,
                })),
            )
            .await;
            assert_eq!(st_pull, StatusCode::OK);
            {
                let cmds = agent_state.recorded_cmds.lock().await;
                match cmds.last().unwrap() {
                    AgentCommand::PullDockerImage { registry, .. } => {
                        assert_eq!(
                            registry.as_ref().unwrap().secret.as_str(),
                            "rotated_secret_v2"
                        );
                    }
                    other => panic!("expected PullDockerImage, got {other:?}"),
                }
            }

            // 3. Bind-mount stack requires Admin + Step-Up + 4-Eyes
            let bind_yaml = "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /opt/acme/html:/usr/share/nginx/html:ro\n";
            let (st_bm_op, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "compose_yaml": bind_yaml,
                })),
            )
            .await;
            assert_eq!(st_bm_op, StatusCode::FORBIDDEN);

            let (st_bm_no_su, b_bm_no_su) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_adm1,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "compose_yaml": bind_yaml,
                })),
            )
            .await;
            assert_eq!(st_bm_no_su, StatusCode::FORBIDDEN);
            assert_eq!(b_bm_no_su["error"]["code"], "STEP_UP_REQUIRED");

            let (_, prev_bm) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/preview",
                &jwt_adm1,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "compose_yaml": bind_yaml,
                })),
            )
            .await;
            let bm_sha = prev_bm["data"]["spec_sha256"].as_str().unwrap().to_owned();
            let bm_target = format!("{node_id}:bind-stack");
            let su_bm = mint_bound_step_up(
                &state,
                admin_1,
                ws,
                "stack.deploy_bind_mounts",
                &bm_target,
            )
            .await;
            let appr_bm_wrong_reg = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_DOCKER_STACK_BIND_MOUNT,
                &bm_target,
                json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "spec_sha256": bm_sha,
                    "registry_ids": [reg_id],
                }),
            )
            .await;
            let (st_bm_wrong_reg, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_bm.clone()),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_bm_wrong_reg),
                ],
                Some(json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "compose_yaml": bind_yaml,
                })),
            )
            .await;
            assert_eq!(st_bm_wrong_reg, StatusCode::FORBIDDEN);

            let appr_bm = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_DOCKER_STACK_BIND_MOUNT,
                &bm_target,
                json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "spec_sha256": bm_sha,
                    "registry_ids": [],
                }),
            )
            .await;
            let (st_bm_ok, bm_body) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_bm),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_bm),
                ],
                Some(json!({
                    "node_id": node_id,
                    "name": "bind-stack",
                    "compose_yaml": bind_yaml,
                })),
            )
            .await;
            assert_eq!(st_bm_ok, StatusCode::OK, "bind stack deploy: {bm_body}");
            assert_eq!(bm_body["data"]["stack"]["status"], "running");

            // 4. Failed RPC sets status = 'failed' cleanly (never stuck in 'reconciling') and clears locked_until
            *agent_state.fail_stack_name.lock().await = Some("failing-stack".to_owned());
            let (st_fail, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "failing-stack",
                    "compose_yaml": simple_yaml,
                })),
            )
            .await;
            assert_eq!(st_fail, StatusCode::GATEWAY_TIMEOUT);
            let (failing_stack_id, fail_status, fail_locked_null): (Uuid, String, bool) = {
                let mut tx_fail = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let row: (Uuid, String, bool) = sqlx::query_as(
                    "SELECT id, status, locked_until IS NULL FROM docker_stacks WHERE workspace_id = $1 AND node_id = $2 AND name = 'failing-stack'",
                )
                .bind(ws.as_uuid())
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx_fail)
                .await
                .unwrap();
                tx_fail.commit().await.unwrap();
                row
            };
            assert_eq!(fail_status, "failed");
            assert!(fail_locked_null, "failed stack must release locked_until");
            *agent_state.fail_stack_name.lock().await = None;

            // 4b. Stale 'reconciling' lease (expired locked_until) is reclaimed by reconcile & delete
            {
                let mut tx_stale = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "UPDATE docker_stacks SET status = 'reconciling', locked_until = now() - interval '10 seconds' WHERE id = $1",
                )
                .bind(failing_stack_id)
                .execute(&mut *tx_stale)
                .await
                .unwrap();
                tx_stale.commit().await.unwrap();
            }
            let (st_reclaim_rec, rec_body) = http_json(
                &tc,
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{failing_stack_id}/reconcile"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
            assert_eq!(
                st_reclaim_rec, StatusCode::OK,
                "stale reconciling lease must be reclaimed by reconcile: {rec_body}"
            );
            assert_eq!(rec_body["data"]["stack"]["status"], "running");
            assert!(rec_body["data"]["stack"]["locked_until"].is_null());

            {
                let mut tx_stale2 = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let rec_locked_null: bool = sqlx::query_scalar(
                    "SELECT locked_until IS NULL FROM docker_stacks WHERE id = $1",
                )
                .bind(failing_stack_id)
                .fetch_one(&mut *tx_stale2)
                .await
                .unwrap();
                assert!(rec_locked_null);
                sqlx::query(
                    "UPDATE docker_stacks SET status = 'reconciling', locked_until = now() - interval '10 seconds' WHERE id = $1",
                )
                .bind(failing_stack_id)
                .execute(&mut *tx_stale2)
                .await
                .unwrap();
                tx_stale2.commit().await.unwrap();
            }
            let (st_reclaim_del, del_body) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/stacks/{failing_stack_id}"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
            assert_eq!(
                st_reclaim_del, StatusCode::OK,
                "stale reconciling lease must be reclaimed by delete: {del_body}"
            );
            {
                let mut tx_gone = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let left: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM docker_stacks WHERE id = $1")
                        .bind(failing_stack_id)
                        .fetch_one(&mut *tx_gone)
                        .await
                        .unwrap();
                tx_gone.commit().await.unwrap();
                assert_eq!(left, 0);
            }

            // 4c. driver_opts bind bypass, host/bridge networks, forbidden bind prefixes, and invalid volume/network drivers return 400
            for bad_compose in [
                "services:\n  app:\n    image: nginx:1.27\n    volumes:\n      - data:/mnt\nvolumes:\n  data:\n    driver: local\n    driver_opts:\n      type: none\n      o: bind\n      device: /var/run/docker.sock\n",
                "services:\n  app:\n    image: nginx:1.27\n    volumes:\n      - /var/run:/run\n",
                "services:\n  app:\n    image: nginx:1.27\n    volumes:\n      - /var/lib/docker:/docker\n",
                "services:\n  app:\n    image: nginx:1.27\n    networks:\n      - host\n",
                "services:\n  app:\n    image: nginx:1.27\n    volumes:\n      - data:/data\nvolumes:\n  data:\n    driver: nfs\n",
            ] {
                let (st_bad_prev, b_bad_prev) = http_json(
                    &tc,
                    reqwest::Method::POST,
                    "/api/v1/workloads/docker/stacks/preview",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "node_id": node_id,
                        "name": "bad-policy",
                        "compose_yaml": bad_compose,
                    })),
                )
                .await;
                assert_eq!(
                    st_bad_prev, StatusCode::BAD_REQUEST,
                    "expected 400 for bad compose: {b_bad_prev}"
                );
            }
            let (st_bad_vol_drv, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/volumes",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_id, "name": "nfs-vol", "driver": "nfs" })),
            )
            .await;
            assert_eq!(st_bad_vol_drv, StatusCode::BAD_REQUEST);
            let (st_bad_net_drv, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/networks",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_id, "name": "macvlan-net", "driver": "macvlan" })),
            )
            .await;
            assert_eq!(st_bad_net_drv, StatusCode::BAD_REQUEST);

            // 5. Concurrent CAS 'reconciling' rejects overlapping deploy with 409 CONFLICT
            let barrier = Arc::new(StackBarrier {
                target_stack: "race-stack".to_owned(),
                entered: Notify::new(),
                release: Notify::new(),
            });
            *agent_state.barrier.lock().await = Some(Arc::clone(&barrier));
            let entered_fut = barrier.entered.notified();

            let c_client = client.clone();
            let c_base = base_url.clone();
            let c_jwt = jwt_op.clone();
            let race_task = tokio::spawn(async move {
                let c_tc = TestClient {
                    client: &c_client,
                    base_url: &c_base,
                    ws,
                };
                http_json(
                    &c_tc,
                    reqwest::Method::POST,
                    "/api/v1/workloads/docker/stacks",
                    &c_jwt,
                    vec![],
                    Some(json!({
                        "node_id": node_id,
                        "name": "race-stack",
                        "compose_yaml": simple_yaml,
                    })),
                )
                .await
            });

            tokio::time::timeout(Duration::from_secs(5), entered_fut)
                .await
                .expect("primary deploy reached agent while stack is reconciling");

            let (st_cas_conflict, conflict_body) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "race-stack",
                    "compose_yaml": simple_yaml,
                })),
            )
            .await;
            assert_eq!(
                st_cas_conflict,
                StatusCode::CONFLICT,
                "concurrent deploy during reconciling must return 409: {conflict_body}"
            );

            barrier.release.notify_waiters();
            *agent_state.barrier.lock().await = None;
            let (st_primary, primary_body) = race_task.await.unwrap();
            assert_eq!(st_primary, StatusCode::OK, "primary deploy: {primary_body}");
            let race_stack_id = primary_body["data"]["stack"]["id"].as_str().unwrap().to_owned();

            // 6. Volumes, Networks, Images + DELETE stack (remove_volumes=true) Step-Up + 4-Eyes + bridge/host/none guard
            let (st_net_bridge, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/networks",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_id, "name": "bridge" })),
            )
            .await;
            assert_eq!(st_net_bridge, StatusCode::BAD_REQUEST);

            let (st_net_del_host, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/networks/host?node_id={node_id}"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_net_del_host, StatusCode::BAD_REQUEST);

            let (st_vol_create, _) = http_json(
                &tc,
                reqwest::Method::POST,
                "/api/v1/workloads/docker/volumes",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_id, "name": "data-vol" })),
            )
            .await;
            assert_eq!(st_vol_create, StatusCode::CREATED);

            let vol_target = format!("{node_id}:data-vol");
            let (st_vol_no_su, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/volumes/data-vol?node_id={node_id}"),
                &jwt_adm1,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_vol_no_su, StatusCode::FORBIDDEN);
            let su_vol = mint_bound_step_up(&state, admin_1, ws, "volume.remove", &vol_target).await;
            let (st_vol_no_4e, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/volumes/data-vol?node_id={node_id}"),
                &jwt_adm1,
                vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_vol.clone())],
                None,
            )
            .await;
            assert_eq!(st_vol_no_4e, StatusCode::FORBIDDEN);
            let appr_vol = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_DOCKER_VOLUME_REMOVE,
                &vol_target,
                json!({ "node_id": node_id, "name": "data-vol", "force": false }),
            )
            .await;
            let (st_vol_ok, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/volumes/data-vol?node_id={node_id}"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_vol),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_vol),
                ],
                None,
            )
            .await;
            assert_eq!(st_vol_ok, StatusCode::OK);

            // Prune volumes, networks, images + remove image
            let node_target = node_id.to_string();
            for (path, su_act, four_act, payload) in [
                (
                    "/api/v1/workloads/docker/volumes/prune",
                    "volume.prune",
                    ACTION_DOCKER_VOLUME_PRUNE,
                    json!({ "node_id": node_id }),
                ),
                (
                    "/api/v1/workloads/docker/networks/prune",
                    "network.prune",
                    ACTION_DOCKER_NETWORK_PRUNE,
                    json!({ "node_id": node_id }),
                ),
                (
                    "/api/v1/workloads/docker/images/prune",
                    "image.prune",
                    ACTION_DOCKER_IMAGE_PRUNE,
                    json!({ "node_id": node_id, "dangling_only": true }),
                ),
            ] {
                let appr = approve_four_eyes_http(
                    &tc,
                    &jwt_adm1,
                    &jwt_adm2,
                    four_act,
                    &node_target,
                    payload.clone(),
                )
                .await;
                let su = mint_bound_step_up(&state, admin_1, ws, su_act, &node_target).await;
                let (st_p, _) = http_json(
                    &tc,
                    reqwest::Method::POST,
                    path,
                    &jwt_adm1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr),
                    ],
                    Some(payload),
                )
                .await;
                assert_eq!(st_p, StatusCode::OK, "prune path={path}");
            }

            let img_target = format!("{node_id}:sha256:1234");
            let appr_img = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_DOCKER_IMAGE_REMOVE,
                &img_target,
                json!({ "node_id": node_id, "image_id": "sha256:1234", "force": true }),
            )
            .await;
            let su_img = mint_bound_step_up(&state, admin_1, ws, "image.remove", &img_target).await;
            let (st_img_del, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/images/sha256:1234?node_id={node_id}&force=true"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_img),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_img),
                ],
                None,
            )
            .await;
            assert_eq!(st_img_del, StatusCode::OK);

            // DELETE stack with remove_volumes=true requires Admin + Step-Up + 4-Eyes
            let (st_del_op, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/stacks/{race_stack_id}?remove_volumes=true"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
            assert_eq!(st_del_op, StatusCode::FORBIDDEN);

            let appr_rm_stack = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_DOCKER_STACK_REMOVE_VOLUMES,
                &race_stack_id,
                json!({ "stack_id": race_stack_id, "remove_volumes": true }),
            )
            .await;
            let su_rm_stack = mint_bound_step_up(
                &state,
                admin_1,
                ws,
                "stack.remove_volumes",
                &race_stack_id,
            )
            .await;
            let (st_del_ok, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/stacks/{race_stack_id}?remove_volumes=true"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_rm_stack),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_rm_stack),
                ],
                None,
            )
            .await;
            assert_eq!(st_del_ok, StatusCode::OK);

            // DELETE registry requires Admin + Step-Up + 4-Eyes
            let appr_del_reg = approve_four_eyes_http(
                &tc,
                &jwt_adm1,
                &jwt_adm2,
                ACTION_REGISTRY_DELETE,
                &reg_id.to_string(),
                json!({ "registry_id": reg_id }),
            )
            .await;
            let su_del_reg =
                mint_bound_step_up(&state, admin_1, ws, "registry.delete", &reg_id.to_string())
                    .await;
            let (st_del_reg, _) = http_json(
                &tc,
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/registries/{reg_id}"),
                &jwt_adm1,
                vec![
                    (X_STEP_UP_TOKEN_HEADER.as_str(), su_del_reg),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), appr_del_reg),
                ],
                None,
            )
            .await;
            assert_eq!(st_del_reg, StatusCode::OK);

            // Verify audit events recorded
            let mut tx_aud = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let aud_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action LIKE 'docker.%'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx_aud)
            .await
            .unwrap();
            assert!(aud_cnt >= 6, "expected >= 6 docker audit events, got {aud_cnt}");
            tx_aud.commit().await.unwrap();

            state.shutdown.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_task).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), srv_handle).await;
            Ok(())
        },
        || teardown_lifo(cleanup_pool, vec![ws], vec![admin_1, admin_2, operator]),
    )
    .await;
}
