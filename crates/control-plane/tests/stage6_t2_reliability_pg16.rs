#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 6 Track 2 — Wave 2B 3-Class Real-Boundary PG16 + Loopback Tunnel Reliability Suite.
//!
//! Covers:
//! - A1: Docker Images / Volumes / Networks `{ node_id, items, truncated, total_count }`
//! - A3: `GitDeployRollbackRequest` `allow_privileged_ports` wiring + Operator 403 guard
//! - A5.1: `GET /api/v1/metrics/fleet` 2-level SQL CTE aggregation, RLS, & concurrency
//! - A5.2: `inspect_helm_release` additive secret-redacted `values_yaml`
//! - A5.3: `GET /api/v1/logs/traces` `include_internal` default filtering, RLS, & cursor stability
//! - A6: `ClientIp` trusted-proxy `X-Real-IP` fallback & untrusted spoofing rejection
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod k8s_test_helpers;
mod pg_test_helpers;

use std::collections::{BTreeMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, to_bytes};
use axum::extract::State as AxumState;
use axum::http::{HeaderName, Method, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use common::{
    AgentCommand, AgentResponse, ClusterId, DeployReleaseStatus, DockerImageDto, DockerNetworkDto,
    DockerVolumeDto, ErrorCode, FrameKind, GitDeployOutcome, NodeId, NodeMetricsSample,
    RpcResponse, TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::profile::ClientIp;
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::RuntimeKind;
use control_plane::telemetry::ingest::{QueuedMetricSample, flush_workspace_samples};
use control_plane::workloads::k8s_helm::encode_helm_release_payload;
use control_plane::{AppState, build_router, build_router_with};
use futures_util::{SinkExt, StreamExt};
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools, live_pg_pools_with_partitions, mint_bound_step_up_token,
    run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user, teardown_lifo,
};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt as _;
use uuid::Uuid;

async fn authed_oneshot(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: WorkspaceId,
    headers: &[(HeaderName, String)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    for (k, v) in headers {
        builder = builder.header(k.clone(), v.as_str());
    }
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let st = resp.status();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (st, val)
}

async fn spawn_http_server(
    app: Router,
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;
    });
    (addr, handle)
}

async fn wait_node_online(
    client: &Client,
    base: &str,
    jwt: &str,
    ws: WorkspaceId,
    node_id: NodeId,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let resp = client
            .get(format!("{base}/api/v1/hosts/{node_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(X_WORKSPACE_ID_HEADER, ws.to_string())
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::OK {
            let body: Value = resp.json().await.unwrap();
            if body["data"]["status"] == "online" {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("node {node_id} did not become online within 10s");
}

async fn spawn_edge_tunnel_peer<F>(
    cp_addr: SocketAddr,
    agent_token: &str,
    handler: F,
    shutdown: CancellationToken,
) where
    F: Fn(AgentCommand) -> AgentResponse + Send + Sync + 'static,
{
    let url = format!("ws://{cp_addr}/api/v1/agents/tunnel");
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "authorization",
        format!("Bearer {agent_token}").parse().unwrap(),
    );
    let (ws, _) = connect_async(req).await.unwrap();
    let (mut ws_tx, mut ws_rx) = ws.split();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                maybe_msg = ws_rx.next() => {
                    let Some(Ok(Message::Binary(raw))) = maybe_msg else {
                        if matches!(maybe_msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                            break;
                        }
                        continue;
                    };
                    let Ok(frame) = TunnelFrame::decode(&raw) else {
                        continue;
                    };
                    if frame.kind == FrameKind::RpcRequest
                        && let Ok(rpc_req) = frame.decode_rpc_request()
                    {
                        let resp = handler(rpc_req.cmd);
                        let payload = serde_json::to_vec(&RpcResponse {
                            id: rpc_req.id,
                            resp,
                        })
                        .unwrap();
                        let reply = TunnelFrame {
                            version: TUNNEL_PROTOCOL_VERSION,
                            kind: FrameKind::RpcResponse,
                            stream_id: frame.stream_id,
                            payload,
                        }
                        .encode()
                        .unwrap();
                        if ws_tx.send(Message::Binary(reply.into())).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });
}

#[tokio::test]
async fn a1_docker_resources_expose_truncated_and_total_count_over_loopback_ws_tunnel() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let viewer = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("s6t2-a1-{suffix}"), None).await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer,
                &format!("viewer-a1-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, "docker-a1-node", RuntimeKind::Docker, false)
                    .await?;

            let cfg = base_test_config(&app_url, Some(&migrator_url));
            let state = build_real_test_state(app_pool.clone(), cfg);
            let app = build_router(state.clone());
            let (addr, server_handle) = spawn_http_server(app, stop.child_token()).await;
            let base = format!("http://{addr}");

            let legacy_mode = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let legacy_flag = Arc::clone(&legacy_mode);
            spawn_edge_tunnel_peer(
                addr,
                &agent_token,
                move |cmd| match cmd {
                    AgentCommand::ListDockerImages => AgentResponse::DockerImages {
                        images: vec![DockerImageDto {
                            id: "sha256:abcdef123456".to_owned(),
                            repo_tags: vec!["nginx:1.27".to_owned()],
                            size_bytes: 20_000_000,
                            created_at: 1_700_000_000,
                        }],
                        truncated: true,
                        total_count: 142,
                    },
                    AgentCommand::ListDockerVolumes => {
                        if legacy_flag.load(std::sync::atomic::Ordering::Relaxed) {
                            AgentResponse::DockerVolumes {
                                volumes: vec![
                                    DockerVolumeDto {
                                        name: "legacy-a".to_owned(),
                                        driver: "local".to_owned(),
                                        mountpoint: "/var/lib/docker/volumes/legacy-a/_data"
                                            .to_owned(),
                                        created_at: None,
                                        labels: BTreeMap::new(),
                                        scope: "local".to_owned(),
                                    },
                                    DockerVolumeDto {
                                        name: "legacy-b".to_owned(),
                                        driver: "local".to_owned(),
                                        mountpoint: "/var/lib/docker/volumes/legacy-b/_data"
                                            .to_owned(),
                                        created_at: None,
                                        labels: BTreeMap::new(),
                                        scope: "local".to_owned(),
                                    },
                                ],
                                truncated: false,
                                total_count: 0,
                            }
                        } else {
                            AgentResponse::DockerVolumes {
                                volumes: vec![DockerVolumeDto {
                                    name: "pg_data".to_owned(),
                                    driver: "local".to_owned(),
                                    mountpoint: "/var/lib/docker/volumes/pg_data/_data".to_owned(),
                                    created_at: None,
                                    labels: BTreeMap::new(),
                                    scope: "local".to_owned(),
                                }],
                                truncated: true,
                                total_count: 85,
                            }
                        }
                    }
                    AgentCommand::ListDockerNetworks => AgentResponse::DockerNetworks {
                        networks: vec![DockerNetworkDto {
                            id: "net-1".to_owned(),
                            name: "app_net".to_owned(),
                            driver: "bridge".to_owned(),
                            scope: "local".to_owned(),
                            internal: false,
                            attachable: true,
                            containers_count: 2,
                            labels: BTreeMap::new(),
                        }],
                        truncated: false,
                        total_count: 1,
                    },
                    _ => AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: "unexpected command".to_owned(),
                    },
                },
                stop.child_token(),
            )
            .await;

            let jwt = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt, ws, node_id).await;

            for (path, expect_truncated, expect_total, expect_len) in [
                (
                    format!("/api/v1/workloads/docker/images?node_id={node_id}"),
                    true,
                    142_u64,
                    1_usize,
                ),
                (
                    format!("/api/v1/workloads/docker/volumes?node_id={node_id}"),
                    true,
                    85_u64,
                    1_usize,
                ),
                (
                    format!("/api/v1/workloads/docker/networks?node_id={node_id}"),
                    false,
                    1_u64,
                    1_usize,
                ),
            ] {
                let resp = client
                    .get(format!("{base}{path}"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "path {path}");
                let body: Value = resp.json().await.unwrap();
                assert_eq!(
                    body["data"]["node_id"].as_str(),
                    Some(node_id.to_string().as_str())
                );
                assert_eq!(body["data"]["items"].as_array().unwrap().len(), expect_len);
                assert_eq!(
                    body["data"]["truncated"].as_bool(),
                    Some(expect_truncated),
                    "path {path} body={body}"
                );
                assert_eq!(
                    body["data"]["total_count"].as_u64(),
                    Some(expect_total),
                    "path {path} body={body}"
                );
            }

            // Legacy pre-Wave-2A agent omitting total_count (0) must normalize total_count >= items.len().
            legacy_mode.store(true, std::sync::atomic::Ordering::Relaxed);
            let legacy_resp: Value = client
                .get(format!(
                    "{base}/api/v1/workloads/docker/volumes?node_id={node_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(legacy_resp["data"]["items"].as_array().unwrap().len(), 2);
            assert_eq!(legacy_resp["data"]["truncated"].as_bool(), Some(false));
            assert_eq!(legacy_resp["data"]["total_count"].as_u64(), Some(2));

            stop.cancel();
            let _ = server_handle.await;
            Ok(())
        },
        || async {
            stop.cancel();
            teardown_lifo(migrator_pool.clone(), vec![ws], vec![viewer]).await;
        },
    )
    .await;
}

#[tokio::test]
async fn a3_privileged_port_rollback_allows_admin_with_governance_and_blocks_operator() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let operator = UserId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s6t2-a3-{suffix}"),
                Some((admin1, &format!("adm1-a3-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin2,
                &format!("adm2-a3-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                operator,
                &format!("op-a3-{suffix}@example.test"),
                "operator",
            )
            .await?;
            let (node_id, agent_token) =
                create_test_node(&app_pool, ws, "docker-a3-node", RuntimeKind::Docker, false)
                    .await?;

            let cfg = base_test_config(&app_url, Some(&migrator_url));
            let state = build_real_test_state(app_pool.clone(), cfg);
            let app = build_router(state.clone());
            let (addr, server_handle) = spawn_http_server(app, stop.child_token()).await;
            let base = format!("http://{addr}");

            #[derive(Debug, Clone, PartialEq, Eq)]
            struct CapturedRollback {
                slug: String,
                host_port: Option<u16>,
                allow_privileged_ports: bool,
            }
            let seen_rollbacks: Arc<Mutex<Vec<CapturedRollback>>> =
                Arc::new(Mutex::new(Vec::new()));
            let seen_ref = Arc::clone(&seen_rollbacks);
            spawn_edge_tunnel_peer(
                addr,
                &agent_token,
                move |cmd| match cmd {
                    AgentCommand::GitDeployRollback(req) => {
                        if let Err(err) = req.validate() {
                            return AgentResponse::Error {
                                code: ErrorCode::InvalidInput,
                                message: err.to_string(),
                            };
                        }
                        seen_ref.lock().unwrap().push(CapturedRollback {
                            slug: req.slug.clone(),
                            host_port: req.host_port,
                            allow_privileged_ports: req.allow_privileged_ports,
                        });
                        AgentResponse::GitDeployResult(GitDeployOutcome {
                            release_id: req.release_id,
                            slug: req.slug,
                            status: DeployReleaseStatus::Succeeded,
                            commit_sha: None,
                            image_tag: Some(req.image_tag),
                            container_id: Some("ctr-priv-web-1".to_owned()),
                            build_log: "rollback complete".to_owned(),
                            truncated: false,
                            error_message: None,
                            duration_ms: 42,
                            active_slot: None,
                            active_upstream_port: None,
                            nginx_vhost_filename: None,
                        })
                    }
                    _ => AgentResponse::Error {
                        code: ErrorCode::InvalidInput,
                        message: "unexpected command".to_owned(),
                    },
                },
                stop.child_token(),
            )
            .await;

            let jwt_a1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt_a2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_op =
                create_test_session_jwt(&migrator_pool, &state, operator, ws, false).await?;
            let client = Client::builder().no_proxy().build().unwrap();
            wait_node_online(&client, &base, &jwt_a1, ws, node_id).await;

            // Create privileged Dockerfile app (`host_port: 80 < 1024`) with Admin + Step-Up + 4-Eyes.
            let create_appr_resp: Value = client
                .post(format!("{base}/api/v1/approvals"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "action_kind": ACTION_DEPLOY_APP_MUTATE,
                    "target_id": "priv-web",
                    "payload": {
                        "slug": "priv-web",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "repo_url": "https://git.example.com/acme/priv-web.git",
                        "branch": "main",
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "auto_deploy": false,
                        "require_approval": false,
                        "target_port": 8080,
                        "host_port": 80,
                    },
                    "reason": "approve privileged port 80 app creation",
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let create_appr_id = create_appr_resp["data"]["id"].as_str().unwrap().to_owned();
            let ap_st = client
                .post(format!("{base}/api/v1/approvals/{create_appr_id}/approve"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a2}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(ap_st, StatusCode::OK);

            let create_stp =
                mint_bound_step_up_token(&state, admin1, ws, ACTION_DEPLOY_APP_MUTATE, "priv-web")
                    .await;
            let create_resp = client
                .post(format!("{base}/api/v1/deploy/apps"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, create_stp)
                .header(X_APPROVAL_REQUEST_ID_HEADER, create_appr_id)
                .json(&json!({
                    "name": "Privileged Web",
                    "slug": "priv-web",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "repo_url": "https://git.example.com/acme/priv-web.git",
                    "branch": "main",
                    "target_port": 8080,
                    "host_port": 80,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(create_resp.status(), StatusCode::CREATED);
            let created_body: Value = create_resp.json().await.unwrap();
            let app_id = created_body["data"]["id"].as_str().unwrap().to_owned();
            let app_uuid = Uuid::parse_str(&app_id).unwrap();

            // Seed a succeeded v1 release so 1-click Dockerfile rollback can target it.
            let rel1_id = Uuid::new_v4();
            let sha_v1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            let img_v1 = "k8sagents-app-priv-web:aaaaaaaaaaaa";
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO deploy_releases \
                     (id, workspace_id, app_id, release_number, trigger_kind, status, branch, commit_sha, image_tag, finished_at) \
                     VALUES ($1, $2, $3, 1, 'manual', 'succeeded', 'main', $4, $5, now())",
                )
                .bind(rel1_id)
                .bind(ws.as_uuid())
                .bind(app_uuid)
                .bind(sha_v1)
                .bind(img_v1)
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            // Class 2 (Adversarial): Operator rollback on `host_port < 1024` app MUST be rejected 403!
            let rb_binding = format!("{app_id}:{rel1_id}");
            let op_stp = mint_bound_step_up_token(
                &state,
                operator,
                ws,
                ACTION_DEPLOY_APP_ROLLBACK,
                &rb_binding,
            )
            .await;
            let op_rb = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/rollback/{rel1_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_op}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, op_stp)
                .send()
                .await
                .unwrap();
            assert_eq!(
                op_rb.status(),
                StatusCode::FORBIDDEN,
                "operator must be blocked 403 from rolling back privileged host_port < 1024 app"
            );

            // Class 1 (Authorized Admin + Step-Up + 4-Eyes): Rollback succeeds and sends allow_privileged_ports=true!
            let rb_appr_resp: Value = client
                .post(format!("{base}/api/v1/approvals"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "action_kind": ACTION_DEPLOY_APP_ROLLBACK,
                    "target_id": rb_binding,
                    "payload": {
                        "app_id": app_id,
                        "release_id": rel1_id,
                        "commit_sha": sha_v1,
                        "image_tag": img_v1,
                        "repo_url": "https://git.example.com/acme/priv-web.git",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "target_port": 8080,
                        "host_port": 80,
                    },
                    "reason": "approve privileged rollback",
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let rb_appr_id = rb_appr_resp["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(
                client
                    .post(format!("{base}/api/v1/approvals/{rb_appr_id}/approve"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_a2}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            let adm_stp = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                ACTION_DEPLOY_APP_ROLLBACK,
                &rb_binding,
            )
            .await;
            let rb_resp = client
                .post(format!("{base}/api/v1/deploy/apps/{app_id}/rollback/{rel1_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(X_STEP_UP_TOKEN_HEADER, adm_stp)
                .header(X_APPROVAL_REQUEST_ID_HEADER, rb_appr_id)
                .send()
                .await
                .unwrap();
            assert_eq!(rb_resp.status(), StatusCode::ACCEPTED);
            let rb_body: Value = rb_resp.json().await.unwrap();
            let new_rel_id = rb_body["data"]["id"].as_str().unwrap().to_owned();

            // Poll release until terminal and verify `succeeded` + `allow_privileged_ports == true` on wire!
            let deadline = Instant::now() + Duration::from_secs(15);
            let mut terminal: Option<Value> = None;
            while Instant::now() < deadline {
                let list: Value = client
                    .get(format!("{base}/api/v1/deploy/apps/{app_id}/releases"))
                    .header(header::AUTHORIZATION, format!("Bearer {jwt_a1}"))
                    .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                if let Some(found) = list["data"]
                    .as_array()
                    .and_then(|arr| arr.iter().find(|r| r["id"].as_str() == Some(&new_rel_id)))
                {
                    let st = found["status"].as_str().unwrap_or("");
                    if matches!(st, "succeeded" | "failed" | "rolled_back") {
                        terminal = Some(found.clone());
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(60)).await;
            }
            let done = terminal.expect("rollback release did not finish within 15s");
            assert_eq!(done["status"], "succeeded", "rollback release failed: {done}");
            let captured = seen_rollbacks.lock().unwrap().clone();
            assert_eq!(
                captured,
                vec![CapturedRollback {
                    slug: "priv-web".to_owned(),
                    host_port: Some(80),
                    allow_privileged_ports: true,
                }],
                "executor must pass allow_privileged_ports=true for host_port < 1024 rollback"
            );

            stop.cancel();
            let _ = server_handle.await;
            Ok(())
        },
        || async {
            stop.cancel();
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws],
                vec![admin1, admin2, operator],
            )
            .await;
        },
    )
    .await;
}

#[tokio::test]
async fn a5_1_fleet_metrics_2level_cte_rls_and_concurrency() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("s6t2-fl-a-{suffix}"), None).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("s6t2-fl-b-{suffix}"), None).await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                user_a,
                &format!("vw-fl-a-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_b,
                user_b,
                &format!("vw-fl-b-{suffix}@example.test"),
                "viewer",
            )
            .await?;

            let (n1, _) =
                create_test_node(&app_pool, ws_a, "fl-node-1", RuntimeKind::BareMetal, false)
                    .await?;
            let (n2, _) =
                create_test_node(&app_pool, ws_a, "fl-node-2", RuntimeKind::Docker, false).await?;
            let (n_off, _) =
                create_test_node(&app_pool, ws_a, "fl-node-off", RuntimeKind::Docker, false)
                    .await?;

            // Set n1=online, n2=degraded (both included), n_off=offline (excluded).
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query("UPDATE nodes SET status = 'online' WHERE id = $1 AND workspace_id = $2")
                    .bind(n1.as_uuid())
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                sqlx::query(
                    "UPDATE nodes SET status = 'degraded' WHERE id = $1 AND workspace_id = $2",
                )
                .bind(n2.as_uuid())
                .bind(ws_a.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            // Pick a clean 15-second-aligned bucket ~5 minutes ago so all samples land in one bucket.
            let now = Utc::now();
            let raw_ts_secs = ((now.timestamp() - 300) / 15) * 15;
            let bucket_base = DateTime::from_timestamp(raw_ts_secs, 0).unwrap();

            let samples = vec![
                // n1: 2 samples in same 15s bucket -> per-node avg cpu=30, mem_used=1500, mem_total=4000, disk_used=6000, disk_total=20000, rx=200, tx=100, load=1.5
                QueuedMetricSample {
                    workspace_id: ws_a,
                    checked_at: bucket_base + ChronoDuration::seconds(1),
                    sample: NodeMetricsSample {
                        node_id: n1,
                        recorded_at: bucket_base + ChronoDuration::seconds(1),
                        cpu_pct: 20.0,
                        mem_used_bytes: 1_000,
                        mem_total_bytes: 4_000,
                        disk_used_bytes: 5_000,
                        disk_total_bytes: 20_000,
                        net_rx_bytes_sec: 100,
                        net_tx_bytes_sec: 50,
                        load_1m: 1.0,
                        dropped_logs_total: 0,
                    },
                },
                QueuedMetricSample {
                    workspace_id: ws_a,
                    checked_at: bucket_base + ChronoDuration::seconds(5),
                    sample: NodeMetricsSample {
                        node_id: n1,
                        recorded_at: bucket_base + ChronoDuration::seconds(5),
                        cpu_pct: 40.0,
                        mem_used_bytes: 2_000,
                        mem_total_bytes: 4_000,
                        disk_used_bytes: 7_000,
                        disk_total_bytes: 20_000,
                        net_rx_bytes_sec: 300,
                        net_tx_bytes_sec: 150,
                        load_1m: 2.0,
                        dropped_logs_total: 0,
                    },
                },
                // n2 (degraded): 1 sample in same 15s bucket -> cpu=70, mem_used=2500, mem_total=8000, disk_used=4000, disk_total=30000, rx=800, tx=400, load=2.5
                QueuedMetricSample {
                    workspace_id: ws_a,
                    checked_at: bucket_base + ChronoDuration::seconds(3),
                    sample: NodeMetricsSample {
                        node_id: n2,
                        recorded_at: bucket_base + ChronoDuration::seconds(3),
                        cpu_pct: 70.0,
                        mem_used_bytes: 2_500,
                        mem_total_bytes: 8_000,
                        disk_used_bytes: 4_000,
                        disk_total_bytes: 30_000,
                        net_rx_bytes_sec: 800,
                        net_tx_bytes_sec: 400,
                        load_1m: 2.5,
                        dropped_logs_total: 0,
                    },
                },
                // n_off (offline): MUST be excluded from fleet aggregation!
                QueuedMetricSample {
                    workspace_id: ws_a,
                    checked_at: bucket_base + ChronoDuration::seconds(4),
                    sample: NodeMetricsSample {
                        node_id: n_off,
                        recorded_at: bucket_base + ChronoDuration::seconds(4),
                        cpu_pct: 99.0,
                        mem_used_bytes: 99_999,
                        mem_total_bytes: 99_999,
                        disk_used_bytes: 99_999,
                        disk_total_bytes: 99_999,
                        net_rx_bytes_sec: 99_999,
                        net_tx_bytes_sec: 99_999,
                        load_1m: 99.0,
                        dropped_logs_total: 0,
                    },
                },
            ];
            flush_workspace_samples(&app_pool, ws_a, &samples)
                .await
                .unwrap();

            // Also seed 1m rollup rows for 24h tier verification (n1 + n2 + offline n_off).
            let rollup_ts = DateTime::from_timestamp(((now.timestamp() - 3600) / 60) * 60, 0).unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                for (nid, cpu_avg, cpu_max, mem_avg, mem_max, disk_max, cnt) in [
                    (n1, 30.0_f32, 45.0_f32, 1_500_i64, 2_000_i64, 6_000_i64, 4_i32),
                    (n2, 70.0_f32, 80.0_f32, 2_500_i64, 3_000_i64, 4_000_i64, 4_i32),
                    (n_off, 99.0_f32, 99.0_f32, 99_999_i64, 99_999_i64, 99_999_i64, 4_i32),
                ] {
                    sqlx::query(
                        "INSERT INTO node_metrics_1m \
                         (workspace_id, node_id, bucket_at, cpu_avg_pct, cpu_max_pct, mem_avg_bytes, mem_max_bytes, disk_max_bytes, sample_count) \
                         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                    )
                    .bind(ws_a.as_uuid())
                    .bind(nid.as_uuid())
                    .bind(rollup_ts)
                    .bind(cpu_avg)
                    .bind(cpu_max)
                    .bind(mem_avg)
                    .bind(mem_max)
                    .bind(disk_max)
                    .bind(cnt)
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }

            let cfg = base_test_config(&app_url, Some(&migrator_url));
            let state = build_real_test_state(app_pool.clone(), cfg);
            let app = build_router(state.clone());
            let jwt_a = create_test_session_jwt(&migrator_pool, &state, user_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, user_b, ws_b, false).await?;

            // Class 1: Raw tier (1h) exact 2-level per-node CTE aggregation.
            let (st, body) = authed_oneshot(
                &app,
                Method::GET,
                "/api/v1/metrics/fleet?range=1h",
                &jwt_a,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "fleet 1h: {body}");
            assert_eq!(body["data"]["range"], "1h");
            assert_eq!(body["data"]["source_table"], "node_metrics_raw");
            assert_eq!(body["data"]["tier"], "raw");
            assert_eq!(body["data"]["node_count"], 2);
            let pts = body["data"]["points"].as_array().unwrap();
            assert_eq!(pts.len(), 1, "expected 1 aligned bucket: {pts:?}");
            let pt = &pts[0];
            assert!((pt["cpu_pct"].as_f64().unwrap() - 50.0).abs() < 0.01);
            assert_eq!(pt["mem_used_bytes"], 4_000);
            assert_eq!(pt["mem_total_bytes"], 12_000);
            assert_eq!(pt["disk_used_bytes"], 10_000);
            assert_eq!(pt["disk_total_bytes"], 50_000);
            assert_eq!(pt["net_rx_bytes_sec"], 1_000);
            assert_eq!(pt["net_tx_bytes_sec"], 500);
            assert!((pt["load_1m"].as_f64().unwrap() - 2.0).abs() < 0.01);
            assert_eq!(pt["node_count"], 2);
            assert_eq!(pt["sample_count"], 3);

            // Class 1: Rollup1m tier (24h) exact 2-level CTE aggregation.
            let (st24, body24) = authed_oneshot(
                &app,
                Method::GET,
                "/api/v1/metrics/fleet?range=24h",
                &jwt_a,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st24, StatusCode::OK, "fleet 24h: {body24}");
            assert_eq!(body24["data"]["source_table"], "node_metrics_1m");
            assert_eq!(body24["data"]["tier"], "rollup1m");
            assert_eq!(body24["data"]["node_count"], 2);
            let p24 = &body24["data"]["points"][0];
            assert!((p24["cpu_pct"].as_f64().unwrap() - 50.0).abs() < 0.01);
            assert!((p24["cpu_max_pct"].as_f64().unwrap() - 80.0).abs() < 0.01);
            assert_eq!(p24["mem_used_bytes"], 4_000);
            assert_eq!(p24["mem_max_bytes"], 5_000);
            assert_eq!(p24["disk_used_bytes"], 10_000);
            assert_eq!(p24["node_count"], 2);
            assert_eq!(p24["sample_count"], 8);

            // Class 2: Invalid range rejected 400.
            let (st_bad, _) = authed_oneshot(
                &app,
                Method::GET,
                "/api/v1/metrics/fleet?range=99y",
                &jwt_a,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_bad, StatusCode::BAD_REQUEST);

            // Class 2: Cross-tenant PG16 RLS isolation (Tenant B sees 0 points & 0 nodes).
            let (st_b, body_b) = authed_oneshot(
                &app,
                Method::GET,
                "/api/v1/metrics/fleet?range=1h",
                &jwt_b,
                ws_b,
                &[],
                None,
            )
            .await;
            assert_eq!(st_b, StatusCode::OK);
            assert!(body_b["data"]["points"].as_array().unwrap().is_empty());
            assert_eq!(body_b["data"]["node_count"], 0);

            // Class 3: 8 concurrent fleet metric queries return identical deterministic snapshots.
            let mut set = JoinSet::new();
            for _ in 0..8 {
                let app_c = app.clone();
                let jwt_c = jwt_a.clone();
                set.spawn(async move {
                    authed_oneshot(
                        &app_c,
                        Method::GET,
                        "/api/v1/metrics/fleet?range=1h",
                        &jwt_c,
                        ws_a,
                        &[],
                        None,
                    )
                    .await
                });
            }
            while let Some(joined) = set.join_next().await {
                let (cst, cbody) = joined.unwrap();
                assert_eq!(cst, StatusCode::OK);
                assert_eq!(cbody["data"]["node_count"], 2);
                assert_eq!(cbody["data"]["points"][0]["mem_used_bytes"], 4_000);
            }

            Ok(())
        },
        || async {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b],
                vec![user_a, user_b],
            )
            .await;
        },
    )
    .await;
}

#[tokio::test]
async fn a5_2_helm_inspect_returns_secret_redacted_values_yaml() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let viewer = UserId::new_v4();
    let cluster_id = ClusterId::new_v4();
    let stop = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("s6t2-helm-{suffix}"), None).await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer,
                &format!("vw-helm-{suffix}@example.test"),
                "viewer",
            )
            .await?;

            let synth_pw = format!("{}_{}", concat!("synth_db_", "pass"), Uuid::new_v4().simple());
            let rel_with_vals = json!({
                "name": "demo-web",
                "namespace": "apps",
                "version": 2,
                "info": { "status": "deployed", "description": "Upgrade complete" },
                "chart": { "metadata": { "name": "demo-web", "version": "1.2.3", "appVersion": "2.0.0" } },
                "config": {
                    "replicaCount": 3,
                    "image": { "repository": "nginx", "tag": "1.27" },
                    "ports": [80, 443],
                    "dbPassword": synth_pw,
                    "flagText": "true",
                    "emptyMap": {},
                    "emptyList": []
                },
                "manifest": "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: demo-cfg\n  namespace: apps\n"
            });
            let rel_empty_vals = json!({
                "name": "empty-app",
                "namespace": "apps",
                "version": 1,
                "info": { "status": "deployed" },
                "chart": { "metadata": { "name": "empty-app", "version": "0.1.0" } },
                "config": {},
                "manifest": ""
            });
            let secrets_payload = Arc::new(json!({
                "apiVersion": "v1",
                "kind": "SecretList",
                "items": [
                    {
                        "type": "helm.sh/release.v1",
                        "metadata": {
                            "name": "sh.helm.release.v1.demo-web.v2",
                            "namespace": "apps",
                            "labels": { "owner": "helm", "name": "demo-web" }
                        },
                        "data": { "release": encode_helm_release_payload(&rel_with_vals).unwrap() }
                    },
                    {
                        "type": "helm.sh/release.v1",
                        "metadata": {
                            "name": "sh.helm.release.v1.empty-app.v1",
                            "namespace": "apps",
                            "labels": { "owner": "helm", "name": "empty-app" }
                        },
                        "data": { "release": encode_helm_release_payload(&rel_empty_vals).unwrap() }
                    }
                ]
            }));

            let k8s_router = Router::new()
                .route(
                    "/api/v1/namespaces/{ns}/secrets",
                    get(|AxumState(payload): AxumState<Arc<Value>>| async move {
                        (StatusCode::OK, Json((*payload).clone())).into_response()
                    }),
                )
                .with_state(secrets_payload);
            let (k8s_addr, k8s_handle) = spawn_http_server(k8s_router, stop.child_token()).await;

            let mut cfg = AppConfig::from_vars([
                ("DATABASE_URL", app_url.as_str()),
                ("MIGRATOR_DATABASE_URL", migrator_url.as_str()),
                ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                (
                    "MASTER_ENCRYPTION_KEY",
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                ),
                ("APP_CORS_ORIGINS", "https://console.example.com"),
            ])
            .unwrap();
            cfg.allow_loopback_k8s_http_for_tests = true;
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
            seed_mock_k8s_cluster(
                &app_pool,
                &state,
                ws,
                cluster_id,
                "helm-k8s-test",
                k8s_addr,
                "k8s-bearer-token",
            )
            .await;

            let app = build_router(state.clone());
            let jwt = create_test_session_jwt(&migrator_pool, &state, viewer, ws, false).await?;

            let (st, body) = authed_oneshot(
                &app,
                Method::GET,
                &format!("/api/v1/workloads/helm/releases/apps/demo-web?cluster_id={cluster_id}"),
                &jwt,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "inspect helm release: {body}");
            assert_eq!(body["data"]["values"]["replicaCount"], 3);
            assert_eq!(body["data"]["values"]["dbPassword"], "***");
            let values_yaml = body["data"]["values_yaml"]
                .as_str()
                .expect("values_yaml must be present as string");
            assert!(values_yaml.contains("replicaCount: 3"), "yaml:\n{values_yaml}");
            assert!(values_yaml.contains("repository: nginx"), "yaml:\n{values_yaml}");
            assert!(values_yaml.contains("dbPassword: \"***\""), "yaml:\n{values_yaml}");
            assert!(values_yaml.contains("flagText: \"true\""), "yaml:\n{values_yaml}");
            assert!(values_yaml.contains("emptyMap: {}"), "yaml:\n{values_yaml}");
            assert!(values_yaml.contains("emptyList: []"), "yaml:\n{values_yaml}");
            assert!(!values_yaml.contains(&synth_pw), "raw secret leaked in values_yaml!");

            let (st_empty, empty_body) = authed_oneshot(
                &app,
                Method::GET,
                &format!("/api/v1/workloads/helm/releases/apps/empty-app?cluster_id={cluster_id}"),
                &jwt,
                ws,
                &[],
                None,
            )
            .await;
            assert_eq!(st_empty, StatusCode::OK);
            assert_eq!(empty_body["data"]["values_yaml"].as_str(), Some(""));

            stop.cancel();
            let _ = k8s_handle.await;
            Ok(())
        },
        || async {
            stop.cancel();
            teardown_lifo(migrator_pool.clone(), vec![ws], vec![viewer]).await;
        },
    )
    .await;
}

#[tokio::test]
async fn a5_3_otel_traces_exclude_internal_spans_by_default_with_rls_and_stable_cursor() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("s6t2-tr-a-{suffix}"), None).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("s6t2-tr-b-{suffix}"), None).await?;
            setup_user_and_member(
                &migrator_pool,
                ws_a,
                user_a,
                &format!("vw-tr-a-{suffix}@example.test"),
                "viewer",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_b,
                user_b,
                &format!("vw-tr-b-{suffix}@example.test"),
                "viewer",
            )
            .await?;

            // Insert 10 interleaved traces into PG16 `otel_spans` for ws_a:
            // 5 standard HTTP traces, 4 pure internal DB tx traces, 1 begin_workspace_tx with HTTP route child.
            let base_ts = Utc::now() - ChronoDuration::minutes(10);
            let mut expected_public_ids: Vec<String> = Vec::new();
            let mut all_ids: Vec<String> = Vec::new();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let specs: [(usize, &str, Option<&str>, bool); 10] = [
                    (0, "http_request", Some("/api/v1/hosts"), true),
                    (1, "begin_workspace_tx", None, false),
                    (2, "http_request", Some("/api/v1/workloads"), true),
                    (3, "begin_workspace_repeatable_read_tx", None, false),
                    (4, "http_request", Some("/api/v1/alerts"), true),
                    (5, "begin_workspace_tx", None, false),
                    (6, "http_request", Some("/api/v1/backups"), true),
                    (7, "begin_workspace_repeatable_read_tx", None, false),
                    (8, "http_request", Some("/api/v1/metrics/fleet"), true),
                    (9, "begin_workspace_tx", Some("/api/v1/incidents"), true),
                ];
                for (idx, span_name, http_route, is_public) in specs {
                    let tid = format!("{:032x}", 0xA530_0000_0000_0000_u128 + idx as u128);
                    let sid = format!("{:016x}", 0x1000_u64 + idx as u64);
                    let started_at = base_ts + ChronoDuration::seconds((idx as i64) * 5);
                    sqlx::query(
                        "INSERT INTO otel_spans \
                         (started_at, trace_id, span_id, parent_span_id, workspace_id, service_name, span_name, http_method, http_route, http_status, status_code, duration_us, attributes) \
                         VALUES ($1, $2, $3, NULL, $4, 'control-plane', $5, $6, $7, $8, 'ok', 1200, '{}'::jsonb)",
                    )
                    .bind(started_at)
                    .bind(&tid)
                    .bind(&sid)
                    .bind(ws_a.as_uuid())
                    .bind(span_name)
                    .bind(http_route.map(|_| "GET"))
                    .bind(http_route)
                    .bind(http_route.map(|_| 200_i16))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                    all_ids.push(tid.clone());
                    if is_public {
                        expected_public_ids.push(tid);
                    }
                }
                tx.commit().await.unwrap();
            }
            expected_public_ids.reverse(); // descending started_at order

            let cfg = base_test_config(&app_url, Some(&migrator_url));
            let state = build_real_test_state(app_pool.clone(), cfg);
            let app = build_router(state.clone());
            let jwt_a = create_test_session_jwt(&migrator_pool, &state, user_a, ws_a, false).await?;
            let jwt_b = create_test_session_jwt(&migrator_pool, &state, user_b, ws_b, false).await?;

            // Class 1: Default (omitted) & explicit include_internal=false exclude pure-internal spans.
            for uri in [
                "/api/v1/logs/traces?limit=50",
                "/api/v1/logs/traces?limit=50&include_internal=false",
            ] {
                let (st, body) =
                    authed_oneshot(&app, Method::GET, uri, &jwt_a, ws_a, &[], None).await;
                assert_eq!(st, StatusCode::OK, "uri {uri}: {body}");
                let ids: Vec<String> = body["data"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| t["trace_id"].as_str().unwrap().to_owned())
                    .collect();
                assert_eq!(ids, expected_public_ids, "uri {uri}");
            }

            // Class 1: include_internal=true returns all 10 traces.
            let (st_all, body_all) = authed_oneshot(
                &app,
                Method::GET,
                "/api/v1/logs/traces?limit=50&include_internal=true",
                &jwt_a,
                ws_a,
                &[],
                None,
            )
            .await;
            assert_eq!(st_all, StatusCode::OK);
            assert_eq!(body_all["data"].as_array().unwrap().len(), 10);

            // Class 2: Cross-tenant PG16 RLS isolation (Tenant B sees 0 traces even with include_internal=true).
            let (st_b, body_b) = authed_oneshot(
                &app,
                Method::GET,
                "/api/v1/logs/traces?limit=50&include_internal=true",
                &jwt_b,
                ws_b,
                &[],
                None,
            )
            .await;
            assert_eq!(st_b, StatusCode::OK);
            assert!(body_b["data"].as_array().unwrap().is_empty());

            // Class 3: Cursor pagination stability with limit=2 and interleaved internal spans.
            let mut collected: Vec<String> = Vec::new();
            let mut cursor: Option<String> = None;
            let mut pages = 0_usize;
            loop {
                pages += 1;
                assert!(pages <= 5, "cursor pagination did not terminate");
                let uri = match &cursor {
                    Some(c) => format!("/api/v1/logs/traces?limit=2&cursor={c}"),
                    None => "/api/v1/logs/traces?limit=2".to_owned(),
                };
                let (pst, pbody) =
                    authed_oneshot(&app, Method::GET, &uri, &jwt_a, ws_a, &[], None).await;
                assert_eq!(pst, StatusCode::OK, "page {pages}: {pbody}");
                let items = pbody["data"].as_array().unwrap();
                assert_eq!(
                    items.len(),
                    2,
                    "each page of 6 matching items at limit=2 must have exactly 2 items"
                );
                for item in items {
                    collected.push(item["trace_id"].as_str().unwrap().to_owned());
                }
                let has_more = pbody["meta"]["has_more"].as_bool().unwrap();
                if has_more {
                    cursor = pbody["meta"]["next_cursor"].as_str().map(str::to_owned);
                    assert!(cursor.is_some());
                } else {
                    break;
                }
            }
            assert_eq!(pages, 3);
            let unique: HashSet<&String> = collected.iter().collect();
            assert_eq!(unique.len(), collected.len(), "duplicate trace across pages");
            assert_eq!(collected, expected_public_ids);

            Ok(())
        },
        || async {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b],
                vec![user_a, user_b],
            )
            .await;
        },
    )
    .await;
}

#[tokio::test]
async fn a6_client_ip_x_real_ip_fallback_honors_trusted_cidrs_and_rejects_untrusted_spoofing() {
    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    let client = Client::builder().no_proxy().build().unwrap();

    let spawn_ip_server = |trusted_env: &str| {
        let app_pool = app_pool.clone();
        let app_url = app_url.clone();
        let trusted_env = trusted_env.to_owned();
        async move {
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
                    ("TRUSTED_PROXY_CIDRS", trusted_env.as_str()),
                ])
                .unwrap(),
            );
            let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool,
                cfg,
                readiness,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let rest = Router::new().route(
                "/test-ip",
                get(|ClientIp(ip): ClientIp| async move {
                    Json(json!({ "ip": ip.map(|a| a.to_string()) }))
                }),
            );
            let app = build_router_with(state.clone(), rest, Router::new());
            let (addr, handle) = spawn_http_server(app, state.shutdown.child_token()).await;
            (addr, state, handle)
        }
    };

    // Class 1: Trusted loopback CIDR honors X-Forwarded-For first, then falls back to valid X-Real-IP.
    let (addr_trusted, state_trusted, handle_trusted) =
        spawn_ip_server("127.0.0.1/32,::1/128").await;
    for (headers, expected) in [
        (vec![("x-real-ip", "198.51.100.24")], "198.51.100.24"),
        (
            vec![("x-forwarded-for", " , "), ("x-real-ip", "2001:db8::9")],
            "2001:db8::9",
        ),
        (
            vec![
                ("x-forwarded-for", "203.0.113.10"),
                ("x-real-ip", "198.51.100.24"),
            ],
            "203.0.113.10",
        ),
        (vec![("x-real-ip", "not-a-valid-ip")], "127.0.0.1"),
        (
            vec![
                ("x-real-ip", "198.51.100.24"),
                ("x-real-ip", "203.0.113.55"),
            ],
            "127.0.0.1",
        ),
        (
            vec![
                ("x-forwarded-for", "malformed-hop"),
                ("x-real-ip", "198.51.100.24"),
            ],
            "127.0.0.1",
        ),
    ] {
        let mut req = client.get(format!("http://{addr_trusted}/test-ip"));
        for (k, v) in &headers {
            req = req.header(*k, *v);
        }
        let body: Value = req.send().await.unwrap().json().await.unwrap();
        assert_eq!(
            body["ip"].as_str(),
            Some(expected),
            "trusted headers={headers:?}"
        );
    }

    // Class 2 (Adversarial): Non-ASCII obs-text X-Forwarded-For MUST fail closed to peer_ip
    // and NEVER fall back to attacker-supplied X-Real-IP!
    let non_ascii_xff = reqwest::header::HeaderValue::from_bytes(b"\x80, 198.51.100.99").unwrap();
    let body_non_ascii_xff: Value = client
        .get(format!("http://{addr_trusted}/test-ip"))
        .header("x-forwarded-for", non_ascii_xff)
        .header("x-real-ip", "203.0.113.5")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        body_non_ascii_xff["ip"].as_str(),
        Some("127.0.0.1"),
        "non-ASCII X-Forwarded-For must fail closed to peer_ip and never fall back to X-Real-IP"
    );

    // Non-ASCII X-Real-IP must also fail closed to peer_ip even alongside a valid XFF header.
    let non_ascii_real = reqwest::header::HeaderValue::from_bytes(b"\x80").unwrap();
    let body_non_ascii_real: Value = client
        .get(format!("http://{addr_trusted}/test-ip"))
        .header("x-forwarded-for", "203.0.113.10")
        .header("x-real-ip", non_ascii_real)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        body_non_ascii_real["ip"].as_str(),
        Some("127.0.0.1"),
        "non-ASCII X-Real-IP must fail closed to peer_ip"
    );

    state_trusted.shutdown.cancel();
    let _ = handle_trusted.await;

    // Class 2 (Adversarial): Fail-closed empty TRUSTED_PROXY_CIDRS and non-matching CIDR ignore BOTH headers!
    for untrusted_env in ["", "10.20.0.0/16"] {
        let (addr_untrusted, state_untrusted, handle_untrusted) =
            spawn_ip_server(untrusted_env).await;
        let body: Value = client
            .get(format!("http://{addr_untrusted}/test-ip"))
            .header("x-forwarded-for", "203.0.113.10")
            .header("x-real-ip", "198.51.100.24")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        state_untrusted.shutdown.cancel();
        let _ = handle_untrusted.await;
        assert_eq!(
            body["ip"].as_str(),
            Some("127.0.0.1"),
            "untrusted env={untrusted_env:?} must ignore XFF and X-Real-IP"
        );
    }
}
