#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 9 Milestone 9.2 — Git-to-Deploy v2 (Monorepo Multi-App Fan-Out, `watch_paths`,
//! `refs/tags/*` Release Triggers, Webhook Delivery Replay, Redacted Release Diff &
//! `auto_deploy` Maintenance Windows) 3-Class Real-Boundary PG16 Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, real `app_user` (`NOBYPASSRLS`)
//! and real WebSocket agent tunnel protocol frames.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::http::{StatusCode, header};
use common::{
    AgentCommand, AgentResponse, DeployReleaseStatus, DeploySlot, FrameKind, GitDeployOutcome,
    RpcResponse, StreamFd, StreamOutputChunk, TUNNEL_PROTOCOL_VERSION, TunnelFrame, UserId,
    WorkspaceId,
};
use control_plane::approvals::{ACTION_GIT_PROVIDER_MUTATE, ACTION_IAM_MEMBER_POLICY_UPDATE};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::db::begin_workspace_tx;
use control_plane::deploy::reconcile_stale_deploy_releases_with_cutoff;
use control_plane::inventory::RuntimeKind;
use control_plane::{AppState, build_router};
use futures_util::future::join_all;
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, Mac};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{PgPool, Row};
use stage6_t3b_support::{
    create_test_session_jwt, mint_bound_step_up_token, setup_ws_and_user, spawn_http_server,
    wait_node_online,
};
use tokio::sync::{Notify, mpsc};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

fn synth_pat(tag: &str) -> String {
    format!(
        "{}_{tag}_{}",
        concat!("syn", "pat"),
        Uuid::new_v4().simple()
    )
}

fn synth_env_secret(tag: &str) -> String {
    format!(
        "{}_{tag}_{}",
        concat!("syn", "envsec"),
        Uuid::new_v4().simple()
    )
}

fn sign_github_hmac(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn build_stage9_m2_state(app_pool: PgPool, app_url: &str) -> AppState {
    let mut cfg = (*base_test_config(app_url, None)).clone();
    cfg.public_control_plane_url = Some("https://cp.example.test".to_owned());
    build_real_test_state(app_pool, Arc::new(cfg))
}

async fn send_json_step_up(
    client: &Client,
    method: Method,
    url: &str,
    bearer: &str,
    ws: WorkspaceId,
    step_up: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut rb = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    if let Some(su) = step_up {
        rb = rb.header(X_STEP_UP_TOKEN_HEADER, su);
    }
    if let Some(payload) = body {
        rb = rb.json(&payload);
    }
    let resp = rb.send().await.expect("HTTP request must succeed");
    let st = resp.status();
    let raw = resp.text().await.unwrap_or_default();
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    (st, val, raw)
}

async fn send_json(
    client: &Client,
    method: Method,
    url: &str,
    bearer: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (st, val, _) = send_json_step_up(client, method, url, bearer, ws, None, body).await;
    (st, val)
}

async fn create_github_provider(
    client: &Client,
    base: &str,
    state: &AppState,
    ws: WorkspaceId,
    admin: UserId,
    jwt: &str,
    name: &str,
) -> (Uuid, String) {
    let su = mint_bound_step_up_token(state, ws, admin, ACTION_GIT_PROVIDER_MUTATE, name).await;
    let (st, body, _) = send_json_step_up(
        client,
        Method::POST,
        &format!("{base}/api/v1/git-hub/providers"),
        jwt,
        ws,
        Some(&su),
        Some(json!({
            "name": name,
            "provider_kind": "github",
            "api_base_url": "https://api.github.com",
            "auth_token": synth_pat("m92"),
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "create provider failed: {body}");
    let id = Uuid::parse_str(body["data"]["id"].as_str().unwrap()).unwrap();
    let secret = body["data"]["webhook_secret"].as_str().unwrap().to_owned();
    (id, secret)
}

async fn create_deploy_app(
    client: &Client,
    base: &str,
    jwt: &str,
    ws: WorkspaceId,
    payload: Value,
) -> (StatusCode, Value) {
    send_json(
        client,
        Method::POST,
        &format!("{base}/api/v1/deploy/apps"),
        jwt,
        ws,
        Some(payload),
    )
    .await
}

async fn wait_release_terminal(pool: &PgPool, ws: WorkspaceId, release_id: Uuid) -> String {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
        let st: String = sqlx::query_scalar(
            "SELECT status FROM deploy_releases WHERE workspace_id = $1 AND id = $2",
        )
        .bind(ws.as_uuid())
        .bind(release_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        if matches!(
            st.as_str(),
            "succeeded" | "failed" | "cancelled" | "rolled_back"
        ) {
            return st;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("release {release_id} did not settle within 10s");
}

async fn list_app_release_ids(pool: &PgPool, ws: WorkspaceId, app_id: Uuid) -> Vec<Uuid> {
    let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM deploy_releases \
         WHERE workspace_id = $1 AND app_id = $2 \
         ORDER BY release_number ASC",
    )
    .bind(ws.as_uuid())
    .bind(app_id)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    ids
}

/// Real WebSocket tunnel responder executing `StreamGitDeployBuild` frames with blue/green slot
/// alternation and optional pause gate so tests can assert active maintenance windows mid-deploy.
async fn spawn_real_deploy_tunnel_agent(
    ws_url: String,
    agent_token: String,
    gate_started: Arc<Notify>,
    gate_release: Arc<Notify>,
    pause_on_build: Arc<std::sync::atomic::AtomicBool>,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let build_counter = Arc::new(AtomicUsize::new(0));
    let mut req = ws_url.into_client_request().unwrap();
    req.headers_mut().insert(
        header::AUTHORIZATION,
        format!("Bearer {agent_token}").parse().unwrap(),
    );
    let (ws_stream, _) = connect_async(req).await.expect("agent WS connect");
    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);

    let stop_writer = shutdown.child_token();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = stop_writer.cancelled() => break,
                maybe = out_rx.recv() => {
                    let Some(bytes) = maybe else { break; };
                    if ws_tx.send(Message::Binary(bytes.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                msg = ws_rx.next() => {
                    let Some(Ok(Message::Binary(raw))) = msg else {
                        if matches!(msg, None | Some(Err(_)) | Some(Ok(Message::Close(_)))) {
                            break;
                        }
                        continue;
                    };
                    let Ok(frame) = TunnelFrame::decode(&raw) else {
                        continue;
                    };
                    if frame.kind != FrameKind::RpcRequest {
                        continue;
                    }
                    let Ok(rpc_req) = frame.decode_rpc_request() else {
                        continue;
                    };
                    let sid = frame.stream_id;
                    if let AgentCommand::StreamGitDeployBuild(req_b) = rpc_req.cmd {
                        let opened = TunnelFrame {
                            version: TUNNEL_PROTOCOL_VERSION,
                            kind: FrameKind::RpcResponse,
                            stream_id: sid,
                            payload: serde_json::to_vec(&RpcResponse {
                                id: rpc_req.id,
                                resp: AgentResponse::StreamOpened { stream_id: sid },
                            })
                            .unwrap(),
                        }
                        .encode()
                        .unwrap();
                        let _ = out_tx.send(opened).await;

                        let tx = out_tx.clone();
                        let counter = Arc::clone(&build_counter);
                        let gs = Arc::clone(&gate_started);
                        let gr = Arc::clone(&gate_release);
                        let pause = Arc::clone(&pause_on_build);
                        tokio::spawn(async move {
                            let n = counter.fetch_add(1, Ordering::SeqCst) + 1;
                            if pause.load(Ordering::SeqCst) {
                                gs.notify_one();
                                gr.notified().await;
                            }
                            let slot = req_b
                                .active_slot
                                .map_or(DeploySlot::Blue, DeploySlot::opposite);
                            let port = if slot == DeploySlot::Blue { 18081 } else { 18082 };
                            let log_lines = if n == 1 {
                                "step 1: clone\nstep 2: build\n".to_owned()
                            } else {
                                "step 1: clone\nstep 2: build\nstep 3: healthcheck\nstep 4: swap\n"
                                    .to_owned()
                            };
                            let log_chunk = StreamOutputChunk::Log {
                                seq: 1,
                                fd: StreamFd::Stdout,
                                data: log_lines.clone(),
                            };
                            let _ = tx
                                .send(
                                    TunnelFrame {
                                        version: TUNNEL_PROTOCOL_VERSION,
                                        kind: FrameKind::StreamData,
                                        stream_id: sid,
                                        payload: serde_json::to_vec(&log_chunk).unwrap(),
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                                .await;

                            let outcome = GitDeployOutcome {
                                release_id: req_b.release_id,
                                slug: req_b.slug.clone(),
                                status: DeployReleaseStatus::Succeeded,
                                commit_sha: req_b.pinned_commit_sha.clone(),
                                image_tag: Some(format!("k8sagents-app-{}:r{n}", req_b.slug)),
                                container_id: Some(format!("ctr-{}-{n}", req_b.slug)),
                                active_slot: Some(slot),
                                active_upstream_port: Some(port),
                                nginx_vhost_filename: None,
                                build_log: log_lines,
                                truncated: false,
                                error_message: None,
                                duration_ms: 42,
                            };
                            let done = StreamOutputChunk::Done {
                                seq: 2,
                                exit_code: 0,
                                summary_json: Some(serde_json::to_value(&outcome).unwrap()),
                            };
                            let _ = tx
                                .send(
                                    TunnelFrame {
                                        version: TUNNEL_PROTOCOL_VERSION,
                                        kind: FrameKind::StreamData,
                                        stream_id: sid,
                                        payload: serde_json::to_vec(&done).unwrap(),
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                                .await;
                            let _ = tx
                                .send(
                                    TunnelFrame {
                                        version: TUNNEL_PROTOCOL_VERSION,
                                        kind: FrameKind::StreamClose,
                                        stream_id: sid,
                                        payload: Vec::new(),
                                    }
                                    .encode()
                                    .unwrap(),
                                )
                                .await;
                        });
                    }
                }
            }
        }
    })
}

// =============================================================================
// CLASS 1 — Monorepo Multi-App Fan-Out (`watch_paths`), `refs/tags/*` Triggers,
//           Redacted Release Diff (0 plaintext secrets), `auto_deploy` Maintenance Window
//           Lifecycle & Webhook Delivery Replay
// =============================================================================

#[tokio::test]
async fn stage9_m2_class1_monorepo_fanout_tags_diff_and_auto_maintenance() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s9m2c1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            let (node_id, agent_tok) =
                create_test_node(&app, ws, "s9m2-c1-node", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let state = build_stage9_m2_state(app.clone(), &app_url);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let shutdown = CancellationToken::new();
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            let gate_started = Arc::new(Notify::new());
            let gate_release = Arc::new(Notify::new());
            let pause_on_build = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let agent_h = spawn_real_deploy_tunnel_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                agent_tok,
                Arc::clone(&gate_started),
                Arc::clone(&gate_release),
                Arc::clone(&pause_on_build),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &admin_jwt, ws, node_id).await;

            let (gh_id, gh_wh_secret) = create_github_provider(
                &client,
                &base,
                &state,
                ws,
                admin,
                &admin_jwt,
                "Monorepo GH",
            )
            .await;

            // Create 4 apps on the same monorepo:
            // 1. api-svc (`services/api/**`)
            // 2. shared-worker (`packages/shared/**`, `services/worker/`)
            // 3. web-app (`services/web/**`)
            // 4. release-tagger (`tag_pattern: "v*"`)
            let (st, api_body) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "API Service",
                    "slug": "api-svc",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/monorepo",
                    "repo_url": "https://github.com/acme/monorepo.git",
                    "branch": "main",
                    "watch_paths": ["services/api/**"],
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create api-svc failed: {api_body}");
            let api_app_id = Uuid::parse_str(api_body["data"]["id"].as_str().unwrap()).unwrap();
            assert_eq!(api_body["data"]["watch_paths"], json!(["services/api/**"]));
            assert!(api_body["data"]["tag_pattern"].is_null());

            let (st, shared_body) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Shared Worker",
                    "slug": "shared-worker",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/monorepo",
                    "repo_url": "https://github.com/acme/monorepo.git",
                    "branch": "main",
                    "watch_paths": ["packages/shared/**", "services/worker/"],
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create shared-worker failed: {shared_body}");
            let shared_app_id =
                Uuid::parse_str(shared_body["data"]["id"].as_str().unwrap()).unwrap();

            let (st, web_body) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Web App",
                    "slug": "web-app",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/monorepo",
                    "repo_url": "https://github.com/acme/monorepo.git",
                    "branch": "main",
                    "watch_paths": ["services/web/**"],
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create web-app failed: {web_body}");
            let web_app_id = Uuid::parse_str(web_body["data"]["id"].as_str().unwrap()).unwrap();

            let (st, tag_body) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Release Tagger",
                    "slug": "release-tagger",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/monorepo",
                    "repo_url": "https://github.com/acme/monorepo.git",
                    "branch": "main",
                    "tag_pattern": "v*",
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create tag app failed: {tag_body}");
            let tag_app_id = Uuid::parse_str(tag_body["data"]["id"].as_str().unwrap()).unwrap();
            assert_eq!(tag_body["data"]["tag_pattern"], "v*");

            // Seed secret + non-secret env vars on `api-svc` BEFORE Release #1.
            let secret_v1 = synth_env_secret("v1");
            let secret_v2 = synth_env_secret("v2");
            let (st, env1_body) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{api_app_id}/env"),
                &admin_jwt,
                ws,
                Some(json!({
                    "entries": [
                        { "key": "API_SECRET", "value": secret_v1, "is_secret": true },
                        { "key": "LOG_LEVEL", "value": "info", "is_secret": false },
                        { "key": "LEGACY_FLAG", "value": "1", "is_secret": false }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "seed env1 failed: {env1_body}");

            // 1. Single monorepo push touching `services/api/src/main.rs` + `packages/shared/lib.rs`
            //    -> MUST fan out to `api-svc` + `shared-worker` while skipping `web-app` & `release-tagger`!
            let sha1 = "1111111111111111111111111111111111111111";
            let push_body = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": sha1,
                "repository": { "full_name": "acme/monorepo" },
                "sender": { "login": "monobot" },
                "commits": [
                    {
                        "id": sha1,
                        "message": "feat: update api and shared",
                        "added": ["./services/api/src/main.rs"],
                        "modified": ["/packages/shared/lib.rs"],
                        "removed": []
                    }
                ]
            }))
            .unwrap();
            let wh_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &push_body))
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-mono-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(push_body)
                .send()
                .await
                .unwrap();
            assert_eq!(wh_resp.status(), StatusCode::ACCEPTED);
            let wh_json: Value = wh_resp.json().await.unwrap();
            assert_eq!(wh_json["data"]["status"], "deploy_queued");
            let mono_delivery_id =
                Uuid::parse_str(wh_json["data"]["delivery_id"].as_str().unwrap()).unwrap();

            let api_rels = list_app_release_ids(&app, ws, api_app_id).await;
            let shared_rels = list_app_release_ids(&app, ws, shared_app_id).await;
            let web_rels = list_app_release_ids(&app, ws, web_app_id).await;
            let tag_rels = list_app_release_ids(&app, ws, tag_app_id).await;
            assert_eq!(api_rels.len(), 1, "api-svc must receive 1 release");
            assert_eq!(shared_rels.len(), 1, "shared-worker must receive 1 release");
            assert!(web_rels.is_empty(), "web-app must be skipped by watch_paths");
            assert!(tag_rels.is_empty(), "tag-only app must be skipped on branch push");

            let api_r1 = api_rels[0];
            assert_eq!(wait_release_terminal(&app, ws, api_r1).await, "succeeded");
            assert_eq!(
                wait_release_terminal(&app, ws, shared_rels[0]).await,
                "succeeded"
            );

            // Verify `auto_deploy` maintenance window row was created AND cleanly cancelled on finish.
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let mw_rows = sqlx::query(
                    "SELECT id, scope_kind, scope_target_id, source_kind, starts_at, ends_at, cancelled_at \
                     FROM alert_maintenance_windows \
                     WHERE workspace_id = $1 AND scope_kind = 'deploy_app' \
                       AND scope_target_id = $2 AND source_kind = 'auto_deploy'",
                )
                .bind(ws.as_uuid())
                .bind(api_app_id)
                .fetch_all(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(mw_rows.len(), 1, "expected 1 auto_deploy maintenance window");
                let cancelled: Option<chrono::DateTime<chrono::Utc>> =
                    mw_rows[0].try_get("cancelled_at").unwrap();
                assert!(
                    cancelled.is_some(),
                    "auto_deploy maintenance window must set cancelled_at on release finish"
                );
            }

            // 2. Tag push (`refs/tags/v1.2.0`) -> triggers `release-tagger` ONLY!
            let sha_tag = "2222222222222222222222222222222222222222";
            let tag_push = serde_json::to_vec(&json!({
                "ref": "refs/tags/v1.2.0",
                "after": sha_tag,
                "repository": { "full_name": "acme/monorepo" },
                "sender": { "login": "releaser" }
            }))
            .unwrap();
            let tag_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &tag_push))
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-tag-v120")
                .header(header::CONTENT_TYPE, "application/json")
                .body(tag_push)
                .send()
                .await
                .unwrap();
            assert_eq!(tag_resp.status(), StatusCode::ACCEPTED);
            let tag_json: Value = tag_resp.json().await.unwrap();
            assert_eq!(tag_json["data"]["status"], "deploy_queued");
            assert_eq!(tag_json["data"]["linked_deploy_app_id"], tag_app_id.to_string());

            let tag_rels_after = list_app_release_ids(&app, ws, tag_app_id).await;
            assert_eq!(tag_rels_after.len(), 1);
            assert_eq!(
                wait_release_terminal(&app, ws, tag_rels_after[0]).await,
                "succeeded"
            );
            // Verify tag name passed cleanly as branch in deploy_releases
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let rel_branch: String = sqlx::query_scalar(
                    "SELECT branch FROM deploy_releases WHERE workspace_id = $1 AND id = $2",
                )
                .bind(ws.as_uuid())
                .bind(tag_rels_after[0])
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(rel_branch, "v1.2.0");
            }
            // Branch apps unaffected by tag push
            assert_eq!(list_app_release_ids(&app, ws, api_app_id).await.len(), 1);
            assert_eq!(list_app_release_ids(&app, ws, web_app_id).await.len(), 0);

            // 3. Mutate env vars on `api-svc`, pause Release #2 mid-build to verify ACTIVE
            //    `auto_deploy` window (`cancelled_at IS NULL`), then let Release #2 finish and verify diff!
            let (st, _) = send_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/deploy/apps/{api_app_id}/env/LEGACY_FLAG"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let (st, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{api_app_id}/env"),
                &admin_jwt,
                ws,
                Some(json!({
                    "entries": [
                        { "key": "API_SECRET", "value": secret_v2, "is_secret": true },
                        { "key": "NEW_FEATURE", "value": "enabled", "is_secret": false }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);

            pause_on_build.store(true, Ordering::SeqCst);
            let sha2 = "3333333333333333333333333333333333333333";
            let (st, r2_resp) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps/{api_app_id}/deploy"),
                &admin_jwt,
                ws,
                Some(json!({ "commit_sha": sha2 })),
            )
            .await;
            assert_eq!(st, StatusCode::ACCEPTED, "trigger r2 failed: {r2_resp}");
            let api_r2 = Uuid::parse_str(r2_resp["data"]["id"].as_str().unwrap()).unwrap();

            tokio::time::timeout(Duration::from_secs(5), gate_started.notified())
                .await
                .expect("build task should reach agent stream");
            // While deploy is active, verify there is an ACTIVE (uncancelled) auto_deploy window!
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let active_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::bigint FROM alert_maintenance_windows \
                     WHERE workspace_id = $1 AND scope_kind = 'deploy_app' \
                       AND scope_target_id = $2 AND source_kind = 'auto_deploy' \
                       AND cancelled_at IS NULL AND ends_at > NOW()",
                )
                .bind(ws.as_uuid())
                .bind(api_app_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(active_cnt, 1, "active auto_deploy maintenance window must exist mid-deploy");
            }
            pause_on_build.store(false, Ordering::SeqCst);
            gate_release.notify_one();
            assert_eq!(wait_release_terminal(&app, ws, api_r2).await, "succeeded");
            // After finish, ZERO active windows remain!
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let active_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::bigint FROM alert_maintenance_windows \
                     WHERE workspace_id = $1 AND scope_kind = 'deploy_app' \
                       AND scope_target_id = $2 AND source_kind = 'auto_deploy' \
                       AND cancelled_at IS NULL",
                )
                .bind(ws.as_uuid())
                .bind(api_app_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(active_cnt, 0, "auto_deploy window must cancel immediately on finish");
            }

            // 4. First-release diff returns `base_release: null` cleanly.
            let (st, diff_r1, raw_diff_r1) = send_json_step_up(
                &client,
                Method::GET,
                &format!("{base}/api/v1/deploy/apps/{api_app_id}/releases/{api_r1}/diff"),
                &admin_jwt,
                ws,
                None,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "diff r1 failed: {diff_r1}");
            assert!(diff_r1["data"]["base_release"].is_null());
            assert_eq!(diff_r1["data"]["target_release"]["id"], api_r1.to_string());
            assert!(!raw_diff_r1.contains(&secret_v1));
            assert!(!raw_diff_r1.contains(&secret_v2));

            // 5. Release #2 vs #1 diff verifies commit, image_tag, slot, log delta & redacted env changes.
            let (st, diff_r2, raw_diff_r2) = send_json_step_up(
                &client,
                Method::GET,
                &format!("{base}/api/v1/deploy/apps/{api_app_id}/releases/{api_r2}/diff"),
                &admin_jwt,
                ws,
                None,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "diff r2 failed: {diff_r2}");
            let d = &diff_r2["data"];
            assert_eq!(d["base_release"]["id"], api_r1.to_string());
            assert_eq!(d["target_release"]["id"], api_r2.to_string());
            assert_eq!(d["commit_changed"], true);
            assert_eq!(d["git_ref_changed"], false);
            assert_eq!(d["image_tag_diff"]["changed"], true);
            assert_eq!(d["active_slot_diff"]["changed"], true);
            assert!(d["build_log_line_delta"].as_i64().unwrap() > 0);
            assert_eq!(d["current_env_key_count"], 3);
            assert_eq!(d["env_keys_added"], json!(["NEW_FEATURE"]));
            assert_eq!(d["env_keys_removed"], json!(["LEGACY_FLAG"]));
            assert_eq!(d["env_keys_value_changed"], json!(["API_SECRET"]));
            assert!(!raw_diff_r2.contains(&secret_v1), "plaintext v1 leaked!");
            assert!(!raw_diff_r2.contains(&secret_v2), "plaintext v2 leaked!");

            // 6. Webhook Delivery Replay re-triggers both matched monorepo apps.
            let (st, replay_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{mono_delivery_id}/replay"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::ACCEPTED, "replay failed: {replay_body}");
            assert_eq!(replay_body["data"]["delivery_id"], mono_delivery_id.to_string());
            assert_eq!(replay_body["data"]["matched_count"], 2);
            assert_eq!(replay_body["data"]["skipped_unauthorized_count"], 0);
            let triggered = replay_body["data"]["triggered_releases"].as_array().unwrap();
            assert_eq!(triggered.len(), 2);
            for rel in triggered {
                let rid = Uuid::parse_str(rel["release_id"].as_str().unwrap()).unwrap();
                assert_eq!(wait_release_terminal(&app, ws, rid).await, "succeeded");
            }

            // Verify persisted `changed_paths` & `ref_name` in deliveries API and replay audit event.
            let (st, del_list) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/deliveries?provider_id={gh_id}"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let mono_del = del_list["data"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .find(|d| d["id"] == mono_delivery_id.to_string())
                .expect("monorepo delivery must appear in ledger");
            assert_eq!(mono_del["ref_name"], "refs/heads/main");
            assert_eq!(
                mono_del["payload_summary_json"]["changed_paths"],
                json!(["packages/shared/lib.rs", "services/api/src/main.rs"])
            );
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let replay_audit_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::bigint FROM audit_events \
                     WHERE workspace_id = $1 AND action = 'git_hub.delivery.replayed' \
                       AND target_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(mono_delivery_id.to_string())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(replay_audit_cnt, 1, "replay must emit audit_events row");
            }

            // 7. Non-matching tag push (`refs/tags/beta-1`) -> ignored; force-push with empty
            //    `commits` sets `paths_truncated = true` so `web-app` is NOT silently skipped!
            let non_match_tag = serde_json::to_vec(&json!({
                "ref": "refs/tags/beta-1",
                "after": "6666666666666666666666666666666666666666",
                "repository": { "full_name": "acme/monorepo" },
                "sender": { "login": "releaser" }
            }))
            .unwrap();
            let nm_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header(
                    "x-hub-signature-256",
                    sign_github_hmac(&gh_wh_secret, &non_match_tag),
                )
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-tag-beta1")
                .body(non_match_tag)
                .send()
                .await
                .unwrap();
            assert_eq!(nm_resp.status(), StatusCode::OK);
            let nm_json: Value = nm_resp.json().await.unwrap();
            assert_eq!(nm_json["data"]["status"], "ignored");

            let force_push = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": "7777777777777777777777777777777777777777",
                "forced": true,
                "repository": { "full_name": "acme/monorepo" },
                "sender": { "login": "monobot" },
                "commits": []
            }))
            .unwrap();
            let fp_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header(
                    "x-hub-signature-256",
                    sign_github_hmac(&gh_wh_secret, &force_push),
                )
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-force-trunc")
                .body(force_push)
                .send()
                .await
                .unwrap();
            assert_eq!(fp_resp.status(), StatusCode::ACCEPTED);
            let web_after_force = list_app_release_ids(&app, ws, web_app_id).await;
            assert_eq!(
                web_after_force.len(),
                1,
                "force-push with empty commits must set paths_truncated=true and NOT skip web-app"
            );
            for aid in [api_app_id, shared_app_id, web_app_id] {
                if let Some(&last_rid) = list_app_release_ids(&app, ws, aid).await.last() {
                    let _ = wait_release_terminal(&app, ws, last_rid).await;
                }
            }

            // 8. Explicit `?compare_to=` self-diff returns zero changes; PUT clears `tag_pattern`.
            let (st, self_diff) = send_json(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/deploy/apps/{api_app_id}/releases/{api_r2}/diff?compare_to={api_r2}"
                ),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(self_diff["data"]["commit_changed"], false);
            assert_eq!(self_diff["data"]["build_log_line_delta"], 0);
            assert_eq!(self_diff["data"]["env_keys_value_changed"], json!([]));

            let (st, cleared_tag_app) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{tag_app_id}"),
                &admin_jwt,
                ws,
                Some(json!({ "clear_tag_pattern": true, "watch_paths": ["deploy/**"] })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "PUT clear_tag_pattern failed: {cleared_tag_app}");
            assert!(cleared_tag_app["data"]["tag_pattern"].is_null());
            assert_eq!(cleared_tag_app["data"]["watch_paths"], json!(["deploy/**"]));

            shutdown.cancel();
            let _ = tokio::join!(cp_h, agent_h);
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin]),
    )
    .await;
}

// =============================================================================
// CLASS 2 — Cross-Workspace RLS (`404`/`403`), `custom_policy_only` User-C `403`
//           on Delivery Replay without `DeployTrigger`, Partial App Skip, and
//           Path-Traversal (`../`) / Invalid `tag_pattern` Validation
// =============================================================================

#[tokio::test]
async fn stage9_m2_class2_adversarial_rls_iam_and_path_traversal() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws1 = WorkspaceId::new_v4();
    let ws2 = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let user_c = UserId::new_v4();
    let user_partial = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws1, admin1, &format!("s9m2c2a1_{ws1}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws1, user_c, &format!("s9m2c2uc_{ws1}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(
                &mig,
                ws1,
                user_partial,
                &format!("s9m2c2up_{ws1}@test.local"),
                "operator",
            )
            .await
            .unwrap();
            setup_ws_and_user(&mig, ws2, admin2, &format!("s9m2c2a2_{ws2}@test.local"), "admin")
                .await
                .unwrap();

            let (node1, _) =
                create_test_node(&app, ws1, "s9m2-c2-n1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let state = build_stage9_m2_state(app.clone(), &app_url);
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws1, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws2, admin2).await;
            let user_c_jwt = create_test_session_jwt(&mig, &state, ws1, user_c).await;
            let user_partial_jwt = create_test_session_jwt(&mig, &state, ws1, user_partial).await;

            let shutdown = CancellationToken::new();
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            let (gh_id, gh_wh_secret) = create_github_provider(
                &client,
                &base,
                &state,
                ws1,
                admin1,
                &admin1_jwt,
                "WS1 GH",
            )
            .await;

            // Path-traversal & invalid `watch_paths` / `tag_pattern` MUST return 400.
            for bad_watch in [
                json!(["../secrets/**"]),
                json!(["services/../etc/passwd"]),
                json!(["/etc/passwd"]),
                json!(["services\\api\\**"]),
                json!([""]),
                json!((0..17).map(|i| format!("svc-{i}/**")).collect::<Vec<_>>()),
                json!(["a".repeat(129)]),
            ] {
                let (st, _) = create_deploy_app(
                    &client,
                    &base,
                    &admin1_jwt,
                    ws1,
                    json!({
                        "name": "Bad Watch App",
                        "slug": "bad-watch-app",
                        "build_kind": "dockerfile",
                        "node_id": node1,
                        "repo_url": "https://github.com/acme/monorepo.git",
                        "watch_paths": bad_watch,
                    }),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for bad watch_paths");
            }
            for bad_tag in ["", "v1 2", "v1\n2", "v1..2", &"v".repeat(129)] {
                let (st, _) = create_deploy_app(
                    &client,
                    &base,
                    &admin1_jwt,
                    ws1,
                    json!({
                        "name": "Bad Tag App",
                        "slug": "bad-tag-app",
                        "build_kind": "dockerfile",
                        "node_id": node1,
                        "repo_url": "https://github.com/acme/monorepo.git",
                        "tag_pattern": bad_tag,
                    }),
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for bad tag_pattern '{bad_tag}'");
            }

            // Seed 2 matching apps in WS1.
            let (st, a1) = create_deploy_app(
                &client,
                &base,
                &admin1_jwt,
                ws1,
                json!({
                    "name": "Svc One",
                    "slug": "svc-one",
                    "build_kind": "dockerfile",
                    "node_id": node1,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/sec",
                    "repo_url": "https://github.com/acme/sec.git",
                    "branch": "main",
                    "watch_paths": ["svc1/**"],
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let app1 = Uuid::parse_str(a1["data"]["id"].as_str().unwrap()).unwrap();

            let (st, a2) = create_deploy_app(
                &client,
                &base,
                &admin1_jwt,
                ws1,
                json!({
                    "name": "Svc Two",
                    "slug": "svc-two",
                    "build_kind": "dockerfile",
                    "node_id": node1,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/sec",
                    "repo_url": "https://github.com/acme/sec.git",
                    "branch": "main",
                    "watch_paths": ["svc2/**"],
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let app2 = Uuid::parse_str(a2["data"]["id"].as_str().unwrap()).unwrap();

            // Ingest push touching BOTH svc1 and svc2.
            let push_body = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": "4444444444444444444444444444444444444444",
                "repository": { "full_name": "acme/sec" },
                "sender": { "login": "bot" },
                "commits": [{ "id": "4444444444444444444444444444444444444444", "added": ["svc1/a.rs", "svc2/b.rs"], "modified": [], "removed": [] }]
            }))
            .unwrap();
            let wh_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws1}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &push_body))
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-sec-1")
                .body(push_body)
                .send()
                .await
                .unwrap();
            assert_eq!(wh_resp.status(), StatusCode::ACCEPTED);
            let wh_json: Value = wh_resp.json().await.unwrap();
            let delivery_id =
                Uuid::parse_str(wh_json["data"]["delivery_id"].as_str().unwrap()).unwrap();
            let app1_r1 = list_app_release_ids(&app, ws1, app1).await[0];
            let app2_r1 = list_app_release_ids(&app, ws1, app2).await[0];
            let _ = wait_release_terminal(&app, ws1, app1_r1).await;
            let _ = wait_release_terminal(&app, ws1, app2_r1).await;

            // Configure custom_policy_only IAM policies:
            // - User C: has `github:manage` on `gh_id` ONLY — ZERO `deploy:trigger` and ZERO `deploy:read`!
            // - User Partial: has `github:manage` on `gh_id` + `deploy:trigger` on `app1` ONLY!
            for (target_uid, grants) in [
                (
                    user_c,
                    json!([
                        { "effect": "allow", "resource_kind": "git_provider", "resource_id": gh_id.to_string(), "capability": "github:manage" }
                    ]),
                ),
                (
                    user_partial,
                    json!([
                        { "effect": "allow", "resource_kind": "git_provider", "resource_id": gh_id.to_string(), "capability": "github:manage" },
                        { "effect": "allow", "resource_kind": "deploy_app", "resource_id": app1.to_string(), "capability": "deploy:trigger" }
                    ]),
                ),
            ] {
                let target_str = target_uid.to_string();
                let su = mint_bound_step_up_token(
                    &state,
                    ws1,
                    admin1,
                    ACTION_IAM_MEMBER_POLICY_UPDATE,
                    &target_str,
                )
                .await;
                let (st, body, _) = send_json_step_up(
                    &client,
                    Method::PUT,
                    &format!("{base}/api/v1/iam/members/{target_uid}/policy"),
                    &admin1_jwt,
                    ws1,
                    Some(&su),
                    Some(json!({
                        "custom_policy_only": true,
                        "role_ids": [],
                        "grants": grants,
                    })),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "put policy failed: {body}");
            }

            // User C MUST get 403 on replay (lacks DeployTrigger) AND 403 on release diff!
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{delivery_id}/replay"),
                &user_c_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "User C without DeployTrigger must get 403");

            let (st, _) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/deploy/apps/{app1}/releases/{app1_r1}/diff"),
                &user_c_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "User C without DeployRead must get 403 on diff");

            // User Partial triggers ONLY app1 and skips unauthorized app2!
            let (st, part_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{delivery_id}/replay"),
                &user_partial_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::ACCEPTED, "User Partial replay failed: {part_body}");
            assert_eq!(part_body["data"]["matched_count"], 2);
            assert_eq!(part_body["data"]["skipped_unauthorized_count"], 1);
            let part_rels = part_body["data"]["triggered_releases"].as_array().unwrap();
            assert_eq!(part_rels.len(), 1);
            assert_eq!(part_rels[0]["app_id"], app1.to_string());
            let part_rid = Uuid::parse_str(part_rels[0]["release_id"].as_str().unwrap()).unwrap();
            let _ = wait_release_terminal(&app, ws1, part_rid).await;

            // Cross-workspace Admin2 MUST get 404 (RLS isolation) on WS1 delivery replay & release diff!
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{delivery_id}/replay"),
                &admin2_jwt,
                ws2,
                None,
            )
            .await;
            assert!(
                matches!(st, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
                "cross-workspace replay must return 404/403, got {st}"
            );

            let (st, _) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/deploy/apps/{app1}/releases/{app1_r1}/diff"),
                &admin2_jwt,
                ws2,
                None,
            )
            .await;
            assert!(
                matches!(st, StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
                "cross-workspace diff must return 404/403, got {st}"
            );

            // (c) Same-workspace cross-app `?compare_to=<other_app_rel>` MUST return 404!
            let (st, _) = send_json(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/deploy/apps/{app1}/releases/{app1_r1}/diff?compare_to={app2_r1}"
                ),
                &admin1_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::NOT_FOUND,
                "cross-app compare_to within same workspace must return 404"
            );

            // (b) `signature_valid = false` delivery replay MUST return 400!
            let bad_sig_body = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": "4444444444444444444444444444444444444444",
                "repository": { "full_name": "acme/sec" },
                "commits": [{ "added": ["svc1/bad.rs"], "modified": [], "removed": [] }]
            }))
            .unwrap();
            let bad_sig_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws1}/{gh_id}/ingest"))
                .header("x-hub-signature-256", "sha256=deadbeef")
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-bad-sig-1")
                .body(bad_sig_body)
                .send()
                .await
                .unwrap();
            assert_eq!(bad_sig_resp.status(), StatusCode::UNAUTHORIZED);
            // Seed a defense-in-depth `signature_valid = false` row under `app_user` RLS to verify replay rejects it with 400.
            let bad_sig_delivery_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app, ws1).await.unwrap();
                sqlx::query(
                    "INSERT INTO git_webhook_deliveries \
                     (id, workspace_id, provider_id, external_delivery_id, event_kind, repo_full_name, \
                      ref_name, commit_sha, signature_valid, status, payload_summary_json) \
                     VALUES ($1, $2, $3, 'del-bad-sig-seeded', 'push', 'acme/sec', 'refs/heads/main', \
                             '4444444444444444444444444444444444444444', false, 'failed', \
                             '{\"changed_paths\":[\"svc1/bad.rs\"],\"paths_truncated\":false}'::jsonb)",
                )
                .bind(bad_sig_delivery_id)
                .bind(ws1.as_uuid())
                .bind(gh_id)
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{bad_sig_delivery_id}/replay"),
                &admin1_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "replaying signature_valid=false delivery must return 400"
            );

            // Non-push delivery (`pull_request`) replay MUST also return 400!
            let pr_body = serde_json::to_vec(&json!({
                "action": "opened",
                "ref": "refs/heads/main",
                "repository": { "full_name": "acme/sec" },
                "pull_request": { "number": 7, "title": "test", "state": "open", "head": { "sha": "4444444444444444444444444444444444444444" } }
            }))
            .unwrap();
            let pr_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws1}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &pr_body))
                .header("x-github-event", "pull_request")
                .header("x-github-delivery", "del-pr-1")
                .body(pr_body)
                .send()
                .await
                .unwrap();
            assert_eq!(pr_resp.status(), StatusCode::OK);
            let pr_json: Value = pr_resp.json().await.unwrap();
            let pr_delivery_id =
                Uuid::parse_str(pr_json["data"]["delivery_id"].as_str().unwrap()).unwrap();
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{pr_delivery_id}/replay"),
                &admin1_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "replaying non-push pull_request delivery must return 400"
            );

            shutdown.cancel();
            let _ = cp_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws1, ws2], vec![admin1, admin2, user_c, user_partial]),
    )
    .await;
}

#[tokio::test]
async fn stage9_m2_class2_governance_cancel_reconcile_and_gitlab_regressions() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s9m2c2g_{ws}@test.local"), "admin")
                .await
                .unwrap();
            let (node_id, agent_tok) =
                create_test_node(&app, ws, "s9m2-c2g-node", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let state = build_stage9_m2_state(app.clone(), &app_url);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let shutdown = CancellationToken::new();
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            let gate_started = Arc::new(Notify::new());
            let gate_release = Arc::new(Notify::new());
            let pause_on_build = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let agent_h = spawn_real_deploy_tunnel_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                agent_tok,
                Arc::clone(&gate_started),
                Arc::clone(&gate_release),
                Arc::clone(&pause_on_build),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &admin_jwt, ws, node_id).await;

            // Create GitHub + GitLab providers.
            let (gh_id, gh_wh_secret) = create_github_provider(
                &client,
                &base,
                &state,
                ws,
                admin,
                &admin_jwt,
                "Gov GH",
            )
            .await;
            let gl_su = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                "Gov GL",
            )
            .await;
            let (st, gl_body, _) = send_json_step_up(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin_jwt,
                ws,
                Some(&gl_su),
                Some(json!({
                    "name": "Gov GL",
                    "provider_kind": "gitlab",
                    "api_base_url": "https://gitlab.com/api/v4",
                    "auth_token": synth_pat("gl"),
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create gitlab provider failed: {gl_body}");
            let gl_id = Uuid::parse_str(gl_body["data"]["id"].as_str().unwrap()).unwrap();
            let gl_wh_secret = gl_body["data"]["webhook_secret"].as_str().unwrap().to_owned();

            // (a) `replay_delivery` segregation for `require_approval=true` & `allow_bind_mounts=true`
            // paired with non-gated sibling apps (ordered FIRST by created_at ASC!).
            let (st, sib1) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Mix Normal",
                    "slug": "mix-normal",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/gov",
                    "repo_url": "https://github.com/acme/gov.git",
                    "branch": "main",
                    "watch_paths": ["mix/**"],
                    "auto_deploy": false
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let mix_normal_id = Uuid::parse_str(sib1["data"]["id"].as_str().unwrap()).unwrap();

            let (st, gated_req) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Mix Approval",
                    "slug": "mix-approval",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/gov",
                    "repo_url": "https://github.com/acme/gov.git",
                    "branch": "main",
                    "watch_paths": ["mix/**"],
                    "auto_deploy": false,
                    "require_approval": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let mix_approval_id = Uuid::parse_str(gated_req["data"]["id"].as_str().unwrap()).unwrap();

            let (st, sib2) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Priv Normal",
                    "slug": "priv-normal",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/gov",
                    "repo_url": "https://github.com/acme/gov.git",
                    "branch": "main",
                    "watch_paths": ["priv/**"],
                    "auto_deploy": false
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let priv_normal_id = Uuid::parse_str(sib2["data"]["id"].as_str().unwrap()).unwrap();

            let (st, priv_app) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "Priv Bind",
                    "slug": "priv-bind",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/gov",
                    "repo_url": "https://github.com/acme/gov.git",
                    "branch": "main",
                    "watch_paths": ["priv/**"],
                    "auto_deploy": false
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let priv_bind_id = Uuid::parse_str(priv_app["data"]["id"].as_str().unwrap()).unwrap();
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let res = sqlx::query(
                    "UPDATE deploy_apps SET allow_bind_mounts = true WHERE workspace_id = $1 AND id = $2",
                )
                .bind(ws.as_uuid())
                .bind(priv_bind_id)
                .execute(&mut *tx)
                .await
                .unwrap();
                assert_eq!(res.rows_affected(), 1);
                tx.commit().await.unwrap();
            }

            for (del_key, path, normal_id, gated_id) in [
                ("del-gov-req", "mix/a.rs", mix_normal_id, mix_approval_id),
                ("del-gov-priv", "priv/a.rs", priv_normal_id, priv_bind_id),
            ] {
                let body = serde_json::to_vec(&json!({
                    "ref": "refs/heads/main",
                    "after": "6666666666666666666666666666666666666666",
                    "repository": { "full_name": "acme/gov" },
                    "commits": [{ "added": [path], "modified": [], "removed": [] }]
                }))
                .unwrap();
                let resp = client
                    .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                    .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &body))
                    .header("x-github-event", "push")
                    .header("x-github-delivery", del_key)
                    .body(body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(resp.status(), StatusCode::OK);
                let del_id = Uuid::parse_str(
                    resp.json::<Value>().await.unwrap()["data"]["delivery_id"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap();

                // Replay WITHOUT Step-Up / 4-Eyes MUST fail with 403 and spawn ZERO sibling deploys!
                let (st, err_body) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/git-hub/deliveries/{del_id}/replay"),
                    &admin_jwt,
                    ws,
                    None,
                )
                .await;
                assert_eq!(
                    st,
                    StatusCode::FORBIDDEN,
                    "replay hitting gated app ({del_key}) without 4-eyes must return 403, got {st}: {err_body}"
                );
                assert!(
                    list_app_release_ids(&app, ws, normal_id).await.is_empty(),
                    "non-gated sibling app MUST NOT be partially deployed on rejected replay ({del_key})"
                );
                assert!(
                    list_app_release_ids(&app, ws, gated_id).await.is_empty(),
                    "gated app MUST NOT be deployed on rejected replay ({del_key})"
                );
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let audit_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM audit_events \
                     WHERE workspace_id = $1 AND action = 'git_hub.delivery.replayed' AND target_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(del_id.to_string())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(audit_cnt, 0, "rejected replay must not emit replayed audit");
            }

            // (e) GitLab `Tag Push Hook` triggers `tag_pattern` app; deleted-ref push is `ignored`.
            let (st, gl_app) = create_deploy_app(
                &client,
                &base,
                &admin_jwt,
                ws,
                json!({
                    "name": "GitLab Tag App",
                    "slug": "gitlab-tag-app",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gl_id,
                    "repo_full_name": "acme/gl-tags",
                    "repo_url": "https://gitlab.com/acme/gl-tags.git",
                    "branch": "main",
                    "tag_pattern": "gl-v*",
                    "auto_deploy": true
                }),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let gl_app_id = Uuid::parse_str(gl_app["data"]["id"].as_str().unwrap()).unwrap();

            let gl_tag_body = serde_json::to_vec(&json!({
                "object_kind": "tag_push",
                "ref": "refs/tags/gl-v1.0.0",
                "after": "7777777777777777777777777777777777777777",
                "checkout_sha": "7777777777777777777777777777777777777777",
                "project": { "path_with_namespace": "acme/gl-tags" },
                "user_username": "release-bot"
            }))
            .unwrap();
            let gl_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gl_id}/ingest"))
                .header("x-gitlab-token", &gl_wh_secret)
                .header("x-gitlab-event", "Tag Push Hook")
                .header("x-gitlab-event-uuid", "gl-tag-1")
                .body(gl_tag_body)
                .send()
                .await
                .unwrap();
            assert_eq!(gl_resp.status(), StatusCode::ACCEPTED);
            let gl_rels = list_app_release_ids(&app, ws, gl_app_id).await;
            assert_eq!(gl_rels.len(), 1, "GitLab Tag Push Hook must trigger gl-v* app");
            assert_eq!(wait_release_terminal(&app, ws, gl_rels[0]).await, "succeeded");

            // Deleted-ref push (GitLab all-zero `after` & GitHub `deleted: true`) MUST be recorded
            // as `ignored`, spawn 0 releases, open 0 windows, and reject replay with 400!
            let gl_del_body = serde_json::to_vec(&json!({
                "object_kind": "tag_push",
                "ref": "refs/tags/gl-v1.0.0",
                "after": "0000000000000000000000000000000000000000",
                "checkout_sha": null,
                "project": { "path_with_namespace": "acme/gl-tags" },
                "commits": []
            }))
            .unwrap();
            let gl_del_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gl_id}/ingest"))
                .header("x-gitlab-token", &gl_wh_secret)
                .header("x-gitlab-event", "Tag Push Hook")
                .header("x-gitlab-event-uuid", "gl-tag-del-1")
                .body(gl_del_body)
                .send()
                .await
                .unwrap();
            assert_eq!(gl_del_resp.status(), StatusCode::OK);
            let gl_del_json: Value = gl_del_resp.json().await.unwrap();
            assert_eq!(gl_del_json["data"]["status"], "ignored");
            let gl_del_id =
                Uuid::parse_str(gl_del_json["data"]["delivery_id"].as_str().unwrap()).unwrap();
            assert_eq!(
                list_app_release_ids(&app, ws, gl_app_id).await.len(),
                1,
                "deleted tag push must NOT trigger a new release"
            );
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/deliveries/{gl_del_id}/replay"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(
                st,
                StatusCode::BAD_REQUEST,
                "replaying deleted-ref delivery must return 400"
            );

            // (d) `cancel_deploy_release` cancels `auto_deploy` maintenance window;
            // `reconcile_stale_deploy_releases_with_cutoff` cancels stale window ONLY when no
            // newer active release exists for that app!
            pause_on_build.store(true, Ordering::SeqCst);
            let (st, trig_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps/{mix_normal_id}/deploy"),
                &admin_jwt,
                ws,
                Some(json!({})),
            )
            .await;
            assert_eq!(st, StatusCode::ACCEPTED, "trigger deploy failed: {trig_body}");
            let cancel_rid =
                Uuid::parse_str(trig_body["data"]["id"].as_str().unwrap()).unwrap();
            tokio::time::timeout(Duration::from_secs(5), gate_started.notified())
                .await
                .expect("agent must start paused build");

            // Confirm an active (non-cancelled) `auto_deploy` window exists mid-deploy.
            let open_before_cancel: i64 = {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_maintenance_windows \
                     WHERE workspace_id = $1 AND scope_kind = 'deploy_app' \
                       AND source_kind = 'auto_deploy' AND scope_target_id = $2 \
                       AND cancelled_at IS NULL",
                )
                .bind(ws.as_uuid())
                .bind(mix_normal_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                cnt
            };
            assert_eq!(open_before_cancel, 1, "active deploy must have open auto_deploy window");

            let (st, cancel_body) = send_json(
                &client,
                Method::POST,
                &format!(
                    "{base}/api/v1/deploy/apps/{mix_normal_id}/releases/{cancel_rid}/cancel"
                ),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "cancel_deploy_release failed: {cancel_body}");
            assert_eq!(cancel_body["data"]["status"], "cancelled");
            let open_after_cancel: i64 = {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM alert_maintenance_windows \
                     WHERE workspace_id = $1 AND scope_kind = 'deploy_app' \
                       AND source_kind = 'auto_deploy' AND scope_target_id = $2 \
                       AND cancelled_at IS NULL",
                )
                .bind(ws.as_uuid())
                .bind(mix_normal_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                cnt
            };
            assert_eq!(
                open_after_cancel, 0,
                "cancel_deploy_release must atomically cancel open auto_deploy window"
            );
            pause_on_build.store(false, Ordering::SeqCst);
            gate_release.notify_waiters();

            // Reconciler Case 1: stale release with NO newer active release -> cancels `auto_deploy` window.
            let stale_only_rel = Uuid::new_v4();
            let stale_only_mw = Uuid::new_v4();
            let stale_with_active_rel = Uuid::new_v4();
            let newer_active_rel = Uuid::new_v4();
            let preserved_mw = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                sqlx::query(
                    "INSERT INTO deploy_releases \
                     (id, workspace_id, app_id, release_number, trigger_kind, status, branch, started_at) \
                     VALUES ($1, $2, $3, 901, 'manual', 'building', 'main', NOW() - INTERVAL '2 hours')",
                )
                .bind(stale_only_rel)
                .bind(ws.as_uuid())
                .bind(priv_normal_id)
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO alert_maintenance_windows \
                     (id, workspace_id, name, scope_kind, scope_target_id, source_kind, \
                      starts_at, ends_at, duration_secs, created_by) \
                     VALUES ($1, $2, 'Stale MW', 'deploy_app', $3, 'auto_deploy', \
                             NOW() - INTERVAL '1 hour', NOW() + INTERVAL '1 hour', 900, $4)",
                )
                .bind(stale_only_mw)
                .bind(ws.as_uuid())
                .bind(priv_normal_id)
                .bind(admin.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();

                // Reconciler Case 2: stale release PLUS a newer active release on the SAME app ->
                // reconciler marks stale release failed while PRESERVING the active release's window!
                sqlx::query(
                    "INSERT INTO deploy_releases \
                     (id, workspace_id, app_id, release_number, trigger_kind, status, branch, started_at) \
                     VALUES ($1, $2, $3, 902, 'manual', 'building', 'main', NOW() - INTERVAL '2 hours'), \
                            ($4, $2, $3, 903, 'manual', 'deploying', 'main', NOW())",
                )
                .bind(stale_with_active_rel)
                .bind(ws.as_uuid())
                .bind(gl_app_id)
                .bind(newer_active_rel)
                .execute(&mut *tx)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO alert_maintenance_windows \
                     (id, workspace_id, name, scope_kind, scope_target_id, source_kind, \
                      starts_at, ends_at, duration_secs, created_by) \
                     VALUES ($1, $2, 'Active MW', 'deploy_app', $3, 'auto_deploy', \
                             NOW(), NOW() + INTERVAL '1 hour', 900, $4)",
                )
                .bind(preserved_mw)
                .bind(ws.as_uuid())
                .bind(gl_app_id)
                .bind(admin.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let reconciled = reconcile_stale_deploy_releases_with_cutoff(
                &state,
                ws,
                Duration::from_secs(60),
            )
            .await
            .unwrap();
            assert_eq!(reconciled, 2, "both stale releases must be reconciled");

            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            let stale_mw_cancelled: bool = sqlx::query_scalar(
                "SELECT cancelled_at IS NOT NULL FROM alert_maintenance_windows \
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(ws.as_uuid())
            .bind(stale_only_mw)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let preserved_mw_open: bool = sqlx::query_scalar(
                "SELECT cancelled_at IS NULL FROM alert_maintenance_windows \
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(ws.as_uuid())
            .bind(preserved_mw)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert!(
                stale_mw_cancelled,
                "reconciler must cancel auto_deploy window when no active release remains"
            );
            assert!(
                preserved_mw_open,
                "reconciler MUST NOT cancel auto_deploy window while a newer active release is running"
            );

            shutdown.cancel();
            let _ = tokio::join!(cp_h, agent_h);
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin]),
    )
    .await;
}

// =============================================================================
// CLASS 3 — Concurrent `POST /api/v1/git-hub/deliveries/{id}/replay` Race &
//           Idempotency Guard (0 Deadlocks, 0 Panics, Single Winner)
// =============================================================================

#[tokio::test]
async fn stage9_m2_class3_concurrent_replay_idempotency_and_no_deadlock() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s9m2c3_{ws}@test.local"), "admin")
                .await
                .unwrap();
            let (node_id, agent_tok) =
                create_test_node(&app, ws, "s9m2-c3-node", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let state = build_stage9_m2_state(app.clone(), &app_url);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let shutdown = CancellationToken::new();
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            let gate_started = Arc::new(Notify::new());
            let gate_release = Arc::new(Notify::new());
            let pause_on_build = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let agent_h = spawn_real_deploy_tunnel_agent(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                agent_tok,
                Arc::clone(&gate_started),
                Arc::clone(&gate_release),
                Arc::clone(&pause_on_build),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &admin_jwt, ws, node_id).await;

            let (gh_id, gh_wh_secret) = create_github_provider(
                &client,
                &base,
                &state,
                ws,
                admin,
                &admin_jwt,
                "Race GH",
            )
            .await;

            let mut app_ids = Vec::new();
            for (name, slug, path) in [
                ("Race A", "race-a", "a/**"),
                ("Race B", "race-b", "b/**"),
            ] {
                let (st, body) = create_deploy_app(
                    &client,
                    &base,
                    &admin_jwt,
                    ws,
                    json!({
                        "name": name,
                        "slug": slug,
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "git_provider_id": gh_id,
                        "repo_full_name": "acme/race",
                        "repo_url": "https://github.com/acme/race.git",
                        "branch": "main",
                        "watch_paths": [path],
                        "auto_deploy": true
                    }),
                )
                .await;
                assert_eq!(st, StatusCode::CREATED);
                app_ids.push(Uuid::parse_str(body["data"]["id"].as_str().unwrap()).unwrap());
            }

            let push_body = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": "5555555555555555555555555555555555555555",
                "repository": { "full_name": "acme/race" },
                "sender": { "login": "bot" },
                "commits": [{ "id": "5555555555555555555555555555555555555555", "added": ["a/1.rs", "b/2.rs"], "modified": [], "removed": [] }]
            }))
            .unwrap();
            let wh_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &push_body))
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-race-1")
                .body(push_body)
                .send()
                .await
                .unwrap();
            assert_eq!(wh_resp.status(), StatusCode::ACCEPTED);
            let wh_json: Value = wh_resp.json().await.unwrap();
            let delivery_id =
                Uuid::parse_str(wh_json["data"]["delivery_id"].as_str().unwrap()).unwrap();

            for &aid in &app_ids {
                let rels = list_app_release_ids(&app, ws, aid).await;
                assert_eq!(rels.len(), 1);
                assert_eq!(wait_release_terminal(&app, ws, rels[0]).await, "succeeded");
            }

            // Pause agent builds so concurrent replay requests race against an in-flight replay + leases.
            pause_on_build.store(true, Ordering::SeqCst);
            let futs = (0..8).map(|_| {
                let c = client.clone();
                let url = format!("{base}/api/v1/git-hub/deliveries/{delivery_id}/replay");
                let jwt = admin_jwt.clone();
                async move { send_json(&c, Method::POST, &url, &jwt, ws, None).await }
            });
            let results = join_all(futs).await;

            // Release both paused builds.
            pause_on_build.store(false, Ordering::SeqCst);
            gate_release.notify_waiters();

            let accepted = results
                .iter()
                .filter(|(st, _)| *st == StatusCode::ACCEPTED)
                .count();
            let conflicts = results
                .iter()
                .filter(|(st, _)| *st == StatusCode::CONFLICT)
                .count();
            let server_errors = results.iter().filter(|(st, _)| st.is_server_error()).count();
            assert_eq!(server_errors, 0, "concurrent replay must produce zero 5xx: {results:?}");
            assert_eq!(accepted, 1, "exactly 1 concurrent replay must win: {results:?}");
            assert_eq!(conflicts, 7, "remaining 7 concurrent replays must get 409 Conflict: {results:?}");

            for &aid in &app_ids {
                let rels = list_app_release_ids(&app, ws, aid).await;
                assert_eq!(
                    rels.len(),
                    2,
                    "each matched app must gain exactly 1 replay release (no duplicates)"
                );
                // Ensure second release finishes cleanly
                gate_release.notify_waiters();
                let _ = wait_release_terminal(&app, ws, rels[1]).await;
            }

            shutdown.cancel();
            let _ = tokio::join!(cp_h, agent_h);
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin]),
    )
    .await;
}
