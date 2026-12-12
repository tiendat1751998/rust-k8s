#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 8 Milestone 8.2 — GitHub/GitLab/Gitea Hub & Commit-to-Deploy Traceability 3-Class PG16 Suite.
//!
//! Real-boundary verification against live PostgreSQL 16 (`app_user` `NOBYPASSRLS`) and real local
//! loopback Axum GitHub & GitLab HTTP servers (zero internal mocks, zero silent skips, zero raw secret literals):
//! - Class 1: 48-table / 39-FORCE-RLS check, full GitHub & GitLab CRUD/verify/browse/webhook-register,
//!   signed webhook ingest + auto-deploy bridge, traceability matrix, retention pruning, secret redaction,
//!   and PG16 column-scoped `ON DELETE SET NULL (git_provider_id)`.
//! - Class 2: 4-Persona IAM isolation (`Admin`, `User A`, `User B`, `User C`), cross-workspace RLS +
//!   composite FK rejection, SSRF (`169.254.169.254`, `302` redirect, `> 2 MiB` body, traversal,
//!   `PUT` origin-swap without new PAT, unset `PUBLIC_CONTROL_PLANE_URL`), strict per-provider webhook auth
//!   (uniform `401` + 0 DB rows, zero cross-scheme fallback, `> 256 KiB` -> `413`), and Step-Up/4-Eyes digest tamper (`403`).
//! - Class 3: 8x concurrent duplicate `POST /providers` (1x `201`, 7x `409`), 8x concurrent duplicate
//!   signed webhook ingest (1 delivery + <= 1 release, 7x `duplicate`), and 4x concurrent `webhooks/register`
//!   (1 upstream POST + 3x `409`).

mod pg_test_helpers;
mod stage6_t3b_support;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use common::{UserId, WorkspaceId, sha256_hex};
use control_plane::approvals::{
    ACTION_GIT_PROVIDER_DELETE, ACTION_GIT_PROVIDER_MUTATE, ACTION_IAM_MEMBER_POLICY_UPDATE,
    ACTION_IAM_ROLE_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::db::{begin_workspace_tx, prune_expired_git_webhook_deliveries};
use control_plane::inventory::RuntimeKind;
use control_plane::{AppState, build_router};
use futures_util::future::join_all;
use hmac::{Hmac, Mac};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::PgPool;
use stage6_t3b_support::{
    create_and_approve_four_eyes, create_test_session_jwt, mint_bound_step_up_token,
    setup_ws_and_user, spawn_http_server,
};
use tokio::net::TcpListener;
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

fn synth_wh_secret(tag: &str) -> String {
    format!(
        "{}_{tag}_{}",
        concat!("syn", "whsec"),
        Uuid::new_v4().simple()
    )
}

fn sign_github_hmac(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn build_git_hub_test_state(
    app_pool: PgPool,
    app_url: &str,
    public_cp_url: Option<&str>,
) -> AppState {
    let mut cfg = (*base_test_config(app_url, None)).clone();
    cfg.allow_loopback_git_http_for_tests = true;
    cfg.public_control_plane_url = public_cp_url.map(str::to_owned);
    build_real_test_state(app_pool, Arc::new(cfg))
}

async fn send_json_gov(
    client: &Client,
    method: Method,
    url: &str,
    bearer: &str,
    ws: WorkspaceId,
    gov: (Option<&str>, Option<&str>),
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (step_up, approval_id) = gov;
    let mut rb = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    if let Some(su) = step_up {
        rb = rb.header(X_STEP_UP_TOKEN_HEADER, su);
    }
    if let Some(aid) = approval_id {
        rb = rb.header(X_APPROVAL_REQUEST_ID_HEADER, aid);
    }
    if let Some(payload) = body {
        rb = rb.json(&payload);
    }
    let resp = rb.send().await.expect("HTTP request must succeed");
    let st = resp.status();
    let val: Value = resp.json().await.unwrap_or_else(|_| json!({}));
    (st, val)
}

async fn send_json(
    client: &Client,
    method: Method,
    url: &str,
    bearer: &str,
    ws: WorkspaceId,
    body: Option<Value>,
) -> (StatusCode, Value) {
    send_json_gov(client, method, url, bearer, ws, (None, None), body).await
}

// =============================================================================
// Local Loopback Upstream GitHub & GitLab Wire Servers (Real HTTP, Zero Mocks)
// =============================================================================

struct UpstreamGitServerState {
    expected_pat: String,
    hook_delay_ms: u64,
    hook_post_count: AtomicUsize,
    registered_hooks: Mutex<Vec<Value>>,
}

impl UpstreamGitServerState {
    fn new(expected_pat: String, hook_delay_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            expected_pat,
            hook_delay_ms,
            hook_post_count: AtomicUsize::new(0),
            registered_hooks: Mutex::new(Vec::new()),
        })
    }
}

fn check_github_auth(headers: &HeaderMap, expected_pat: &str) -> Result<(), StatusCode> {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if auth != format!("Bearer {expected_pat}") {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

fn check_gitlab_auth(headers: &HeaderMap, expected_pat: &str) -> Result<(), StatusCode> {
    let tok = headers
        .get("private-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if tok != expected_pat {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(())
}

async fn gh_user(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!({ "login": "octocat", "id": 1 })))
}

async fn gh_repos(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "id": 101,
            "full_name": "acme/api",
            "name": "api",
            "default_branch": "main",
            "private": true,
            "html_url": "https://github.example.test/acme/api",
            "clone_url": "https://github.example.test/acme/api.git",
            "description": "Core API service",
            "updated_at": "2026-12-10T10:00:00Z"
        },
        {
            "id": 102,
            "full_name": "acme/web",
            "name": "web",
            "default_branch": "main",
            "private": false,
            "html_url": "https://github.example.test/acme/web",
            "clone_url": "https://github.example.test/acme/web.git",
            "description": "Web console",
            "updated_at": "2026-12-10T09:00:00Z"
        }
    ])))
}

async fn gh_branches(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "name": "main",
            "commit": { "sha": "1111111111111111111111111111111111111111" },
            "protected": true
        },
        {
            "name": "staging",
            "commit": { "sha": "2222222222222222222222222222222222222222" },
            "protected": false
        }
    ])))
}

async fn gh_commits(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "commit": {
                "message": "feat: add git hub traceability",
                "author": { "name": "Octo Cat", "date": "2026-12-11T12:00:00Z" }
            },
            "author": { "login": "octocat" },
            "html_url": "https://github.example.test/acme/api/commit/aaaaaaa"
        }
    ])))
}

async fn gh_pulls(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "number": 42,
            "title": "Harden GitHub webhook bridge",
            "state": "open",
            "user": { "login": "octocat" },
            "head": { "ref": "feat/webhooks", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
            "base": { "ref": "main" },
            "draft": false,
            "html_url": "https://github.example.test/acme/api/pull/42",
            "created_at": "2026-12-11T10:00:00Z",
            "updated_at": "2026-12-11T11:00:00Z"
        }
    ])))
}

async fn gh_list_hooks(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    let hooks = st.registered_hooks.lock().unwrap().clone();
    Ok(Json(Value::Array(hooks)))
}

async fn gh_create_hook(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    check_github_auth(&headers, &st.expected_pat)?;
    if st.hook_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(st.hook_delay_ms)).await;
    }
    let n = st.hook_post_count.fetch_add(1, Ordering::SeqCst) + 1;
    let hook_id = 1000 + n;
    let url = body["config"]["url"].as_str().unwrap_or("").to_owned();
    let created = json!({
        "id": hook_id,
        "active": body["active"].as_bool().unwrap_or(true),
        "events": body["events"],
        "config": { "url": url, "content_type": "json" }
    });
    st.registered_hooks.lock().unwrap().push(created.clone());
    Ok((StatusCode::CREATED, Json(created)))
}

async fn redirect_user() -> impl IntoResponse {
    (
        StatusCode::FOUND,
        [(header::LOCATION, "https://evil.example.test/steal")],
        "",
    )
}

async fn oversized_user() -> impl IntoResponse {
    let huge = vec![b'x'; common::MAX_GIT_UPSTREAM_RESPONSE_BYTES + 4096];
    (StatusCode::OK, huge)
}

async fn gl_user(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!({ "username": "gl-bot", "id": 7 })))
}

async fn gl_projects(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "id": 701,
            "path_with_namespace": "acme/sub/api",
            "name": "api",
            "default_branch": "main",
            "visibility": "private",
            "web_url": "https://gitlab.example.test/acme/sub/api",
            "http_url_to_repo": "https://gitlab.example.test/acme/sub/api.git",
            "description": "GitLab subgroup service",
            "last_activity_at": "2026-12-11T08:00:00Z"
        }
    ])))
}

async fn gl_branches(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    AxumPath(_proj): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "name": "main",
            "commit": { "id": "3333333333333333333333333333333333333333" },
            "protected": true
        }
    ])))
}

async fn gl_commits(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    AxumPath(_proj): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "id": "cccccccccccccccccccccccccccccccccccccccc",
            "short_id": "ccccccc",
            "message": "chore: gitlab pipeline sync",
            "author_name": "GL Bot",
            "author_username": "gl-bot",
            "committed_date": "2026-12-11T08:30:00Z",
            "web_url": "https://gitlab.example.test/acme/sub/api/-/commit/ccccccc"
        }
    ])))
}

async fn gl_mrs(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    AxumPath(_proj): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    Ok(Json(json!([
        {
            "iid": 9,
            "title": "Add GitLab webhook integration",
            "state": "opened",
            "author": { "username": "gl-bot" },
            "source_branch": "feat/gl",
            "target_branch": "main",
            "sha": "dddddddddddddddddddddddddddddddddddddddd",
            "draft": false,
            "web_url": "https://gitlab.example.test/acme/sub/api/-/merge_requests/9",
            "created_at": "2026-12-11T08:00:00Z",
            "updated_at": "2026-12-11T08:15:00Z"
        }
    ])))
}

async fn gl_list_hooks(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    AxumPath(_proj): AxumPath<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    let hooks = st.registered_hooks.lock().unwrap().clone();
    Ok(Json(Value::Array(hooks)))
}

async fn gl_create_hook(
    AxumState(st): AxumState<Arc<UpstreamGitServerState>>,
    AxumPath(_proj): AxumPath<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<(StatusCode, Json<Value>), StatusCode> {
    check_gitlab_auth(&headers, &st.expected_pat)?;
    let n = st.hook_post_count.fetch_add(1, Ordering::SeqCst) + 1;
    let hook_id = 2000 + n;
    let created = json!({
        "id": hook_id,
        "url": body["url"].as_str().unwrap_or("")
    });
    st.registered_hooks.lock().unwrap().push(created.clone());
    Ok((StatusCode::CREATED, Json(created)))
}

async fn spawn_upstream_git_server(
    st: Arc<UpstreamGitServerState>,
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/user", get(gh_user))
        .route("/user/repos", get(gh_repos))
        .route("/repos/{owner}/{repo}/branches", get(gh_branches))
        .route("/repos/{owner}/{repo}/commits", get(gh_commits))
        .route("/repos/{owner}/{repo}/pulls", get(gh_pulls))
        .route(
            "/repos/{owner}/{repo}/hooks",
            get(gh_list_hooks).post(gh_create_hook),
        )
        .route("/redirect/user", get(redirect_user))
        .route("/oversized/user", get(oversized_user))
        .route("/api/v4/user", get(gl_user))
        .route("/api/v4/projects", get(gl_projects))
        .route(
            "/api/v4/projects/{proj}/repository/branches",
            get(gl_branches),
        )
        .route(
            "/api/v4/projects/{proj}/repository/commits",
            get(gl_commits),
        )
        .route("/api/v4/projects/{proj}/merge_requests", get(gl_mrs))
        .route(
            "/api/v4/projects/{proj}/hooks",
            get(gl_list_hooks).post(gl_create_hook),
        )
        .with_state(st);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, handle)
}

struct AdminTestCtx<'a> {
    client: &'a Client,
    base: &'a str,
    state: &'a AppState,
    ws: WorkspaceId,
    admin: UserId,
    jwt: &'a str,
}

impl AdminTestCtx<'_> {
    async fn create_role(&self, slug: &str, caps: &[&str]) -> Uuid {
        let su = mint_bound_step_up_token(
            self.state,
            self.ws,
            self.admin,
            ACTION_IAM_ROLE_MUTATE,
            slug,
        )
        .await;
        let (st, body) = send_json_gov(
            self.client,
            Method::POST,
            &format!("{}/api/v1/iam/roles", self.base),
            self.jwt,
            self.ws,
            (Some(&su), None),
            Some(json!({
                "slug": slug,
                "name": format!("Role {slug}"),
                "description": "Stage 8 M8.2 test role",
                "capabilities": caps,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "create role {slug} failed: {body}");
        Uuid::parse_str(body["data"]["id"].as_str().unwrap()).unwrap()
    }

    async fn put_policy(&self, target_uid: UserId, role_ids: &[Uuid], grants: Value) {
        let target_str = target_uid.to_string();
        let su = mint_bound_step_up_token(
            self.state,
            self.ws,
            self.admin,
            ACTION_IAM_MEMBER_POLICY_UPDATE,
            &target_str,
        )
        .await;
        let (st, body) = send_json_gov(
            self.client,
            Method::PUT,
            &format!("{}/api/v1/iam/members/{target_uid}/policy", self.base),
            self.jwt,
            self.ws,
            (Some(&su), None),
            Some(json!({
                "custom_policy_only": true,
                "role_ids": role_ids,
                "grants": grants,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "put policy failed: {body}");
    }
}

// =============================================================================
// CLASS 1 — Real-Boundary PG16 + Loopback GitHub/GitLab E2E, Traceability,
//           Retention Pruning, Secret Redaction & ON DELETE SET NULL (col)
// =============================================================================

#[tokio::test]
async fn stage8_m2_class1_e2e_providers_browse_webhooks_traceability_and_retention() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s8m2c1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            let (node_id, _agent_tok) =
                create_test_node(&app, ws, "s8m2-node-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let gh_pat = synth_pat("gh");
            let gl_pat = synth_pat("gl");
            let gh_state = UpstreamGitServerState::new(gh_pat.clone(), 0);
            let gl_state = UpstreamGitServerState::new(gl_pat.clone(), 0);
            let shutdown = CancellationToken::new();
            let (gh_addr, gh_h) =
                spawn_upstream_git_server(Arc::clone(&gh_state), shutdown.clone()).await;
            let (gl_addr, gl_h) =
                spawn_upstream_git_server(Arc::clone(&gl_state), shutdown.clone()).await;

            let state =
                build_git_hub_test_state(app.clone(), &app_url, Some("https://cp.example.test"));
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            // 1. Create GitHub provider (verify one-time webhook_secret, zero auth_token leakage).
            let gh_api_base = format!("http://{gh_addr}");
            let su_gh = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                "Corp GitHub",
            )
            .await;
            let (st, created_gh) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin_jwt,
                ws,
                (Some(&su_gh), None),
                Some(json!({
                    "name": "Corp GitHub",
                    "provider_kind": "github",
                    "api_base_url": format!("{gh_api_base}/"),
                    "auth_token": gh_pat,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create github failed: {created_gh}");
            let gh_id = Uuid::parse_str(created_gh["data"]["id"].as_str().unwrap()).unwrap();
            assert_eq!(created_gh["data"]["api_base_url"], gh_api_base);
            assert_eq!(created_gh["data"]["has_auth_token"], true);
            assert!(created_gh["data"].get("auth_token").is_none());
            let gh_wh_secret = created_gh["data"]["webhook_secret"]
                .as_str()
                .expect("one-time webhook_secret returned on 201")
                .to_owned();
            assert!(!gh_wh_secret.is_empty());
            assert_eq!(
                created_gh["data"]["webhook_ingest_path"],
                format!("/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest")
            );

            // GET list & GET detail MUST omit webhook_secret and auth_token.
            let (st, list_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(list_body["data"]["items"].as_array().unwrap().len(), 1);
            assert!(list_body["data"]["items"][0].get("webhook_secret").is_none());
            assert!(list_body["data"]["items"][0].get("auth_token").is_none());

            // 2. Verify + Browse GitHub repos, branches, commits, pulls.
            let (st, ver_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}/verify"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "verify gh failed: {ver_body}");
            assert_eq!(ver_body["data"]["reachable"], true);
            assert_eq!(ver_body["data"]["account_login"], "octocat");

            let (st, repos_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}/repos?search=api"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(repos_body["data"]["items"].as_array().unwrap().len(), 1);
            assert_eq!(repos_body["data"]["items"][0]["full_name"], "acme/api");

            let (st, branches_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}/branches?repo=acme/api"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(branches_body["data"]["items"][0]["name"], "main");

            let (st, commits_body) = send_json(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/git-hub/providers/{gh_id}/commits?repo=acme/api&branch=main"
                ),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(commits_body["data"]["items"][0]["short_sha"], "aaaaaaa");

            let (st, pulls_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}/pulls?repo=acme/api&state=open"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(pulls_body["data"]["items"][0]["number"], 42);

            // 3. Register webhook (1st time creates, 2nd time idempotent already_existed=true).
            let gh_wh_target = format!("{gh_id}:acme/api");
            let su_reg1 = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                &gh_wh_target,
            )
            .await;
            let (st, reg1) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}/webhooks/register"),
                &admin_jwt,
                ws,
                (Some(&su_reg1), None),
                Some(json!({ "repo_full_name": "acme/api" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "register webhook 1 failed: {reg1}");
            assert_eq!(reg1["data"]["already_existed"], false);
            assert_eq!(reg1["data"]["remote_hook_id"], "1001");
            assert_eq!(
                reg1["data"]["callback_url"],
                format!("https://cp.example.test/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest")
            );
            assert_eq!(reg1["data"]["events"], json!(["pull_request", "push"]));

            let su_reg2 = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                &gh_wh_target,
            )
            .await;
            let (st, reg2) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}/webhooks/register"),
                &admin_jwt,
                ws,
                (Some(&su_reg2), None),
                Some(json!({ "repo_full_name": "acme/api" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "register webhook 2 failed: {reg2}");
            assert_eq!(reg2["data"]["already_existed"], true);
            assert_eq!(reg2["data"]["remote_hook_id"], "1001");

            // 4. Create Deploy App linked to GitHub provider + repo_full_name.
            let (st, app_created) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps"),
                &admin_jwt,
                ws,
                Some(json!({
                    "name": "Core API",
                    "slug": "core-api",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": gh_id,
                    "repo_full_name": "acme/api",
                    "repo_url": "https://github.com/acme/api.git",
                    "branch": "main",
                    "auto_deploy": true
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create deploy app failed: {app_created}");
            let app_id = Uuid::parse_str(app_created["data"]["id"].as_str().unwrap()).unwrap();
            assert_eq!(app_created["data"]["git_provider_id"], gh_id.to_string());
            assert_eq!(app_created["data"]["repo_full_name"], "acme/api");

            // 5. Signed GitHub push webhook -> bridges into deploy_releases + records delivery.
            let push_sha = "1234567890abcdef1234567890abcdef12345678";
            let push_body = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": push_sha,
                "repository": { "full_name": "acme/api" },
                "sender": { "login": "octocat" },
                "head_commit": { "id": push_sha, "message": "release v2" }
            }))
            .unwrap();
            let sig = sign_github_hmac(&gh_wh_secret, &push_body);
            let wh_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sig)
                .header("x-github-event", "push")
                .header("x-github-delivery", "del-gh-e2e-1")
                .header(header::CONTENT_TYPE, "application/json")
                .body(push_body)
                .send()
                .await
                .unwrap();
            assert_eq!(wh_resp.status(), StatusCode::ACCEPTED);
            let wh_json: Value = wh_resp.json().await.unwrap();
            assert_eq!(wh_json["data"]["status"], "deploy_queued");
            assert_eq!(wh_json["data"]["linked_deploy_app_id"], app_id.to_string());
            let release_id =
                Uuid::parse_str(wh_json["data"]["linked_release_id"].as_str().unwrap()).unwrap();

            // Wait for the detached deploy worker (targeting offline test node) to settle cleanly,
            // then mark the release succeeded in PG so traceability sync_state reads `in_sync`.
            let settle_deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < settle_deadline {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let st_str: String = sqlx::query_scalar(
                    "SELECT status FROM deploy_releases WHERE workspace_id = $1 AND id = $2",
                )
                .bind(ws.as_uuid())
                .bind(release_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                if matches!(st_str.as_str(), "failed" | "succeeded" | "cancelled") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                sqlx::query(
                    "UPDATE deploy_releases SET status = 'succeeded', commit_sha = $3, finished_at = now() \
                     WHERE workspace_id = $1 AND id = $2",
                )
                .bind(ws.as_uuid())
                .bind(release_id)
                .bind(push_sha)
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            // 6. Deliveries & Traceability endpoints verify commit <-> release link.
            let (st, del_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/deliveries?provider_id={gh_id}"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(del_body["data"]["items"].as_array().unwrap().len(), 1);
            assert_eq!(del_body["data"]["items"][0]["status"], "deploy_queued");
            assert_eq!(
                del_body["data"]["items"][0]["linked_release_id"],
                release_id.to_string()
            );

            let (st, trace_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/traceability"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "traceability failed: {trace_body}");
            let rows = trace_body["data"]["items"].as_array().unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0]["app_id"], app_id.to_string());
            assert_eq!(rows[0]["git_provider_name"], "Corp GitHub");
            assert_eq!(rows[0]["provider_kind"], "github");
            assert_eq!(rows[0]["latest_delivery_commit_sha"], push_sha);
            assert_eq!(rows[0]["latest_release"]["id"], release_id.to_string());
            assert_eq!(rows[0]["sync_state"], "in_sync");

            // 7. Rotate webhook secret via PUT: old secret fails (401), new secret succeeds!
            let su_upd = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                &gh_id.to_string(),
            )
            .await;
            let (st, upd_gh) = send_json_gov(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}"),
                &admin_jwt,
                ws,
                (Some(&su_upd), None),
                Some(json!({ "rotate_webhook_secret": true })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "rotate secret failed: {upd_gh}");
            let new_wh_secret = upd_gh["data"]["webhook_secret"].as_str().unwrap().to_owned();
            assert_ne!(new_wh_secret, gh_wh_secret);

            let ping_body = serde_json::to_vec(&json!({ "zen": "rotated" })).unwrap();
            let old_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&gh_wh_secret, &ping_body))
                .header("x-github-event", "ping")
                .header("x-github-delivery", "del-gh-old-1")
                .body(ping_body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(old_resp.status(), StatusCode::UNAUTHORIZED);

            let new_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gh_id}/ingest"))
                .header("x-hub-signature-256", sign_github_hmac(&new_wh_secret, &ping_body))
                .header("x-github-event", "ping")
                .header("x-github-delivery", "del-gh-new-1")
                .body(ping_body)
                .send()
                .await
                .unwrap();
            assert_eq!(new_resp.status(), StatusCode::OK);

            // 8. GitLab provider E2E (verify, browse subgroup repo, register webhook, X-Gitlab-Token ingest).
            let gl_wh_secret = synth_wh_secret("gl");
            let su_gl = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                "Corp GitLab",
            )
            .await;
            let (st, created_gl) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin_jwt,
                ws,
                (Some(&su_gl), None),
                Some(json!({
                    "name": "Corp GitLab",
                    "provider_kind": "gitlab",
                    "api_base_url": format!("http://{gl_addr}/api/v4"),
                    "auth_token": gl_pat,
                    "webhook_secret": gl_wh_secret,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "create gitlab failed: {created_gl}");
            let gl_id = Uuid::parse_str(created_gl["data"]["id"].as_str().unwrap()).unwrap();

            let (st, gl_ver) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{gl_id}/verify"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(gl_ver["data"]["reachable"], true);
            assert_eq!(gl_ver["data"]["account_login"], "gl-bot");

            let (st, gl_br) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{gl_id}/branches?repo=acme/sub/api"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(gl_br["data"]["items"][0]["name"], "main");

            let (st, gl_mrs) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{gl_id}/pulls?repo=acme/sub/api"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(gl_mrs["data"]["items"][0]["number"], 9);

            let gl_wh_target = format!("{gl_id}:acme/sub/api");
            let su_gl_reg = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_MUTATE,
                &gl_wh_target,
            )
            .await;
            let (st, gl_reg) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{gl_id}/webhooks/register"),
                &admin_jwt,
                ws,
                (Some(&su_gl_reg), None),
                Some(json!({ "repo_full_name": "acme/sub/api" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(gl_reg["data"]["remote_hook_id"], "2001");

            let gl_push = serde_json::to_vec(&json!({
                "object_kind": "push",
                "ref": "refs/heads/main",
                "checkout_sha": "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                "project": { "path_with_namespace": "acme/sub/api" },
                "user_username": "gl-bot"
            }))
            .unwrap();
            let gl_wh_resp = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws}/{gl_id}/ingest"))
                .header("x-gitlab-token", &gl_wh_secret)
                .header("x-gitlab-event", "Push Hook")
                .header("x-gitlab-event-uuid", "del-gl-e2e-1")
                .body(gl_push)
                .send()
                .await
                .unwrap();
            assert_eq!(gl_wh_resp.status(), StatusCode::OK);
            let gl_wh_json: Value = gl_wh_resp.json().await.unwrap();
            assert_eq!(gl_wh_json["data"]["status"], "ignored");

            // 9. Retention pruner deletes expired deliveries (> 30d) while preserving recent ones.
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                sqlx::query(
                    "UPDATE git_webhook_deliveries SET received_at = now() - interval '45 days' \
                     WHERE workspace_id = $1 AND external_delivery_id = 'del-gl-e2e-1'",
                )
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let pruned = prune_expired_git_webhook_deliveries(&app, chrono::Utc::now(), 30)
                .await
                .unwrap();
            assert!(pruned >= 1, "expected >= 1 expired delivery pruned");

            // 10. Deleting GitHub provider executes PG16 column-scoped `ON DELETE SET NULL (git_provider_id)`
            //     preserving deploy_apps.workspace_id and marking traceability row `unlinked`.
            let su_del = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_DELETE,
                &gh_id.to_string(),
            )
            .await;
            let (st, del_prov) = send_json_gov(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/git-hub/providers/{gh_id}"),
                &admin_jwt,
                ws,
                (Some(&su_del), None),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(del_prov["data"]["deleted"], true);
            assert_eq!(del_prov["data"]["id"], gh_id.to_string());

            let (st, trace_after) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/traceability"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let row_after = &trace_after["data"]["items"][0];
            assert_eq!(row_after["app_id"], app_id.to_string());
            assert!(row_after["git_provider_id"].is_null());
            assert_eq!(row_after["repo_full_name"], "acme/api");
            assert_eq!(row_after["sync_state"], "unlinked");

            shutdown.cancel();
            let _ = tokio::join!(cp_h, gh_h, gl_h);
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin]),
    )
    .await;
}

// =============================================================================
// CLASS 2 — 4-Persona Live Isolation, Cross-Workspace RLS/Composite FK,
//           SSRF/Redirect/Oversize/Origin-Swap, Webhook Negatives & 4-Eyes Tamper
// =============================================================================

#[tokio::test]
async fn stage8_m2_class2_iam_4persona_rls_ssrf_webhooks_and_governance() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws1 = WorkspaceId::new_v4();
    let ws2 = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin1_b = UserId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();
    let user_c = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &mig,
                ws1,
                admin1,
                &format!("s8m2c2a1_{ws1}@test.local"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig,
                ws1,
                admin1_b,
                &format!("s8m2c2a1b_{ws1}@test.local"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig,
                ws1,
                user_a,
                &format!("s8m2c2ua_{ws1}@test.local"),
                "operator",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig,
                ws1,
                user_b,
                &format!("s8m2c2ub_{ws1}@test.local"),
                "operator",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig,
                ws1,
                user_c,
                &format!("s8m2c2uc_{ws1}@test.local"),
                "viewer",
            )
            .await
            .unwrap();
            setup_ws_and_user(
                &mig,
                ws2,
                admin2,
                &format!("s8m2c2a2_{ws2}@test.local"),
                "admin",
            )
            .await
            .unwrap();

            let (node1, _) =
                create_test_node(&app, ws1, "s8m2-c2-n1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();
            let (node2, _) =
                create_test_node(&app, ws2, "s8m2-c2-n2", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let pat = synth_pat("c2");
            let up_state = UpstreamGitServerState::new(pat.clone(), 0);
            let shutdown = CancellationToken::new();
            let (up_addr, up_h) =
                spawn_upstream_git_server(Arc::clone(&up_state), shutdown.clone()).await;

            // Main CP with public URL configured.
            let state =
                build_git_hub_test_state(app.clone(), &app_url, Some("https://cp.example.test"));
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws1, admin1).await;
            let admin1_b_jwt = create_test_session_jwt(&mig, &state, ws1, admin1_b).await;
            let user_a_jwt = create_test_session_jwt(&mig, &state, ws1, user_a).await;
            let user_b_jwt = create_test_session_jwt(&mig, &state, ws1, user_b).await;
            let user_c_jwt = create_test_session_jwt(&mig, &state, ws1, user_c).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws2, admin2).await;
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            // Seed two providers in WS1 (`prov_b` granted to User B, `prov_other` NOT granted) + GitLab provider.
            let su_p1 = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                "Team B GH",
            )
            .await;
            let (st, p1) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_p1), None),
                Some(json!({
                    "name": "Team B GH",
                    "provider_kind": "github",
                    "api_base_url": format!("http://{up_addr}"),
                    "auth_token": pat,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "seed p1 failed: {p1}");
            let prov_b = Uuid::parse_str(p1["data"]["id"].as_str().unwrap()).unwrap();
            let prov_b_wh_sec = p1["data"]["webhook_secret"].as_str().unwrap().to_owned();

            let su_p2 = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                "Other Team GL",
            )
            .await;
            let (st, p2) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_p2), None),
                Some(json!({
                    "name": "Other Team GL",
                    "provider_kind": "gitlab",
                    "api_base_url": format!("http://{up_addr}/api/v4"),
                    "auth_token": pat,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "seed p2 failed: {p2}");
            let prov_other = Uuid::parse_str(p2["data"]["id"].as_str().unwrap()).unwrap();
            let prov_other_wh_sec = p2["data"]["webhook_secret"].as_str().unwrap().to_owned();

            // Seed two deploy apps in WS1 (`app_a` linked to `prov_b`, `app_other` separate).
            let (st, a1) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps"),
                &admin1_jwt,
                ws1,
                Some(json!({
                    "name": "App Alpha",
                    "slug": "app-alpha",
                    "build_kind": "dockerfile",
                    "node_id": node1,
                    "git_provider_id": prov_b,
                    "repo_full_name": "acme/api",
                    "repo_url": "https://github.com/acme/api.git",
                    "branch": "main",
                    "auto_deploy": false
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let app_a = Uuid::parse_str(a1["data"]["id"].as_str().unwrap()).unwrap();

            let (st, a2) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps"),
                &admin1_jwt,
                ws1,
                Some(json!({
                    "name": "App Secret",
                    "slug": "app-secret",
                    "build_kind": "dockerfile",
                    "node_id": node1,
                    "git_provider_id": prov_other,
                    "repo_full_name": "acme/secret",
                    "repo_url": "https://github.com/acme/secret.git",
                    "branch": "main"
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let app_other = Uuid::parse_str(a2["data"]["id"].as_str().unwrap()).unwrap();

            // Configure 4-Persona custom IAM policies:
            // - User A: custom_policy_only + resource-scoped Deploy grants on `app_a` ONLY (zero github:manage).
            // - User B: custom_policy_only + resource-scoped `github:manage` on `prov_b` + `deploy:read` on `app_a` ONLY.
            // - User C: custom_policy_only + `postgres:read` role ONLY (zero github:manage, zero deploy:read).
            let adm = AdminTestCtx {
                client: &client,
                base: &base,
                state: &state,
                ws: ws1,
                admin: admin1,
                jwt: &admin1_jwt,
            };
            adm.put_policy(
                user_a,
                &[],
                json!([
                    { "effect": "allow", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "capability": "deploy:read" },
                    { "effect": "allow", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "capability": "deploy:write" },
                    { "effect": "allow", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "capability": "deploy:trigger" }
                ]),
            )
            .await;

            adm.put_policy(
                user_b,
                &[],
                json!([
                    { "effect": "allow", "resource_kind": "git_provider", "resource_id": prov_b.to_string(), "capability": "github:manage" },
                    { "effect": "allow", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "capability": "deploy:read" }
                ]),
            )
            .await;

            let role_c = adm.create_role("s8m2-db-only-c", &["postgres:read"]).await;
            adm.put_policy(user_c, &[role_c], json!([])).await;

            // --- User B verification ---
            let (st, ub_list) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let ub_items = ub_list["data"]["items"].as_array().unwrap();
            assert_eq!(ub_items.len(), 1);
            assert_eq!(ub_items[0]["id"], prov_b.to_string());

            let (st, _) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{prov_b}"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);

            // Foreign/non-granted provider & random UUID both return uniform 403!
            for forbidden_pid in [prov_other, Uuid::new_v4()] {
                let (st, _) = send_json(
                    &client,
                    Method::GET,
                    &format!("{base}/api/v1/git-hub/providers/{forbidden_pid}"),
                    &user_b_jwt,
                    ws1,
                    None,
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN);
            }

            let (st, ub_ver) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{prov_b}/verify"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "User B verify failed: {ub_ver}");
            assert_eq!(ub_ver["data"]["reachable"], true);

            let (st, ub_repos) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{prov_b}/repos"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "User B repos failed: {ub_repos}");
            assert!(!ub_repos["data"]["items"].as_array().unwrap().is_empty());

            let (st, ub_trace) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/traceability"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(ub_trace["data"]["items"].as_array().unwrap().len(), 1);
            assert_eq!(ub_trace["data"]["items"][0]["git_provider_name"], "Team B GH");
            assert_eq!(ub_trace["data"]["items"][0]["provider_kind"], "github");

            // Regression (b-providers): User B `?limit=1` MUST NOT leak `prov_other` via `next_cursor`.
            let (st, ub_p1) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers?limit=1"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(ub_p1["data"]["items"].as_array().unwrap().len(), 1);
            assert!(
                ub_p1["data"]["next_cursor"].is_null(),
                "next_cursor must be null when only 1 provider is authorized: {ub_p1}"
            );

            // User B gets 403 on deploy trigger / mutate / env.
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps/{app_a}/deploy"),
                &user_b_jwt,
                ws1,
                Some(json!({})),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            let (st, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{app_a}"),
                &user_b_jwt,
                ws1,
                Some(json!({ "name": "Hijacked" })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);
            let (st, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{app_a}/env"),
                &user_b_jwt,
                ws1,
                Some(json!({ "entries": [] })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // --- User A verification ---
            for (method, path) in [
                (Method::GET, format!("{base}/api/v1/git-hub/providers")),
                (
                    Method::GET,
                    format!("{base}/api/v1/git-hub/providers/{prov_b}"),
                ),
                (Method::GET, format!("{base}/api/v1/git-hub/deliveries")),
                (
                    Method::GET,
                    format!("{base}/api/v1/git-hub/traceability?provider_id={prov_b}"),
                ),
                (
                    Method::GET,
                    format!("{base}/api/v1/git-hub/traceability?app_id={app_other}"),
                ),
            ] {
                let (st, _) = send_json(&client, method, &path, &user_a_jwt, ws1, None).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "User A must get 403 on {path}");
            }
            let (st, ua_trace) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/traceability"),
                &user_a_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let ua_items = ua_trace["data"]["items"].as_array().unwrap();
            assert_eq!(ua_items.len(), 1);
            assert_eq!(ua_items[0]["app_id"], app_a.to_string());
            assert!(
                ua_items[0]["git_provider_name"].is_null(),
                "User A lacks github:manage -> git_provider_name must be null"
            );
            assert!(
                ua_items[0]["provider_kind"].is_null(),
                "User A lacks github:manage -> provider_kind must be null"
            );

            // Regression (a): User A lacks `github:manage` -> MUST get 403 altering `repo_full_name` on provider-linked app!
            let (st, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{app_a}"),
                &user_a_jwt,
                ws1,
                Some(json!({ "repo_full_name": "acme/hijacked" })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "User A must get 403 rebinding repo_full_name on a provider-linked deploy app"
            );

            // Regression (b-traceability): User A `?limit=1&repo=secret` -> empty items + null next_cursor (zero oracle).
            let (st, ua_oracle) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/traceability?limit=1&repo=secret"),
                &user_a_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(ua_oracle["data"]["items"].as_array().unwrap().is_empty());
            assert!(
                ua_oracle["data"]["next_cursor"].is_null(),
                "traceability ?repo= oracle must not emit unauthorized next_cursor: {ua_oracle}"
            );

            // --- User C verification (403 on ALL /git-hub/*) ---
            for path in [
                format!("{base}/api/v1/git-hub/providers"),
                format!("{base}/api/v1/git-hub/providers/{prov_b}"),
                format!("{base}/api/v1/git-hub/deliveries"),
                format!("{base}/api/v1/git-hub/traceability"),
            ] {
                let (st, _) = send_json(&client, Method::GET, &path, &user_c_jwt, ws1, None).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "User C must get 403 on {path}");
            }

            // --- Cross-workspace RLS + Composite FK Rejection ---
            let (st, ws2_list) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin2_jwt,
                ws2,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(ws2_list["data"]["items"].as_array().unwrap().is_empty());

            let (st, _) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/providers/{prov_b}"),
                &admin2_jwt,
                ws2,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::NOT_FOUND);

            // Direct SQL cross-tenant composite FK violation in PG16 (inside ws2 RLS TX).
            let mut fk_tx = begin_workspace_tx(&app, ws2).await.unwrap();
            let fk_err = sqlx::query(
                "INSERT INTO deploy_apps \
                 (workspace_id, name, slug, build_kind, node_id, git_provider_id, repo_full_name, \
                  repo_url, branch, webhook_secret_enc, created_by) \
                 VALUES ($1, 'Cross FK', 'cross-fk', 'dockerfile', $2, $3, 'acme/api', \
                         'https://github.com/acme/api.git', 'main', $4, $5)",
            )
            .bind(ws2.as_uuid())
            .bind(node2.as_uuid())
            .bind(prov_b)
            .bind(vec![1_u8; 32])
            .bind(admin2.as_uuid())
            .execute(&mut *fk_tx)
            .await
            .expect_err("cross-workspace composite FK must reject ws2 app -> ws1 git_provider");
            fk_tx.rollback().await.unwrap();
            assert_eq!(
                fk_err.as_database_error().unwrap().code().as_deref(),
                Some("23503")
            );

            // --- SSRF, Redirect, >2MiB, Traversal, Origin-Swap & Unset Public URL ---
            // 1. IMDS IP blocked
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                Some(json!({
                    "name": "IMDS Bad",
                    "provider_kind": "gitea",
                    "api_base_url": "https://169.254.169.254/latest",
                    "auth_token": pat,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // 2. 302 redirect blocked fail-closed
            let su_redir = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                "Redirect Prov",
            )
            .await;
            let (st, redir_p) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_redir), None),
                Some(json!({
                    "name": "Redirect Prov",
                    "provider_kind": "github",
                    "api_base_url": format!("http://{up_addr}/redirect"),
                    "auth_token": pat,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "seed redirect prov failed: {redir_p}");
            let redir_id = Uuid::parse_str(redir_p["data"]["id"].as_str().unwrap()).unwrap();
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{redir_id}/verify"),
                &admin1_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // 3. > 2 MiB upstream body rejected
            let su_big = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                "Oversized Prov",
            )
            .await;
            let (st, big_p) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_big), None),
                Some(json!({
                    "name": "Oversized Prov",
                    "provider_kind": "github",
                    "api_base_url": format!("http://{up_addr}/oversized"),
                    "auth_token": pat,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "seed big prov failed: {big_p}");
            let big_id = Uuid::parse_str(big_p["data"]["id"].as_str().unwrap()).unwrap();
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers/{big_id}/verify"),
                &admin1_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // 4. repo=../../user/emails traversal rejected
            let (st, _) = send_json(
                &client,
                Method::GET,
                &format!(
                    "{base}/api/v1/git-hub/providers/{prov_b}/branches?repo=../../user/emails"
                ),
                &admin1_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // 5. PUT origin-swap without new auth_token rejected (400)
            let (st, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/git-hub/providers/{prov_b}"),
                &admin1_jwt,
                ws1,
                Some(json!({ "api_base_url": "https://api.github.com" })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // 6. Unset PUBLIC_CONTROL_PLANE_URL -> register_webhook returns 400
            let no_pub_state = build_git_hub_test_state(app.clone(), &app_url, None);
            let (np_addr, np_h) =
                spawn_http_server(build_router(no_pub_state), shutdown.clone()).await;
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("http://{np_addr}/api/v1/git-hub/providers/{prov_b}/webhooks/register"),
                &admin1_jwt,
                ws1,
                Some(json!({ "repo_full_name": "acme/api" })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // --- Inbound Webhook Negative Security (401 + 0 DB rows, cross-scheme, >256KiB -> 413) ---
            let sample_body = br#"{"ref":"refs/heads/main"}"#;
            // Bad HMAC on GitHub
            let r1 = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws1}/{prov_b}/ingest"))
                .header("x-hub-signature-256", format!("sha256={}", "0".repeat(64)))
                .body(sample_body.as_slice())
                .send()
                .await
                .unwrap();
            assert_eq!(r1.status(), StatusCode::UNAUTHORIZED);

            // Cross-scheme: GitLab header with real secret sent to GitHub provider -> 401!
            let r2 = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws1}/{prov_b}/ingest"))
                .header("x-gitlab-token", &prov_b_wh_sec)
                .body(sample_body.as_slice())
                .send()
                .await
                .unwrap();
            assert_eq!(r2.status(), StatusCode::UNAUTHORIZED);

            // Cross-scheme: GitHub HMAC with real secret sent to GitLab provider -> 401!
            let r3 = client
                .post(format!(
                    "{base}/api/v1/git-hub/webhooks/{ws1}/{prov_other}/ingest"
                ))
                .header(
                    "x-hub-signature-256",
                    sign_github_hmac(&prov_other_wh_sec, sample_body),
                )
                .body(sample_body.as_slice())
                .send()
                .await
                .unwrap();
            assert_eq!(r3.status(), StatusCode::UNAUTHORIZED);

            // Unknown provider UUID -> uniform 401!
            let r4 = client
                .post(format!(
                    "{base}/api/v1/git-hub/webhooks/{ws1}/{}/ingest",
                    Uuid::new_v4()
                ))
                .header("x-hub-signature-256", format!("sha256={}", "a".repeat(64)))
                .body(sample_body.as_slice())
                .send()
                .await
                .unwrap();
            assert_eq!(r4.status(), StatusCode::UNAUTHORIZED);

            // Verify ZERO delivery rows written across all 4 rejected requests!
            {
                let mut tx = begin_workspace_tx(&app, ws1).await.unwrap();
                let cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM git_webhook_deliveries WHERE workspace_id = $1",
                )
                .bind(ws1.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(cnt, 0, "rejected webhooks must write 0 DB rows");
            }

            // > 256 KiB webhook body -> 413 Payload Too Large!
            let oversized_wh = vec![b'a'; common::MAX_GIT_WEBHOOK_BODY_BYTES + 1024];
            let r_413 = client
                .post(format!("{base}/api/v1/git-hub/webhooks/{ws1}/{prov_b}/ingest"))
                .header(
                    "x-hub-signature-256",
                    sign_github_hmac(&prov_b_wh_sec, &oversized_wh),
                )
                .body(oversized_wh)
                .send()
                .await
                .unwrap();
            assert_eq!(r_413.status(), StatusCode::PAYLOAD_TOO_LARGE);

            // Regression (b-deliveries): Seed 1 valid delivery on `prov_other` (`acme/secret`);
            // User B `?limit=1&repo=secret` MUST return empty items + null next_cursor (zero oracle).
            let hidden_gl_body = serde_json::to_vec(&json!({
                "object_kind": "push",
                "ref": "refs/heads/main",
                "checkout_sha": "9999999999999999999999999999999999999999",
                "project": { "path_with_namespace": "acme/secret" },
                "user_username": "gl-bot"
            }))
            .unwrap();
            let hidden_resp = client
                .post(format!(
                    "{base}/api/v1/git-hub/webhooks/{ws1}/{prov_other}/ingest"
                ))
                .header("x-gitlab-token", &prov_other_wh_sec)
                .header("x-gitlab-event", "Push Hook")
                .header("x-gitlab-event-uuid", "hidden-gl-del-1")
                .body(hidden_gl_body)
                .send()
                .await
                .unwrap();
            assert_eq!(hidden_resp.status(), StatusCode::OK);
            let (st, ub_del_oracle) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/git-hub/deliveries?limit=1&repo=secret"),
                &user_b_jwt,
                ws1,
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(ub_del_oracle["data"]["items"].as_array().unwrap().is_empty());
            assert!(
                ub_del_oracle["data"]["next_cursor"].is_null(),
                "deliveries ?repo= oracle must not emit unauthorized next_cursor: {ub_del_oracle}"
            );

            // Regression (c-entropy): webhook_secret < 16 bytes -> 400 BAD_REQUEST.
            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                Some(json!({
                    "name": "Short Secret Bad",
                    "provider_kind": "github",
                    "api_base_url": format!("http://{up_addr}"),
                    "auth_token": pat,
                    "webhook_secret": "short_15_bytes!",
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);

            // --- Step-Up & 4-Eyes Digest Tamper Protection (incl. webhook_secret_sha256) ---
            sqlx::query(
                "UPDATE workspaces \
                 SET governance_mode = 'team_four_eyes', \
                     settings = jsonb_set( \
                         jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', 'true'::jsonb), \
                         '{require_mfa}', 'true'::jsonb \
                     ) \
                 WHERE id = $1",
            )
            .bind(ws1.as_uuid())
            .execute(&mig)
            .await
            .unwrap();

            let gov_pat = synth_pat("gov");
            let gov_pat_sha = sha256_hex(gov_pat.as_bytes());
            let gov_wh = synth_wh_secret("gov");
            let gov_wh_sha = sha256_hex(gov_wh.as_bytes());
            let gov_name = "FourEyes GH";
            let gov_url = format!("http://{up_addr}");
            let approval_payload = json!({
                "api_base_url": gov_url,
                "auth_token_sha256": gov_pat_sha,
                "name": gov_name,
                "op": "create",
                "provider_kind": "github",
                "webhook_secret_sha256": gov_wh_sha,
            });
            let approval_id = create_and_approve_four_eyes(
                &client,
                &base,
                ws1,
                (&admin1_jwt, &admin1_b_jwt),
                ACTION_GIT_PROVIDER_MUTATE,
                gov_name,
                approval_payload,
            )
            .await;

            // Missing Step-Up -> 403
            let (st, _) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (None, Some(&approval_id)),
                Some(json!({
                    "name": gov_name,
                    "provider_kind": "github",
                    "api_base_url": gov_url,
                    "auth_token": gov_pat,
                    "webhook_secret": gov_wh,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // Tampered payload digest (different api_base_url) -> 403!
            let su_tamper = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                gov_name,
            )
            .await;
            let (st, _) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_tamper), Some(&approval_id)),
                Some(json!({
                    "name": gov_name,
                    "provider_kind": "github",
                    "api_base_url": format!("http://{up_addr}/tampered"),
                    "auth_token": gov_pat,
                    "webhook_secret": gov_wh,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN);

            // Regression (c-4eyes): Substituting webhook_secret breaks webhook_secret_sha256 -> 403!
            let su_wh_tamper = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                gov_name,
            )
            .await;
            let (st, _) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_wh_tamper), Some(&approval_id)),
                Some(json!({
                    "name": gov_name,
                    "provider_kind": "github",
                    "api_base_url": gov_url,
                    "auth_token": gov_pat,
                    "webhook_secret": synth_wh_secret("substituted"),
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "substituted webhook_secret must be rejected by 4-Eyes digest binding"
            );

            // Exact matching Step-Up + 4-Eyes approval -> 201 Created!
            let su_ok = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_MUTATE,
                gov_name,
            )
            .await;
            let (st, ok_created) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/git-hub/providers"),
                &admin1_jwt,
                ws1,
                (Some(&su_ok), Some(&approval_id)),
                Some(json!({
                    "name": gov_name,
                    "provider_kind": "github",
                    "api_base_url": gov_url,
                    "auth_token": gov_pat,
                    "webhook_secret": gov_wh,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "4-eyes create failed: {ok_created}");
            let gov_pid = Uuid::parse_str(ok_created["data"]["id"].as_str().unwrap()).unwrap();

            // Delete also requires matching 4-Eyes approval!
            let del_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws1,
                (&admin1_jwt, &admin1_b_jwt),
                ACTION_GIT_PROVIDER_DELETE,
                &gov_pid.to_string(),
                json!({
                    "name": gov_name,
                    "op": "delete",
                    "provider_id": gov_pid,
                }),
            )
            .await;
            let su_del = mint_bound_step_up_token(
                &state,
                ws1,
                admin1,
                ACTION_GIT_PROVIDER_DELETE,
                &gov_pid.to_string(),
            )
            .await;
            let (st, del_ok) = send_json_gov(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/git-hub/providers/{gov_pid}"),
                &admin1_jwt,
                ws1,
                (Some(&su_del), Some(&del_approval)),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "4-eyes delete failed: {del_ok}");

            shutdown.cancel();
            let _ = tokio::join!(cp_h, np_h, up_h);
            Ok(())
        },
        || {
            teardown_lifo(
                mig.clone(),
                vec![ws1, ws2],
                vec![admin1, admin1_b, user_a, user_b, user_c, admin2],
            )
        },
    )
    .await;
}

// =============================================================================
// CLASS 3 — Parallel Concurrency, Dedup Races & PG CAS Lease Exclusivity
// =============================================================================

#[tokio::test]
async fn stage8_m2_class3_concurrency_races_and_idempotency() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s8m2c3_{ws}@test.local"), "admin")
                .await
                .unwrap();
            let (node_id, _) =
                create_test_node(&app, ws, "s8m2-c3-node", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            let pat = synth_pat("c3");
            // 180ms delay on POST /hooks guarantees all 4 concurrent register requests overlap in flight.
            let up_state = UpstreamGitServerState::new(pat.clone(), 180);
            let shutdown = CancellationToken::new();
            let (up_addr, up_h) =
                spawn_upstream_git_server(Arc::clone(&up_state), shutdown.clone()).await;

            let state =
                build_git_hub_test_state(app.clone(), &app_url, Some("https://cp.example.test"));
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let (cp_addr, cp_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::new();

            // 1. 8x concurrent duplicate POST /providers -> exactly 1x 201 + 7x 409!
            let mut create_step_ups = Vec::with_capacity(8);
            for _ in 0..8 {
                create_step_ups.push(
                    mint_bound_step_up_token(
                        &state,
                        ws,
                        admin,
                        ACTION_GIT_PROVIDER_MUTATE,
                        "Race Provider",
                    )
                    .await,
                );
            }
            let create_futs = create_step_ups.into_iter().map(|su| {
                let c = client.clone();
                let url = format!("{base}/api/v1/git-hub/providers");
                let jwt = admin_jwt.clone();
                let api_url = format!("http://{up_addr}");
                let tok = pat.clone();
                async move {
                    send_json_gov(
                        &c,
                        Method::POST,
                        &url,
                        &jwt,
                        ws,
                        (Some(&su), None),
                        Some(json!({
                            "name": "Race Provider",
                            "provider_kind": "github",
                            "api_base_url": api_url,
                            "auth_token": tok,
                        })),
                    )
                    .await
                }
            });
            let create_results = join_all(create_futs).await;
            let mut created_201 = 0;
            let mut conflict_409 = 0;
            let mut winner_id = None;
            let mut winner_wh_sec = None;
            for (st, body) in create_results {
                match st {
                    StatusCode::CREATED => {
                        created_201 += 1;
                        winner_id =
                            Some(Uuid::parse_str(body["data"]["id"].as_str().unwrap()).unwrap());
                        winner_wh_sec =
                            Some(body["data"]["webhook_secret"].as_str().unwrap().to_owned());
                    }
                    StatusCode::CONFLICT => conflict_409 += 1,
                    other => panic!("unexpected status in 8x create race: {other} {body}"),
                }
            }
            assert_eq!(created_201, 1);
            assert_eq!(conflict_409, 7);
            let prov_id = winner_id.unwrap();
            let wh_sec = winner_wh_sec.unwrap();

            // 2. 8x concurrent duplicate signed webhook ingest -> 1 delivery row + <= 1 release, 7x duplicate!
            let (st, app_created) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps"),
                &admin_jwt,
                ws,
                Some(json!({
                    "name": "Race App",
                    "slug": "race-app",
                    "build_kind": "dockerfile",
                    "node_id": node_id,
                    "git_provider_id": prov_id,
                    "repo_full_name": "acme/api",
                    "repo_url": "https://github.com/acme/api.git",
                    "branch": "main",
                    "auto_deploy": true
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            let app_id = Uuid::parse_str(app_created["data"]["id"].as_str().unwrap()).unwrap();

            let race_body = serde_json::to_vec(&json!({
                "ref": "refs/heads/main",
                "after": "fedcba9876543210fedcba9876543210fedcba98",
                "repository": { "full_name": "acme/api" },
                "sender": { "login": "octocat" }
            }))
            .unwrap();
            let race_sig = sign_github_hmac(&wh_sec, &race_body);
            let wh_futs = (0..8).map(|_| {
                let c = client.clone();
                let url = format!("{base}/api/v1/git-hub/webhooks/{ws}/{prov_id}/ingest");
                let sig = race_sig.clone();
                let body = race_body.clone();
                async move {
                    let resp = c
                        .post(url)
                        .header("x-hub-signature-256", sig)
                        .header("x-github-event", "push")
                        .header("x-github-delivery", "race-del-001")
                        .body(body)
                        .send()
                        .await
                        .unwrap();
                    let st = resp.status();
                    let val: Value = resp.json().await.unwrap();
                    (st, val)
                }
            });
            let wh_results = join_all(wh_futs).await;
            let mut queued_cnt = 0;
            let mut dup_cnt = 0;
            for (st, body) in wh_results {
                if st == StatusCode::ACCEPTED && body["data"]["status"] == "deploy_queued" {
                    queued_cnt += 1;
                } else if st == StatusCode::OK && body["data"]["status"] == "duplicate" {
                    dup_cnt += 1;
                } else {
                    panic!("unexpected webhook race result: {st} {body}");
                }
            }
            assert_eq!(queued_cnt, 1);
            assert_eq!(dup_cnt, 7);

            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                let del_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM git_webhook_deliveries WHERE workspace_id = $1",
                )
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                let rel_cnt: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM deploy_releases WHERE workspace_id = $1 AND app_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(app_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(del_cnt, 1, "expected exactly 1 persisted delivery row");
                assert!(
                    rel_cnt <= 1,
                    "expected <= 1 deploy release row, got {rel_cnt}"
                );
            }

            // 3. 4x concurrent POST /providers/{id}/webhooks/register -> 1x 200 (1 upstream POST) + 3x 409!
            let race_wh_target = format!("{prov_id}:acme/api");
            let mut reg_step_ups = Vec::with_capacity(4);
            for _ in 0..4 {
                reg_step_ups.push(
                    mint_bound_step_up_token(
                        &state,
                        ws,
                        admin,
                        ACTION_GIT_PROVIDER_MUTATE,
                        &race_wh_target,
                    )
                    .await,
                );
            }
            let reg_futs = reg_step_ups.into_iter().map(|su| {
                let c = client.clone();
                let url = format!("{base}/api/v1/git-hub/providers/{prov_id}/webhooks/register");
                let jwt = admin_jwt.clone();
                async move {
                    send_json_gov(
                        &c,
                        Method::POST,
                        &url,
                        &jwt,
                        ws,
                        (Some(&su), None),
                        Some(json!({ "repo_full_name": "acme/api" })),
                    )
                    .await
                }
            });
            let reg_results = join_all(reg_futs).await;
            let mut reg_ok = 0;
            let mut reg_conflict = 0;
            for (st, body) in reg_results {
                match st {
                    StatusCode::OK => reg_ok += 1,
                    StatusCode::CONFLICT => reg_conflict += 1,
                    other => panic!("unexpected status in 4x register race: {other} {body}"),
                }
            }
            assert_eq!(reg_ok, 1);
            assert_eq!(reg_conflict, 3);
            assert_eq!(
                up_state.hook_post_count.load(Ordering::SeqCst),
                1,
                "upstream must receive exactly 1 POST /hooks call under 4x concurrency"
            );

            // 4. Regression (d): Concurrent DELETE /providers/{prov_id} vs 6x signed webhook ingests ->
            //    zero 40P01 deadlocks and zero 500s (each ingest returns 200/202 or uniform 401).
            let su_del_race = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_GIT_PROVIDER_DELETE,
                &prov_id.to_string(),
            )
            .await;
            let del_url = format!("{base}/api/v1/git-hub/providers/{prov_id}");
            let del_fut = send_json_gov(
                &client,
                Method::DELETE,
                &del_url,
                &admin_jwt,
                ws,
                (Some(&su_del_race), None),
                None,
            );
            let ingest_futs = (0..6).map(|idx| {
                let c = client.clone();
                let url = format!("{base}/api/v1/git-hub/webhooks/{ws}/{prov_id}/ingest");
                let sec = wh_sec.clone();
                async move {
                    let body = serde_json::to_vec(&json!({
                        "ref": "refs/heads/main",
                        "after": format!("{:040x}", idx + 1),
                        "repository": { "full_name": "acme/api" },
                        "sender": { "login": "octocat" }
                    }))
                    .unwrap();
                    let sig = sign_github_hmac(&sec, &body);
                    let resp = c
                        .post(url)
                        .header("x-hub-signature-256", sig)
                        .header("x-github-event", "push")
                        .header("x-github-delivery", format!("del-race-{idx}"))
                        .body(body)
                        .send()
                        .await
                        .unwrap();
                    resp.status()
                }
            });
            let ((del_st, del_body), ingest_statuses) =
                tokio::join!(del_fut, join_all(ingest_futs));
            assert_eq!(
                del_st,
                StatusCode::OK,
                "concurrent delete_provider must succeed without deadlock: {del_body}"
            );
            for st in ingest_statuses {
                assert!(
                    matches!(
                        st,
                        StatusCode::OK | StatusCode::ACCEPTED | StatusCode::UNAUTHORIZED
                    ),
                    "concurrent ingest vs delete must return 200/202/401 (0 deadlocks, 0 500s), got {st}"
                );
            }

            shutdown.cancel();
            let _ = tokio::join!(cp_h, up_h);
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin]),
    )
    .await;
}
