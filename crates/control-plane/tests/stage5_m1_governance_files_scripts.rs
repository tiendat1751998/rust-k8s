#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 M1 Wave 1B — 3-Class Real-Boundary PG16 + Live `k8s-agent` Tunnel Integration Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod pg_test_helpers;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use common::{HOST_FILE_CHUNK_BYTES, NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::approvals::{
    ACTION_HOST_FILE_MUTATE, ACTION_MEMBER_DEMOTE_ADMIN, ACTION_MEMBER_REMOVE_ADMIN,
    ACTION_SCRIPT_RUN, ACTION_SETTINGS_SECURITY_DOWNGRADE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use control_plane::terminal_relay::{WS_SUBPROTOCOL_V1, WS_TICKET_PROTO_PREFIX};
use control_plane::ws_registry::{WsFencingTarget, check_ws_session_active};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::run_tunnel_client;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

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

    async fn call_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        ws_id: WorkspaceId,
        extra_headers: Vec<(&str, String)>,
        raw_body: Option<Vec<u8>>,
    ) -> (StatusCode, reqwest::header::HeaderMap, Vec<u8>) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(payload) = raw_body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(payload);
        }
        let resp = req.send().await.expect("raw HTTP request failed");
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = resp.bytes().await.expect("read raw HTTP body").to_vec();
        (status, headers, bytes)
    }

    async fn approve_four_eyes(
        &self,
        ws_id: WorkspaceId,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st_c, create_body) = self
            .call_ws(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                ws_id,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage5 m1 real-boundary governance test",
                })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED, "create approval: {create_body}");
        let approval_id = create_body["data"]["id"].as_str().unwrap().to_owned();
        let (st_a, approve_body) = self
            .call_ws(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{approval_id}/approve"),
                approver_jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_a, StatusCode::OK, "approve 4-eyes: {approve_body}");
        approval_id
    }
}

fn url_encode_path(path: &Path) -> String {
    url::form_urlencoded::byte_serialize(path.to_string_lossy().as_bytes()).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn synthetic_redaction_secret() -> String {
    format!(
        "{}{}",
        concat!("ghp_", "Stage5M1Redaction"),
        "TestSentinel0123456789abc"
    )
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

async fn create_session_jwt_with_id(
    pool: &PgPool,
    state: &AppState,
    user_id: UserId,
    workspace_id: WorkspaceId,
) -> (Uuid, String) {
    let sid = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(format!("s5-sess-hash-{sid}"))
    .bind(expires_at)
    .execute(pool)
    .await
    .unwrap();
    let jwt = sign_access_token(&state.jwt_keys, user_id, false, Some(sid)).unwrap();
    (sid, jwt)
}

async fn create_workspace_api_key(
    pool: &PgPool,
    user_id: UserId,
    workspace_id: WorkspaceId,
) -> String {
    let raw = generate_opaque_token("k8s_");
    let hash = hex::encode(Sha256::digest(raw.as_bytes()));
    let expires_at = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'api_key', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(hash)
    .bind(expires_at)
    .execute(pool)
    .await
    .unwrap();
    raw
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

fn spawn_live_k8s_agent(
    cp: (SocketAddr, &str),
    agent_token: String,
    hostname: &str,
    allowed_file_root: &Path,
    enable_script_runner: bool,
    enable_host_shell: bool,
    stop: CancellationToken,
) -> JoinHandle<()> {
    let (cp_addr, verify_pubkey_hex) = cp;
    let cfg = AgentConfig::from_vars(vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            format!("ws://{cp_addr}/api/v1/agents/tunnel"),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), agent_token),
        ("AGENT_HOSTNAME".to_owned(), hostname.to_owned()),
        (
            "AGENT_COMMAND_VERIFY_PUBKEY".to_owned(),
            verify_pubkey_hex.to_owned(),
        ),
        (
            "AGENT_ALLOWED_FILE_ROOTS".to_owned(),
            allowed_file_root.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_ENABLE_SCRIPT_RUNNER".to_owned(),
            enable_script_runner.to_string(),
        ),
        (
            "AGENT_ENABLE_HOST_SHELL".to_owned(),
            enable_host_shell.to_string(),
        ),
    ])
    .expect("valid live k8s-agent test config");
    let cfg = Arc::new(cfg);
    let telemetry = Arc::new(AgentTelemetryState::new());
    let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg));
    tokio::spawn(async move {
        run_tunnel_client(
            cfg,
            telemetry,
            dispatcher,
            TunnelClientConfig::default(),
            stop,
        )
        .await;
    })
}

async fn wait_for_host_online_with_caps(
    http: &HttpHarness,
    ws_id: WorkspaceId,
    jwt: &str,
    node_id: NodeId,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, body) = http
            .call_ws(
                reqwest::Method::GET,
                &format!("/api/v1/hosts/{node_id}"),
                jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        if st == StatusCode::OK
            && body["data"]["status"] == "online"
            && body["data"]["file_manager_enabled"] == true
            && body["data"]["script_runner_enabled"] == true
        {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for live k8s-agent node {node_id} to report online+caps; last=({st}, {body})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn poll_script_run_terminal(
    http: &HttpHarness,
    ws_id: WorkspaceId,
    jwt: &str,
    run_id: &str,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (st, body) = http
            .call_ws(
                reqwest::Method::GET,
                &format!("/api/v1/automation/scripts/runs/{run_id}"),
                jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "poll script run: {body}");
        if body["data"]["status"] != "running" {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "script run {run_id} did not finish in time: {body}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn scope_existing_superadmins_as_viewers(migrator_pool: &PgPool, ws: WorkspaceId) {
    // Hermetic isolation on shared dev PG16 instances that may hold pre-seeded platform superadmins:
    // adding an explicit `viewer` membership row in this ephemeral test workspace removes implicit
    // superadmin Admin elevation for this workspace only (matching auth/rbac.rs:394-409) without
    // modifying any existing user row; `teardown_lifo` cascade-deletes these rows with the workspace.
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role) \
         SELECT $1, u.id, 'viewer' FROM users u \
         WHERE u.is_active = true AND u.is_superadmin = true \
         ON CONFLICT (workspace_id, user_id) DO NOTHING",
    )
    .bind(ws.as_uuid())
    .execute(migrator_pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn class1_migration_0015_solo_devops_files_scripts_and_solo_pty() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let tmp = TempDirGuard::new("s5m1_cp_c1");

    run_with_lifo_cleanup(
        || async {
            // 1. Verify Migration 0015 FORCE-RLS & least-privilege app_user grants (REVOKE DELETE/TRUNCATE on history).
            for table in ["script_templates", "script_runs", "script_run_targets"] {
                let row = sqlx::query(
                    "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c \
                     JOIN pg_namespace n ON n.oid = c.relnamespace \
                     WHERE n.nspname = current_schema() AND c.relname = $1",
                )
                .bind(table)
                .fetch_one(&migrator_pool)
                .await
                .unwrap();
                assert!(row.get::<bool, _>("relrowsecurity"), "{table} RLS enabled");
                assert!(
                    row.get::<bool, _>("relforcerowsecurity"),
                    "{table} FORCE RLS"
                );
            }
            for immutable in ["script_runs", "script_run_targets"] {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let del_err = sqlx::query(&format!("DELETE FROM {immutable} WHERE id = $1"))
                    .bind(Uuid::new_v4())
                    .execute(&mut *tx)
                    .await;
                assert!(
                    del_err.is_err(),
                    "app_user MUST NOT have DELETE privilege on {immutable}"
                );
                let _ = tx.rollback().await;
            }

            // 2. Seed single-Admin workspace (`team_four_eyes` default) + live node (`host_shell_approved = false`).
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s5-solo-{suffix}"),
                Some((admin, &format!("solo-{suffix}@example.test"))),
            )
            .await?;
            scope_existing_superadmins_as_viewers(&migrator_pool, ws).await;
            let (node_id, agent_token) = create_test_node(
                &app_pool,
                ws,
                &format!("solo-edge-{suffix}"),
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let (admin_sid, admin_jwt) =
                create_session_jwt_with_id(&migrator_pool, &state, admin, ws).await;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let agent_handle = spawn_live_k8s_agent(
                (cp_addr, &cp_pk),
                agent_token,
                &format!("solo-edge-{suffix}"),
                tmp.path(),
                true,
                true,
                agent_stop.clone(),
            );
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws,
            };

            // 3. Single-Admin switches `team_four_eyes -> solo_devops` without 2-Admin deadlock.
            let (st_me0, me0) = http
                .call(reqwest::Method::GET, "/api/v1/auth/me", &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_me0, StatusCode::OK, "me before switch: {me0}");
            assert_eq!(me0["data"]["workspaces"][0]["governance_mode"], "team_four_eyes");
            assert_eq!(me0["data"]["workspaces"][0]["active_admin_count"], 1);
            assert_eq!(me0["data"]["workspaces"][0]["require_mfa"], false);

            let (st_sw, sw_body) = http
                .call(
                    reqwest::Method::PUT,
                    "/api/v1/settings",
                    &admin_jwt,
                    vec![],
                    Some(json!({ "governance_mode": "solo_devops" })),
                )
                .await;
            assert_eq!(st_sw, StatusCode::OK, "single-admin switch to solo_devops: {sw_body}");
            assert_eq!(sw_body["data"]["governance_mode"], "solo_devops");
            assert_eq!(sw_body["data"]["active_admin_count"], 1);

            let (st_me1, me1) = http
                .call(reqwest::Method::GET, "/api/v1/auth/me", &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_me1, StatusCode::OK);
            assert_eq!(me1["data"]["workspaces"][0]["governance_mode"], "solo_devops");

            let mut audit_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'settings.governance_mode_changed' \
                   AND metadata->>'previous_mode' = 'team_four_eyes' \
                   AND metadata->>'governance_mode' = 'solo_devops'",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *audit_tx)
            .await
            .unwrap();
            audit_tx.commit().await.unwrap();
            assert_eq!(audit_count, 1, "governance_mode_changed audit event must exist");

            // 4. Live heartbeat persists capabilities + 1-Click Solo Host PTY gates (`host_shell_approved = false`).
            let host_dto = wait_for_host_online_with_caps(&http, ws, &admin_jwt, node_id).await;
            assert_eq!(host_dto["data"]["agent_shell_enabled"], true);
            assert_eq!(host_dto["data"]["host_shell_approved"], false);
            assert_eq!(
                host_dto["data"]["host_shell_enabled"], true,
                "Solo DevOps must expose host_shell_enabled=true when agent enabled it even if host_shell_approved=false"
            );

            let (st_ticket, ticket_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/auth/ws-ticket",
                    &admin_jwt,
                    vec![],
                    Some(json!({ "scope": "pty", "target_id": node_id.to_string() })),
                )
                .await;
            assert_eq!(st_ticket, StatusCode::OK, "solo admin ws-ticket for PTY: {ticket_body}");
            assert!(ticket_body["data"]["ticket"].as_str().is_some());

            let fencing_ok = check_ws_session_active(&WsFencingTarget {
                pool: app_pool.clone(),
                workspace_id: ws,
                user_id: admin,
                session_id: Some(admin_sid),
                host_pty_node_id: Some(node_id),
                policy_check: None,
            })
            .await
            .unwrap();
            assert!(
                fencing_ok,
                "15s WS fencing must keep Solo Admin PTY active even with host_shell_approved=false"
            );

            // 5. Host File Manager full lifecycle (Solo Admin, zero 4-Eyes header, zero TOTP header).
            let sub_dir = tmp.path().join("etc_demo");
            let (st_mk, mk_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/files/mkdir"),
                    &admin_jwt,
                    vec![],
                    Some(json!({ "path": sub_dir.to_string_lossy() })),
                )
                .await;
            assert_eq!(st_mk, StatusCode::CREATED, "mkdir: {mk_body}");

            let conf_path = sub_dir.join("app.conf");
            let secret_val = synthetic_redaction_secret();
            let conf_v1 = format!("app_mode=solo\napi_token={secret_val}\n");
            let (st_w1, w1_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/files/content"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "path": conf_path.to_string_lossy(),
                        "content_utf8": conf_v1,
                        "create_backup": false,
                    })),
                )
                .await;
            assert_eq!(st_w1, StatusCode::OK, "write v1: {w1_body}");
            let sha_v1 = w1_body["data"]["sha256"].as_str().unwrap().to_owned();
            assert_eq!(sha_v1, sha256_hex(conf_v1.as_bytes()));

            let (st_ls, ls_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/hosts/{node_id}/files?path={}",
                        url_encode_path(&sub_dir)
                    ),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ls, StatusCode::OK, "list dir: {ls_body}");
            assert_eq!(ls_body["data"]["entries"].as_array().unwrap().len(), 1);
            assert_eq!(ls_body["data"]["entries"][0]["name"], "app.conf");

            let (st_rd, rd_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/hosts/{node_id}/files/content?path={}",
                        url_encode_path(&conf_path)
                    ),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rd, StatusCode::OK, "read content: {rd_body}");
            assert_eq!(rd_body["data"]["content_utf8"], conf_v1);
            assert_eq!(rd_body["data"]["is_binary"], false);
            assert_eq!(rd_body["data"]["sha256"], sha_v1);

            // Stale expected_sha256 -> 409 CONFLICT.
            let (st_cas_err, cas_err_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/files/content"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "path": conf_path.to_string_lossy(),
                        "content_utf8": "stale write\n",
                        "expected_sha256": "0".repeat(64),
                        "create_backup": true,
                    })),
                )
                .await;
            assert_eq!(st_cas_err, StatusCode::CONFLICT, "CAS mismatch: {cas_err_body}");

            // Valid CAS update with create_backup=true.
            let (st_w2, w2_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/files/content"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "path": conf_path.to_string_lossy(),
                        "content_utf8": "app_mode=updated\n",
                        "expected_sha256": sha_v1,
                        "create_backup": true,
                    })),
                )
                .await;
            assert_eq!(st_w2, StatusCode::OK, "CAS write v2: {w2_body}");
            let backup_path = w2_body["data"]["backup_path"]
                .as_str()
                .expect("backup_path returned");
            assert!(Path::new(backup_path).exists(), "backup file must exist on host");

            // Staged write (> 512 KiB) via PUT /files/content + streaming download round-trip.
            let big_text = "Stage5-M1-Staged-Line-0123456789\n".repeat((HOST_FILE_CHUNK_BYTES / 33) + 5_000);
            assert!(big_text.len() > HOST_FILE_CHUNK_BYTES);
            let big_path = sub_dir.join("big.txt");
            let (st_big, big_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/files/content"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "path": big_path.to_string_lossy(),
                        "content_utf8": big_text,
                        "create_backup": false,
                    })),
                )
                .await;
            assert_eq!(st_big, StatusCode::OK, "staged >512KiB write: {big_body}");
            let big_sha = sha256_hex(big_text.as_bytes());
            assert_eq!(big_body["data"]["sha256"], big_sha);

            let (st_dl, dl_headers, dl_bytes) = http
                .call_raw(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/hosts/{node_id}/files/download?path={}",
                        url_encode_path(&big_path)
                    ),
                    &admin_jwt,
                    ws,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_dl, StatusCode::OK, "download stream");
            assert_eq!(
                dl_headers.get("content-disposition").unwrap().to_str().unwrap(),
                "attachment; filename=\"big.txt\""
            );
            assert_eq!(
                dl_headers.get("x-file-sha256").unwrap().to_str().unwrap(),
                big_sha
            );
            assert_eq!(dl_bytes, big_text.as_bytes());

            // Staged binary upload (> 512 KiB) + binary detection + delete.
            let mut bin_payload = vec![0x00_u8, 0x01, 0xfe, 0xff];
            bin_payload.resize(HOST_FILE_CHUNK_BYTES + 65_536, 0xab);
            let bin_path = sub_dir.join("blob.bin");
            let (st_up, _, up_bytes) = http
                .call_raw(
                    reqwest::Method::POST,
                    &format!(
                        "/api/v1/hosts/{node_id}/files/upload?path={}",
                        url_encode_path(&bin_path)
                    ),
                    &admin_jwt,
                    ws,
                    vec![],
                    Some(bin_payload.clone()),
                )
                .await;
            assert_eq!(st_up, StatusCode::OK, "upload bin: {}", String::from_utf8_lossy(&up_bytes));
            let up_json: Value = serde_json::from_slice(&up_bytes).unwrap();
            assert_eq!(up_json["data"]["sha256"], sha256_hex(&bin_payload));

            let (st_bin_rd, bin_rd) = http
                .call(
                    reqwest::Method::GET,
                    &format!(
                        "/api/v1/hosts/{node_id}/files/content?path={}",
                        url_encode_path(&bin_path)
                    ),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_bin_rd, StatusCode::OK);
            assert_eq!(bin_rd["data"]["is_binary"], true);
            assert!(bin_rd["data"]["content_utf8"].is_null());

            let (st_del, del_body) = http
                .call(
                    reqwest::Method::DELETE,
                    &format!(
                        "/api/v1/hosts/{node_id}/files?path={}",
                        url_encode_path(&bin_path)
                    ),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del, StatusCode::OK, "delete file: {del_body}");
            assert!(!bin_path.exists());

            // Verify file contents NEVER leaked into audit_events!
            let mut leak_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let leaked_file_audit: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events \
                 WHERE workspace_id = $1 AND metadata::text LIKE $2",
            )
            .bind(ws.as_uuid())
            .bind(format!("%{secret_val}%"))
            .fetch_one(&mut *leak_tx)
            .await
            .unwrap();
            leak_tx.commit().await.unwrap();
            assert_eq!(leaked_file_audit, 0, "file secret must never leak into audit_events");

            // 6. Multi-Host Script Runner: template CRUD + 202 run -> poll -> succeeded + secret redaction.
            let (st_tc, tc_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/scripts/templates",
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "name": "health-echo",
                        "description": "Checks host echo",
                        "shell": "sh",
                        "script_body": format!("echo stage5-ok && echo token={secret_val}"),
                        "timeout_secs": 30,
                    })),
                )
                .await;
            assert_eq!(st_tc, StatusCode::CREATED, "create template: {tc_body}");
            let tpl_id = tc_body["data"]["id"].as_str().unwrap().to_owned();

            let (st_tl, tl_body) = http
                .call(
                    reqwest::Method::GET,
                    "/api/v1/automation/scripts/templates",
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_tl, StatusCode::OK);
            assert_eq!(tl_body["data"].as_array().unwrap().len(), 1);

            let (st_tu, tu_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/automation/scripts/templates/{tpl_id}"),
                    &admin_jwt,
                    vec![],
                    Some(json!({ "name": "health-echo-v2" })),
                )
                .await;
            assert_eq!(st_tu, StatusCode::OK, "update template: {tu_body}");
            assert_eq!(tu_body["data"]["name"], "health-echo-v2");

            let (st_run, run_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/scripts/run",
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "template_id": tpl_id,
                        "node_ids": [node_id],
                    })),
                )
                .await;
            assert_eq!(st_run, StatusCode::ACCEPTED, "run script 202: {run_body}");
            let run_id = run_body["data"]["id"].as_str().unwrap().to_owned();

            let done = poll_script_run_terminal(&http, ws, &admin_jwt, &run_id).await;
            assert_eq!(done["data"]["status"], "succeeded", "run done: {done}");
            assert_eq!(done["data"]["succeeded_count"], 1);
            assert_eq!(done["data"]["failed_count"], 0);
            let target0 = &done["data"]["targets"][0];
            assert_eq!(target0["status"], "succeeded");
            assert_eq!(target0["exit_code"], 0);
            let stdout = target0["stdout_text"].as_str().unwrap();
            assert!(stdout.contains("stage5-ok"), "stdout missing marker: {stdout}");
            assert!(
                !stdout.contains(&secret_val),
                "raw secret MUST be redacted from stdout_text: {stdout}"
            );

            let (st_runs, runs_body) = http
                .call(
                    reqwest::Method::GET,
                    "/api/v1/automation/scripts/runs",
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_runs, StatusCode::OK);
            assert_eq!(runs_body["data"].as_array().unwrap().len(), 1);

            let (st_td, _) = http
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/automation/scripts/templates/{tpl_id}"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_td, StatusCode::OK);

            // 7. Honest audit fidelity (C5): Solo Admin without TOTP must NEVER falsely log `step_up = true`.
            let mut su_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let false_step_up_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND step_up = true",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *su_tx)
            .await
            .unwrap();
            let solo_audit_actions: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT action FROM audit_events WHERE workspace_id = $1 AND step_up = false",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *su_tx)
            .await
            .unwrap();
            su_tx.commit().await.unwrap();
            assert_eq!(
                false_step_up_count, 0,
                "non-TOTP Solo Admin workflow must never record step_up=true"
            );
            for expected_act in [
                "host.file.written",
                "script.run.started",
                "approval.solo_bypass",
            ] {
                assert!(
                    solo_audit_actions.iter().any(|a| a == expected_act),
                    "missing step_up=false audit action {expected_act}: {solo_audit_actions:?}"
                );
            }

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin]),
    )
    .await;
}

#[tokio::test]
async fn class2_rls_isolation_and_adversarial_governance_gates() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b, ws_team) = (
        WorkspaceId::new_v4(),
        WorkspaceId::new_v4(),
        WorkspaceId::new_v4(),
    );
    let (admin_a, op_a, viewer_a, admin_b, team_adm1, team_adm2) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let tmp_a = TempDirGuard::new("s5m1_cp_c2_a");
    let tmp_t = TempDirGuard::new("s5m1_cp_c2_t");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("s5-a-{suffix}"), Some((admin_a, &format!("adma-{suffix}@example.test")))).await?;
            setup_user_and_member(&migrator_pool, ws_a, op_a, &format!("opa-{suffix}@example.test"), "operator").await?;
            setup_user_and_member(&migrator_pool, ws_a, viewer_a, &format!("vwa-{suffix}@example.test"), "viewer").await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("s5-b-{suffix}"), Some((admin_b, &format!("admb-{suffix}@example.test")))).await?;
            setup_ws_and_user(&migrator_pool, ws_team, &format!("s5-tm-{suffix}"), Some((team_adm1, &format!("tm1-{suffix}@example.test")))).await?;
            setup_user_and_member(&migrator_pool, ws_team, team_adm2, &format!("tm2-{suffix}@example.test"), "admin").await?;

            // Put ws_a & ws_b into solo_devops; keep ws_team in default team_four_eyes (2 active Admins).
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = ANY($1)")
                .bind([ws_a.as_uuid(), ws_b.as_uuid()].as_slice())
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (node_a, tok_a) = create_test_node(&app_pool, ws_a, &format!("node-a-{suffix}"), RuntimeKind::BareMetal, false).await?;
            let (node_t, tok_t) = create_test_node(&app_pool, ws_team, &format!("node-t-{suffix}"), RuntimeKind::BareMetal, false).await?;

            let admin_a_jwt = create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let op_a_jwt = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let viewer_a_jwt = create_test_session_jwt(&migrator_pool, &state, viewer_a, ws_a, false).await?;
            let admin_b_jwt = create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;
            let (team1_sid, team1_jwt) = create_session_jwt_with_id(&migrator_pool, &state, team_adm1, ws_team).await;
            let team2_jwt = create_test_session_jwt(&migrator_pool, &state, team_adm2, ws_team, false).await?;
            let api_key_a = create_workspace_api_key(&migrator_pool, admin_a, ws_a).await;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let h_a = spawn_live_k8s_agent((cp_addr, &cp_pk), tok_a, &format!("node-a-{suffix}"), tmp_a.path(), true, true, agent_stop.clone());
            let h_t = spawn_live_k8s_agent((cp_addr, &cp_pk), tok_t, &format!("node-t-{suffix}"), tmp_t.path(), true, true, agent_stop.clone());
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws: ws_a,
            };
            wait_for_host_online_with_caps(&http, ws_a, &admin_a_jwt, node_a).await;
            wait_for_host_online_with_caps(&http, ws_team, &team1_jwt, node_t).await;

            // Seed template + run in ws_a.
            let (st_t, tpl_a) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/scripts/templates",
                    &admin_a_jwt,
                    vec![],
                    Some(json!({ "name": "ws-a-tpl", "shell": "sh", "script_body": "echo a", "timeout_secs": 15 })),
                )
                .await;
            assert_eq!(st_t, StatusCode::CREATED);
            let tpl_a_id = tpl_a["data"]["id"].as_str().unwrap();

            let (st_r, run_a) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/scripts/run",
                    &admin_a_jwt,
                    vec![],
                    Some(json!({ "template_id": tpl_a_id, "node_ids": [node_a] })),
                )
                .await;
            assert_eq!(st_r, StatusCode::ACCEPTED);
            let run_a_id = run_a["data"]["id"].as_str().unwrap();
            poll_script_run_terminal(&http, ws_a, &admin_a_jwt, run_a_id).await;

            // 1. Cross-workspace FORCE-RLS isolation: ws_b cannot see/touch ws_a templates, runs, or node files.
            let (st_b_ls, b_ls) = http.call_ws(reqwest::Method::GET, "/api/v1/automation/scripts/templates", &admin_b_jwt, ws_b, vec![], None).await;
            assert_eq!(st_b_ls, StatusCode::OK);
            assert!(b_ls["data"].as_array().unwrap().is_empty());

            let (st_b_get, _) = http.call_ws(reqwest::Method::GET, &format!("/api/v1/automation/scripts/runs/{run_a_id}"), &admin_b_jwt, ws_b, vec![], None).await;
            assert_eq!(st_b_get, StatusCode::NOT_FOUND);
            let (st_b_can, _) = http.call_ws(reqwest::Method::POST, &format!("/api/v1/automation/scripts/runs/{run_a_id}/cancel"), &admin_b_jwt, ws_b, vec![], None).await;
            assert_eq!(st_b_can, StatusCode::NOT_FOUND);
            let (st_b_run_a, _) = http.call_ws(reqwest::Method::POST, "/api/v1/automation/scripts/run", &admin_b_jwt, ws_b, vec![], Some(json!({ "script_body": "echo x", "node_ids": [node_a] }))).await;
            assert_eq!(st_b_run_a, StatusCode::NOT_FOUND);
            let (st_b_files, _) = http.call_ws(reqwest::Method::GET, &format!("/api/v1/hosts/{node_a}/files?path={}", url_encode_path(tmp_a.path())), &admin_b_jwt, ws_b, vec![], None).await;
            assert_eq!(st_b_files, StatusCode::NOT_FOUND);

            // 2. Operator & Viewer rejected 403 in solo_devops on Admin file/script endpoints!
            let test_file = tmp_a.path().join("rbac.txt");
            for (label, tok) in [("operator", &op_a_jwt), ("viewer", &viewer_a_jwt)] {
                let (st_f, _) = http.call(reqwest::Method::GET, &format!("/api/v1/hosts/{node_a}/files?path={}", url_encode_path(tmp_a.path())), tok, vec![], None).await;
                assert_eq!(st_f, StatusCode::FORBIDDEN, "{label} list files");
                let (st_w, _) = http.call(reqwest::Method::PUT, &format!("/api/v1/hosts/{node_a}/files/content"), tok, vec![], Some(json!({ "path": test_file.to_string_lossy(), "content_utf8": "nope" }))).await;
                assert_eq!(st_w, StatusCode::FORBIDDEN, "{label} write file");
                let (st_sr, _) = http.call(reqwest::Method::POST, "/api/v1/automation/scripts/run", tok, vec![], Some(json!({ "script_body": "echo nope", "node_ids": [node_a] }))).await;
                assert_eq!(st_sr, StatusCode::FORBIDDEN, "{label} run script");
            }
            // Operator CAN list runs, Viewer CANNOT.
            let (st_op_runs, _) = http.call(reqwest::Method::GET, "/api/v1/automation/scripts/runs", &op_a_jwt, vec![], None).await;
            assert_eq!(st_op_runs, StatusCode::OK);
            let (st_vw_runs, _) = http.call(reqwest::Method::GET, "/api/v1/automation/scripts/runs", &viewer_a_jwt, vec![], None).await;
            assert_eq!(st_vw_runs, StatusCode::FORBIDDEN);

            // 3. API Key NEVER bypasses Step-Up even in solo_devops!
            let (st_ak_f, ak_f) = http.call(reqwest::Method::PUT, &format!("/api/v1/hosts/{node_a}/files/content"), &api_key_a, vec![], Some(json!({ "path": test_file.to_string_lossy(), "content_utf8": "api-key" }))).await;
            assert_eq!(st_ak_f, StatusCode::FORBIDDEN, "API key write file must require step-up: {ak_f}");
            assert_eq!(ak_f["error"]["code"], "STEP_UP_REQUIRED");
            let (st_ak_s, ak_s) = http.call(reqwest::Method::POST, "/api/v1/automation/scripts/run", &api_key_a, vec![], Some(json!({ "script_body": "echo ak", "node_ids": [node_a] }))).await;
            assert_eq!(st_ak_s, StatusCode::FORBIDDEN, "API key run script must require step-up: {ak_s}");
            assert_eq!(ak_s["error"]["code"], "STEP_UP_REQUIRED");

            // 4. Solo Admin with totp_enabled=true STILL requires valid X-Step-Up-Token!
            sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
                .bind(admin_a.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();
            let (st_totp_deny, totp_deny) = http.call(reqwest::Method::PUT, &format!("/api/v1/hosts/{node_a}/files/content"), &admin_a_jwt, vec![], Some(json!({ "path": test_file.to_string_lossy(), "content_utf8": "totp-needed" }))).await;
            assert_eq!(st_totp_deny, StatusCode::FORBIDDEN, "totp_enabled solo admin needs step-up: {totp_deny}");
            assert_eq!(totp_deny["error"]["code"], "STEP_UP_REQUIRED");

            let su_tok = mint_bound_step_up(&state, admin_a, ws_a, ACTION_HOST_FILE_MUTATE, &node_a.to_string()).await;
            let (st_totp_ok, totp_ok) = http.call(reqwest::Method::PUT, &format!("/api/v1/hosts/{node_a}/files/content"), &admin_a_jwt, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_tok)], Some(json!({ "path": test_file.to_string_lossy(), "content_utf8": "totp-ok" }))).await;
            assert_eq!(st_totp_ok, StatusCode::OK, "totp_enabled solo admin with valid step-up succeeds: {totp_ok}");

            // 5. Multi-Admin (`active_admin_count == 2`) workspace in team_four_eyes:
            //    (a) 15s WS fencing rejects unapproved host PTY.
            let team_fence = check_ws_session_active(&WsFencingTarget {
                pool: app_pool.clone(),
                workspace_id: ws_team,
                user_id: team_adm1,
                session_id: Some(team1_sid),
                host_pty_node_id: Some(node_t),
                policy_check: None,
            })
            .await
            .unwrap();
            assert!(!team_fence, "team_four_eyes must reject unapproved PTY in 15s fencing");

            //    (b) Downgrade team_four_eyes -> solo_devops REJECTED without 4-Eyes peer approval.
            let su_dg = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_team.to_string()).await;
            let (st_dg_deny, dg_deny) = http.call_ws(reqwest::Method::PUT, "/api/v1/settings", &team1_jwt, ws_team, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_dg)], Some(json!({ "governance_mode": "solo_devops" }))).await;
            assert_eq!(st_dg_deny, StatusCode::FORBIDDEN, "2-admin downgrade must require 4-Eyes: {dg_deny}");

            //    (c) team_four_eyes REJECTS unapproved file write & script run even with valid Step-Up!
            let team_file = tmp_t.path().join("team.conf");
            let su_tf = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_HOST_FILE_MUTATE, &node_t.to_string()).await;
            let (st_tf_deny, _) = http.call_ws(reqwest::Method::PUT, &format!("/api/v1/hosts/{node_t}/files/content"), &team1_jwt, ws_team, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_tf)], Some(json!({ "path": team_file.to_string_lossy(), "content_utf8": "team-v1" }))).await;
            assert_eq!(st_tf_deny, StatusCode::FORBIDDEN);

            let su_ts = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_SCRIPT_RUN, &ws_team.to_string()).await;
            let (st_ts_deny, _) = http.call_ws(reqwest::Method::POST, "/api/v1/automation/scripts/run", &team1_jwt, ws_team, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_ts)], Some(json!({ "script_body": "echo team", "node_ids": [node_t] }))).await;
            assert_eq!(st_ts_deny, StatusCode::FORBIDDEN);

            //    (d) With 2nd-Admin peer approval + Step-Up, team_four_eyes file write, script run & downgrade ALL succeed!
            let file_content = "team-approved-v1\n";
            let file_appr = http.approve_four_eyes(
                ws_team, &team1_jwt, &team2_jwt, ACTION_HOST_FILE_MUTATE, &node_t.to_string(),
                json!({ "op": "write", "node_id": node_t, "path": team_file.to_string_lossy(), "content_sha256": sha256_hex(file_content.as_bytes()), "expected_sha256": null, "create_backup": false, "mode": null }),
            ).await;
            let su_tf2 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_HOST_FILE_MUTATE, &node_t.to_string()).await;
            let (st_tf_ok, tf_ok) = http.call_ws(reqwest::Method::PUT, &format!("/api/v1/hosts/{node_t}/files/content"), &team1_jwt, ws_team, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_tf2), (X_APPROVAL_REQUEST_ID_HEADER.as_str(), file_appr)], Some(json!({ "path": team_file.to_string_lossy(), "content_utf8": file_content }))).await;
            assert_eq!(st_tf_ok, StatusCode::OK, "4-Eyes approved file write: {tf_ok}");

            let script_body = "echo team-approved";
            let script_appr = http.approve_four_eyes(
                ws_team, &team1_jwt, &team2_jwt, ACTION_SCRIPT_RUN, &ws_team.to_string(),
                json!({ "shell": "sh", "script_sha256": sha256_hex(script_body.as_bytes()), "timeout_secs": 60, "working_dir": null, "node_ids": [node_t.to_string()] }),
            ).await;
            let su_ts2 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_SCRIPT_RUN, &ws_team.to_string()).await;
            let (st_ts_ok, ts_ok) = http.call_ws(reqwest::Method::POST, "/api/v1/automation/scripts/run", &team1_jwt, ws_team, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_ts2), (X_APPROVAL_REQUEST_ID_HEADER.as_str(), script_appr)], Some(json!({ "script_body": script_body, "node_ids": [node_t] }))).await;
            assert_eq!(st_ts_ok, StatusCode::ACCEPTED, "4-Eyes approved script run: {ts_ok}");
            let ts_done = poll_script_run_terminal(&http, ws_team, &team1_jwt, ts_ok["data"]["id"].as_str().unwrap()).await;
            assert_eq!(ts_done["data"]["status"], "succeeded");

            let dg_appr = http.approve_four_eyes(
                ws_team, &team1_jwt, &team2_jwt, ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_team.to_string(),
                json!({ "governance_mode": "solo_devops" }),
            ).await;
            let su_dg2 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_team.to_string()).await;
            let (st_dg_ok, dg_ok) = http.call_ws(reqwest::Method::PUT, "/api/v1/settings", &team1_jwt, ws_team, vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_dg2), (X_APPROVAL_REQUEST_ID_HEADER.as_str(), dg_appr)], Some(json!({ "governance_mode": "solo_devops" }))).await;
            assert_eq!(st_dg_ok, StatusCode::OK, "4-Eyes approved downgrade: {dg_ok}");
            assert_eq!(dg_ok["data"]["governance_mode"], "solo_devops");

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), h_a).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), h_t).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b, ws_team],
                vec![admin_a, op_a, viewer_a, admin_b, team_adm1, team_adm2],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn class3_concurrent_cas_race_partial_failure_cancel_and_stale_reconcile() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let tmp = TempDirGuard::new("s5m1_cp_c3");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("s5-c3-{suffix}"), Some((admin, &format!("c3-{suffix}@example.test")))).await?;
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
                .bind(ws.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();
            let (node_on, tok_on) = create_test_node(&app_pool, ws, &format!("c3-on-{suffix}"), RuntimeKind::BareMetal, false).await?;
            let (node_off, _) = create_test_node(&app_pool, ws, &format!("c3-off-{suffix}"), RuntimeKind::BareMetal, false).await?;
            let admin_jwt = create_test_session_jwt(&migrator_pool, &state, admin, ws, false).await?;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let agent_handle = spawn_live_k8s_agent((cp_addr, &cp_pk), tok_on, &format!("c3-on-{suffix}"), tmp.path(), true, false, agent_stop.clone());
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws,
            };
            wait_for_host_online_with_caps(&http, ws, &admin_jwt, node_on).await;

            // 1. Concurrent PUT /files/content CAS race -> exactly ONE 200 OK + ONE 409 CONFLICT!
            let race_path = tmp.path().join("race.conf");
            let init_content = "v0=initial\n";
            fs::write(&race_path, init_content).unwrap();
            let sha0 = sha256_hex(init_content.as_bytes());
            let put_path = format!("/api/v1/hosts/{node_on}/files/content");
            let ((st1, b1), (st2, b2)) = tokio::join!(
                http.call(reqwest::Method::PUT, &put_path, &admin_jwt, vec![], Some(json!({ "path": race_path.to_string_lossy(), "content_utf8": "writer-1\n", "expected_sha256": sha0 }))),
                http.call(reqwest::Method::PUT, &put_path, &admin_jwt, vec![], Some(json!({ "path": race_path.to_string_lossy(), "content_utf8": "writer-2\n", "expected_sha256": sha0 }))),
            );
            let statuses = [st1, st2];
            assert!(
                statuses.contains(&StatusCode::OK) && statuses.contains(&StatusCode::CONFLICT),
                "CAS race must produce exactly one 200 and one 409; got ({st1}, {b1}) & ({st2}, {b2})"
            );

            // 2. Multi-host partial failure: 1 online + 1 offline -> partial_failure preserving online output.
            let (st_pf, pf_init) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/scripts/run",
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "name": "partial-test",
                        "script_body": "echo online-alive",
                        "timeout_secs": 15,
                        "node_ids": [node_on, node_off],
                    })),
                )
                .await;
            assert_eq!(st_pf, StatusCode::ACCEPTED, "partial run 202: {pf_init}");
            let pf_done = poll_script_run_terminal(&http, ws, &admin_jwt, pf_init["data"]["id"].as_str().unwrap()).await;
            assert_eq!(pf_done["data"]["status"], "partial_failure", "partial failure: {pf_done}");
            assert_eq!(pf_done["data"]["succeeded_count"], 1);
            assert_eq!(pf_done["data"]["failed_count"], 1);
            let targets = pf_done["data"]["targets"].as_array().unwrap();
            let t_on = targets.iter().find(|t| t["node_id"] == node_on.to_string()).unwrap();
            let t_off = targets.iter().find(|t| t["node_id"] == node_off.to_string()).unwrap();
            assert_eq!(t_on["status"], "succeeded");
            assert!(t_on["stdout_text"].as_str().unwrap().contains("online-alive"));
            assert_eq!(t_off["status"], "unreachable");
            assert!(t_off["error_message"].as_str().is_some());

            // 3. Running script cancellation via POST .../cancel + 409 on repeat cancel.
            #[cfg(unix)]
            let long_script = "sleep 20";
            #[cfg(windows)]
            let long_script = "ping -n 21 127.0.0.1 >nul";

            let (st_long, long_init) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/scripts/run",
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "name": "cancel-me",
                        "script_body": long_script,
                        "timeout_secs": 30,
                        "node_ids": [node_on],
                    })),
                )
                .await;
            assert_eq!(st_long, StatusCode::ACCEPTED);
            let cancel_run_id = long_init["data"]["id"].as_str().unwrap().to_owned();

            // Wait until target enters `running` before cancelling.
            let run_deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let (_, snap) = http.call(reqwest::Method::GET, &format!("/api/v1/automation/scripts/runs/{cancel_run_id}"), &admin_jwt, vec![], None).await;
                if snap["data"]["targets"][0]["status"] == "running" {
                    break;
                }
                assert!(Instant::now() < run_deadline, "target never reached running: {snap}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }

            let (st_can, can_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/scripts/runs/{cancel_run_id}/cancel"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_can, StatusCode::OK, "cancel running script: {can_body}");
            assert_eq!(can_body["data"]["status"], "cancelled");

            // Wait briefly for agent CancelScriptRun outcome to settle on the target row.
            let settle_deadline = Instant::now() + Duration::from_secs(8);
            loop {
                let (_, snap) = http.call(reqwest::Method::GET, &format!("/api/v1/automation/scripts/runs/{cancel_run_id}"), &admin_jwt, vec![], None).await;
                if snap["data"]["targets"][0]["status"] == "cancelled" {
                    assert_eq!(snap["data"]["status"], "cancelled");
                    break;
                }
                assert!(Instant::now() < settle_deadline, "cancelled target did not settle: {snap}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }

            // Re-cancelling terminal run -> 409 CONFLICT.
            let (st_can2, _) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/scripts/runs/{cancel_run_id}/cancel"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_can2, StatusCode::CONFLICT);

            // 4. Stale-run on-read reconciler recovers crashed control-plane runs stuck in 'running'.
            let stale_run_id = Uuid::new_v4();
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO script_runs (id, workspace_id, name, shell, script_sha256, script_body, timeout_secs, status, target_count, owner_replica_id, triggered_by, started_at) \
                 VALUES ($1, $2, 'stale-crash-run', 'sh', $3, 'echo stale', 1, 'running', 1, $4, $5, now() - interval '120 seconds')",
            )
            .bind(stale_run_id)
            .bind(ws.as_uuid())
            .bind("a".repeat(64))
            .bind(Uuid::new_v4())
            .bind(admin.as_uuid())
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status, started_at) \
                 VALUES ($1, $2, $3, 'c3-on', 'running', now() - interval '120 seconds')",
            )
            .bind(stale_run_id)
            .bind(ws.as_uuid())
            .bind(node_on.as_uuid())
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let (st_stale, stale_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/automation/scripts/runs/{stale_run_id}"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_stale, StatusCode::OK, "get stale run: {stale_body}");
            assert_eq!(stale_body["data"]["status"], "failed");
            assert_eq!(stale_body["data"]["failed_count"], 1);
            assert_eq!(stale_body["data"]["targets"][0]["status"], "timed_out");

            // 5. Progress-watermark stale reconciler (C6):
            //    (a) Multi-wave progressing run (`r.started_at = -120s`, `timeout_secs = 10`, wave 2 target started `-5s` ago) MUST NOT be falsely reaped!
            //    (b) Stuck `cancelled` run with orphan `'running'` target past grace deadline IS reconciled cleanly (`target -> cancelled`, `failed_count = 1`).
            let wave_run_id = Uuid::new_v4();
            let stuck_cancel_run_id = Uuid::new_v4();
            let mut tx_c6 = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO script_runs (id, workspace_id, name, shell, script_sha256, script_body, timeout_secs, status, target_count, owner_replica_id, triggered_by, started_at) \
                 VALUES ($1, $2, 'multi-wave-active', 'sh', $3, 'echo wave', 10, 'running', 2, $4, $5, now() - interval '120 seconds')",
            )
            .bind(wave_run_id)
            .bind(ws.as_uuid())
            .bind("b".repeat(64))
            .bind(Uuid::new_v4())
            .bind(admin.as_uuid())
            .execute(&mut *tx_c6)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status, started_at, finished_at) \
                 VALUES ($1, $2, $3, 'c3-on', 'succeeded', now() - interval '115 seconds', now() - interval '70 seconds'), \
                        ($1, $2, $4, 'c3-off', 'running', now() - interval '5 seconds', NULL)",
            )
            .bind(wave_run_id)
            .bind(ws.as_uuid())
            .bind(node_on.as_uuid())
            .bind(node_off.as_uuid())
            .execute(&mut *tx_c6)
            .await
            .unwrap();

            sqlx::query(
                "INSERT INTO script_runs (id, workspace_id, name, shell, script_sha256, script_body, timeout_secs, status, target_count, succeeded_count, failed_count, owner_replica_id, triggered_by, started_at, finished_at) \
                 VALUES ($1, $2, 'cancelled-orphan', 'sh', $3, 'echo orphan', 1, 'cancelled', 2, 1, 0, $4, $5, now() - interval '120 seconds', now() - interval '115 seconds')",
            )
            .bind(stuck_cancel_run_id)
            .bind(ws.as_uuid())
            .bind("c".repeat(64))
            .bind(Uuid::new_v4())
            .bind(admin.as_uuid())
            .execute(&mut *tx_c6)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO script_run_targets (run_id, workspace_id, node_id, hostname, status, started_at, finished_at) \
                 VALUES ($1, $2, $3, 'c3-on', 'succeeded', now() - interval '119 seconds', now() - interval '116 seconds'), \
                        ($1, $2, $4, 'c3-off', 'running', now() - interval '118 seconds', NULL)",
            )
            .bind(stuck_cancel_run_id)
            .bind(ws.as_uuid())
            .bind(node_on.as_uuid())
            .bind(node_off.as_uuid())
            .execute(&mut *tx_c6)
            .await
            .unwrap();
            tx_c6.commit().await.unwrap();

            let (st_wave, wave_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/automation/scripts/runs/{wave_run_id}"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_wave, StatusCode::OK, "get active multi-wave run: {wave_body}");
            assert_eq!(
                wave_body["data"]["status"], "running",
                "multi-wave progressing run MUST NOT be falsely reaped: {wave_body}"
            );
            let wave_t2 = wave_body["data"]["targets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["node_id"] == node_off.to_string())
                .unwrap();
            assert_eq!(wave_t2["status"], "running");

            let (st_sc, sc_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/automation/scripts/runs/{stuck_cancel_run_id}"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_sc, StatusCode::OK, "get stuck cancelled run: {sc_body}");
            assert_eq!(sc_body["data"]["status"], "cancelled");
            assert_eq!(sc_body["data"]["succeeded_count"], 1);
            assert_eq!(sc_body["data"]["failed_count"], 1);
            let sc_orphan = sc_body["data"]["targets"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["node_id"] == node_off.to_string())
                .unwrap();
            assert_eq!(sc_orphan["status"], "cancelled");
            assert!(sc_orphan["finished_at"].as_str().is_some());

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin]),
    )
    .await;
}

#[tokio::test]
async fn class4_security_audit_regressions_peer_admin_superadmin_ws_upgrade_and_api_key() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let ws_team = WorkspaceId::new_v4();
    let ws_super = WorkspaceId::new_v4();
    let ws_solo = WorkspaceId::new_v4();
    let team_adm1 = UserId::new_v4();
    let team_adm2 = UserId::new_v4();
    let super_ws_adm = UserId::new_v4();
    let super_uid = UserId::new_v4();
    let solo_adm = UserId::new_v4();
    let tmp_solo = TempDirGuard::new("s5m1_cp_c4_solo");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws_team,
                &format!("s5-c4-tm-{suffix}"),
                Some((team_adm1, &format!("c4-tm1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws_team,
                team_adm2,
                &format!("c4-tm2-{suffix}@example.test"),
                "admin",
            )
            .await?;
            setup_ws_and_user(
                &migrator_pool,
                ws_super,
                &format!("s5-c4-sup-{suffix}"),
                Some((super_ws_adm, &format!("c4-sa-{suffix}@example.test"))),
            )
            .await?;
            scope_existing_superadmins_as_viewers(&migrator_pool, ws_super).await;
            setup_ws_and_user(
                &migrator_pool,
                ws_solo,
                &format!("s5-c4-sol-{suffix}"),
                Some((solo_adm, &format!("c4-sol-{suffix}@example.test"))),
            )
            .await?;
            sqlx::query(
                "UPDATE workspaces SET governance_mode = 'solo_devops', settings = '{\"require_four_eyes\": true}'::jsonb WHERE id = $1",
            )
            .bind(ws_solo.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();

            let (node_solo, tok_solo) =
                create_test_node(&app_pool, ws_solo, &format!("c4-solo-{suffix}"), RuntimeKind::BareMetal, false)
                    .await?;
            let team1_jwt = create_test_session_jwt(&migrator_pool, &state, team_adm1, ws_team, false).await?;
            let team2_jwt = create_test_session_jwt(&migrator_pool, &state, team_adm2, ws_team, false).await?;
            let super_ws_jwt = create_test_session_jwt(&migrator_pool, &state, super_ws_adm, ws_super, false).await?;
            let solo_jwt = create_test_session_jwt(&migrator_pool, &state, solo_adm, ws_solo, false).await?;
            let solo_api_key = create_workspace_api_key(&migrator_pool, solo_adm, ws_solo).await;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let agent_handle = spawn_live_k8s_agent(
                (cp_addr, &cp_pk),
                tok_solo,
                &format!("c4-solo-{suffix}"),
                tmp_solo.path(),
                true,
                true,
                agent_stop.clone(),
            );
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws: ws_solo,
            };
            wait_for_host_online_with_caps(&http, ws_solo, &solo_jwt, node_solo).await;

            // C1: Peer-admin demote & remove BLOCKED without 4-Eyes in team_four_eyes (blocking 2-step single_admin_unblock exploit).
            let su_dem_no4 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_MEMBER_DEMOTE_ADMIN, &team_adm2.to_string()).await;
            let (st_dem_deny, dem_deny) = http
                .call_ws(
                    reqwest::Method::PATCH,
                    &format!("/api/v1/workspaces/members/{team_adm2}"),
                    &team1_jwt,
                    ws_team,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_dem_no4)],
                    Some(json!({ "role": "operator" })),
                )
                .await;
            assert_eq!(st_dem_deny, StatusCode::FORBIDDEN, "peer-admin demote must require 4-Eyes: {dem_deny}");

            let su_rm_no4 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_MEMBER_REMOVE_ADMIN, &team_adm2.to_string()).await;
            let (st_rm_deny, rm_deny) = http
                .call_ws(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/workspaces/members/{team_adm2}"),
                    &team1_jwt,
                    ws_team,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_rm_no4)],
                    None,
                )
                .await;
            assert_eq!(st_rm_deny, StatusCode::FORBIDDEN, "peer-admin remove must require 4-Eyes: {rm_deny}");

            // With peer 4-Eyes + Step-Up, peer-admin demotion succeeds cleanly.
            let dem_appr = http
                .approve_four_eyes(
                    ws_team,
                    &team1_jwt,
                    &team2_jwt,
                    ACTION_MEMBER_DEMOTE_ADMIN,
                    &team_adm2.to_string(),
                    json!({ "previous_role": "admin", "role": "operator", "user_id": team_adm2 }),
                )
                .await;
            let su_dem_ok = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_MEMBER_DEMOTE_ADMIN, &team_adm2.to_string()).await;
            let (st_dem_ok, dem_ok) = http
                .call_ws(
                    reqwest::Method::PATCH,
                    &format!("/api/v1/workspaces/members/{team_adm2}"),
                    &team1_jwt,
                    ws_team,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_dem_ok),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), dem_appr),
                    ],
                    Some(json!({ "role": "operator" })),
                )
                .await;
            assert_eq!(st_dem_ok, StatusCode::OK, "peer-admin demote with 4-Eyes succeeds: {dem_ok}");
            assert_eq!(dem_ok["data"]["role"], "operator");

            // C2: 1 workspace Admin + 1 active platform Superadmin counts as >= 2 active admins and blocks unilateral downgrade!
            let (st_me_before, me_before) = http
                .call_ws(reqwest::Method::GET, "/api/v1/auth/me", &super_ws_jwt, ws_super, vec![], None)
                .await;
            assert_eq!(st_me_before, StatusCode::OK);
            let before_admins = me_before["data"]["workspaces"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["id"] == ws_super.to_string())
                .unwrap()["active_admin_count"]
                .as_i64()
                .unwrap();

            sqlx::query(
                "INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) \
                 VALUES ($1, $2, 'Platform Superadmin', '$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', true, true)",
            )
            .bind(super_uid.as_uuid())
            .bind(format!("c4-super-{suffix}@example.test"))
            .execute(&migrator_pool)
            .await
            .unwrap();

            let (st_me_after, me_after) = http
                .call_ws(reqwest::Method::GET, "/api/v1/auth/me", &super_ws_jwt, ws_super, vec![], None)
                .await;
            assert_eq!(st_me_after, StatusCode::OK);
            let after_admins = me_after["data"]["workspaces"]
                .as_array()
                .unwrap()
                .iter()
                .find(|w| w["id"] == ws_super.to_string())
                .unwrap()["active_admin_count"]
                .as_i64()
                .unwrap();
            assert_eq!(before_admins, 1, "isolated test workspace starts with exactly 1 active admin");
            assert_eq!(after_admins, 2, "1 workspace admin + 1 active superadmin must equal 2");
            assert_eq!(me_after["data"]["active_admin_count"], 2);
            let (st_set_after, set_after) = http
                .call_ws(reqwest::Method::GET, "/api/v1/settings", &super_ws_jwt, ws_super, vec![], None)
                .await;
            assert_eq!(st_set_after, StatusCode::OK);
            assert_eq!(set_after["data"]["active_admin_count"], 2);

            let (st_sup_dg, sup_dg_body) = http
                .call_ws(
                    reqwest::Method::PUT,
                    "/api/v1/settings",
                    &super_ws_jwt,
                    ws_super,
                    vec![],
                    Some(json!({ "governance_mode": "solo_devops" })),
                )
                .await;
            assert_eq!(
                st_sup_dg,
                StatusCode::FORBIDDEN,
                "1 workspace admin + 1 active superadmin must block unilateral downgrade: {sup_dg_body}"
            );

            // C3: Pre-minted Solo WS tickets REJECTED on WS upgrade once `require_mfa` or `totp_enabled` is flipped to `true`!
            let (st_tk1, tk1_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/auth/ws-ticket",
                    &solo_jwt,
                    vec![],
                    Some(json!({ "scope": "pty", "target_id": node_solo.to_string() })),
                )
                .await;
            assert_eq!(st_tk1, StatusCode::OK, "mint solo ws ticket 1: {tk1_body}");
            let ticket_mfa = tk1_body["data"]["ticket"].as_str().unwrap().to_owned();

            let (st_tk2, tk2_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/auth/ws-ticket",
                    &solo_jwt,
                    vec![],
                    Some(json!({ "scope": "pty", "target_id": node_solo.to_string() })),
                )
                .await;
            assert_eq!(st_tk2, StatusCode::OK, "mint solo ws ticket 2: {tk2_body}");
            let ticket_totp = tk2_body["data"]["ticket"].as_str().unwrap().to_owned();

            // Flip require_mfa = true -> upgrade with ticket_mfa MUST fail 403!
            sqlx::query(
                "UPDATE workspaces SET settings = settings || '{\"require_mfa\": true}'::jsonb WHERE id = $1",
            )
            .bind(ws_solo.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();
            let mut ws_req1 = format!("ws://{cp_addr}/api/v1/hosts/{node_solo}/pty?workspace_id={ws_solo}")
                .into_client_request()
                .unwrap();
            ws_req1.headers_mut().insert(
                "sec-websocket-protocol",
                format!("{WS_SUBPROTOCOL_V1}, {WS_TICKET_PROTO_PREFIX}{ticket_mfa}")
                    .parse()
                    .unwrap(),
            );
            let err1 = connect_async(ws_req1)
                .await
                .expect_err("WS upgrade must reject pre-minted Solo ticket after require_mfa=true");
            match err1 {
                WsError::Http(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
                other => panic!("expected HTTP 403 WS rejection after require_mfa=true, got {other:?}"),
            }

            // Flip require_mfa back to false, flip totp_enabled = true -> upgrade with ticket_totp MUST fail 403!
            sqlx::query(
                "UPDATE workspaces SET settings = settings || '{\"require_mfa\": false}'::jsonb WHERE id = $1",
            )
            .bind(ws_solo.as_uuid())
            .execute(&migrator_pool)
            .await
            .unwrap();
            sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
                .bind(solo_adm.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();
            let mut ws_req2 = format!("ws://{cp_addr}/api/v1/hosts/{node_solo}/pty?workspace_id={ws_solo}")
                .into_client_request()
                .unwrap();
            ws_req2.headers_mut().insert(
                "sec-websocket-protocol",
                format!("{WS_SUBPROTOCOL_V1}, {WS_TICKET_PROTO_PREFIX}{ticket_totp}")
                    .parse()
                    .unwrap(),
            );
            let err2 = connect_async(ws_req2)
                .await
                .expect_err("WS upgrade must reject pre-minted Solo ticket after totp_enabled=true");
            match err2 {
                WsError::Http(resp) => assert_eq!(resp.status(), StatusCode::FORBIDDEN),
                other => panic!("expected HTTP 403 WS rejection after totp_enabled=true, got {other:?}"),
            }

            // C4: Admin API key REJECTED on non-Step-Up 4-Eyes endpoint (`trigger_playbook`) in `solo_devops`,
            //     while interactive Solo Admin session succeeds!
            let (st_pb, pb_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/automation/playbooks",
                    &solo_jwt,
                    vec![],
                    Some(json!({
                        "name": "solo-apikey-4eyes-guard",
                        "trigger_kind": "node_offline",
                        "compiled_command": { "kind": "inspect_host", "node_id": node_solo },
                        "pre_approved": true,
                        "enabled": true,
                    })),
                )
                .await;
            assert_eq!(st_pb, StatusCode::CREATED, "create playbook: {pb_body}");
            let pb_id = pb_body["data"]["id"].as_str().unwrap();

            let (st_ak_pb, ak_pb_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{pb_id}/trigger"),
                    &solo_api_key,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(
                st_ak_pb,
                StatusCode::FORBIDDEN,
                "Admin API key MUST NOT get SoloAdminBypass on non-Step-Up 4-Eyes endpoint: {ak_pb_body}"
            );

            let (st_sess_pb, sess_pb_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/automation/playbooks/{pb_id}/trigger"),
                    &solo_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(
                st_sess_pb,
                StatusCode::OK,
                "interactive Solo Admin session bypasses 4-Eyes on trigger_playbook: {sess_pb_body}"
            );

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_team, ws_super, ws_solo],
                vec![team_adm1, team_adm2, super_ws_adm, super_uid, solo_adm],
            )
        },
    )
    .await;
}
