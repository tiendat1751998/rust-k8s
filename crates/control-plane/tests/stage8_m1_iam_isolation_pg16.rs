#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 8 Milestone 8.1 — Granular IAM Engine, 4-Persona Isolation Matrix & Concurrency PG16 Suite.
//!
//! 3-Class Real-Boundary PG16 (`app_user` `NOBYPASSRLS`) verification with zero internal mocks,
//! zero silent `DATABASE_URL` skips, and zero raw secret literals:
//! - Class 1: 46-table / 37-FORCE-RLS catalog invariant, Role CRUD, Member Policy CRUD,
//!   `/api/v1/auth/me/permissions` zero-cache live reflection, Admin promotion reset, HA fencing.
//! - Class 2: Full 4-Persona Matrix (`Admin`, `User A`, `User B`, `User C`), explicit `Deny`
//!   override (custom & legacy), `NginxVhost` filtered inspect, cross-workspace RLS isolation,
//!   API-key `max_role` ceiling, Admin policy rejection (`400`), `is_builtin` protection (`409`),
//!   and duplicate grant tuple rejection (`400`).
//! - Class 3: Parallel duplicate `POST /api/v1/iam/roles` (1x `201`, N-1 `409`), concurrent
//!   `PUT /iam/members/{id}/policy` vs `PATCH /workspaces/members/{id}` (`0` deadlocks), and
//!   idempotent `PUT /iam/members/{id}/policy` replay.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use axum::http::{StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ClusterId, DbAccessMode, DbEngine, DbTablesListResult,
    DbTargetSpec, DbTlsMode, DockerContainerSummary, ErrorCode, FrameKind, HostNginxSnapshot,
    NginxVhostLayout, NginxVhostSummaryDto, NodeId, PgTableListEntryDto, RedisBrowseKeysResult,
    RedisKeyPreviewDto, RedisMutateKeyResult, RpcResponse, TUNNEL_PROTOCOL_VERSION, TunnelFrame,
    TunnelHeartbeat, UserId, WorkspaceId, sha256_hex,
};
use control_plane::approvals::{
    ACTION_APIKEY_CREATE, ACTION_GITOPS_DELETE_WEBHOOK, ACTION_IAM_MEMBER_POLICY_UPDATE,
    ACTION_IAM_ROLE_DELETE, ACTION_IAM_ROLE_MUTATE, ACTION_MEMBER_PROMOTE_ADMIN,
    ACTION_REDIS_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::db::begin_workspace_tx;
use control_plane::db_ops::compute_db_target_sha256;
use control_plane::inventory::RuntimeKind;
use control_plane::{AppState, SystemEvent, build_router};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions,
    mint_bound_step_up_token_for_session, run_with_lifo_cleanup, setup_user_and_member,
    teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use stage6_t3b_support::{
    build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, wait_node_online,
};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const ACTION_GITOPS_CREATE_WEBHOOK: &str = "gitops.create_webhook";

const EXPECTED_GLOBAL_NON_RLS_TABLES: &[&str] = &[
    "auth_rate_limits",
    "auth_sessions",
    "control_plane_replicas",
    "ephemeral_tokens",
    "node_tunnel_routes",
    "user_identities",
    "users",
    "workspace_members",
    "workspaces",
];

#[derive(Clone, Copy)]
struct AdminApi<'a> {
    client: &'a Client,
    base: &'a str,
    state: &'a AppState,
    ws: WorkspaceId,
    admin_id: UserId,
    admin_jwt: &'a str,
}

impl<'a> AdminApi<'a> {
    async fn create_role(&self, slug: &str, name: &str, capabilities: &[&str]) -> Uuid {
        let su = mint_bound_step_up_token(
            self.state,
            self.ws,
            self.admin_id,
            ACTION_IAM_ROLE_MUTATE,
            slug,
        )
        .await;
        let (st, body) = send_json_gov(
            self.client,
            Method::POST,
            &format!("{}/api/v1/iam/roles", self.base),
            self.admin_jwt,
            self.ws,
            (Some(&su), None),
            Some(json!({
                "slug": slug,
                "name": name,
                "description": format!("Role {name}"),
                "capabilities": capabilities,
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "create role {slug} failed: {body}");
        Uuid::parse_str(body["data"]["id"].as_str().unwrap()).unwrap()
    }

    async fn put_policy(
        &self,
        target_uid: UserId,
        custom_policy_only: bool,
        role_ids: &[Uuid],
        grants: Value,
    ) -> (StatusCode, Value) {
        let target_str = target_uid.to_string();
        let su = mint_bound_step_up_token(
            self.state,
            self.ws,
            self.admin_id,
            ACTION_IAM_MEMBER_POLICY_UPDATE,
            &target_str,
        )
        .await;
        send_json_gov(
            self.client,
            Method::PUT,
            &format!("{}/api/v1/iam/members/{target_uid}/policy", self.base),
            self.admin_jwt,
            self.ws,
            (Some(&su), None),
            Some(json!({
                "custom_policy_only": custom_policy_only,
                "role_ids": role_ids,
                "grants": grants,
            })),
        )
        .await
    }
}

struct DbConnSeed<'a> {
    name: &'a str,
    engine: DbEngine,
    container_name: &'a str,
    database_name: &'a str,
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

async fn spawn_iam_agent_peer(
    ws_url: String,
    agent_token: String,
    shutdown: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert(
            header::AUTHORIZATION,
            format!("Bearer {agent_token}").parse().unwrap(),
        );
        let (ws_stream, _) = connect_async(req)
            .await
            .expect("agent tunnel WS connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s8m1".to_owned(),
            os_arch: "linux/amd64".to_owned(),
            host_shell_enabled: true,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(true),
            swarm_active: Some(false),
            script_runner_enabled: true,
            file_manager_enabled: true,
            sysops_enabled: true,
            health_summary: None,
            agent_x25519_pubkey_hex: None,
            discovered_capabilities: None,
        };
        let hb_frame = TunnelFrame::encode_heartbeat(&hb).unwrap();
        sink.send(Message::Binary(hb_frame.encode().unwrap().into()))
            .await
            .unwrap();

        loop {
            let next = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                msg = stream.next() => msg,
            };
            let Some(Ok(Message::Binary(raw))) = next else {
                break;
            };
            let frame = TunnelFrame::decode(&raw).unwrap();
            if frame.kind != FrameKind::RpcRequest {
                continue;
            }
            let rpc = frame.decode_rpc_request().unwrap();
            let resp = match rpc.cmd {
                AgentCommand::ListContainers { .. } => AgentResponse::ContainersList {
                    docker_available: true,
                    swarm_active: false,
                    containers: vec![DockerContainerSummary {
                        id: "c11111111111".to_owned(),
                        names: vec!["/iam-web".to_owned()],
                        image: "nginx:1.27".to_owned(),
                        state: "running".to_owned(),
                        status: "Up 2 minutes".to_owned(),
                        created_at: Some(Utc::now()),
                        ports: Vec::new(),
                        labels: BTreeMap::new(),
                    }],
                },
                AgentCommand::QueryLogs { .. } => AgentResponse::LogQueryResult {
                    items: Vec::new(),
                    has_more: false,
                },
                AgentCommand::InspectHostNginx(_) => {
                    let app_sha = sha256_hex(b"server { server_name app.example.com; }");
                    let adm_sha = sha256_hex(b"server { server_name admin.example.com; }");
                    AgentResponse::HostNginxSnapshot(HostNginxSnapshot {
                        checked_at: Utc::now(),
                        installed: true,
                        active: true,
                        version: Some("nginx/1.26.2".to_owned()),
                        layout: NginxVhostLayout::SitesAvailable,
                        vhosts: vec![
                            NginxVhostSummaryDto {
                                name: "app.conf".to_owned(),
                                layout: NginxVhostLayout::SitesAvailable,
                                path: "/etc/nginx/sites-available/app.conf".to_owned(),
                                enabled: true,
                                size_bytes: 128,
                                sha256: app_sha,
                                server_names: vec!["app.example.com".to_owned()],
                                listens: vec!["80".to_owned()],
                                proxy_passes: vec!["http://127.0.0.1:3000".to_owned()],
                                ssl_certs: Vec::new(),
                                modified_at: Some(Utc::now()),
                            },
                            NginxVhostSummaryDto {
                                name: "admin.conf".to_owned(),
                                layout: NginxVhostLayout::SitesAvailable,
                                path: "/etc/nginx/sites-available/admin.conf".to_owned(),
                                enabled: true,
                                size_bytes: 128,
                                sha256: adm_sha,
                                server_names: vec!["admin.example.com".to_owned()],
                                listens: vec!["80".to_owned()],
                                proxy_passes: vec!["http://127.0.0.1:9000".to_owned()],
                                ssl_certs: Vec::new(),
                                modified_at: Some(Utc::now()),
                            },
                        ],
                        truncated: false,
                    })
                }
                AgentCommand::DbListTables(_) => AgentResponse::DbTablesList(DbTablesListResult {
                    database: "orders".to_owned(),
                    schemas: vec!["public".to_owned()],
                    tables: vec![PgTableListEntryDto {
                        schema: "public".to_owned(),
                        name: "orders".to_owned(),
                        table_type: "BASE TABLE".to_owned(),
                        row_estimate: 100,
                        total_bytes: 16384,
                        index_bytes: 8192,
                    }],
                    truncated: false,
                    duration_ms: 4,
                }),
                AgentCommand::RedisBrowseKeys(req) => {
                    AgentResponse::RedisKeysBrowsed(RedisBrowseKeysResult {
                        cursor: req.cursor,
                        next_cursor: 0,
                        pattern: req.pattern,
                        keys: vec![RedisKeyPreviewDto {
                            key: "session:tiki:1".to_owned(),
                            key_type: "string".to_owned(),
                            ttl_secs: 300,
                        }],
                        truncated: false,
                        duration_ms: 2,
                    })
                }
                AgentCommand::RedisMutateKey(req) => {
                    AgentResponse::RedisKeyMutated(RedisMutateKeyResult {
                        key: req.key,
                        action: req.action,
                        applied: true,
                        affected_count: 1,
                        ttl_secs: req.ttl_secs.map(|t| t as i64),
                        stream_entry_id: None,
                        duration_ms: 2,
                    })
                }
                other => AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!("unhandled test RPC: {other:?}"),
                },
            };
            let reply = TunnelFrame {
                version: TUNNEL_PROTOCOL_VERSION,
                kind: FrameKind::RpcResponse,
                stream_id: frame.stream_id,
                payload: serde_json::to_vec(&RpcResponse { id: rpc.id, resp }).unwrap(),
            }
            .encode()
            .unwrap();
            if sink.send(Message::Binary(reply.into())).await.is_err() {
                break;
            }
        }
    })
}

async fn seed_deploy_app(
    app_pool: &PgPool,
    ws: WorkspaceId,
    node_id: NodeId,
    created_by: UserId,
    slug: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    let mut tx = begin_workspace_tx(app_pool, ws).await.unwrap();
    sqlx::query(
        "INSERT INTO deploy_apps \
         (id, workspace_id, name, slug, build_kind, node_id, repo_url, branch, \
          dockerfile_path, build_context_dir, target_port, healthcheck_kind, healthcheck_path, \
          healthcheck_timeout_secs, webhook_secret_enc, webhook_secret_key_version, created_by) \
         VALUES ($1, $2, $3, $4, 'dockerfile', $5, 'https://github.com/acme/demo.git', 'main', \
                 'Dockerfile', '.', 8080, 'http', '/healthz', 30, $6, 1, $7)",
    )
    .bind(id)
    .bind(ws.as_uuid())
    .bind(format!("App {slug}"))
    .bind(slug)
    .bind(node_id.as_uuid())
    .bind(&[1_u8, 2, 3, 4][..])
    .bind(created_by.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

async fn seed_db_connection(
    app_pool: &PgPool,
    ws: WorkspaceId,
    node_id: NodeId,
    created_by: UserId,
    seed: DbConnSeed<'_>,
) -> Uuid {
    let id = Uuid::new_v4();
    let (engine_str, port) = match seed.engine {
        DbEngine::Postgres => ("postgres", 5432_i32),
        DbEngine::Redis => ("redis", 6379_i32),
    };
    let mut tx = begin_workspace_tx(app_pool, ws).await.unwrap();
    sqlx::query(
        "INSERT INTO db_connections \
         (id, workspace_id, node_id, name, db_engine, access_mode, container_name, host, port, \
          database_name, tls_mode, read_only_only, created_by) \
         VALUES ($1, $2, $3, $4, $5, 'docker_container', $6, '127.0.0.1', $7, $8, 'disable', false, $9)",
    )
    .bind(id)
    .bind(ws.as_uuid())
    .bind(node_id.as_uuid())
    .bind(seed.name)
    .bind(engine_str)
    .bind(seed.container_name)
    .bind(port)
    .bind(seed.database_name)
    .bind(created_by.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

async fn seed_playbook(app_pool: &PgPool, ws: WorkspaceId, node_id: NodeId) -> Uuid {
    let id = Uuid::new_v4();
    let mut tx = begin_workspace_tx(app_pool, ws).await.unwrap();
    sqlx::query(
        "INSERT INTO automation_playbooks \
         (id, workspace_id, name, trigger_kind, trigger_filter, compiled_command, pre_approved, enabled) \
         VALUES ($1, $2, 'iam-test-pb', 'incident', '{}'::jsonb, $3, true, true)",
    )
    .bind(id)
    .bind(ws.as_uuid())
    .bind(sqlx::types::Json(json!({
        "kind": "inspect_host",
        "node_id": node_id,
    })))
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    id
}

async fn wait_revoked_event(
    rx: &mut tokio::sync::broadcast::Receiver<SystemEvent>,
    expected_ws: WorkspaceId,
    expected_uid: UserId,
) {
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match rx.recv().await {
                Ok(SystemEvent::UserWorkspaceAccessRevoked {
                    workspace_id,
                    user_id,
                }) if workspace_id == expected_ws && user_id == expected_uid => return true,
                Ok(_) => continue,
                Err(_) => return false,
            }
        }
    })
    .await;
    assert_eq!(
        res,
        Ok(true),
        "expected UserWorkspaceAccessRevoked broadcast for ({expected_ws}, {expected_uid})"
    );
}

// =============================================================================
// Class 1: 46-Table/37-FORCE-RLS, Role & Policy CRUD, /me/permissions, HA Fencing
// =============================================================================

#[tokio::test]
async fn stage8_m1_class1_role_policy_crud_permissions_and_fencing_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let member = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            // 1a. Verify 46 logical public tables = 37 FORCE-RLS tenant + 9 global, incl. all 3 IAM tables.
            let rows = sqlx::query(
                "SELECT c.relname::text AS table_name, c.relrowsecurity, c.relforcerowsecurity \
                 FROM pg_class c \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = 'public' \
                   AND c.relkind IN ('r', 'p') \
                   AND c.relname <> '_sqlx_migrations' \
                   AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE i.inhrelid = c.oid)",
            )
            .fetch_all(&app)
            .await
            .unwrap();
            let global_set: BTreeSet<&str> =
                EXPECTED_GLOBAL_NON_RLS_TABLES.iter().copied().collect();
            let mut rls_tables = BTreeSet::new();
            for row in &rows {
                let name: String = row.try_get("table_name").unwrap();
                let en: bool = row.try_get("relrowsecurity").unwrap();
                let fo: bool = row.try_get("relforcerowsecurity").unwrap();
                if !global_set.contains(name.as_str()) {
                    assert!(en && fo, "table {name} missing ENABLE+FORCE RLS");
                    rls_tables.insert(name);
                }
            }
            assert_eq!(rows.len(), 51);
            assert_eq!(rls_tables.len(), 42);
            for iam_tbl in [
                "iam_roles",
                "iam_member_roles",
                "iam_resource_grants",
                "node_capability_leases",
                "vault_secrets",
            ] {
                assert!(
                    rls_tables.contains(iam_tbl),
                    "missing FORCE-RLS table {iam_tbl}"
                );
            }

            // 1b. Seed workspace, admin, member + boot real HTTP router.
            setup_ws_and_user(&mig, ws, admin, &format!("s8c1a_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(
                &mig,
                ws,
                member,
                &format!("s8c1m_{ws}@test.local"),
                "viewer",
            )
            .await
            .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let member_jwt = create_test_session_jwt(&mig, &state, ws, member).await;
            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let api = AdminApi {
                client: &client,
                base: &base,
                state: &state,
                ws,
                admin_id: admin,
                admin_jwt: &admin_jwt,
            };

            // 1c. Create role -> list -> update role.
            let role_id = api
                .create_role("deploy-ops", "Deploy Ops", &["deploy:read", "logs:read"])
                .await;

            let (st_list, list_val) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/iam/roles"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_list, StatusCode::OK);
            assert_eq!(list_val["data"].as_array().unwrap().len(), 1);
            assert_eq!(list_val["data"][0]["slug"], "deploy-ops");
            assert_eq!(list_val["data"][0]["member_count"], 0);

            let su_upd = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_IAM_ROLE_MUTATE,
                &role_id.to_string(),
            )
            .await;
            let (st_upd, upd_val) = send_json_gov(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/iam/roles/{role_id}"),
                &admin_jwt,
                ws,
                (Some(&su_upd), None),
                Some(json!({
                    "name": "Deploy Ops Plus",
                    "description": "Updated desc",
                    "capabilities": ["deploy:read", "deploy:trigger", "logs:read"],
                })),
            )
            .await;
            assert_eq!(st_upd, StatusCode::OK, "update role failed: {upd_val}");
            assert_eq!(upd_val["data"]["name"], "Deploy Ops Plus");

            // 1d. Update member policy -> verify HA fencing event + GET policy + /me/permissions.
            let mut events_rx = state.event_tx.subscribe();
            let fake_node = NodeId::new_v4();
            let (st_pol, pol_val) = api
                .put_policy(
                    member,
                    true,
                    &[role_id],
                    json!([{
                        "capability": "nginx:read",
                        "resource_kind": "node",
                        "resource_id": fake_node.to_string(),
                        "effect": "allow",
                    }]),
                )
                .await;
            assert_eq!(st_pol, StatusCode::OK, "put policy failed: {pol_val}");
            assert_eq!(pol_val["data"]["custom_policy_only"], true);
            assert_eq!(pol_val["data"]["roles"].as_array().unwrap().len(), 1);
            assert_eq!(pol_val["data"]["grants"].as_array().unwrap().len(), 1);
            wait_revoked_event(&mut events_rx, ws, member).await;

            let (st_get_pol, get_pol_val) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/iam/members/{member}/policy"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_get_pol, StatusCode::OK);
            assert_eq!(get_pol_val["data"]["custom_policy_only"], true);

            let (st_me, me_val) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/me/permissions"),
                &member_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_me, StatusCode::OK, "me/permissions failed: {me_val}");
            assert_eq!(me_val["data"]["custom_policy_only"], true);
            assert_eq!(me_val["data"]["base_role"], "viewer");
            let eff: Vec<&str> = me_val["data"]["effective_capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect();
            assert!(eff.contains(&"deploy:read"));
            assert!(eff.contains(&"deploy:trigger"));
            assert!(eff.contains(&"logs:read"));
            assert!(!eff.contains(&"hosts:read"));

            let (_, list_after) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/iam/roles"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(list_after["data"][0]["member_count"], 1);

            // 1e. Delete role -> affected_members == 1, HA fencing event, zero-cache live /me/permissions.
            let su_del = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_IAM_ROLE_DELETE,
                &role_id.to_string(),
            )
            .await;
            let (st_del, del_val) = send_json_gov(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/iam/roles/{role_id}"),
                &admin_jwt,
                ws,
                (Some(&su_del), None),
                None,
            )
            .await;
            assert_eq!(st_del, StatusCode::OK, "delete role failed: {del_val}");
            assert_eq!(del_val["data"]["deleted"], true);
            assert_eq!(del_val["data"]["affected_members"], 1);
            wait_revoked_event(&mut events_rx, ws, member).await;

            let (st_me2, me2_val) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/me/permissions"),
                &member_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_me2, StatusCode::OK);
            assert!(
                me2_val["data"]["assigned_roles"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(
                me2_val["data"]["role_capabilities"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );

            // 1f. Promoting member to Admin resets custom_policy_only = false automatically.
            let su_prom = mint_bound_step_up_token(
                &state,
                ws,
                admin,
                ACTION_MEMBER_PROMOTE_ADMIN,
                &member.to_string(),
            )
            .await;
            let (st_prom, prom_val) = send_json_gov(
                &client,
                Method::PATCH,
                &format!("{base}/api/v1/workspaces/members/{member}"),
                &admin_jwt,
                ws,
                (Some(&su_prom), None),
                Some(json!({ "role": "admin" })),
            )
            .await;
            assert_eq!(st_prom, StatusCode::OK, "promote admin failed: {prom_val}");

            let (st_pol_after, pol_after) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/iam/members/{member}/policy"),
                &admin_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_pol_after, StatusCode::OK);
            assert_eq!(pol_after["data"]["base_role"], "admin");
            assert_eq!(pol_after["data"]["custom_policy_only"], false);

            shutdown.cancel();
            let _ = srv_h.await;
            Ok::<(), String>(())
        },
        || async {
            teardown_lifo(mig.clone(), vec![ws], vec![admin, member]).await;
        },
    )
    .await;
}

// =============================================================================
// Class 2: 4-Persona Matrix, Explicit Deny, Cross-Tenant RLS, API Key & Guards
// =============================================================================

#[tokio::test]
async fn stage8_m1_class2_four_persona_matrix_deny_rls_and_apikey_ceiling_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let user_a = UserId::new_v4();
    let user_b = UserId::new_v4();
    let user_c = UserId::new_v4();
    let legacy_op = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let member_b = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws_a, admin, &format!("s8a_{ws_a}@test.local"), "admin")
                .await
                .unwrap();
            for (uid, tag, role) in [
                (user_a, "ua", "viewer"),
                (user_b, "ub", "viewer"),
                (user_c, "uc", "viewer"),
                (legacy_op, "op", "operator"),
            ] {
                setup_user_and_member(&mig, ws_a, uid, &format!("s8{tag}_{ws_a}@test.local"), role)
                    .await
                    .unwrap();
            }
            setup_ws_and_user(
                &mig,
                ws_b,
                admin_b,
                &format!("s8b_{ws_b}@test.local"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mig,
                ws_b,
                member_b,
                &format!("s8mb_{ws_b}@test.local"),
                "viewer",
            )
            .await
            .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws_a, admin).await;
            let user_a_jwt = create_test_session_jwt(&mig, &state, ws_a, user_a).await;
            let user_b_jwt = create_test_session_jwt(&mig, &state, ws_a, user_b).await;
            let user_c_jwt = create_test_session_jwt(&mig, &state, ws_a, user_c).await;
            let legacy_op_jwt = create_test_session_jwt(&mig, &state, ws_a, legacy_op).await;
            let admin_b_jwt = create_test_session_jwt(&mig, &state, ws_b, admin_b).await;

            let (node_a, tok_a) =
                create_test_node(&app, ws_a, "iam-node-a", RuntimeKind::Docker, true)
                    .await
                    .unwrap();
            let (node_b, tok_b) =
                create_test_node(&app, ws_a, "iam-node-b", RuntimeKind::Docker, true)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let peer_a = spawn_iam_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_a,
                shutdown.clone(),
            )
            .await;
            let peer_b = spawn_iam_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_b,
                shutdown.clone(),
            )
            .await;
            let client = Client::new();
            wait_node_online(&client, &base, &admin_jwt, ws_a, node_a).await;
            wait_node_online(&client, &base, &admin_jwt, ws_a, node_b).await;

            let api_a = AdminApi {
                client: &client,
                base: &base,
                state: &state,
                ws: ws_a,
                admin_id: admin,
                admin_jwt: &admin_jwt,
            };
            let api_b = AdminApi {
                client: &client,
                base: &base,
                state: &state,
                ws: ws_b,
                admin_id: admin_b,
                admin_jwt: &admin_b_jwt,
            };

            // Seed domain resources in WS A
            let app_a = seed_deploy_app(&app, ws_a, node_a, admin, "app-alpha").await;
            let app_b = seed_deploy_app(&app, ws_a, node_b, admin, "app-beta").await;
            let tiki_redis = seed_db_connection(
                &app,
                ws_a,
                node_a,
                admin,
                DbConnSeed {
                    name: "tiki_redis",
                    engine: DbEngine::Redis,
                    container_name: "redis-tiki",
                    database_name: "0",
                },
            )
            .await;
            let other_redis = seed_db_connection(
                &app,
                ws_a,
                node_a,
                admin,
                DbConnSeed {
                    name: "other_redis",
                    engine: DbEngine::Redis,
                    container_name: "redis-other",
                    database_name: "1",
                },
            )
            .await;
            let prod_pg = seed_db_connection(
                &app,
                ws_a,
                node_a,
                admin,
                DbConnSeed {
                    name: "prod_pg",
                    engine: DbEngine::Postgres,
                    container_name: "pg-prod",
                    database_name: "orders",
                },
            )
            .await;
            let pb_id = seed_playbook(&app, ws_a, node_a).await;

            // Roles & Policies for User A, User B, User C
            let role_logs = api_a
                .create_role("logs-viewer", "Logs Viewer", &["logs:read"])
                .await;
            let role_b = api_a
                .create_role(
                    "deploy-reader-github",
                    "Deploy Reader & GitHub",
                    &["deploy:read", "github:manage"],
                )
                .await;

            // User A: Nginx(node_a) + Deploy(app_a) + Logs(workspace)
            let (st, v) = api_a
                .put_policy(
                    user_a,
                    true,
                    &[role_logs],
                    json!([
                        { "capability": "nginx:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "nginx:write", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "deploy:read", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "effect": "allow" },
                        { "capability": "deploy:write", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "effect": "allow" },
                        { "capability": "deploy:trigger", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "effect": "allow" }
                    ]),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "set user_a policy: {v}");

            // User B: DeployRead + GithubManage
            let (st, v) = api_a.put_policy(user_b, true, &[role_b], json!([])).await;
            assert_eq!(st, StatusCode::OK, "set user_b policy: {v}");

            // User C: RedisRead + RedisWrite ONLY on DbConnection(tiki_redis)
            let (st, v) = api_a
                .put_policy(
                    user_c,
                    true,
                    &[],
                    json!([
                        { "capability": "redis:read", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "allow" },
                        { "capability": "redis:write", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "allow" }
                    ]),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "set user_c policy: {v}");

            let inline_redis = json!({
                "engine": "redis",
                "access_mode": "docker_container",
                "container_name": "redis-tiki",
                "redis_db": 0,
                "tls_mode": "disable",
            });
            let inline_pg = json!({
                "engine": "postgres",
                "access_mode": "docker_container",
                "container_name": "pg-prod",
                "database": "orders",
                "tls_mode": "disable",
            });

            // ----- Persona 0: Admin (full access) -----
            let (st, val) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_a}/nginx"), &admin_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(val["data"]["vhosts"].as_array().unwrap().len(), 2);

            let (st, val) = send_json(&client, Method::GET, &format!("{base}/api/v1/db-ops/connections"), &admin_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(val["data"].as_array().unwrap().len(), 3);

            let (st, _) = send_json(&client, Method::POST, &format!("{base}/api/v1/hosts/{node_a}/db/tables"), &admin_jwt, ws_a, Some(json!({ "target": inline_pg }))).await;
            assert_eq!(st, StatusCode::OK);

            let su_pty = mint_bound_step_up_token(&state, ws_a, admin, "host.pty", &node_a.to_string()).await;
            let (st, pty_val) = send_json_gov(&client, Method::POST, &format!("{base}/api/v1/auth/ws-ticket"), &admin_jwt, ws_a, (Some(&su_pty), None), Some(json!({ "scope": "pty", "target_id": node_a.to_string() }))).await;
            assert_eq!(st, StatusCode::OK, "admin ws-ticket failed: {pty_val}");

            // ----- Persona 1: User A (Nginx@node_a + Deploy@app_a + Logs) -----
            let (st, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_a}/nginx"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK, "User A should read Nginx on node_a");

            let (st, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_b}/nginx"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "User A must be 403 on node_b Nginx");

            let (st, val) = send_json(&client, Method::GET, &format!("{base}/api/v1/deploy/apps"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);
            let apps = val["data"].as_array().unwrap();
            assert_eq!(apps.len(), 1, "User A deploy list must only return app_a");
            assert_eq!(apps[0]["id"], app_a.to_string());

            let (st, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/deploy/apps/{app_b}"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::FORBIDDEN, "User A must be 403 on app_b");

            let (st, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/logs/query?node_id={node_a}"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK, "User A should read logs");

            for (method, path, body) in [
                (Method::GET, "/api/v1/automation/gitops/webhooks".to_owned(), None),
                (Method::GET, "/api/v1/db-ops/connections".to_owned(), None),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/redis/keys"), Some(json!({ "connection_id": tiki_redis }))),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/tables"), Some(json!({ "connection_id": prod_pg }))),
                (Method::POST, "/api/v1/auth/ws-ticket".to_owned(), Some(json!({ "scope": "pty", "target_id": node_a.to_string() }))),
                (Method::POST, "/api/v1/automation/scripts/run".to_owned(), Some(json!({ "name": "s", "script_body": "echo hi", "node_ids": [node_a] }))),
                (Method::GET, "/api/v1/iam/roles".to_owned(), None),
            ] {
                let (st, _) = send_json(&client, method, &format!("{base}{path}"), &user_a_jwt, ws_a, body).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "User A must be 403 on {path}");
            }

            // ----- Persona 2: User B (DeployRead + GithubManage) -----
            let (st, val) = send_json(&client, Method::GET, &format!("{base}/api/v1/deploy/apps"), &user_b_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(val["data"].as_array().unwrap().len(), 2);

            let (st, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/deploy/apps/{app_a}/releases"), &user_b_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);

            let (st, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/automation/gitops/webhooks"), &user_b_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);

            // User B (github:manage + deploy:read, NO automation:write) CANNOT create/execute/delete
            // a GitOps webhook targeting an Admin playbook (blocks playbook pivot & UUID oracle).
            let su_wh_b = mint_bound_step_up_token(&state, ws_a, user_b, ACTION_GITOPS_CREATE_WEBHOOK, "github-hook-b").await;
            let (st, _) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/gitops/webhooks"),
                &user_b_jwt,
                ws_a,
                (Some(&su_wh_b), None),
                Some(json!({
                    "name": "github-hook-b",
                    "target_kind": "playbook",
                    "target_id": pb_id,
                    "require_approval": false,
                    "is_enabled": true,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "User B without automation:write must be 403 creating playbook GitOps webhook");

            let su_wh_adm = mint_bound_step_up_token(&state, ws_a, admin, ACTION_GITOPS_CREATE_WEBHOOK, "admin-hook-pb").await;
            let (st_wh_adm, wh_adm_val) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/gitops/webhooks"),
                &admin_jwt,
                ws_a,
                (Some(&su_wh_adm), None),
                Some(json!({
                    "name": "admin-hook-pb",
                    "target_kind": "playbook",
                    "target_id": pb_id,
                    "require_approval": false,
                    "is_enabled": true,
                })),
            )
            .await;
            assert_eq!(st_wh_adm, StatusCode::CREATED, "Admin should create GitOps webhook: {wh_adm_val}");
            let admin_wh_id = wh_adm_val["data"]["id"].as_str().unwrap().to_owned();

            let (st_b_exec, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/automation/gitops/webhooks/{admin_wh_id}/execute"),
                &user_b_jwt,
                ws_a,
                Some(json!({ "payload_sha256": "0".repeat(64) })),
            )
            .await;
            assert_eq!(st_b_exec, StatusCode::FORBIDDEN, "User B must be 403 executing Admin playbook GitOps webhook");

            let su_b_del = mint_bound_step_up_token(&state, ws_a, user_b, ACTION_GITOPS_DELETE_WEBHOOK, &admin_wh_id).await;
            let (st_b_del, _) = send_json_gov(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/automation/gitops/webhooks/{admin_wh_id}"),
                &user_b_jwt,
                ws_a,
                (Some(&su_b_del), None),
                None,
            )
            .await;
            assert_eq!(st_b_del, StatusCode::FORBIDDEN, "User B must be 403 deleting Admin playbook GitOps webhook");

            for (method, path, body) in [
                (Method::POST, "/api/v1/deploy/apps".to_owned(), Some(json!({ "name": "x", "slug": "x-app", "build_kind": "dockerfile", "node_id": node_a, "repo_url": "https://github.com/acme/x.git" }))),
                (Method::POST, format!("/api/v1/deploy/apps/{app_a}/deploy"), Some(json!({}))),
                (Method::DELETE, format!("/api/v1/deploy/apps/{app_a}"), None),
                (Method::PUT, format!("/api/v1/deploy/apps/{app_a}/env"), Some(json!({ "entries": [{ "key": "API_KEY", "value": "v", "is_secret": true }] }))),
                (Method::GET, format!("/api/v1/hosts/{node_a}/nginx"), None),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/redis/keys"), Some(json!({ "connection_id": tiki_redis }))),
                (Method::GET, format!("/api/v1/logs/query?node_id={node_a}"), None),
                (Method::POST, "/api/v1/auth/ws-ticket".to_owned(), Some(json!({ "scope": "pty", "target_id": node_a.to_string() }))),
            ] {
                let (st, _) = send_json(&client, method, &format!("{base}{path}"), &user_b_jwt, ws_a, body).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "User B must be 403 on {path}");
            }

            // ----- Persona 3: User C (RedisRead + RedisWrite ONLY on tiki_redis) -----
            let (st, val) = send_json(&client, Method::GET, &format!("{base}/api/v1/db-ops/connections"), &user_c_jwt, ws_a, None).await;
            assert_eq!(st, StatusCode::OK);
            let conns = val["data"].as_array().unwrap();
            assert_eq!(conns.len(), 1, "User C must see ONLY tiki_redis, got: {val}");
            assert_eq!(conns[0]["id"], tiki_redis.to_string());

            let (st, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/keys"),
                &user_c_jwt,
                ws_a,
                Some(json!({ "connection_id": tiki_redis, "cursor": 0, "pattern": "*" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "User C should browse tiki_redis keys");

            let tiki_target_spec = DbTargetSpec {
                engine: DbEngine::Redis,
                access_mode: DbAccessMode::DockerContainer,
                container_name: Some("redis-tiki".to_owned()),
                host: Some("127.0.0.1".to_owned()),
                port: Some(6379),
                database: None,
                redis_db: Some(0),
                tls_mode: DbTlsMode::Disable,
            };
            let tiki_sha = compute_db_target_sha256(node_a, &tiki_target_spec);
            let mut_target_bind = format!("{node_a}:session:tiki:1");
            let mut_val_sha = sha256_hex(b"updated");
            let mut_app = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&user_c_jwt, &admin_jwt),
                ACTION_REDIS_MUTATE,
                &mut_target_bind,
                json!({
                    "node_id": node_a,
                    "redis_db": 0,
                    "key": "session:tiki:1",
                    "action": "set",
                    "value_sha256": &mut_val_sha,
                    "ttl_secs": 120,
                    "target_sha256": &tiki_sha,
                }),
            )
            .await;
            let mut_su = mint_bound_step_up_token(&state, ws_a, user_c, ACTION_REDIS_MUTATE, &mut_target_bind).await;
            let (st, mut_res) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_a}/db/redis/mutate"),
                &user_c_jwt,
                ws_a,
                (Some(&mut_su), Some(&mut_app)),
                Some(json!({
                    "connection_id": tiki_redis,
                    "key": "session:tiki:1",
                    "action": "set",
                    "value": "updated",
                    "ttl_secs": 120,
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "User C should mutate tiki_redis: {mut_res}");

            for (method, path, body, label) in [
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/redis/keys"), Some(json!({ "connection_id": other_redis })), "other_redis keys"),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/redis/mutate"), Some(json!({ "connection_id": other_redis, "key": "k", "action": "delete" })), "other_redis mutate"),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/tables"), Some(json!({ "connection_id": prod_pg })), "prod_pg tables"),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/redis/keys"), Some(json!({ "target": inline_redis })), "inline redis keys"),
                (Method::POST, format!("/api/v1/hosts/{node_a}/db/redis/mutate"), Some(json!({ "target": inline_redis, "key": "k", "action": "delete" })), "inline redis mutate"),
                (Method::PUT, format!("/api/v1/db-ops/connections/{tiki_redis}"), Some(json!({ "name": "renamed" })), "update tiki_redis conn"),
                (Method::DELETE, format!("/api/v1/db-ops/connections/{tiki_redis}"), None, "delete tiki_redis conn"),
                (Method::GET, format!("/api/v1/hosts/{node_a}/nginx"), None, "nginx"),
                (Method::GET, "/api/v1/deploy/apps".to_owned(), None, "deploy apps"),
            ] {
                let (st, _) = send_json(&client, method, &format!("{base}{path}"), &user_c_jwt, ws_a, body).await;
                assert_eq!(st, StatusCode::FORBIDDEN, "User C must be 403 on {label}");
            }

            // ----- Explicit Deny Override (Custom Role + Legacy Operator) & NginxVhost Filtering -----
            let role_nginx_all = api_a
                .create_role("nginx-reader-all", "Nginx All", &["nginx:read"])
                .await;
            let (st, _) = api_a
                .put_policy(
                    user_a,
                    true,
                    &[role_nginx_all],
                    json!([{ "capability": "nginx:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "deny" }]),
                )
                .await;
            assert_eq!(st, StatusCode::OK);
            let (st_na, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_a}/nginx"), &user_a_jwt, ws_a, None).await;
            let (st_nb, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_b}/nginx"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st_na, StatusCode::FORBIDDEN, "explicit Deny on node_a must beat custom role");
            assert_eq!(st_nb, StatusCode::OK, "node_b remains allowed by role");

            let (st, _) = api_a
                .put_policy(
                    user_a,
                    true,
                    &[],
                    json!([{ "capability": "nginx:read", "resource_kind": "nginx_vhost", "resource_id": format!("{node_a}:app.conf"), "effect": "allow" }]),
                )
                .await;
            assert_eq!(st, StatusCode::OK);
            let (st_vh, vh_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_a}/nginx"), &user_a_jwt, ws_a, None).await;
            assert_eq!(st_vh, StatusCode::OK);
            let vhosts = vh_val["data"]["vhosts"].as_array().unwrap();
            assert_eq!(vhosts.len(), 1);
            assert_eq!(vhosts[0]["name"], "app.conf");

            let (st, _) = api_a
                .put_policy(
                    legacy_op,
                    false,
                    &[],
                    json!([{ "capability": "logs:read", "resource_kind": "*", "resource_id": null, "effect": "deny" }]),
                )
                .await;
            assert_eq!(st, StatusCode::OK);
            let (st_l, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/logs/query?node_id={node_a}"), &legacy_op_jwt, ws_a, None).await;
            assert_eq!(st_l, StatusCode::FORBIDDEN, "explicit Deny must override legacy Operator role");

            // ----- Cross-Workspace RLS Isolation -----
            let (st_b_roles, b_roles) = send_json(&client, Method::GET, &format!("{base}/api/v1/iam/roles"), &admin_b_jwt, ws_b, None).await;
            assert_eq!(st_b_roles, StatusCode::OK);
            assert!(b_roles["data"].as_array().unwrap().is_empty(), "WS B must see zero WS A IAM roles");

            let su_xb_upd = mint_bound_step_up_token(&state, ws_b, admin_b, ACTION_IAM_ROLE_MUTATE, &role_b.to_string()).await;
            let (st_xb_upd, _) = send_json_gov(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/iam/roles/{role_b}"),
                &admin_b_jwt,
                ws_b,
                (Some(&su_xb_upd), None),
                Some(json!({ "name": "Hijack", "capabilities": ["logs:read"] })),
            )
            .await;
            assert_eq!(st_xb_upd, StatusCode::NOT_FOUND);

            let (st_xb_assign, _) = api_b.put_policy(member_b, true, &[role_b], json!([])).await;
            assert_eq!(st_xb_assign, StatusCode::BAD_REQUEST, "WS B cannot assign WS A role_id");

            {
                let mut tx_b = begin_workspace_tx(&app, ws_b).await.unwrap();
                let cnt_roles: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_roles WHERE id = $1").bind(role_b).fetch_one(&mut *tx_b).await.unwrap();
                let cnt_mr: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_member_roles WHERE role_id = $1").bind(role_b).fetch_one(&mut *tx_b).await.unwrap();
                let cnt_gr: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iam_resource_grants WHERE user_id = $1").bind(user_c.as_uuid()).fetch_one(&mut *tx_b).await.unwrap();
                tx_b.commit().await.unwrap();
                assert_eq!((cnt_roles, cnt_mr, cnt_gr), (0, 0, 0), "PG16 FORCE RLS must hide WS A IAM rows under WS B");
            }

            // ----- API-Key max_role Ceiling -----
            let su_vk = mint_bound_step_up_token(&state, ws_a, admin, ACTION_APIKEY_CREATE, "iam-viewer-key").await;
            let (st_vk, vk_val) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/api-keys"),
                &admin_jwt,
                ws_a,
                (Some(&su_vk), None),
                Some(json!({ "label": "iam-viewer-key", "max_role": "viewer" })),
            )
            .await;
            assert_eq!(st_vk, StatusCode::CREATED, "create viewer key: {vk_val}");
            let viewer_api_key = vk_val["data"]["api_key"].as_str().unwrap().to_owned();

            let (st_vk_r, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/deploy/apps"), &viewer_api_key, ws_a, None).await;
            assert_eq!(st_vk_r, StatusCode::OK);
            let (st_vk_w, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps"),
                &viewer_api_key,
                ws_a,
                Some(json!({ "name": "k", "slug": "k-app", "build_kind": "dockerfile", "node_id": node_a, "repo_url": "https://github.com/acme/k.git" })),
            )
            .await;
            assert_eq!(st_vk_w, StatusCode::FORBIDDEN, "viewer API key must block deploy:write");

            let su_ok = mint_bound_step_up_token(&state, ws_a, admin, ACTION_APIKEY_CREATE, "iam-operator-key").await;
            let (st_ok, ok_val) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/api-keys"),
                &admin_jwt,
                ws_a,
                (Some(&su_ok), None),
                Some(json!({ "label": "iam-operator-key", "max_role": "operator" })),
            )
            .await;
            assert_eq!(st_ok, StatusCode::CREATED, "create operator key: {ok_val}");
            let operator_api_key = ok_val["data"]["api_key"].as_str().unwrap().to_owned();

            let (st_ok_iam, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/iam/roles"), &operator_api_key, ws_a, None).await;
            assert_eq!(st_ok_iam, StatusCode::FORBIDDEN, "operator API key must block iam:manage");

            // ----- Guard Invariants (Admin policy 400, is_builtin 409, duplicate grant 400) -----
            let (st_adm_pol, _) = api_a.put_policy(admin, true, &[], json!([])).await;
            assert_eq!(st_adm_pol, StatusCode::BAD_REQUEST, "Admin custom_policy_only must be 400");

            let (st_dup_gr, _) = api_a
                .put_policy(
                    user_c,
                    true,
                    &[],
                    json!([
                        { "capability": "redis:read", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "allow" },
                        { "capability": "redis:read", "resource_kind": "db_connection", "resource_id": tiki_redis.to_string(), "effect": "deny" }
                    ]),
                )
                .await;
            assert_eq!(st_dup_gr, StatusCode::BAD_REQUEST, "duplicate grant tuple must be 400");

            let builtin_id = Uuid::new_v4();
            {
                let mut tx_bu = begin_workspace_tx(&mig, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO iam_roles (id, workspace_id, slug, name, description, capabilities, is_builtin) \
                     VALUES ($1, $2, 'builtin-readonly', 'Built-In RO', 'Locked', ARRAY['logs:read']::text[], true)",
                )
                .bind(builtin_id)
                .bind(ws_a.as_uuid())
                .execute(&mut *tx_bu)
                .await
                .unwrap();
                tx_bu.commit().await.unwrap();
            }

            let su_bu_u = mint_bound_step_up_token(&state, ws_a, admin, ACTION_IAM_ROLE_MUTATE, &builtin_id.to_string()).await;
            let (st_bu_u, _) = send_json_gov(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/iam/roles/{builtin_id}"),
                &admin_jwt,
                ws_a,
                (Some(&su_bu_u), None),
                Some(json!({ "name": "Mutated", "capabilities": ["logs:read"] })),
            )
            .await;
            assert_eq!(st_bu_u, StatusCode::CONFLICT, "is_builtin role PUT must be 409");

            let su_bu_d = mint_bound_step_up_token(&state, ws_a, admin, ACTION_IAM_ROLE_DELETE, &builtin_id.to_string()).await;
            let (st_bu_d, _) = send_json_gov(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/iam/roles/{builtin_id}"),
                &admin_jwt,
                ws_a,
                (Some(&su_bu_d), None),
                None,
            )
            .await;
            assert_eq!(st_bu_d, StatusCode::CONFLICT, "is_builtin role DELETE must be 409");

            shutdown.cancel();
            let _ = peer_a.await;
            let _ = peer_b.await;
            let _ = srv_h.await;
            Ok::<(), String>(())
        },
        || async {
            teardown_lifo(
                mig.clone(),
                vec![ws_a, ws_b],
                vec![admin, user_a, user_b, user_c, legacy_op, admin_b, member_b],
            )
            .await;
        },
    )
    .await;
}

// =============================================================================
// Class 3: Parallel Duplicate Roles, Lock-Order Race Safety & Idempotent Replay
// =============================================================================

#[tokio::test]
async fn stage8_m1_class3_parallel_role_race_lock_order_and_idempotency_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let target = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s8c3a_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(
                &mig,
                ws,
                target,
                &format!("s8c3t_{ws}@test.local"),
                "viewer",
            )
            .await
            .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin_jwt = create_test_session_jwt(&mig, &state, ws, admin).await;
            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let api = AdminApi {
                client: &client,
                base: &base,
                state: &state,
                ws,
                admin_id: admin,
                admin_jwt: &admin_jwt,
            };

            // 3a. 6 parallel duplicate POST /api/v1/iam/roles -> exactly 1x 201, 5x 409, 0x 500.
            let mut dup_futs = Vec::new();
            for i in 0..6 {
                let c = client.clone();
                let u = format!("{base}/api/v1/iam/roles");
                let jwt = admin_jwt.clone();
                let su = mint_bound_step_up_token(
                    &state,
                    ws,
                    admin,
                    ACTION_IAM_ROLE_MUTATE,
                    "race-dup-role",
                )
                .await;
                dup_futs.push(tokio::spawn(async move {
                    send_json_gov(
                        &c,
                        Method::POST,
                        &u,
                        &jwt,
                        ws,
                        (Some(&su), None),
                        Some(json!({
                            "slug": "race-dup-role",
                            "name": format!("Race Role {i}"),
                            "capabilities": ["logs:read"],
                        })),
                    )
                    .await
                    .0
                }));
            }
            let mut created_cnt = 0_usize;
            let mut conflict_cnt = 0_usize;
            for h in dup_futs {
                match h.await.unwrap() {
                    StatusCode::CREATED => created_cnt += 1,
                    StatusCode::CONFLICT => conflict_cnt += 1,
                    other => panic!("unexpected status in duplicate role race: {other}"),
                }
            }
            assert_eq!(
                created_cnt, 1,
                "exactly 1 parallel duplicate POST must win 201"
            );
            assert_eq!(
                conflict_cnt, 5,
                "remaining 5 parallel duplicate POSTs must return 409"
            );

            // 3b. Concurrent PUT /iam/members/{id}/policy vs PATCH /workspaces/members/{id} -> 0 deadlocks!
            let role_id = api
                .create_role(
                    "lock-order-role",
                    "Lock Order Role",
                    &["logs:read", "deploy:read"],
                )
                .await;

            let mut race_futs = Vec::new();
            for i in 0..10 {
                let c = client.clone();
                let b = base.clone();
                let jwt = admin_jwt.clone();
                if i % 2 == 0 {
                    let su = mint_bound_step_up_token(
                        &state,
                        ws,
                        admin,
                        ACTION_IAM_MEMBER_POLICY_UPDATE,
                        &target.to_string(),
                    )
                    .await;
                    let custom = (i / 2) % 2 == 0;
                    race_futs.push(tokio::spawn(async move {
                        send_json_gov(
                            &c,
                            Method::PUT,
                            &format!("{b}/api/v1/iam/members/{target}/policy"),
                            &jwt,
                            ws,
                            (Some(&su), None),
                            Some(json!({
                                "custom_policy_only": custom,
                                "role_ids": [role_id],
                                "grants": [],
                            })),
                        )
                        .await
                    }));
                } else {
                    let next_role = if (i / 2) % 2 == 0 {
                        "operator"
                    } else {
                        "viewer"
                    };
                    race_futs.push(tokio::spawn(async move {
                        send_json(
                            &c,
                            Method::PATCH,
                            &format!("{b}/api/v1/workspaces/members/{target}"),
                            &jwt,
                            ws,
                            Some(json!({ "role": next_role })),
                        )
                        .await
                    }));
                }
            }
            for h in race_futs {
                let (st, body) = h.await.unwrap();
                assert_eq!(
                    st,
                    StatusCode::OK,
                    "concurrent policy PUT vs member PATCH must not deadlock or fail: {body}"
                );
            }

            // 3c. Idempotent PUT /iam/members/{id}/policy replay -> identical deterministic state.
            let node_id = NodeId::new_v4();
            let grants_payload = json!([
                {
                    "capability": "nginx:read",
                    "resource_kind": "node",
                    "resource_id": node_id.to_string(),
                    "effect": "allow",
                },
                {
                    "capability": "logs:read",
                    "resource_kind": "*",
                    "resource_id": null,
                    "effect": "allow",
                }
            ]);
            let (st1, p1) = api
                .put_policy(target, true, &[role_id], grants_payload.clone())
                .await;
            let (st2, p2) = api
                .put_policy(target, true, &[role_id], grants_payload)
                .await;
            assert_eq!(st1, StatusCode::OK);
            assert_eq!(st2, StatusCode::OK);
            assert_eq!(
                p1["data"]["custom_policy_only"],
                p2["data"]["custom_policy_only"]
            );
            assert_eq!(p1["data"]["roles"], p2["data"]["roles"]);
            assert_eq!(
                p1["data"]["grants"].as_array().unwrap().len(),
                p2["data"]["grants"].as_array().unwrap().len()
            );
            assert_eq!(p2["data"]["grants"].as_array().unwrap().len(), 2);

            shutdown.cancel();
            let _ = srv_h.await;
            Ok::<(), String>(())
        },
        || async {
            teardown_lifo(mig.clone(), vec![ws], vec![admin, target]).await;
        },
    )
    .await;
}

// =============================================================================
// Class 2B: Double-Review Red-Team Security Regressions (All 6 Attack Vectors)
// =============================================================================

async fn create_named_session_jwt(
    mig: &PgPool,
    state: &AppState,
    ws: WorkspaceId,
    uid: UserId,
) -> (Uuid, String) {
    let sid = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
    )
    .bind(sid)
    .bind(uid.as_uuid())
    .bind(ws.as_uuid())
    .bind(format!("s8-rt-sess-{sid}"))
    .execute(mig)
    .await
    .unwrap();
    let jwt = sign_access_token(&state.jwt_keys, uid, false, Some(sid)).unwrap();
    (sid, jwt)
}

#[tokio::test]
async fn stage8_m1_class2_double_review_redteam_regressions_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let ws_cluster = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let user_a = UserId::new_v4();
    let iam_mgr = UserId::new_v4();
    let scoped_u = UserId::new_v4();
    let op_plus = UserId::new_v4();
    let page_u = UserId::new_v4();
    let cluster_admin = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin, &format!("s8rt_a_{ws}@test.local"), "admin")
                .await
                .unwrap();
            for (uid, tag, role) in [
                (user_a, "ua", "viewer"),
                (iam_mgr, "im", "viewer"),
                (scoped_u, "sc", "viewer"),
                (op_plus, "op", "operator"),
                (page_u, "pg", "viewer"),
            ] {
                setup_user_and_member(&mig, ws, uid, &format!("s8rt_{tag}_{ws}@test.local"), role)
                    .await
                    .unwrap();
            }
            setup_ws_and_user(
                &mig,
                ws_cluster,
                cluster_admin,
                &format!("s8rt_ca_{ws_cluster}@test.local"),
                "admin",
            )
            .await
            .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let (_admin_sid2, admin_jwt_s2) =
                create_named_session_jwt(&mig, &state, ws, admin).await;
            sqlx::query(
                "UPDATE auth_sessions SET created_at = now() - interval '10 seconds' WHERE id = $1",
            )
            .bind(_admin_sid2)
            .execute(&mig)
            .await
            .unwrap();
            let (admin_sid1, admin_jwt) = create_named_session_jwt(&mig, &state, ws, admin).await;
            let user_a_jwt = create_test_session_jwt(&mig, &state, ws, user_a).await;
            let iam_mgr_jwt = create_test_session_jwt(&mig, &state, ws, iam_mgr).await;
            let scoped_jwt = create_test_session_jwt(&mig, &state, ws, scoped_u).await;
            let op_plus_jwt = create_test_session_jwt(&mig, &state, ws, op_plus).await;
            let page_jwt = create_test_session_jwt(&mig, &state, ws, page_u).await;
            let cluster_admin_jwt =
                create_test_session_jwt(&mig, &state, ws_cluster, cluster_admin).await;

            // Hostnames ordered alphabetically ("aaa-host" < "zzz-host") for keyset pagination proof!
            let (node_a, tok_a) =
                create_test_node(&app, ws, "aaa-host", RuntimeKind::Docker, true)
                    .await
                    .unwrap();
            let (node_b, tok_b) =
                create_test_node(&app, ws, "zzz-host", RuntimeKind::Docker, true)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) =
                spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let peer_a = spawn_iam_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_a,
                shutdown.clone(),
            )
            .await;
            let peer_b = spawn_iam_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                tok_b,
                shutdown.clone(),
            )
            .await;
            let client = Client::new();
            wait_node_online(&client, &base, &admin_jwt, ws, node_a).await;
            wait_node_online(&client, &base, &admin_jwt, ws, node_b).await;

            let api = AdminApi {
                client: &client,
                base: &base,
                state: &state,
                ws,
                admin_id: admin,
                admin_jwt: &admin_jwt,
            };

            // -----------------------------------------------------------------
            // Vector 1: Break-glass Admin escalation blocked on Deploy (while normal write/env works!)
            // -----------------------------------------------------------------
            let app_a = seed_deploy_app(&app, ws, node_a, admin, "rt-app-a").await;
            let (st, v) = api
                .put_policy(
                    user_a,
                    true,
                    &[],
                    json!([
                        { "capability": "deploy:read", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "effect": "allow" },
                        { "capability": "deploy:write", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "effect": "allow" },
                        { "capability": "deploy:trigger", "resource_kind": "deploy_app", "resource_id": app_a.to_string(), "effect": "allow" }
                    ]),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "set user_a deploy policy: {v}");

            let (st_ok_upd, ok_upd) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{app_a}"),
                &user_a_jwt,
                ws,
                Some(json!({ "branch": "release" })),
            )
            .await;
            assert_eq!(st_ok_upd, StatusCode::OK, "User A normal deploy:write must succeed: {ok_upd}");

            let (st_ok_env, ok_env) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{app_a}/env"),
                &user_a_jwt,
                ws,
                Some(json!({ "entries": [{ "key": "APP_ENV", "value": "staging", "is_secret": false }] })),
            )
            .await;
            assert_eq!(st_ok_env, StatusCode::OK, "User A normal non-privileged env upsert must succeed: {ok_env}");

            let (st_bm, _) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{app_a}"),
                &user_a_jwt,
                ws,
                Some(json!({ "allow_bind_mounts": true })),
            )
            .await;
            assert_eq!(st_bm, StatusCode::FORBIDDEN, "User A allow_bind_mounts escalation must be 403");

            let (st_del, _) = send_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/deploy/apps/{app_a}"),
                &user_a_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_del, StatusCode::FORBIDDEN, "User A delete_app break-glass must be 403");

            let (st_rot, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/deploy/apps/{app_a}/rotate-webhook-secret"),
                &user_a_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_rot, StatusCode::FORBIDDEN, "User A rotate-webhook-secret break-glass must be 403");

            // -----------------------------------------------------------------
            // Vector 2: Delegated non-Admin `iam:manage` self-escalation & cap amplification blocked
            // -----------------------------------------------------------------
            let iam_mgr_role = api
                .create_role("delegated-iam", "Delegated IAM", &["iam:manage", "hosts:read"])
                .await;
            let (st, v) = api.put_policy(iam_mgr, true, &[iam_mgr_role], json!([])).await;
            assert_eq!(st, StatusCode::OK, "set iam_mgr policy: {v}");

            let su_self_prom = mint_bound_step_up_token(
                &state,
                ws,
                iam_mgr,
                ACTION_MEMBER_PROMOTE_ADMIN,
                &iam_mgr.to_string(),
            )
            .await;
            let (st_sp, _) = send_json_gov(
                &client,
                Method::PATCH,
                &format!("{base}/api/v1/workspaces/members/{iam_mgr}"),
                &iam_mgr_jwt,
                ws,
                (Some(&su_self_prom), None),
                Some(json!({ "role": "admin" })),
            )
            .await;
            assert_eq!(st_sp, StatusCode::FORBIDDEN, "non-Admin iam:manage self-promotion must be 403");

            let su_self_pol = mint_bound_step_up_token(
                &state,
                ws,
                iam_mgr,
                ACTION_IAM_MEMBER_POLICY_UPDATE,
                &iam_mgr.to_string(),
            )
            .await;
            let (st_sm, _) = send_json_gov(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/iam/members/{iam_mgr}/policy"),
                &iam_mgr_jwt,
                ws,
                (Some(&su_self_pol), None),
                Some(json!({ "custom_policy_only": false, "role_ids": [], "grants": [] })),
            )
            .await;
            assert_eq!(st_sm, StatusCode::FORBIDDEN, "non-Admin iam:manage self-policy mutation must be 403");

            let su_amp_role = mint_bound_step_up_token(
                &state,
                ws,
                iam_mgr,
                ACTION_IAM_ROLE_MUTATE,
                "amplified-role",
            )
            .await;
            let (st_ar, _) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/iam/roles"),
                &iam_mgr_jwt,
                ws,
                (Some(&su_amp_role), None),
                Some(json!({
                    "slug": "amplified-role",
                    "name": "Amplified",
                    "capabilities": ["hosts:write"],
                })),
            )
            .await;
            assert_eq!(st_ar, StatusCode::FORBIDDEN, "non-Admin iam:manage minting unheld capability must be 403");

            let su_amp_gr = mint_bound_step_up_token(
                &state,
                ws,
                iam_mgr,
                ACTION_IAM_MEMBER_POLICY_UPDATE,
                &user_a.to_string(),
            )
            .await;
            let (st_ag, _) = send_json_gov(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/iam/members/{user_a}/policy"),
                &iam_mgr_jwt,
                ws,
                (Some(&su_amp_gr), None),
                Some(json!({
                    "custom_policy_only": true,
                    "role_ids": [],
                    "grants": [{ "capability": "hosts:write", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" }],
                })),
            )
            .await;
            assert_eq!(st_ag, StatusCode::FORBIDDEN, "non-Admin iam:manage granting unheld capability must be 403");

            // Non-Admin iam:manage holding only [iam:manage, hosts:read] cannot invite/add a legacy Viewer
            // (which would harvest all 12 Viewer read capabilities).
            let (st_inv_v, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/members/invite"),
                &iam_mgr_jwt,
                ws,
                Some(json!({ "email": "harvest-viewer@test.local", "role": "viewer" })),
            )
            .await;
            assert_eq!(st_inv_v, StatusCode::FORBIDDEN, "non-Admin iam:manage inviting legacy Viewer must be 403");
            let (st_add_v, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                &iam_mgr_jwt,
                ws,
                Some(json!({ "email": "harvest-viewer@test.local", "role": "viewer" })),
            )
            .await;
            assert_eq!(st_add_v, StatusCode::FORBIDDEN, "non-Admin iam:manage adding legacy Viewer must be 403");

            let su_ok_role = mint_bound_step_up_token(
                &state,
                ws,
                iam_mgr,
                ACTION_IAM_ROLE_MUTATE,
                "delegated-hosts-ro",
            )
            .await;
            let (st_okr, okr_v) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/iam/roles"),
                &iam_mgr_jwt,
                ws,
                (Some(&su_ok_role), None),
                Some(json!({
                    "slug": "delegated-hosts-ro",
                    "name": "Delegated Hosts RO",
                    "capabilities": ["hosts:read"],
                })),
            )
            .await;
            assert_eq!(st_okr, StatusCode::CREATED, "non-Admin iam:manage creating subset role must succeed: {okr_v}");

            // -----------------------------------------------------------------
            // Vector 4: Filtered workspace lists & forbidden endpoints
            // -----------------------------------------------------------------
            // Seed drift, pg_ha, node_metrics_raw, script_runs, and change_requests across node_a & node_b
            {
                let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
                for (nid, label) in [(node_a, "a"), (node_b, "b")] {
                    sqlx::query(
                        "INSERT INTO config_drift_baselines \
                         (workspace_id, target_kind, node_id, baseline_sha256, baseline_json, drift_status) \
                         VALUES ($1, 'node', $2, $3, '{}'::jsonb, 'in_sync')",
                    )
                    .bind(ws.as_uuid())
                    .bind(nid.as_uuid())
                    .bind(sha256_hex(label.as_bytes()))
                    .execute(&mut *tx)
                    .await
                    .unwrap();

                    sqlx::query(
                        "INSERT INTO pg_ha_clusters \
                         (workspace_id, name, primary_node_id, standby_node_ids, dsn_secret_ref, status) \
                         VALUES ($1, $2, $3, '[]'::jsonb, 'env:PG_TEST_DSN', 'healthy')",
                    )
                    .bind(ws.as_uuid())
                    .bind(format!("pgha-{label}"))
                    .bind(nid.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();

                    sqlx::query(
                        "INSERT INTO node_metrics_raw \
                         (workspace_id, node_id, recorded_at, checked_at, cpu_pct, mem_used_bytes, \
                          mem_total_bytes, disk_used_bytes, disk_total_bytes) \
                         VALUES ($1, $2, now() - interval '2 minutes', now() - interval '2 minutes', \
                                 25.0, 1024, 4096, 2048, 8192)",
                    )
                    .bind(ws.as_uuid())
                    .bind(nid.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();

                    let run_id = Uuid::new_v4();
                    sqlx::query(
                        "INSERT INTO script_runs \
                         (id, workspace_id, name, shell, script_sha256, script_body, timeout_secs, \
                          status, target_count, succeeded_count, failed_count, owner_replica_id, triggered_by, finished_at) \
                         VALUES ($1, $2, $3, 'sh', $4, 'echo ok', 30, 'succeeded', 1, 1, 0, $5, $6, now())",
                    )
                    .bind(run_id)
                    .bind(ws.as_uuid())
                    .bind(format!("run-{label}"))
                    .bind(sha256_hex(b"echo ok"))
                    .bind(state.replica_id)
                    .bind(admin.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();

                    sqlx::query(
                        "INSERT INTO script_run_targets \
                         (run_id, workspace_id, node_id, hostname, status, exit_code) \
                         VALUES ($1, $2, $3, $4, 'succeeded', 0)",
                    )
                    .bind(run_id)
                    .bind(ws.as_uuid())
                    .bind(nid.as_uuid())
                    .bind(format!("host-{label}"))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                for (requester, target_lbl) in [(admin, "admin-req"), (scoped_u, "scoped-req")] {
                    sqlx::query(
                        "INSERT INTO change_requests \
                         (workspace_id, action_kind, target_id, payload_sha256, requested_by, status, expires_at) \
                         VALUES ($1, 'automation.script_run', $2, $3, $4, 'pending', now() + interval '1 hour')",
                    )
                    .bind(ws.as_uuid())
                    .bind(target_lbl)
                    .bind(&[7_u8; 32][..])
                    .bind(requester.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }

            let (st, v) = api
                .put_policy(
                    scoped_u,
                    true,
                    &[],
                    json!([
                        { "capability": "hosts:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "docker:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "postgres:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "postgres:write", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "scripts:run", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "logs:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" }
                    ]),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "set scoped_u policy: {v}");

            let (st_ag, ag_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/agents"), &scoped_jwt, ws, None).await;
            assert_eq!(st_ag, StatusCode::OK, "GET /agents: {ag_val}");
            let agents = ag_val["data"].as_array().unwrap();
            assert_eq!(agents.len(), 1, "scoped_u must see ONLY node_a in /agents: {ag_val}");
            assert_eq!(agents[0]["node_id"], node_a.to_string());

            let (st_dc, dc_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/workloads/docker/containers"), &scoped_jwt, ws, None).await;
            assert_eq!(st_dc, StatusCode::OK, "GET /workloads/docker/containers: {dc_val}");
            let containers = dc_val["data"]["items"].as_array().unwrap();
            assert_eq!(containers.len(), 1, "scoped_u must see ONLY node_a containers: {dc_val}");
            assert_eq!(containers[0]["node_id"], node_a.to_string());

            let (st_dr, dr_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/drift"), &scoped_jwt, ws, None).await;
            assert_eq!(st_dr, StatusCode::OK, "GET /hosts/drift: {dr_val}");
            let drifts = dr_val["data"]["items"].as_array().unwrap();
            assert_eq!(drifts.len(), 1, "scoped_u must see ONLY node_a drift: {dr_val}");
            assert_eq!(drifts[0]["node_id"], node_a.to_string());

            let (st_pg, pg_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/pg-ha"), &scoped_jwt, ws, None).await;
            assert_eq!(st_pg, StatusCode::OK, "GET /hosts/pg-ha: {pg_val}");
            let pghas = pg_val["data"].as_array().unwrap();
            assert_eq!(pghas.len(), 1, "scoped_u must see ONLY node_a pg-ha: {pg_val}");
            assert_eq!(pghas[0]["primary_node_id"], node_a.to_string());

            let (st_fl, fl_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/metrics/fleet?range=1h"), &scoped_jwt, ws, None).await;
            assert_eq!(st_fl, StatusCode::OK, "GET /metrics/fleet: {fl_val}");
            assert_eq!(fl_val["data"]["node_count"], 1, "scoped_u fleet metrics must aggregate ONLY node_a: {fl_val}");

            let (st_sr, sr_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/automation/scripts/runs"), &scoped_jwt, ws, None).await;
            assert_eq!(st_sr, StatusCode::OK, "GET /automation/scripts/runs: {sr_val}");
            let runs = sr_val["data"].as_array().unwrap();
            assert_eq!(runs.len(), 1, "scoped_u must see ONLY node_a script run: {sr_val}");
            assert_eq!(runs[0]["name"], "run-a");

            let (st_tr, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/observability/traces"), &scoped_jwt, ws, None).await;
            assert_eq!(st_tr, StatusCode::FORBIDDEN, "node-scoped logs:read must be 403 on workspace /observability/traces");

            let (st_sh, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/logs/archives/ship"),
                &scoped_jwt,
                ws,
                Some(json!({ "node_id": node_a })),
            )
            .await;
            assert_eq!(st_sh, StatusCode::FORBIDDEN, "logs:read-only must be 403 on /logs/archives/ship (requires sysops:write)");

            let (st_ap, ap_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/approvals"), &scoped_jwt, ws, None).await;
            assert_eq!(st_ap, StatusCode::OK, "GET /approvals: {ap_val}");
            let appr_items = ap_val["data"].as_array().unwrap();
            assert_eq!(appr_items.len(), 1, "non-Admin without iam:manage must see ONLY own approvals: {ap_val}");
            assert_eq!(appr_items[0]["target_id"], "scoped-req");

            let (st_ab, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_b}/db/restore/abort"),
                &scoped_jwt,
                ws,
                Some(json!({ "restore_id": Uuid::new_v4() })),
            )
            .await;
            assert_eq!(st_ab, StatusCode::FORBIDDEN, "db/restore/abort on foreign node_b must be 403");

            // -----------------------------------------------------------------
            // Vector 5: Operator API-key ceiling (6 omitted Admin caps) + Step-Up session replay
            // -----------------------------------------------------------------
            let (st, v) = api
                .put_policy(
                    op_plus,
                    false,
                    &[],
                    json!([
                        { "capability": "audit:read", "resource_kind": "*", "resource_id": null, "effect": "allow" },
                        { "capability": "host_files:read", "resource_kind": "node", "resource_id": node_a.to_string(), "effect": "allow" },
                        { "capability": "scripts:run", "resource_kind": "node", "resource_id": node_b.to_string(), "effect": "deny" }
                    ]),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "grant op_plus custom audit:read + host_files:read + scripts:run deny(node_b): {v}");

            // Legacy Operator with node_b Deny must NOT hit Workspace fast-path on GET /automation/scripts/runs!
            let (st_sr_d, sr_d_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/automation/scripts/runs"), &op_plus_jwt, ws, None).await;
            assert_eq!(st_sr_d, StatusCode::OK, "GET /scripts/runs with node_b Deny: {sr_d_val}");
            let d_runs = sr_d_val["data"].as_array().unwrap();
            assert_eq!(d_runs.len(), 1, "node_b Deny Operator must see ONLY run-a: {sr_d_val}");
            assert_eq!(d_runs[0]["name"], "run-a");

            // Cluster-scoped Operator must also bypass Workspace fast-path and filter out-of-cluster runs!
            sqlx::query("UPDATE workspace_members SET allowed_cluster_ids = $3 WHERE workspace_id = $1 AND user_id = $2")
                .bind(ws.as_uuid())
                .bind(op_plus.as_uuid())
                .bind(&[Uuid::new_v4()][..])
                .execute(&mig)
                .await
                .unwrap();
            let (st_sr_c, sr_c_val) = send_json(&client, Method::GET, &format!("{base}/api/v1/automation/scripts/runs"), &op_plus_jwt, ws, None).await;
            assert_eq!(st_sr_c, StatusCode::OK, "GET /scripts/runs for cluster-scoped Operator: {sr_c_val}");
            assert!(sr_c_val["data"].as_array().unwrap().is_empty(), "cluster-scoped Operator must see 0 unclustered runs: {sr_c_val}");
            sqlx::query("UPDATE workspace_members SET allowed_cluster_ids = NULL WHERE workspace_id = $1 AND user_id = $2")
                .bind(ws.as_uuid())
                .bind(op_plus.as_uuid())
                .execute(&mig)
                .await
                .unwrap();

            // Insert a real `operator`-capped API key for `op_plus` (who holds custom audit:read + host_files:read grants)
            let op_api_key = generate_opaque_token("k8s_");
            sqlx::query(
                "INSERT INTO auth_sessions (user_id, workspace_id, token_kind, token_hash, label, max_role, expires_at) \
                 VALUES ($1, $2, 'api_key', $3, 'op-plus-key', 'operator', now() + interval '1 hour')",
            )
            .bind(op_plus.as_uuid())
            .bind(ws.as_uuid())
            .bind(sha256_hex(op_api_key.as_bytes()))
            .execute(&mig)
            .await
            .unwrap();

            let (st_aud_jwt, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/audit"), &op_plus_jwt, ws, None).await;
            assert_eq!(st_aud_jwt, StatusCode::OK, "op_plus interactive JWT with custom audit:read succeeds");

            let (st_aud_key, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/audit"), &op_api_key, ws, None).await;
            assert_eq!(st_aud_key, StatusCode::FORBIDDEN, "Operator API-key ceiling must block custom audit:read grant");

            let (st_hf_key, _) = send_json(&client, Method::GET, &format!("{base}/api/v1/hosts/{node_a}/files?path=/tmp"), &op_api_key, ws, None).await;
            assert_eq!(st_hf_key, StatusCode::FORBIDDEN, "Operator API-key ceiling must block custom host_files:read grant");

            // Step-Up cross-session replay: enable TOTP on admin so Step-Up is strictly enforced,
            // then prove token minted for Session S1 fails under Session S2 and succeeds under S1!
            sqlx::query("UPDATE users SET totp_enabled = true WHERE id = $1")
                .bind(admin.as_uuid())
                .execute(&mig)
                .await
                .unwrap();
            let su_s1 = mint_bound_step_up_token_for_session(
                &state,
                admin,
                ws,
                admin_sid1,
                ACTION_IAM_ROLE_MUTATE,
                "sess-bound-role",
            )
            .await;
            let (st_replay, _) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/iam/roles"),
                &admin_jwt_s2,
                ws,
                (Some(&su_s1), None),
                Some(json!({
                    "slug": "sess-bound-role",
                    "name": "Session Bound Role",
                    "capabilities": ["logs:read"],
                })),
            )
            .await;
            assert_eq!(st_replay, StatusCode::FORBIDDEN, "Step-Up token from Session S1 replayed in Session S2 must be 403");

            let (st_s1_ok, s1_ok_val) = send_json_gov(
                &client,
                Method::POST,
                &format!("{base}/api/v1/iam/roles"),
                &admin_jwt,
                ws,
                (Some(&su_s1), None),
                Some(json!({
                    "slug": "sess-bound-role",
                    "name": "Session Bound Role",
                    "capabilities": ["logs:read"],
                })),
            )
            .await;
            assert_eq!(st_s1_ok, StatusCode::CREATED, "Step-Up token must still succeed under its bound Session S1: {s1_ok_val}");
            sqlx::query("UPDATE users SET totp_enabled = false WHERE id = $1")
                .bind(admin.as_uuid())
                .execute(&mig)
                .await
                .unwrap();

            // -----------------------------------------------------------------
            // Vector 6: Cluster-scoped Admin `effective_cluster` + Keyset Pagination `next_cursor`
            // -----------------------------------------------------------------
            let cluster_1 = ClusterId::new_v4();
            {
                let mut tx = begin_workspace_tx(&app, ws_cluster).await.unwrap();
                sqlx::query(
                    "INSERT INTO clusters (id, workspace_id, name, kind, status) \
                     VALUES ($1, $2, 'prod-k8s', 'kubernetes', 'healthy')",
                )
                .bind(cluster_1.as_uuid())
                .bind(ws_cluster.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let (c_node, _) =
                create_test_node(&app, ws_cluster, "c1-node", RuntimeKind::Docker, true)
                    .await
                    .unwrap();
            {
                let mut tx = begin_workspace_tx(&app, ws_cluster).await.unwrap();
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2")
                    .bind(cluster_1.as_uuid())
                    .bind(c_node.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
                .bind(ws_cluster.as_uuid())
                .execute(&mig)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = $3 \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_cluster.as_uuid())
            .bind(cluster_admin.as_uuid())
            .bind(&[cluster_1.as_uuid()][..])
            .execute(&mig)
            .await
            .unwrap();

            let c_app = seed_deploy_app(&app, ws_cluster, c_node, cluster_admin, "c1-node-app").await;
            let (st_c_upd, c_upd) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/deploy/apps/{c_app}"),
                &cluster_admin_jwt,
                ws_cluster,
                Some(json!({ "allow_bind_mounts": true })),
            )
            .await;
            assert_eq!(st_c_upd, StatusCode::OK, "cluster-scoped Admin on node-targeted deploy_app must inherit effective_cluster: {c_upd}");

            let (st_c_del, c_del) = send_json(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/deploy/apps/{c_app}"),
                &cluster_admin_jwt,
                ws_cluster,
                None,
            )
            .await;
            assert_eq!(st_c_del, StatusCode::OK, "cluster-scoped Admin deleting node-targeted deploy_app must succeed: {c_del}");

            // Keyset pagination: page_u can see ONLY "zzz-host" (page 2 of ORDER BY hostname ASC)!
            let (st, v) = api
                .put_policy(
                    page_u,
                    true,
                    &[],
                    json!([{ "capability": "hosts:read", "resource_kind": "node", "resource_id": node_b.to_string(), "effect": "allow" }]),
                )
                .await;
            assert_eq!(st, StatusCode::OK, "set page_u policy: {v}");

            let (st_p1, p1_val) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts?limit=1"),
                &page_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_p1, StatusCode::OK, "GET /hosts?limit=1 page 1: {p1_val}");
            assert!(
                p1_val["data"].as_array().unwrap().is_empty(),
                "page 1 ('aaa-host') must be filtered out for page_u: {p1_val}"
            );
            let next_cursor = p1_val["meta"]["next_cursor"]
                .as_str()
                .expect("meta.next_cursor must be non-null even when entire page 1 was filtered out");

            let (st_p2, p2_val) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts?limit=1&cursor={next_cursor}"),
                &page_jwt,
                ws,
                None,
            )
            .await;
            assert_eq!(st_p2, StatusCode::OK, "GET /hosts?limit=1 page 2: {p2_val}");
            let p2_items = p2_val["data"].as_array().unwrap();
            assert_eq!(p2_items.len(), 1, "page 2 must return 'zzz-host': {p2_val}");
            assert_eq!(p2_items[0]["id"], node_b.to_string());

            // Clean up pg_ha_clusters (ON DELETE RESTRICT on primary_node_id) before LIFO workspace teardown
            let mut tx_clean = begin_workspace_tx(&app, ws).await.unwrap();
            sqlx::query("DELETE FROM pg_ha_clusters WHERE workspace_id = $1")
                .bind(ws.as_uuid())
                .execute(&mut *tx_clean)
                .await
                .unwrap();
            tx_clean.commit().await.unwrap();

            shutdown.cancel();
            let _ = peer_a.await;
            let _ = peer_b.await;
            let _ = srv_h.await;
            Ok::<(), String>(())
        },
        || async {
            teardown_lifo(
                mig.clone(),
                vec![ws, ws_cluster],
                vec![admin, user_a, iam_mgr, scoped_u, op_plus, page_u, cluster_admin],
            )
            .await;
        },
    )
    .await;
}
