#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chrono::{DateTime, Utc};
use common::{AgentCommand, AgentResponse, ClusterId, NodeId, UserId, WorkspaceId};
use control_plane::auth::password::hash_password;
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, build_router};
use k8s_agent::config::AgentConfig;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::{AgentDispatcher, TunnelClientConfig, run_tunnel_client};
use pg_test_helpers::{live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ])
    .unwrap();
    Arc::new(cfg)
}

async fn req_json(
    app: &Router,
    method: Method,
    uri: &str,
    headers: Vec<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    let body_bytes = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body_bytes).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let raw = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        resp_headers,
        serde_json::from_slice(&raw).unwrap_or(Value::Null),
    )
}

async fn authed(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: &str,
    extra: Vec<(&str, &str)>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {jwt}");
    let mut hdrs = vec![("authorization", auth.as_str()), ("x-workspace-id", ws)];
    hdrs.extend(extra);
    let (st, _, res) = req_json(app, method, uri, hdrs, body).await;
    (st, res)
}

#[tokio::test]
async fn pg16_enrollment_live_tunnel_host_pagination_disconnect_and_stepup_delete() {
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (user_admin, user_op) = (UserId::new_v4(), UserId::new_v4());
    let (email_admin, email_op) = (
        format!("inv-admin-{suffix}@example.test"),
        format!("inv-op-{suffix}@example.test"),
    );
    let pw = "CorrectHorseBattery99!";

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("inv-a-{suffix}"), None).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("inv-b-{suffix}"), None).await?;
            let pw_hash = hash_password(pw).await.map_err(|e| format!("hash: {e:?}"))?;
            for (uid, email, role) in [
                (user_admin, &email_admin, "admin"),
                (user_op, &email_op, "operator"),
            ] {
                sqlx::query("INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'User', $3)")
                    .bind(uid.as_uuid())
                    .bind(email)
                    .bind(&pw_hash)
                    .execute(&migrator_pool)
                    .await
                    .map_err(|e| format!("insert user: {e}"))?;
                sqlx::query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, $3)")
                    .bind(ws_a.as_uuid())
                    .bind(uid.as_uuid())
                    .bind(role)
                    .execute(&migrator_pool)
                    .await
                    .map_err(|e| format!("insert member: {e}"))?;
            }

            // Seed cluster in ws_b to test cross-workspace cluster_id rejection
            let cluster_b = ClusterId::new_v4();
            let mut tx_b = begin_workspace_tx(&app_pool, ws_b)
                .await
                .map_err(|e| format!("tx_b: {e}"))?;
            sqlx::query("INSERT INTO clusters (id, workspace_id, name, kind) VALUES ($1, $2, 'c-b', 'kubernetes')")
                .bind(cluster_b.as_uuid())
                .bind(ws_b.as_uuid())
                .execute(&mut *tx_b)
                .await
                .map_err(|e| format!("insert cluster_b: {e}"))?;
            tx_b.commit().await.map_err(|e| format!("commit b: {e}"))?;

            let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(),
                readiness,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());
            let (ws_a_s, ws_b_s) = (ws_a.to_string(), ws_b.to_string());

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let srv_shutdown = state.shutdown.child_token();
            let srv_app = app.clone();
            tokio::spawn(async move {
                let _ = axum::serve(listener, srv_app)
                    .with_graceful_shutdown(srv_shutdown.cancelled_owned())
                    .await;
            });

            // Login admin + operator
            let (_, _, login_a) = req_json(&app, Method::POST, "/api/v1/auth/login", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "email": email_admin, "password": pw }))).await;
            let jwt_a = login_a["data"]["access_token"].as_str().unwrap().to_owned();
            let (_, _, login_op) = req_json(&app, Method::POST, "/api/v1/auth/login", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "email": email_op, "password": pw }))).await;
            let jwt_op = login_op["data"]["access_token"].as_str().unwrap().to_owned();

            // Enroll TOTP for step-up delete
            let (_, enroll) = authed(&app, Method::POST, "/api/v1/auth/totp/enroll", &jwt_a, &ws_a_s, vec![], Some(json!({ "password": pw }))).await;
            let totp = TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                Secret::Encoded(enroll["data"]["secret_base32"].as_str().unwrap().to_owned()).to_bytes().unwrap(),
                None,
                String::new(),
            ).unwrap();
            let now_step = Utc::now().timestamp() / 30;
            let (st, _) = authed(&app, Method::POST, "/api/v1/auth/totp/verify", &jwt_a, &ws_a_s, vec![], Some(json!({ "code": totp.generate(((now_step - 1) * 30) as u64) }))).await;
            assert_eq!(st, StatusCode::OK);

            // Cross-workspace cluster_id must reject 404 NOT_FOUND (with bound Step-Up)
            let su_bad_cl = pg_test_helpers::mint_bound_step_up_token(
                &state,
                user_admin,
                ws_a,
                control_plane::approvals::ACTION_AGENT_TOKEN_ISSUE,
                "bad-cluster-host",
            )
            .await;
            let (st, _) = authed(&app, Method::POST, "/api/v1/agents/tokens", &jwt_a, &ws_a_s, vec![("x-step-up-token", su_bad_cl.as_str())], Some(json!({ "hostname": "bad-cluster-host", "runtime_kind": "kubernetes", "cluster_id": cluster_b }))).await;
            assert_eq!(st, StatusCode::NOT_FOUND);

            // Issue token for two nodes (alpha-01 + beta_100) and verify `%` fails hostname allowlist
            let su_alpha = pg_test_helpers::mint_bound_step_up_token(
                &state,
                user_admin,
                ws_a,
                control_plane::approvals::ACTION_AGENT_TOKEN_ISSUE,
                "alpha-01",
            )
            .await;
            let (st, tok_resp) = authed(&app, Method::POST, "/api/v1/agents/tokens", &jwt_a, &ws_a_s, vec![("x-step-up-token", su_alpha.as_str())], Some(json!({ "hostname": "alpha-01", "runtime_kind": "docker" }))).await;
            assert_eq!(st, StatusCode::CREATED);
            let node_id: NodeId = tok_resp["data"]["node_id"].as_str().unwrap().parse().unwrap();
            let raw_token = tok_resp["data"]["token"].as_str().unwrap().to_owned();
            assert!(raw_token.starts_with(&format!("k8sa_{}_", ws_a.as_uuid())));
            assert!(tok_resp["data"]["enroll_snippet"].as_str().unwrap().contains("./deploy-agent.sh"));

            assert_eq!(
                authed(&app, Method::POST, "/api/v1/agents/tokens", &jwt_a, &ws_a_s, vec![], Some(json!({ "hostname": "beta_100%", "runtime_kind": "bare_metal" }))).await.0,
                StatusCode::BAD_REQUEST
            );
            let su_beta = pg_test_helpers::mint_bound_step_up_token(
                &state,
                user_admin,
                ws_a,
                control_plane::approvals::ACTION_AGENT_TOKEN_ISSUE,
                "beta_100",
            )
            .await;
            let (st, _) = authed(&app, Method::POST, "/api/v1/agents/tokens", &jwt_a, &ws_a_s, vec![("x-step-up-token", su_beta.as_str())], Some(json!({ "hostname": "beta_100", "runtime_kind": "bare_metal" }))).await;
            assert_eq!(st, StatusCode::CREATED);

            // Verify SHA-256 hash stored, status offline, host_shell_enabled false
            let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let row = sqlx::query("SELECT agent_token_hash, status, host_shell_enabled FROM nodes WHERE id = $1")
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
            let expected_hash = hex::encode(Sha256::digest(raw_token.as_bytes()));
            assert_eq!(row.try_get::<String, _>("agent_token_hash").unwrap(), expected_hash);
            assert_eq!(row.try_get::<String, _>("status").unwrap(), "offline");
            assert!(!row.try_get::<bool, _>("host_shell_enabled").unwrap());

            // Connect live k8s-agent
            let agent_cfg = Arc::new(
                AgentConfig::from_vars([
                    ("CONTROL_PLANE_URL", format!("ws://{addr}/api/v1/agents/tunnel").as_str()),
                    ("AGENT_AUTH_TOKEN", raw_token.as_str()),
                    ("AGENT_HOSTNAME", "alpha-01"),
                ]).unwrap(),
            );
            let agent_cancel = CancellationToken::new();
            let agent_handle = tokio::spawn(run_tunnel_client(
                agent_cfg.clone(),
                Arc::new(AgentTelemetryState::new()),
                Arc::new(
                    AgentDispatcher::from_config(&agent_cfg)
                        .with_command_verify_pubkey(state.command_verifying_key()),
                ),
                TunnelClientConfig::default(),
                agent_cancel.clone(),
            ));

            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                    let r = sqlx::query("SELECT status, last_heartbeat_at, agent_version FROM nodes WHERE id = $1")
                        .bind(node_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    let status: String = r.try_get("status").unwrap();
                    let ver: Option<String> = r.try_get("agent_version").unwrap();
                    let hb: Option<DateTime<Utc>> = r.try_get("last_heartbeat_at").unwrap();
                    if status == "online" && ver.is_some() && hb.is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }).await.unwrap();

            // Live RPC over PG-authenticated tunnel
            let rpc = state.tunnel_hub.dispatch_rpc(node_id, AgentCommand::InspectHost {}, Duration::from_secs(2)).await.unwrap();
            assert!(matches!(rpc, AgentResponse::HostInspect(_)));

            // GET /api/v1/hosts pagination (limit=1), ILIKE escape, and offline null RTT
            let (st, page1) = authed(&app, Method::GET, "/api/v1/hosts?limit=1", &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(page1["data"][0]["hostname"], "alpha-01");
            assert_eq!(page1["data"][0]["tunnel_connected"], true);
            assert_eq!(page1["meta"]["has_more"], true);
            let cur = page1["meta"]["next_cursor"].as_str().unwrap();

            let (st, page2) = authed(&app, Method::GET, &format!("/api/v1/hosts?limit=1&cursor={cur}"), &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(page2["data"][0]["hostname"], "beta_100");
            assert_eq!(page2["data"][0]["tunnel_connected"], false);
            assert!(page2["data"][0]["tunnel_rtt_ms"].is_null());

            let (st, filtered) = authed(&app, Method::GET, "/api/v1/hosts?q=_100", &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!(st, StatusCode::OK);
            assert_eq!(filtered["data"].as_array().unwrap().len(), 1);
            assert_eq!(filtered["data"][0]["hostname"], "beta_100");
            let (st, esc_underscore) = authed(&app, Method::GET, "/api/v1/hosts?q=alpha_01", &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!((st, esc_underscore["data"].as_array().unwrap().len()), (StatusCode::OK, 0));
            let (st, esc_pct) = authed(&app, Method::GET, "/api/v1/hosts?q=%25", &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!((st, esc_pct["data"].as_array().unwrap().len()), (StatusCode::OK, 0));
            let (st, esc_slash) = authed(&app, Method::GET, "/api/v1/hosts?q=%5C", &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!((st, esc_slash["data"].as_array().unwrap().len()), (StatusCode::OK, 0));

            let (st, detail) = authed(&app, Method::GET, &format!("/api/v1/hosts/{node_id}"), &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!((st, detail["data"]["status"].as_str()), (StatusCode::OK, Some("online")));
            assert_eq!(authed(&app, Method::GET, &format!("/api/v1/hosts/{node_id}"), &jwt_a, &ws_b_s, vec![], None).await.0, StatusCode::FORBIDDEN);

            // Capture latest last_heartbeat_at right before disconnect so intermediate traffic does not race
            let mut tx_hb = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let hb_before_drop: DateTime<Utc> = sqlx::query_scalar::<_, Option<DateTime<Utc>>>(
                "SELECT last_heartbeat_at FROM nodes WHERE id = $1",
            )
            .bind(node_id.as_uuid())
            .fetch_one(&mut *tx_hb)
            .await
            .unwrap()
            .expect("last_heartbeat_at must be non-null before disconnect");
            tx_hb.commit().await.unwrap();

            // Disconnect agent -> status offline & last_heartbeat_at preserved unchanged
            agent_cancel.cancel();
            agent_handle.await.unwrap();
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                    let r = sqlx::query("SELECT status, last_heartbeat_at, checked_at FROM nodes WHERE id = $1")
                        .bind(node_id.as_uuid())
                        .fetch_one(&mut *tx)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    let status: String = r.try_get("status").unwrap();
                    if status == "offline" {
                        let hb_after: DateTime<Utc> = r.try_get("last_heartbeat_at").unwrap();
                        let checked: DateTime<Utc> = r.try_get("checked_at").unwrap();
                        assert_eq!(hb_after, hb_before_drop);
                        assert!(checked >= hb_before_drop);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }).await.unwrap();

            // DELETE /api/v1/hosts/{id} enforces operator 403, missing step-up 403, and fresh step-up 200
            assert_eq!(authed(&app, Method::DELETE, &format!("/api/v1/hosts/{node_id}"), &jwt_op, &ws_a_s, vec![], None).await.0, StatusCode::FORBIDDEN);
            let (st, err_su) = authed(&app, Method::DELETE, &format!("/api/v1/hosts/{node_id}"), &jwt_a, &ws_a_s, vec![], None).await;
            assert_eq!((st, err_su["error"]["code"].as_str()), (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED")));

            let (st, su) = authed(&app, Method::POST, "/api/v1/auth/step-up", &jwt_a, &ws_a_s, vec![], Some(json!({ "totp_code": totp.generate((now_step * 30) as u64), "action": "host.delete", "target_id": node_id.to_string() }))).await;
            assert_eq!(st, StatusCode::OK);
            let su_tok = su["data"]["step_up_token"].as_str().unwrap();

            let (st, del_res) = authed(&app, Method::DELETE, &format!("/api/v1/hosts/{node_id}"), &jwt_a, &ws_a_s, vec![("x-step-up-token", su_tok)], None).await;
            assert_eq!((st, del_res["data"]["deleted"].as_bool()), (StatusCode::OK, Some(true)));

            let mut tx_aud = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let audit_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'host.deleted' AND step_up = true",
            )
            .bind(ws_a.as_uuid())
            .fetch_one(&mut *tx_aud)
            .await
            .unwrap();
            tx_aud.commit().await.unwrap();
            assert_eq!(audit_cnt, 1);

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![user_admin, user_op]),
    )
    .await;
}
