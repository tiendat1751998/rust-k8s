#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::io;
use std::panic::{AssertUnwindSafe, resume_unwind};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use chrono::Utc;
use common::{UserId, WorkspaceId};
use control_plane::auth::bootstrap_first_admin_with;
use control_plane::auth::jwt::{sign_access_token, verify_access_token};
use control_plane::auth::password::hash_password;
use control_plane::auth::{WsScope, consume_ws_ticket, revoke_workspace_user_sessions};
use control_plane::config::{AppConfig, BootstrapConfig};
use control_plane::db::begin_workspace_tx;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, SystemEvent, build_router};
use futures_util::FutureExt;
use pg_test_helpers::{live_db_urls, live_pg_pools};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Secret, TOTP};
use tower::ServiceExt;
use tracing_subscriber::fmt::format::FmtSpan;
use uuid::Uuid;

fn test_config(app_url: &str) -> Arc<AppConfig> {
    let cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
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

async fn authed_json(
    app: &Router,
    method: Method,
    uri: &str,
    bearer: &str,
    ws: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {bearer}");
    let hdrs = vec![("authorization", auth.as_str()), ("x-workspace-id", ws)];
    let (st, _, res) = req_json(app, method, uri, hdrs, body).await;
    (st, res)
}

fn extract_cookie_pair(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|raw| {
            let first = raw.split(';').next()?.trim();
            first
                .starts_with(&format!("{name}="))
                .then(|| first.to_owned())
        })
}

async fn setup_workspace(pool: &PgPool, ws: WorkspaceId, slug: &str) -> Result<(), String> {
    sqlx::query("INSERT INTO workspaces (id, slug, name) VALUES ($1, $2, $3)")
        .bind(ws.as_uuid())
        .bind(slug)
        .bind(format!("Test {slug}"))
        .execute(pool)
        .await
        .map_err(|e| format!("insert workspace {slug}: {e}"))?;
    Ok(())
}

async fn cleanup_auth_pg(pool: &PgPool, ws_ids: Vec<WorkspaceId>, user_ids: Vec<UserId>) {
    for ws_id in &ws_ids {
        if let Ok(mut tx) = begin_workspace_tx(pool, *ws_id).await {
            let _ = sqlx::query("DELETE FROM audit_events WHERE workspace_id = $1")
                .bind(ws_id.as_uuid())
                .execute(&mut *tx)
                .await;
            let _ = tx.commit().await;
        }
    }
    let ws_uuids: Vec<Uuid> = ws_ids.into_iter().map(Uuid::from).collect();
    let user_uuids: Vec<Uuid> = user_ids.into_iter().map(Uuid::from).collect();
    for sql in [
        "DELETE FROM auth_sessions WHERE workspace_id = ANY($1)",
        "DELETE FROM workspace_members WHERE workspace_id = ANY($1)",
        "DELETE FROM workspaces WHERE id = ANY($1)",
    ] {
        let _ = sqlx::query(sql).bind(&ws_uuids).execute(pool).await;
    }
    let _ = sqlx::query("DELETE FROM users WHERE id = ANY($1)")
        .bind(&user_uuids)
        .execute(pool)
        .await;
}

#[tokio::test]
async fn pg16_auth_login_refresh_reuse_totp_stepup_apikey_and_rbac() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let (suffix, ws_a, ws_b) = (Uuid::new_v4(), WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (user_a, user_op, user_orphan) = (UserId::new_v4(), UserId::new_v4(), UserId::new_v4());
    let (email_a, email_op, email_orphan) = (
        format!("admin-{suffix}@example.test"),
        format!("op-{suffix}@example.test"),
        format!("orphan-{suffix}@example.test"),
    );
    let pw = "CorrectHorseBattery99!";

    let outcome = AssertUnwindSafe(async {
        setup_workspace(&migrator_pool, ws_a, &format!("ws-a-{suffix}")).await?;
        setup_workspace(&migrator_pool, ws_b, &format!("ws-b-{suffix}")).await?;
        let pw_hash = hash_password(pw).await.map_err(|e| format!("hash: {e:?}"))?;
        for (uid, email, role) in [
            (user_a, &email_a, Some("admin")),
            (user_op, &email_op, Some("operator")),
            (user_orphan, &email_orphan, None),
        ] {
            sqlx::query(
                "INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'User', $3)",
            )
            .bind(uid.as_uuid())
            .bind(email)
            .bind(&pw_hash)
            .execute(&migrator_pool)
            .await
            .map_err(|e| format!("insert user: {e}"))?;
            if let Some(role_str) = role {
                sqlx::query(
                    "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, $3)",
                )
                .bind(ws_a.as_uuid())
                .bind(uid.as_uuid())
                .bind(role_str)
                .execute(&migrator_pool)
                .await
                .map_err(|e| format!("insert member: {e}"))?;
            }
        }

        let (_rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
        let state = AppState::try_new(
            app_pool.clone(),
            test_config(&app_url),
            readiness,
            Arc::new(AtomicBool::new(true)),
            CancellationToken::new(),
        )
        .unwrap();
        let app = build_router(state.clone());
        let (ws_a_s, ws_b_s) = (ws_a.to_string(), ws_b.to_string());

        let (st, _, _) = req_json(
            &app,
            Method::POST,
            "/api/v1/auth/login",
            vec![("x-workspace-id", &ws_a_s)],
            Some(json!({ "email": "missing@example.test", "password": pw })),
        )
        .await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (st, hdrs, body) = req_json(
            &app,
            Method::POST,
            "/api/v1/auth/login",
            vec![("x-workspace-id", &ws_a_s)],
            Some(json!({ "email": email_a, "password": pw })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let jwt1 = body["data"]["access_token"].as_str().unwrap().to_owned();
        let cookie1 = extract_cookie_pair(&hdrs, "k8sagents_refresh").unwrap();

        let (st, me) = authed_json(&app, Method::GET, "/api/v1/auth/me", &jwt1, &ws_a_s, None).await;
        assert_eq!((st, me["data"]["role"].as_str()), (StatusCode::OK, Some("admin")));

        // GET /api/v1/auth/me without X-Workspace-Id resolves active DB workspace cleanly
        let auth_hdr = format!("Bearer {jwt1}");
        let (st_no_hdr, _, me_no_hdr) = req_json(
            &app,
            Method::GET,
            "/api/v1/auth/me",
            vec![("authorization", auth_hdr.as_str())],
            None,
        )
        .await;
        assert_eq!(st_no_hdr, StatusCode::OK);
        assert_eq!(me_no_hdr["data"]["workspace_id"].as_str(), Some(ws_a_s.as_str()));
        assert_eq!(me_no_hdr["data"]["role"].as_str(), Some("admin"));

        // Blank X-Workspace-Id is rejected with 400 INVALID_INPUT on both /me and tenant routes
        for path in ["/api/v1/auth/me", "/api/v1/workspaces/members"] {
            let (st_blank, _, body_blank) = req_json(
                &app,
                Method::GET,
                path,
                vec![("authorization", auth_hdr.as_str()), ("x-workspace-id", "   ")],
                None,
            )
            .await;
            assert_eq!(
                (st_blank, body_blank["error"]["code"].as_str()),
                (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
            );
        }

        // Missing X-Workspace-Id on tenant route fails strict 400 INVALID_INPUT
        let (st_missing, _, body_missing) = req_json(
            &app,
            Method::GET,
            "/api/v1/workspaces/members",
            vec![("authorization", auth_hdr.as_str())],
            None,
        )
        .await;
        assert_eq!(
            (st_missing, body_missing["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
        );

        // User without any workspace memberships fails 403 FORBIDDEN on /api/v1/auth/me
        let orphan_sid = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
             VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
        )
        .bind(orphan_sid)
        .bind(user_orphan.as_uuid())
        .bind(ws_b.as_uuid())
        .bind(format!("orphan-sess-{orphan_sid}"))
        .execute(&migrator_pool)
        .await
        .map_err(|e| format!("insert orphan session: {e}"))?;
        let orphan_jwt = sign_access_token(&state.jwt_keys, user_orphan, false, Some(orphan_sid)).unwrap();
        let orphan_auth = format!("Bearer {orphan_jwt}");
        let (st_orphan, _, body_orphan) = req_json(
            &app,
            Method::GET,
            "/api/v1/auth/me",
            vec![("authorization", orphan_auth.as_str())],
            None,
        )
        .await;
        assert_eq!(
            (st_orphan, body_orphan["error"]["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
        );

        let (st, err_ws) = authed_json(&app, Method::GET, "/api/v1/auth/me", &jwt1, &ws_b_s, None).await;
        assert_eq!(
            (st, err_ws["error"]["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
        );

        let (st_no_csrf, _, _) = req_json(&app, Method::POST, "/api/v1/auth/refresh", vec![("cookie", &cookie1)], None).await;
        assert_eq!(st_no_csrf, StatusCode::FORBIDDEN);
        let (st, hdrs2, body2) = req_json(&app, Method::POST, "/api/v1/auth/refresh", vec![("cookie", &cookie1), ("x-csrf-protection", "1")], None).await;
        assert_eq!(st, StatusCode::OK);
        let jwt2 = body2["data"]["access_token"].as_str().unwrap();
        let sid2 = verify_access_token(&state.jwt_keys, jwt2).unwrap().sid;
        let cookie2 = extract_cookie_pair(&hdrs2, "k8sagents_refresh").unwrap();
        assert_ne!(cookie1, cookie2);

        let c_refresh_ws = state.shutdown.child_token();
        let (_sid_ref_ws, _g_ref_ws) = state
            .active_ws
            .register_with_session(ws_a, user_a, sid2, c_refresh_ws.clone());
        let mut reuse_ev_rx = state.event_tx.subscribe();
        let (st, _, _) = req_json(&app, Method::POST, "/api/v1/auth/refresh", vec![("cookie", &cookie1), ("x-csrf-protection", "1")], None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        assert!(
            c_refresh_ws.is_cancelled(),
            "refresh reuse must immediately cancel active rotated session WS streams"
        );
        let mut saw_refresh_revoked = false;
        while let Ok(ev) = reuse_ev_rx.try_recv() {
            if matches!(ev, SystemEvent::AuthSessionRevoked { user_id: u, session_id: s } if u == user_a && s == sid2)
            {
                saw_refresh_revoked = true;
            }
        }
        assert!(saw_refresh_revoked, "refresh reuse must publish AuthSessionRevoked");
        let mut tx_aud = begin_workspace_tx(&app_pool, ws_a)
            .await
            .map_err(|e| format!("audit tx: {e}"))?;
        let reuse_cnt_1: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'auth.refresh.reuse_detected'",
        )
        .bind(ws_a.as_uuid())
        .fetch_one(&mut *tx_aud)
        .await
        .map_err(|e| format!("audit cnt: {e}"))?;
        tx_aud.commit().await.map_err(|e| format!("audit commit: {e}"))?;
        assert_eq!(reuse_cnt_1, 1);

        let (st, _, _) = req_json(&app, Method::POST, "/api/v1/auth/refresh", vec![("cookie", &cookie2), ("x-csrf-protection", "1")], None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let mut tx_aud = begin_workspace_tx(&app_pool, ws_a)
            .await
            .map_err(|e| format!("audit tx2: {e}"))?;
        let reuse_cnt_2: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'auth.refresh.reuse_detected'",
        )
        .bind(ws_a.as_uuid())
        .fetch_one(&mut *tx_aud)
        .await
        .map_err(|e| format!("audit cnt2: {e}"))?;
        tx_aud.commit().await.map_err(|e| format!("audit commit2: {e}"))?;
        assert_eq!(reuse_cnt_2, 2);

        let (_, _, body) = req_json(&app, Method::POST, "/api/v1/auth/login", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "email": email_a, "password": pw }))).await;
        let jwt = body["data"]["access_token"].as_str().unwrap().to_owned();
        let (st_no_pw, _) = authed_json(&app, Method::POST, "/api/v1/auth/totp/enroll", &jwt, &ws_a_s, None).await;
        assert_eq!(st_no_pw, StatusCode::BAD_REQUEST);
        let (st, enroll) = authed_json(&app, Method::POST, "/api/v1/auth/totp/enroll", &jwt, &ws_a_s, Some(json!({ "password": pw }))).await;
        assert_eq!(st, StatusCode::OK);
        let b32 = enroll["data"]["secret_base32"].as_str().unwrap().to_owned();
        let recovery = enroll["data"]["recovery_codes"][0].as_str().unwrap().to_owned();
        let totp = TOTP::new(Algorithm::SHA1, 6, 1, 30, Secret::Encoded(b32).to_bytes().unwrap(), None, String::new()).unwrap();
        let now_step = Utc::now().timestamp() / 30;
        let (st, _) = authed_json(&app, Method::POST, "/api/v1/auth/totp/verify", &jwt, &ws_a_s, Some(json!({ "code": totp.generate(((now_step - 1) * 30) as u64) }))).await;
        assert_eq!(st, StatusCode::OK);

        let (st, _, mfa_err) = req_json(&app, Method::POST, "/api/v1/auth/login", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "email": email_a, "password": pw }))).await;
        assert_eq!((st, mfa_err["error"]["code"].as_str()), (StatusCode::UNAUTHORIZED, Some("MFA_REQUIRED")));
        let chal = mfa_err["error"]["details"]["mfa_challenge_token"].as_str().unwrap().to_owned();
        let code_cur = totp.generate((now_step * 30) as u64);
        let (st, _, _) = req_json(&app, Method::POST, "/api/v1/auth/login/mfa", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "mfa_challenge_token": chal, "code": code_cur }))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = authed_json(&app, Method::POST, "/api/v1/auth/step-up", &jwt, &ws_a_s, Some(json!({ "totp_code": code_cur }))).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        let target_node = Uuid::new_v4().to_string();
        let (st, su_body) = authed_json(&app, Method::POST, "/api/v1/auth/step-up", &jwt, &ws_a_s, Some(json!({ "totp_code": totp.generate(((now_step + 1) * 30) as u64), "action": "host.pty", "target_id": target_node }))).await;
        assert_eq!(st, StatusCode::OK);
        let su_tok = su_body["data"]["step_up_token"].as_str().unwrap().to_owned();
        let (st, _, ws_body) = req_json(&app, Method::POST, "/api/v1/auth/ws-ticket", vec![("authorization", &format!("Bearer {jwt}")), ("x-workspace-id", &ws_a_s), ("x-step-up-token", &su_tok)], Some(json!({ "scope": "pty", "target_id": target_node }))).await;
        assert_eq!(st, StatusCode::OK);
        assert!(ws_body["data"]["ticket"].as_str().is_some());

        let (_, _, mfa2) = req_json(&app, Method::POST, "/api/v1/auth/login", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "email": email_a, "password": pw }))).await;
        let chal2 = mfa2["error"]["details"]["mfa_challenge_token"].as_str().unwrap().to_owned();
        let (st, _, _) = req_json(&app, Method::POST, "/api/v1/auth/login/mfa", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "mfa_challenge_token": chal2, "code": recovery }))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _, _) = req_json(&app, Method::POST, "/api/v1/auth/login/mfa", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "mfa_challenge_token": chal2, "code": recovery }))).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let jwt_sid = verify_access_token(&state.jwt_keys, &jwt)
            .unwrap()
            .sid
            .unwrap();
        let su_ak = pg_test_helpers::mint_bound_step_up_token_for_session(
            &state,
            user_a,
            ws_a,
            jwt_sid,
            control_plane::approvals::ACTION_APIKEY_CREATE,
            "ci-key",
        )
        .await;
        let (st, _, ak) = req_json(
            &app,
            Method::POST,
            "/api/v1/auth/api-keys",
            vec![
                ("authorization", &format!("Bearer {jwt}")),
                ("x-workspace-id", &ws_a_s),
                ("x-step-up-token", &su_ak),
            ],
            Some(json!({ "label": "ci-key" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let (raw_key, key_id) = (ak["data"]["api_key"].as_str().unwrap().to_owned(), ak["data"]["id"].as_str().unwrap().to_owned());
        sqlx::query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'viewer') ON CONFLICT DO NOTHING")
            .bind(ws_b.as_uuid()).bind(user_a.as_uuid()).execute(&migrator_pool).await.unwrap();
        let (st, me_jwt) = authed_json(&app, Method::GET, "/api/v1/auth/me", &jwt, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(me_jwt["data"]["workspaces"].as_array().unwrap().len(), 2);
        let (st, me_ak) = authed_json(&app, Method::GET, "/api/v1/auth/me", &raw_key, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::OK);
        let ak_workspaces = me_ak["data"]["workspaces"].as_array().unwrap();
        assert_eq!(ak_workspaces.len(), 1);
        assert_eq!(ak_workspaces[0]["id"].as_str(), Some(ws_a_s.as_str()));
        let (st, _) = authed_json(&app, Method::POST, "/api/v1/auth/totp/enroll", &raw_key, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = authed_json(&app, Method::POST, "/api/v1/auth/totp/verify", &raw_key, &ws_a_s, Some(json!({ "code": "000000" }))).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st_wt, wt_ak) = authed_json(
            &app,
            Method::POST,
            "/api/v1/auth/ws-ticket",
            &raw_key,
            &ws_a_s,
            Some(json!({ "scope": "logs" })),
        )
        .await;
        assert_eq!(st_wt, StatusCode::OK);
        let ak_ticket = wt_ak["data"]["ticket"].as_str().unwrap();
        let (ak_ws_user, _, _) = consume_ws_ticket(&state, ak_ticket, WsScope::Logs, ws_a)
            .await
            .unwrap();
        let key_uuid = Uuid::parse_str(&key_id).unwrap();
        assert_eq!(ak_ws_user.ws_session_id(), Some(key_uuid));
        let c_ak_ws = state.shutdown.child_token();
        let (_sid_ak_ws, _g_ak_ws) = state.active_ws.register_with_session(
            ws_a,
            ak_ws_user.user_id,
            ak_ws_user.ws_session_id(),
            c_ak_ws.clone(),
        );
        let mut ak_ev_rx = state.event_tx.subscribe();
        let (st, _) = authed_json(&app, Method::DELETE, &format!("/api/v1/auth/api-keys/{key_id}"), &jwt, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(
            c_ak_ws.is_cancelled(),
            "revoking API key must immediately cancel WS streams opened via its ws-ticket"
        );
        let mut saw_ak_revoked = false;
        while let Ok(ev) = ak_ev_rx.try_recv() {
            if matches!(ev, SystemEvent::AuthSessionRevoked { user_id: u, session_id: Some(k) } if u == user_a && k == key_uuid)
            {
                saw_ak_revoked = true;
            }
        }
        assert!(saw_ak_revoked, "revoke_api_key must publish AuthSessionRevoked");
        let (st, _) = authed_json(&app, Method::GET, "/api/v1/auth/me", &raw_key, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        let (_, _, op_login) = req_json(&app, Method::POST, "/api/v1/auth/login", vec![("x-workspace-id", &ws_a_s)], Some(json!({ "email": email_op, "password": pw }))).await;
        let op_jwt = op_login["data"]["access_token"].as_str().unwrap().to_owned();
        let (st, _) = authed_json(&app, Method::GET, "/api/v1/auth/api-keys", &op_jwt, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        assert!(revoke_workspace_user_sessions(&app_pool, ws_a, user_op).await.unwrap() >= 1);
        let active_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM auth_sessions WHERE user_id = $1 AND revoked_at IS NULL").bind(user_op.as_uuid()).fetch_one(&app_pool).await.unwrap();
        assert_eq!(active_cnt, 0);

        let (st, _) = authed_json(&app, Method::POST, "/api/v1/auth/logout", &jwt, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) = authed_json(&app, Method::GET, "/api/v1/auth/me", &jwt, &ws_a_s, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        Ok::<(), String>(())
    })
    .catch_unwind()
    .await;

    cleanup_auth_pg(
        &migrator_pool,
        vec![ws_a, ws_b],
        vec![user_a, user_op, user_orphan],
    )
    .await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(err)) => panic!("{err}"),
        Err(payload) => resume_unwind(payload),
    }
}

struct SharedBufWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for SharedBufWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn pg16_bootstrap_first_admin_with_does_not_log_audit_chain_key() {
    let (_, app_pool) = live_pg_pools().await;
    let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let writer = Mutex::new(SharedBufWriter(Arc::clone(&captured)));
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_span_events(FmtSpan::NEW)
        .with_writer(writer)
        .finish();

    let bootstrap = BootstrapConfig {
        admin_email: None,
        admin_password: None,
        admin_name: "Platform Administrator".to_owned(),
        workspace_slug: "default".to_owned(),
        workspace_name: "Default Workspace".to_owned(),
    };
    let key = [0xA5_u8; 32];

    let fut = async { bootstrap_first_admin_with(&app_pool, &bootstrap, &key).await };
    let _guard = tracing::subscriber::set_default(subscriber);
    fut.await.unwrap();

    let guard = captured
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let logged = String::from_utf8(guard.clone()).unwrap();
    assert!(
        logged.contains("bootstrap_first_admin_with"),
        "expected JSON span event for bootstrap_first_admin_with, got: {logged}"
    );
    assert!(
        !logged.contains("audit_chain_key"),
        "audit_chain_key field must not appear in tracing JSON logs: {logged}"
    );
    assert!(
        !logged.contains("165,165,165") && !logged.contains("165, 165, 165"),
        "audit_chain_key bytes must not appear in tracing JSON logs: {logged}"
    );
}
