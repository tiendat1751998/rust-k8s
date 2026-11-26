#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use chrono::Utc;
use common::{IncidentId, NodeId, RuleId, UserId, WorkspaceId};
use control_plane::automation::{claim_due_playbooks_for_workspace, handle_system_event};
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::crypto::decrypt_json_secret;
use control_plane::db::{
    begin_workspace_tx, build_pg_pool, ensure_upcoming_partitions, run_migrations,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AlertSeverity, AppState, IncidentEventPayload, SystemEvent, build_router};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

fn test_config() -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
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
        .unwrap(),
    )
}

async fn authed_req(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header("x-workspace-id", ws);
    let body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1_048_576).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn insert_user(pool: &PgPool, uid: UserId, email: &str) -> Result<(), String> {
    sqlx::query(
        "INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'Member', $3)",
    )
    .bind(uid.as_uuid())
    .bind(email)
    .bind("$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    .execute(pool)
    .await
    .map_err(|e| format!("insert user {email}: {e}"))?;
    Ok(())
}

fn build_pg_state(app_pool: PgPool) -> (AppState, Router, watch::Sender<ReadinessSnapshot>) {
    let (rtx, readiness) = watch::channel(ReadinessSnapshot::initial());
    let state = AppState::try_new(
        app_pool,
        test_config(),
        readiness,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap();
    let app = build_router(state.clone());
    (state, app, rtx)
}

async fn create_pb(app: &Router, jwt: &str, ws_s: &str, payload: Value) -> String {
    let (st, res) = authed_req(
        app,
        Method::POST,
        "/api/v1/automation/playbooks",
        jwt,
        ws_s,
        Some(payload),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    res["data"]["id"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn pg16_playbook_pre_approved_gate_cooldown_and_skip_locked_cron() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let (suffix, ws, admin_id) = (Uuid::new_v4(), WorkspaceId::new_v4(), UserId::new_v4());
    let email = format!("auto-admin-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("auto-{suffix}"), Some((admin_id, &email))).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;

            let node_id = NodeId::new_v4();
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("INSERT INTO nodes (id, workspace_id, hostname, runtime_kind, agent_token_hash, status) VALUES ($1, $2, 'auto-node', 'docker', $3, 'online')")
                .bind(node_id.as_uuid())
                .bind(ws.as_uuid())
                .bind(format!("tok-auto-{suffix}"))
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("insert node: {e}"))?;
            tx.commit().await.unwrap();

            let (state, app, _rtx) = build_pg_state(app_pool.clone());
            let jwt = create_test_session_jwt(&app_pool, &state, admin_id, ws, false).await?;
            let ws_s = ws.to_string();

            // 1. Unapproved incident playbook -> skipped_unapproved audit row, zero execution
            let unapproved_id = create_pb(
                &app,
                &jwt,
                &ws_s,
                json!({
                    "name": "unapproved-inspect",
                    "trigger_kind": "incident",
                    "trigger_filter": { "severity": "critical", "cooldown_secs": 60 },
                    "compiled_command": { "kind": "inspect_host", "node_id": node_id },
                    "pre_approved": false,
                    "enabled": true
                }),
            )
            .await;

            let ev = SystemEvent::IncidentFired(IncidentEventPayload {
                workspace_id: ws,
                incident_id: IncidentId::new_v4(),
                rule_id: RuleId::new_v4(),
                node_id: Some(node_id),
                severity: AlertSeverity::Critical,
                fingerprint: format!("fp-{suffix}"),
            });
            assert_eq!(handle_system_event(&state, &ev).await.unwrap(), 0);

            // 2. Approved incident playbook -> executes once then atomic cooldown blocks repeat within 60s
            let approved_id = create_pb(
                &app,
                &jwt,
                &ws_s,
                json!({
                    "name": "approved-inspect",
                    "trigger_kind": "incident",
                    "trigger_filter": { "severity": "critical", "cooldown_secs": 60 },
                    "compiled_command": { "kind": "inspect_host", "node_id": node_id },
                    "pre_approved": true,
                    "enabled": true
                }),
            )
            .await;

            assert_eq!(handle_system_event(&state, &ev).await.unwrap(), 1);
            assert_eq!(handle_system_event(&state, &ev).await.unwrap(), 0);

            // 3. Cron playbook FOR UPDATE SKIP LOCKED race + manual trigger
            let cron_id: Uuid = create_pb(
                &app,
                &jwt,
                &ws_s,
                json!({
                    "name": "cron-inspect",
                    "trigger_kind": "cron",
                    "trigger_filter": { "cron_expr": "* * * * *", "cooldown_secs": 60 },
                    "compiled_command": { "kind": "inspect_host", "node_id": node_id },
                    "pre_approved": true,
                    "enabled": true
                }),
            )
            .await
            .parse()
            .unwrap();

            let mut tx_cron = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("UPDATE automation_playbooks SET next_run_at = now() - interval '5 minutes' WHERE id = $1 AND workspace_id = $2")
                .bind(cron_id)
                .bind(ws.as_uuid())
                .execute(&mut *tx_cron)
                .await
                .unwrap();
            tx_cron.commit().await.unwrap();

            let now = Utc::now();
            let (c1, c2) = tokio::join!(
                claim_due_playbooks_for_workspace(
                    &app_pool,
                    state.audit_chain_key.as_bytes(),
                    ws,
                    now,
                    10,
                ),
                claim_due_playbooks_for_workspace(
                    &app_pool,
                    state.audit_chain_key.as_bytes(),
                    ws,
                    now,
                    10,
                )
            );
            assert_eq!(c1.unwrap().len() + c2.unwrap().len(), 1);

            let (st_trig, _) = authed_req(
                &app,
                Method::POST,
                &format!("/api/v1/automation/playbooks/{cron_id}/trigger"),
                &jwt,
                &ws_s,
                None,
            )
            .await;
            assert!(!st_trig.is_success());
            assert_ne!(st_trig, StatusCode::INTERNAL_SERVER_ERROR);

            // Verify audit records for skipped_unapproved, cooldown-once, and manual trigger
            let mut tx_aud = begin_workspace_tx(&app_pool, ws).await.unwrap();
            for (sql, target, expected) in [
                (
                    // `unapproved_id` stays enabled across step 1 + the 2 incident dispatches in step 2 (3 evaluations total).
                    "SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action = 'automation.skipped_unapproved' AND target_id = $2",
                    unapproved_id.as_str(),
                    3_i64,
                ),
                (
                    "SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND action IN ('automation.playbook.executed', 'automation.playbook.failed') AND target_id = $2",
                    approved_id.as_str(),
                    1_i64,
                ),
                (
                    "SELECT count(*) FROM audit_events WHERE workspace_id = $1 AND target_id = $2 AND metadata->>'trigger_source' = 'manual'",
                    &cron_id.to_string(),
                    1_i64,
                ),
            ] {
                let cnt: i64 = sqlx::query_scalar(sql)
                    .bind(ws.as_uuid())
                    .bind(target)
                    .fetch_one(&mut *tx_aud)
                    .await
                    .unwrap();
                assert_eq!(cnt, expected, "sql={sql}");
            }
            tx_aud.commit().await.unwrap();

            // Cleanup via DELETE endpoint
            let (st_del, _) = authed_req(
                &app,
                Method::DELETE,
                &format!("/api/v1/automation/playbooks/{cron_id}"),
                &jwt,
                &ws_s,
                None,
            )
            .await;
            assert_eq!(st_del, StatusCode::OK);
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_id]),
    )
    .await;
}

#[tokio::test]
async fn pg16_settings_members_last_admin_guard_session_revocation_and_audit() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let (admin1_id, admin2_id, op_id) = (UserId::new_v4(), UserId::new_v4(), UserId::new_v4());
    let e1 = format!("adm1-{suffix}@example.test");
    let e2 = format!("adm2-{suffix}@example.test");
    let e3 = format!("op3-{suffix}@example.test");

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("gov-{suffix}"), Some((admin1_id, &e1))).await?;
            insert_user(&migrator_pool, admin2_id, &e2).await?;
            insert_user(&migrator_pool, op_id, &e3).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;

            let (state, app, _rtx) = build_pg_state(app_pool.clone());
            let jwt1 = create_test_session_jwt(&app_pool, &state, admin1_id, ws, false).await?;
            let ws_s = ws.to_string();

            // 1. Settings masking & FOR UPDATE secret preservation
            let mut raw_sk = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(&mut *raw_sk);
            let pub_hex = hex::encode(PublicKey::from(&StaticSecret::from(*raw_sk)).as_bytes());

            let (st_put1, s_res1) = authed_req(
                &app,
                Method::PUT,
                "/api/v1/settings",
                &jwt1,
                &ws_s,
                Some(json!({
                    "name": "Prod Infra",
                    "x25519_public_key": pub_hex,
                    "webhook_url": "https://hooks.example.com/alert",
                    "webhook_secret": "whsec_live_pg16_secret_9999",
                    "telegram_chat_id": "-100445566",
                    "telegram_bot_token": "123456:AAH_pg16_secret_tok_WXYZ"
                })),
            )
            .await;
            assert_eq!(st_put1, StatusCode::OK);
            assert_eq!(s_res1["data"]["webhook_secret_masked"], "[CONFIGURED]");
            assert_eq!(s_res1["data"]["telegram_bot_token_masked"], "[CONFIGURED]");
            assert!(!s_res1.to_string().contains("whsec_live_pg16_secret_9999"));

            // Sending back masked values preserves stored secrets in DB
            let (st_put2, s_res2) = authed_req(
                &app,
                Method::PUT,
                "/api/v1/settings",
                &jwt1,
                &ws_s,
                Some(json!({
                    "name": "Prod Infra v2",
                    "webhook_secret_masked": "[CONFIGURED]",
                    "telegram_bot_token_masked": "[CONFIGURED]"
                })),
            )
            .await;
            assert_eq!(st_put2, StatusCode::OK);
            assert_eq!(s_res2["data"]["name"], "Prod Infra v2");
            let stored_secret: Option<String> = sqlx::query_scalar(
                "SELECT settings->>'webhook_secret' FROM workspaces WHERE id = $1",
            )
            .bind(ws.as_uuid())
            .fetch_one(&app_pool)
            .await
            .unwrap();
            let stored_raw = stored_secret.as_deref().unwrap();
            assert!(stored_raw.starts_with("enc:"));
            let dec_sec = decrypt_json_secret(&state.crypto, ws, "ws_settings.webhook_secret", stored_raw).await.unwrap();
            assert_eq!(dec_sec.as_str(), "whsec_live_pg16_secret_9999");

            // 2. Members anti-force-join (403 uninvited), invite->accept, StepUp admin promote, LAST ADMIN 409, session revocation
            assert_eq!(authed_req(&app, Method::POST, "/api/v1/workspaces/members", &jwt1, &ws_s, Some(json!({ "user_id": op_id, "role": "operator" }))).await.0, StatusCode::FORBIDDEN);
            for (u_id, em) in [(admin2_id, &e2), (op_id, &e3)] {
                let (st_i, inv) = authed_req(&app, Method::POST, "/api/v1/members/invite", &jwt1, &ws_s, Some(json!({ "email": em, "role": "operator" }))).await;
                assert_eq!(st_i, StatusCode::ACCEPTED);
                let u_jwt = create_test_session_jwt(&app_pool, &state, u_id, ws, false).await?;
                let tok = inv["data"]["token"].as_str().unwrap();
                assert_eq!(authed_req(&app, Method::POST, "/api/v1/invitations/accept", &u_jwt, &ws_s, Some(json!({ "token": tok }))).await.0, StatusCode::OK);
            }
            let bind_prom = control_plane::auth::step_up_handlers::step_up_binding_sha256("member.promote_admin", &admin2_id.to_string());
            state.ephemeral_tokens.insert_async("su-prom-a2", control_plane::EphemeralTokenPayload::step_up_with_binding(admin1_id, ws, Uuid::new_v4(), Some(bind_prom)), std::time::Duration::from_secs(30)).await.unwrap();
            let prom_req = Request::builder().method(Method::PATCH).uri(format!("/api/v1/workspaces/members/{admin2_id}")).header(header::AUTHORIZATION, format!("Bearer {jwt1}")).header("x-workspace-id", &ws_s).header("x-step-up-token", "su-prom-a2").header(header::CONTENT_TYPE, "application/json").body(Body::from(json!({ "role": "admin" }).to_string())).unwrap();
            assert_eq!(app.clone().oneshot(prom_req).await.unwrap().status(), StatusCode::OK);
            let jwt2 = create_test_session_jwt(&app_pool, &state, admin2_id, ws, false).await?;

            // Active session for op_id before removal
            let op_sid = Uuid::new_v4();
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 hour')",
            )
            .bind(op_sid)
            .bind(op_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(format!("hash-{op_sid}"))
            .execute(&app_pool)
            .await
            .unwrap();
            let op_jwt = control_plane::auth::jwt::sign_access_token(&state.jwt_keys, op_id, false, Some(op_sid)).unwrap();
            let (st_me_before, _) =
                authed_req(&app, Method::GET, "/api/v1/auth/me", &op_jwt, &ws_s, None).await;
            assert_eq!(st_me_before, StatusCode::OK);

            let rm_uri = format!("/api/v1/workspaces/members/{op_id}");
            let (st_rm_op, _) = authed_req(&app, Method::DELETE, &rm_uri, &jwt1, &ws_s, None).await;
            assert_eq!(st_rm_op, StatusCode::OK);
            let (st_me_after, _) =
                authed_req(&app, Method::GET, "/api/v1/auth/me", &op_jwt, &ws_s, None).await;
            assert_eq!(st_me_after, StatusCode::UNAUTHORIZED);

            // Concurrent race: admin1 deletes admin2 while admin2 deletes admin1 -> exactly 1 succeeds, 1 hits 409 CONFLICT
            let u2 = format!("/api/v1/workspaces/members/{admin2_id}");
            let u1 = format!("/api/v1/workspaces/members/{admin1_id}");
            let ((s_a, r_a), (s_b, r_b)) = tokio::join!(
                authed_req(&app, Method::DELETE, &u2, &jwt1, &ws_s, None),
                authed_req(&app, Method::DELETE, &u1, &jwt2, &ws_s, None),
            );
            let statuses = [s_a, s_b];
            assert!(statuses.contains(&StatusCode::OK), "statuses={statuses:?}");
            assert!(statuses.contains(&StatusCode::CONFLICT), "statuses={statuses:?}");
            let conflict_body = if s_a == StatusCode::CONFLICT { r_a } else { r_b };
            assert_eq!(conflict_body["error"]["code"], "CONFLICT");

            // Survivor cannot demote or remove themselves (LAST ADMIN 409)
            let (survivor_id, survivor_jwt) =
                if s_a == StatusCode::OK { (admin1_id, &jwt1) } else { (admin2_id, &jwt2) };
            let demote_uri = format!("/api/v1/workspaces/members/{survivor_id}");
            let (st_demote, demote_err) = authed_req(&app, Method::PATCH, &demote_uri, survivor_jwt, &ws_s, Some(json!({ "role": "viewer" }))).await;
            assert_eq!((st_demote, demote_err["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("CONFLICT")));

            // 3. Audit cursor pagination + PG append-only immutability under FORCE RLS
            let (st_aud1, aud_p1) = authed_req(&app, Method::GET, "/api/v1/audit?limit=2&step_up=false", survivor_jwt, &ws_s, None).await;
            assert_eq!((st_aud1, aud_p1["meta"]["has_more"].as_bool(), aud_p1["meta"]["limit"].as_i64()), (StatusCode::OK, Some(true), Some(2)));
            let p1_rows = aud_p1["data"].as_array().unwrap();
            assert_eq!(p1_rows.len(), 2);
            let cursor = aud_p1["meta"]["next_cursor"].as_str().unwrap();
            let (st_aud2, aud_p2) = authed_req(&app, Method::GET, &format!("/api/v1/audit?limit=2&cursor={cursor}"), survivor_jwt, &ws_s, None).await;
            assert_eq!(st_aud2, StatusCode::OK);
            assert_ne!(p1_rows[0]["id"], aud_p2["data"][0]["id"]);
            let (st_su, aud_su) = authed_req(&app, Method::GET, "/api/v1/audit?step_up=true", survivor_jwt, &ws_s, None).await;
            assert_eq!((st_su, aud_su["data"].as_array().unwrap().len()), (StatusCode::OK, 1));

            // app_user cannot DELETE or UPDATE audit_events; reads require begin_workspace_tx (FORCE RLS)
            for mut_sql in [
                "DELETE FROM audit_events WHERE workspace_id = $1",
                "UPDATE audit_events SET action = 'tamper' WHERE workspace_id = $1",
            ] {
                let mut tx_imm = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let res = sqlx::query(mut_sql).bind(ws.as_uuid()).execute(&mut *tx_imm).await;
                assert!(res.is_err(), "app_user must fail: {mut_sql}");
                tx_imm.rollback().await.unwrap();
            }

            let mut tx_rls = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let audit_ip_res: Result<Option<Option<String>>, _> = sqlx::query_scalar(
                "SELECT host(ip_addr) AS ip_str FROM audit_events WHERE workspace_id = $1 LIMIT 1",
            )
            .bind(ws.as_uuid())
            .fetch_optional(&mut *tx_rls)
            .await;
            assert!(audit_ip_res.is_ok());
            tx_rls.commit().await.unwrap();

            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin1_id, admin2_id, op_id]),
    )
    .await;
}
