#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use axum::routing::put;
use chrono::{DateTime, Utc};
use common::{IncidentId, NodeId, RuleId, UserId, WorkspaceId};
use control_plane::approvals::ACTION_MEMBER_REMOVE_ADMIN;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::automation::{
    AuditSiemExporter, claim_due_playbooks_for_workspace, handle_system_event,
};
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::crypto::decrypt_json_secret;
use control_plane::db::{begin_workspace_tx, ensure_upcoming_partitions};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{
    AlertSeverity, AppState, EphemeralTokenPayload, IncidentEventPayload, SystemEvent, build_router,
};
use pg_test_helpers::{
    build_real_test_state, create_test_session_jwt, live_db_urls, live_pg_pools,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinSet;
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

async fn authed_req_headers(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: &str,
    extra: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header("x-workspace-id", ws);
    for &(k, v) in extra {
        builder = builder.header(k, v);
    }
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

async fn authed_req(
    app: &Router,
    method: Method,
    uri: &str,
    jwt: &str,
    ws: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    authed_req_headers(app, method, uri, jwt, ws, &[], body).await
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
    let (migrator_pool, app_pool) = live_pg_pools().await;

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
                rule_id: Some(RuleId::new_v4()),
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
    let (migrator_pool, app_pool) = live_pg_pools().await;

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

            // Concurrent race: admin1 deletes admin2 while admin2 deletes admin1 (each carrying Step-Up + peer 4-Eyes approval in team_four_eyes) -> exactly 1 succeeds, 1 hits 409 CONFLICT
            let u2 = format!("/api/v1/workspaces/members/{admin2_id}");
            let u1 = format!("/api/v1/workspaces/members/{admin1_id}");
            let (st_cr1, cr1) = authed_req(&app, Method::POST, "/api/v1/approvals", &jwt1, &ws_s, Some(json!({ "action_kind": ACTION_MEMBER_REMOVE_ADMIN, "target_id": admin2_id.to_string(), "payload": { "previous_role": "admin", "user_id": admin2_id } }))).await;
            assert_eq!(st_cr1, StatusCode::CREATED, "create rm2 approval: {cr1}");
            let appr_rm2 = cr1["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(authed_req(&app, Method::POST, &format!("/api/v1/approvals/{appr_rm2}/approve"), &jwt2, &ws_s, None).await.0, StatusCode::OK);
            let bind_rm2 = step_up_binding_sha256(ACTION_MEMBER_REMOVE_ADMIN, &admin2_id.to_string());
            state.ephemeral_tokens.insert_async("su-rm-a2", EphemeralTokenPayload::step_up_with_binding(admin1_id, ws, Uuid::new_v4(), Some(bind_rm2)), Duration::from_secs(30)).await.unwrap();

            let (st_cr2, cr2) = authed_req(&app, Method::POST, "/api/v1/approvals", &jwt2, &ws_s, Some(json!({ "action_kind": ACTION_MEMBER_REMOVE_ADMIN, "target_id": admin1_id.to_string(), "payload": { "previous_role": "admin", "user_id": admin1_id } }))).await;
            assert_eq!(st_cr2, StatusCode::CREATED, "create rm1 approval: {cr2}");
            let appr_rm1 = cr2["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(authed_req(&app, Method::POST, &format!("/api/v1/approvals/{appr_rm1}/approve"), &jwt1, &ws_s, None).await.0, StatusCode::OK);
            let bind_rm1 = step_up_binding_sha256(ACTION_MEMBER_REMOVE_ADMIN, &admin1_id.to_string());
            state.ephemeral_tokens.insert_async("su-rm-a1", EphemeralTokenPayload::step_up_with_binding(admin2_id, ws, Uuid::new_v4(), Some(bind_rm1)), Duration::from_secs(30)).await.unwrap();

            let h_rm2 = [
                ("x-step-up-token", "su-rm-a2"),
                ("x-approval-request-id", appr_rm2.as_str()),
            ];
            let h_rm1 = [
                ("x-step-up-token", "su-rm-a1"),
                ("x-approval-request-id", appr_rm1.as_str()),
            ];
            let ((s_a, r_a), (s_b, r_b)) = tokio::join!(
                authed_req_headers(&app, Method::DELETE, &u2, &jwt1, &ws_s, &h_rm2, None),
                authed_req_headers(&app, Method::DELETE, &u1, &jwt2, &ws_s, &h_rm1, None),
            );
            let statuses = [s_a, s_b];
            assert!(statuses.contains(&StatusCode::OK), "statuses={statuses:?} r_a={r_a} r_b={r_b}");
            assert!(statuses.contains(&StatusCode::CONFLICT), "statuses={statuses:?} r_a={r_a} r_b={r_b}");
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
            let su_actions: Vec<&str> = aud_su["data"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|e| e["action"].as_str())
                .collect();
            assert_eq!(st_su, StatusCode::OK);
            assert!(su_actions.contains(&"workspace_member.role_updated"), "su_actions={su_actions:?}");
            assert!(su_actions.contains(&"workspace_member.removed"), "su_actions={su_actions:?}");
            assert_eq!(su_actions.len(), 3, "promote + approval.consumed + peer admin remove: {su_actions:?}");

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

#[derive(Clone)]
struct CapturedWormPut {
    path: String,
    lock_mode: Option<String>,
    retain_until: Option<String>,
    body: String,
}

#[tokio::test]
async fn pg16_tier3_settings_roundtrip_downgrade_cas_and_siem_short_object_lock() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin1_id = UserId::new_v4();
    let admin2_id = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("t3-{suffix}"),
                Some((admin1_id, &format!("t3-a1-{suffix}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                admin2_id,
                &format!("t3-a2-{suffix}@example.test"),
                "admin",
            )
            .await?;

            let (state, app, _rtx) = build_pg_state(app_pool.clone());
            let jwt1 = create_test_session_jwt(&app_pool, &state, admin1_id, ws, false).await?;
            let jwt2 = create_test_session_jwt(&app_pool, &state, admin2_id, ws, false).await?;
            let ws_s = ws.to_string();

            // 1. Tighten/configure all 12 Tier-3 fields + security flags -> 200 OK without Step-Up
            let (st_put_all, put_all) = authed_req(
                &app,
                Method::PUT,
                "/api/v1/settings",
                &jwt1,
                &ws_s,
                Some(json!({
                    "require_mfa": true,
                    "require_four_eyes": true,
                    "step_up_ttl_secs": 20,
                    "ws_ticket_ttl_secs": 15,
                    "mfa_challenge_ttl_secs": 120,
                    "mfa_enroll_ttl_secs": 180,
                    "enroll_token_ttl_secs": 300,
                    "approval_ttl_secs": 1800,
                    "invite_ttl_secs": 86400,
                    "api_key_default_ttl_days": 30,
                    "playbook_default_cooldown_secs": 600,
                    "terminal_idle_timeout_secs": 120,
                    "terminal_max_duration_secs": 900,
                    "audit_retention_days": 400
                })),
            )
            .await;
            assert_eq!(st_put_all, StatusCode::OK, "put_all={put_all}");

            // Fresh AppState + GET /api/v1/settings verifies real PG16 round-trip of all 12 Tier-3 fields
            let state_fresh = build_real_test_state(app_pool.clone(), test_config());
            let app_fresh = build_router(state_fresh.clone());
            let (st_get_all, get_all) = authed_req(
                &app_fresh,
                Method::GET,
                "/api/v1/settings",
                &jwt1,
                &ws_s,
                None,
            )
            .await;
            assert_eq!(st_get_all, StatusCode::OK);
            let d = &get_all["data"];
            assert_eq!(d["require_mfa"], true);
            assert_eq!(d["require_four_eyes"], true);
            assert_eq!(d["step_up_ttl_secs"], 20);
            assert_eq!(d["ws_ticket_ttl_secs"], 15);
            assert_eq!(d["mfa_challenge_ttl_secs"], 120);
            assert_eq!(d["mfa_enroll_ttl_secs"], 180);
            assert_eq!(d["enroll_token_ttl_secs"], 300);
            assert_eq!(d["approval_ttl_secs"], 1800);
            assert_eq!(d["invite_ttl_secs"], 86400);
            assert_eq!(d["api_key_default_ttl_days"], 30);
            assert_eq!(d["playbook_default_cooldown_secs"], 600);
            assert_eq!(d["terminal_idle_timeout_secs"], 120);
            assert_eq!(d["terminal_max_duration_secs"], 900);
            assert_eq!(d["audit_retention_days"], 400);
            state_fresh.shutdown.cancel();

            // 2. Operational fields (approval_ttl_secs / playbook_default_cooldown_secs) save 200 OK WITHOUT Step-Up or 4-Eyes
            for (app_ttl, cooldown) in [(3600_i64, 120_i64), (1500_i64, 900_i64)] {
                let (st_ops, ops_body) = authed_req(
                    &app,
                    Method::PUT,
                    "/api/v1/settings",
                    &jwt1,
                    &ws_s,
                    Some(json!({
                        "approval_ttl_secs": app_ttl,
                        "playbook_default_cooldown_secs": cooldown
                    })),
                )
                .await;
                assert_eq!(st_ops, StatusCode::OK, "ops_body={ops_body}");
                assert_eq!(ops_body["data"]["approval_ttl_secs"], app_ttl);
                assert_eq!(ops_body["data"]["playbook_default_cooldown_secs"], cooldown);
            }

            // 3. Security downgrade (audit_retention_days: 400 -> 30):
            // (a) Without Step-Up -> 403 STEP_UP_REQUIRED
            let (st_no_su, err_no_su) = authed_req(
                &app,
                Method::PUT,
                "/api/v1/settings",
                &jwt1,
                &ws_s,
                Some(json!({ "audit_retention_days": 30 })),
            )
            .await;
            assert_eq!(
                (st_no_su, err_no_su["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
            );

            // (b) With Step-Up but WITHOUT 4-Eyes X-Approval-Request-Id -> 403 FORBIDDEN
            let su_tok1 = format!("su-downgrade-1-{suffix}");
            let su_bind = step_up_binding_sha256("settings.security_downgrade", &ws_s);
            state
                .ephemeral_tokens
                .insert_async(
                    &su_tok1,
                    EphemeralTokenPayload::step_up_with_binding(
                        admin1_id,
                        ws,
                        Uuid::new_v4(),
                        Some(su_bind.clone()),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let req_no_4eyes = Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/settings")
                .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                .header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_tok1)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "audit_retention_days": 30 }).to_string(),
                ))
                .unwrap();
            let resp_no_4eyes = app.clone().oneshot(req_no_4eyes).await.unwrap();
            assert_eq!(resp_no_4eyes.status(), StatusCode::FORBIDDEN);

            // (c) Create 4-Eyes request (admin1) -> Approve (admin2) -> PUT with Step-Up + X-Approval-Request-Id -> 200 OK
            let (st_cr, cr_body) = authed_req(
                &app,
                Method::POST,
                "/api/v1/approvals",
                &jwt1,
                &ws_s,
                Some(json!({
                    "action_kind": "settings.security_downgrade",
                    "target_id": ws_s,
                    "payload": { "audit_retention_days": 30 },
                    "reason": "reduce test retention to 30 days"
                })),
            )
            .await;
            assert_eq!(st_cr, StatusCode::CREATED, "cr_body={cr_body}");
            let approval_id = cr_body["data"]["id"].as_str().unwrap().to_owned();
            let (st_app, app_body) = authed_req(
                &app,
                Method::POST,
                &format!("/api/v1/approvals/{approval_id}/approve"),
                &jwt2,
                &ws_s,
                None,
            )
            .await;
            assert_eq!(st_app, StatusCode::OK, "app_body={app_body}");

            let su_tok2 = format!("su-downgrade-2-{suffix}");
            state
                .ephemeral_tokens
                .insert_async(
                    &su_tok2,
                    EphemeralTokenPayload::step_up_with_binding(
                        admin1_id,
                        ws,
                        Uuid::new_v4(),
                        Some(su_bind),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let req_ok = Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/settings")
                .header(header::AUTHORIZATION, format!("Bearer {jwt1}"))
                .header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_tok2)
                .header("x-approval-request-id", &approval_id)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({ "audit_retention_days": 30 }).to_string(),
                ))
                .unwrap();
            let resp_ok = app.clone().oneshot(req_ok).await.unwrap();
            assert_eq!(resp_ok.status(), StatusCode::OK);
            let ok_json_body: Value =
                serde_json::from_slice(&to_bytes(resp_ok.into_body(), 1_048_576).await.unwrap())
                    .unwrap();
            assert_eq!(ok_json_body["data"]["audit_retention_days"], 30);

            // 4. Concurrent PUT /api/v1/settings CAS race on updated_at -> >=1 200 OK and >=1 409 CONFLICT
            let mut race_set = JoinSet::new();
            for idx in 0..8_i64 {
                let app_bg = app.clone();
                let jwt_bg = jwt1.clone();
                let ws_bg = ws_s.clone();
                race_set.spawn(async move {
                    authed_req(
                        &app_bg,
                        Method::PUT,
                        "/api/v1/settings",
                        &jwt_bg,
                        &ws_bg,
                        Some(json!({ "approval_ttl_secs": 1500 + idx })),
                    )
                    .await
                });
            }
            let mut ok_count = 0_usize;
            let mut conflict_count = 0_usize;
            while let Some(res) = race_set.join_next().await {
                let (st, body) = res.unwrap();
                match st {
                    StatusCode::OK => ok_count += 1,
                    StatusCode::CONFLICT => {
                        assert_eq!(body["error"]["code"].as_str(), Some("CONFLICT"));
                        conflict_count += 1;
                    }
                    other => panic!("unexpected CAS race status {other}: {body}"),
                }
            }
            assert!(ok_count >= 1, "at least one CAS writer must commit");
            assert!(
                conflict_count >= 1,
                "concurrent writers must hit 409 CONFLICT"
            );

            // 5. Loopback S3 WORM server proves audit_retention_days=30 emits +30d retain-until (never forced to 365d)
            let captured: Arc<Mutex<Vec<CapturedWormPut>>> = Arc::new(Mutex::new(Vec::new()));
            let cap_ref = Arc::clone(&captured);
            let s3_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let s3_addr = s3_listener.local_addr().unwrap();
            let s3_stop = CancellationToken::new();
            let s3_tok = s3_stop.child_token();
            let s3_app = Router::new()
                .route(
                    "/{*key}",
                    put(
                        |AxumState(store): AxumState<Arc<Mutex<Vec<CapturedWormPut>>>>,
                         AxumPath(key): AxumPath<String>,
                         headers: HeaderMap,
                         body: String| async move {
                            let lock_mode = headers
                                .get("x-amz-object-lock-mode")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            let retain_until = headers
                                .get("x-amz-object-lock-retain-until-date")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            store.lock().unwrap().push(CapturedWormPut {
                                path: key,
                                lock_mode,
                                retain_until,
                                body,
                            });
                            StatusCode::OK
                        },
                    ),
                )
                .with_state(cap_ref);
            tokio::spawn(async move {
                let _ = axum::serve(s3_listener, s3_app)
                    .with_graceful_shutdown(s3_tok.cancelled_owned())
                    .await;
            });

            let s3_ep = format!("http://{s3_addr}");
            let siem_cfg = Arc::new(
                AppConfig::from_vars([
                    ("DATABASE_URL", app_url.as_str()),
                    ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
                    ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                    (
                        "MASTER_ENCRYPTION_KEY",
                        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    ),
                    ("APP_CORS_ORIGINS", "https://console.example.com"),
                    ("AWS_ACCESS_KEY_ID", "AKIATESTSIEM01"),
                    ("AWS_SECRET_ACCESS_KEY", "secret-siem-signing-key"),
                    ("AWS_REGION", "ap-southeast-1"),
                    ("AUDIT_SIEM_S3_URI", "s3://worm-audit-bucket/siem"),
                    ("AUDIT_SIEM_ENDPOINT_URL", s3_ep.as_str()),
                ])
                .unwrap(),
            );
            let siem_state = build_real_test_state(app_pool.clone(), siem_cfg);
            let exporter =
                AuditSiemExporter::from_state(&siem_state, "s3://worm-audit-bucket/siem").unwrap();
            let before_export = Utc::now();
            let mut watermarks = HashMap::new();
            let exported = exporter
                .export_cycle_once(&siem_state, &mut watermarks)
                .await
                .unwrap();
            assert!(exported > 0);
            s3_stop.cancel();
            siem_state.shutdown.cancel();

            let guard = captured.lock().unwrap();
            let ws_put = guard
                .iter()
                .find(|p| p.path.contains(&format!("audit/{ws}/")))
                .expect("S3 PUT for workspace audit NDJSON must be captured");
            assert_eq!(ws_put.lock_mode.as_deref(), Some("COMPLIANCE"));
            let retain_raw = ws_put
                .retain_until
                .as_deref()
                .expect("x-amz-object-lock-retain-until-date header must be present");
            let retain_dt = DateTime::parse_from_rfc3339(retain_raw)
                .expect("valid RFC3339 Object Lock timestamp")
                .with_timezone(&Utc);
            let delta_secs = (retain_dt - before_export).num_seconds();
            assert!(
                (29 * 86_400..=31 * 86_400).contains(&delta_secs),
                "expected ~30d Object Lock retain-until, got {delta_secs}s ({retain_raw})"
            );
            assert!(ws_put.body.contains("settings.updated"));

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![admin1_id, admin2_id]),
    )
    .await;
}
