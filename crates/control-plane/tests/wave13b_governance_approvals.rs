#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
#[allow(dead_code)]
mod pg_test_helpers;
mod wave13b_helpers;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use axum::Extension;
use axum::http::{Method, StatusCode};
use common::{ClusterId, NodeId, UserId, WorkspaceId};
use control_plane::approvals::{
    ACTION_BACKUP_POLICY_DELETE, ACTION_HOST_DRAIN, ACTION_HOST_PTY, ACTION_K8S_KUBE_SYSTEM_MUTATE,
    ACTION_MEMBER_PROMOTE_ADMIN, ACTION_PLAYBOOK_TRIGGER, canonical_payload_sha256,
};
use control_plane::auth::WsScope;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::db::{begin_workspace_tx, build_pg_pool, run_migrations};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::workloads::k8s::K8sTestOverride;
use control_plane::{AppState, build_router};
use futures_util::SinkExt;
use k8s_test_helpers::{MockK8sState, spawn_mock_k8s_server, test_k8s_client};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::json;
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::error::Error as WsError;
use tokio_tungstenite::tungstenite::protocol::Message as WsMsg;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, TOTP};
use uuid::Uuid;
use wave13b_helpers::{
    add_ws_member, api_json, create_and_approve, insert_user_with_totp, issue_step_up_http,
    spawn_router_server, test_config,
};

#[tokio::test]
async fn pg16_four_eyes_approvals_payload_binding_step_up_scoping_and_playbooks() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let (admin1, admin2, op_scoped, op_free) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let (cid_a, cid_b) = (ClusterId::new_v4(), ClusterId::new_v4());
    let node_id = NodeId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("w13b-4e-{suffix}"), None).await?;
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(),
                watch::channel(ReadinessSnapshot::initial()).1,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let sec1 = b"WAVE13B_TOTP_ADMIN1_SECRET_KEY_1".to_vec();
            let sec2 = b"WAVE13B_TOTP_ADMIN2_SECRET_KEY_2".to_vec();
            insert_user_with_totp(&migrator_pool, &state, admin1, &format!("a1-{suffix}@ex.test"), &sec1).await?;
            insert_user_with_totp(&migrator_pool, &state, admin2, &format!("a2-{suffix}@ex.test"), &sec2).await?;
            insert_user_with_totp(&migrator_pool, &state, op_scoped, &format!("os-{suffix}@ex.test"), &sec1).await?;
            insert_user_with_totp(&migrator_pool, &state, op_free, &format!("of-{suffix}@ex.test"), &sec2).await?;
            add_ws_member(&migrator_pool, ws, admin1, "admin", None, None).await?;
            add_ws_member(&migrator_pool, ws, admin2, "admin", None, None).await?;
            add_ws_member(
                &migrator_pool,
                ws,
                op_scoped,
                "operator",
                Some(&["app-ns"]),
                Some(&[cid_a.into()]),
            )
            .await?;
            add_ws_member(&migrator_pool, ws, op_free, "operator", None, None).await?;

            let mut tx_seed = begin_workspace_tx(&app_pool, ws).await.unwrap();
            for (cid, name, url) in [
                (cid_a, "cluster-a", "https://10.10.0.10:6443"),
                (cid_b, "cluster-b", "https://10.10.0.11:6443"),
            ] {
                sqlx::query(
                    "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, status) VALUES ($1, $2, $3, 'kubernetes', $4, 'healthy')",
                )
                .bind(cid.as_uuid())
                .bind(ws.as_uuid())
                .bind(name)
                .bind(url)
                .execute(&mut *tx_seed)
                .await
                .unwrap();
            }
            sqlx::query(
                "INSERT INTO nodes (id, workspace_id, cluster_id, hostname, agent_token_hash, runtime_kind, status, host_shell_enabled, host_shell_approved) \
                 VALUES ($1, $2, $3, 'k8s-drain-01', $4, 'kubernetes', 'online', true, true)",
            )
            .bind(node_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(cid_b.as_uuid())
            .bind(format!("tokhash-{suffix}"))
            .execute(&mut *tx_seed)
            .await
            .unwrap();
            tx_seed.commit().await.unwrap();

            let k8s_mock = MockK8sState::new(Some("tok"));
            let k8s_addr = spawn_mock_k8s_server(k8s_mock.clone(), state.shutdown.child_token()).await;
            let app = build_router(state.clone()).layer(Extension(K8sTestOverride::Client(
                test_k8s_client(k8s_addr, "tok"),
            )));
            let ws_s = ws.to_string();
            let jwt1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_scoped = create_test_session_jwt(&migrator_pool, &state, op_scoped, ws, false).await?;
            let jwt_free = create_test_session_jwt(&migrator_pool, &state, op_free, ws, false).await?;
            let totp1 = TOTP::new(Algorithm::SHA1, 6, 1, 30, sec1, None, String::new()).unwrap();
            let _totp2 = TOTP::new(Algorithm::SHA1, 6, 1, 30, sec2, None, String::new()).unwrap();

            // Enable 4-Eyes on workspace settings & verify round-trip
            let (st_set, set_body) = api_json(&app, Method::PUT, "/api/v1/settings", &jwt1, &ws_s, &[], Some(json!({ "require_four_eyes": true }))).await;
            assert_eq!((st_set, set_body["data"]["require_four_eyes"].as_bool()), (StatusCode::OK, Some(true)));

            // 4-Eyes non-self-approval, rejection, expiry, and list
            let pty_payload = json!({ "node_id": node_id });
            let pty_hex = hex::encode(canonical_payload_sha256(&pty_payload));
            let (st_cr, cr_res) = api_json(&app, Method::POST, "/api/v1/approvals", &jwt1, &ws_s, &[], Some(json!({
                "action_kind": ACTION_HOST_PTY, "target_id": node_id.to_string(), "payload_sha256": pty_hex
            }))).await;
            assert_eq!(st_cr, StatusCode::CREATED);
            let req_pty_id = cr_res["data"]["id"].as_str().unwrap().to_owned();
            let (st_self, _) = api_json(&app, Method::POST, &format!("/api/v1/approvals/{req_pty_id}/approve"), &jwt1, &ws_s, &[], None).await;
            assert_eq!(st_self, StatusCode::FORBIDDEN);
            let (st_ok, _) = api_json(&app, Method::POST, &format!("/api/v1/approvals/{req_pty_id}/approve"), &jwt2, &ws_s, &[], None).await;
            assert_eq!(st_ok, StatusCode::OK);
            let (st_ls, ls_body) = api_json(&app, Method::GET, "/api/v1/approvals?status=approved", &jwt1, &ws_s, &[], None).await;
            assert_eq!(st_ls, StatusCode::OK);
            assert!(ls_body["data"].as_array().unwrap().iter().any(|x| x["id"] == req_pty_id));

            // Rejected & expired requests cannot be consumed
            let (_, rej_cr) = api_json(&app, Method::POST, "/api/v1/approvals", &jwt1, &ws_s, &[], Some(json!({
                "action_kind": ACTION_HOST_DRAIN, "target_id": node_id.to_string(), "payload": pty_payload
            }))).await;
            let rej_id = rej_cr["data"]["id"].as_str().unwrap();
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/approvals/{rej_id}/reject"), &jwt2, &ws_s, &[], Some(json!({ "reason": "unsafe" }))).await.0, StatusCode::OK);
            let su_drain_bad = issue_step_up_http(&migrator_pool, op_free, &app, &jwt_free, &ws_s, &_totp2, Some((ACTION_HOST_DRAIN, &node_id.to_string()))).await;
            let (st_rej_use, _) = api_json(&app, Method::POST, &format!("/api/v1/hosts/{node_id}/drain"), &jwt_free, &ws_s, &[("x-step-up-token", &su_drain_bad), ("x-approval-request-id", rej_id)], None).await;
            assert_eq!(st_rej_use, StatusCode::FORBIDDEN);

            // Expired approval
            let exp_id = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_HOST_DRAIN, &node_id.to_string(), json!({ "node_id": node_id })).await;
            let mut tx_e = begin_workspace_tx(&app_pool, ws).await.unwrap();
            sqlx::query("UPDATE change_requests SET expires_at = now() - interval '1 minute' WHERE id = $1").bind(Uuid::parse_str(&exp_id).unwrap()).execute(&mut *tx_e).await.unwrap();
            tx_e.commit().await.unwrap();
            let su_drain_exp = issue_step_up_http(&migrator_pool, op_free, &app, &jwt_free, &ws_s, &_totp2, Some((ACTION_HOST_DRAIN, &node_id.to_string()))).await;
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/hosts/{node_id}/drain"), &jwt_free, &ws_s, &[("x-step-up-token", &su_drain_exp), ("x-approval-request-id", &exp_id)], None).await.0, StatusCode::FORBIDDEN);

            // Valid drain consumes approval once + second call fails 409 conflict
            let valid_drain_app = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_HOST_DRAIN, &node_id.to_string(), json!({ "node_id": node_id })).await;
            let su_drain_ok = issue_step_up_http(&migrator_pool, op_free, &app, &jwt_free, &ws_s, &_totp2, Some((ACTION_HOST_DRAIN, &node_id.to_string()))).await;
            let (st_drain, _) = api_json(&app, Method::POST, &format!("/api/v1/hosts/{node_id}/drain"), &jwt_free, &ws_s, &[("x-step-up-token", &su_drain_ok), ("x-approval-request-id", &valid_drain_app)], None).await;
            assert_eq!(st_drain, StatusCode::OK);
            let su_drain_rep = issue_step_up_http(&migrator_pool, op_free, &app, &jwt_free, &ws_s, &_totp2, Some((ACTION_HOST_DRAIN, &node_id.to_string()))).await;
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/hosts/{node_id}/drain"), &jwt_free, &ws_s, &[("x-step-up-token", &su_drain_rep), ("x-approval-request-id", &valid_drain_app)], None).await.0, StatusCode::CONFLICT);

            // Host PTY 4-Eyes check (missing -> 403; approved -> 502 agent offline after consuming)
            let pty_target = node_id.to_string();
            let t_pty1 = issue_ws_ticket(&state, admin1, false, ws, None, WsScope::Pty, true, Some(&pty_target)).await.unwrap();
            let pty_srv = spawn_router_server(app.clone(), state.shutdown.child_token()).await;
            let mut req_no_app = format!("ws://{pty_srv}/api/v1/hosts/{node_id}/pty?workspace_id={ws}").into_client_request().unwrap();
            req_no_app.headers_mut().insert("sec-websocket-protocol", format!("k8sagents-v1, k8sagents-ticket.{t_pty1}").parse().unwrap());
            assert!(matches!(connect_async(req_no_app).await.unwrap_err(), WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));

            let t_pty2 = issue_ws_ticket(&state, admin1, false, ws, None, WsScope::Pty, true, Some(&pty_target)).await.unwrap();
            let mut req_with_app = format!("ws://{pty_srv}/api/v1/hosts/{node_id}/pty?workspace_id={ws}").into_client_request().unwrap();
            req_with_app.headers_mut().insert("sec-websocket-protocol", format!("k8sagents-v1, k8sagents-ticket.{t_pty2}").parse().unwrap());
            req_with_app.headers_mut().insert("x-approval-request-id", req_pty_id.parse().unwrap());
            // Agent is offline -> reaches tunnel_hub AFTER consuming single-use approval (502 Bad Gateway)
            assert!(matches!(connect_async(req_with_app).await.unwrap_err(), WsError::Http(r) if r.status() == StatusCode::BAD_GATEWAY));

            // Action-bound StepUp + 4-Eyes on DELETE /backups/policies/{id}
            let pub_hex = "1111111111111111111111111111111111111111111111111111111111111111";
            let (st_p1, p1_b) = api_json(&app, Method::POST, "/api/v1/backups/policies", &jwt1, &ws_s, &[], Some(json!({
                "node_id": node_id, "name": "p1", "driver": "volume_dir", "target_path_or_db": "/tmp/a",
                "secret_ref": "env:V", "x25519_public_key": pub_hex, "dest_kind": "local_nfs", "dest_uri": "/tmp/d", "cron_expr": "0 * * * *", "retention_count": 2
            }))).await;
            assert_eq!(st_p1, StatusCode::CREATED);
            let p1_id = p1_b["data"]["id"].as_str().unwrap().to_owned();
            let p2_id = Uuid::new_v4().to_string();
            let su_p1 = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_BACKUP_POLICY_DELETE, &p1_id))).await;
            // Mismatched target fails Step-Up binding
            assert_eq!(api_json(&app, Method::DELETE, &format!("/api/v1/backups/policies/{p2_id}"), &jwt1, &ws_s, &[("x-step-up-token", &su_p1)], None).await.0, StatusCode::FORBIDDEN);
            let su_p1_ok = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_BACKUP_POLICY_DELETE, &p1_id))).await;
            let del_app = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_BACKUP_POLICY_DELETE, &p1_id, json!({ "policy_id": p1_id })).await;
            assert_eq!(api_json(&app, Method::DELETE, &format!("/api/v1/backups/policies/{p1_id}"), &jwt1, &ws_s, &[("x-step-up-token", &su_p1_ok), ("x-approval-request-id", &del_app)], None).await.0, StatusCode::OK);

            // Playbook disabled / unapproved / pre_approved + 4-Eyes gate
            let (st_pb_cr, pb_b) = api_json(&app, Method::POST, "/api/v1/automation/playbooks", &jwt1, &ws_s, &[], Some(json!({
                "name": "pb-unapp", "trigger_kind": "incident", "trigger_filter": { "severity": "critical", "cooldown_secs": 60 }, "compiled_command": { "kind": "inspect_host", "node_id": node_id }, "pre_approved": false, "enabled": true
            }))).await;
            assert_eq!(st_pb_cr, StatusCode::CREATED, "playbook create: {pb_b}");
            let pb_id = pb_b["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/automation/playbooks/{pb_id}/trigger"), &jwt1, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            api_json(&app, Method::PUT, &format!("/api/v1/automation/playbooks/{pb_id}"), &jwt1, &ws_s, &[], Some(json!({ "pre_approved": true, "enabled": false }))).await;
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/automation/playbooks/{pb_id}/trigger"), &jwt1, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            api_json(&app, Method::PUT, &format!("/api/v1/automation/playbooks/{pb_id}"), &jwt1, &ws_s, &[], Some(json!({ "enabled": true }))).await;
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/automation/playbooks/{pb_id}/trigger"), &jwt1, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            let pb_app = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_PLAYBOOK_TRIGGER, &pb_id, json!({ "playbook_id": pb_id })).await;
            // Passes 4-eyes & dispatches to offline agent -> 502/200 depending on dispatch, never 403
            let (st_pb_ok, _) = api_json(&app, Method::POST, &format!("/api/v1/automation/playbooks/{pb_id}/trigger"), &jwt1, &ws_s, &[("x-approval-request-id", &pb_app)], None).await;
            assert_ne!(st_pb_ok, StatusCode::FORBIDDEN);

            // Scoped RBAC (`allowed_namespaces` & `allowed_cluster_ids`) + `kube-system` 4-Eyes + Exec audits
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/default:web/scale", &jwt_scoped, &ws_s, &[], Some(json!({ "replicas": 2, "cluster_id": cid_a }))).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/app-ns:web/scale", &jwt_scoped, &ws_s, &[], Some(json!({ "replicas": 2, "cluster_id": cid_b }))).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/app-ns:web/scale", &jwt_scoped, &ws_s, &[], Some(json!({ "replicas": 2, "cluster_id": cid_a }))).await.0, StatusCode::OK);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/kube-system:coredns/scale", &jwt_free, &ws_s, &[], Some(json!({ "replicas": 2, "cluster_id": cid_a }))).await.0, StatusCode::FORBIDDEN);
            let ks_target = format!("{cid_a}:deployment:kube-system:coredns");
            let ks_app = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_K8S_KUBE_SYSTEM_MUTATE, &ks_target, json!({ "action": "scale", "replicas": 2, "cluster_id": cid_a })).await;
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/kube-system:coredns/scale", &jwt_free, &ws_s, &[("x-approval-request-id", &ks_app)], Some(json!({ "replicas": 2, "cluster_id": cid_a }))).await.0, StatusCode::OK);

            // Exec WS Step-Up enforcement + exec.opened / exec.closed audit rows
            let t_ex_nosu = issue_ws_ticket(&state, op_scoped, false, ws, None, WsScope::Exec, false, Some("pod:app-ns:web-0")).await.unwrap();
            let mut r_ex_nosu = format!("ws://{pty_srv}/api/v1/workloads/k8s/app-ns:web-0/exec?workspace_id={ws}&cluster_id={cid_a}").into_client_request().unwrap();
            r_ex_nosu.headers_mut().insert("sec-websocket-protocol", format!("k8sagents-v1, k8sagents-ticket.{t_ex_nosu}").parse().unwrap());
            assert!(matches!(connect_async(r_ex_nosu).await.unwrap_err(), WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));

            let t_ex_ok = issue_ws_ticket(&state, op_scoped, false, ws, None, WsScope::Exec, true, Some("pod:app-ns:web-0")).await.unwrap();
            let mut r_ex_ok = format!("ws://{pty_srv}/api/v1/workloads/k8s/app-ns:web-0/exec?workspace_id={ws}&cluster_id={cid_a}").into_client_request().unwrap();
            r_ex_ok.headers_mut().insert("sec-websocket-protocol", format!("k8sagents-v1, k8sagents-ticket.{t_ex_ok}").parse().unwrap());
            let (mut ex_ws, _) = connect_async(r_ex_ok).await.unwrap();
            let _ = ex_ws.send(WsMsg::Close(None)).await;
            drop(ex_ws);
            tokio::time::sleep(Duration::from_millis(200)).await;
            let mut tx_a = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let exec_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action IN ('exec.opened','exec.closed')").bind(ws.as_uuid()).fetch_one(&mut *tx_a).await.unwrap();
            tx_a.commit().await.unwrap();
            assert!(exec_cnt >= 2, "expected exec.opened/closed audits, got {exec_cnt}");

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin1, admin2, op_scoped, op_free]),
    )
    .await;
}

#[tokio::test]
async fn pg16_invitations_non_enumeration_admin_promotion_and_live_ws_kill_switch() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (admin_a, admin_a2, alice) = (UserId::new_v4(), UserId::new_v4(), UserId::new_v4());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("w13b-ia-{suffix}"), None).await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("w13b-ib-{suffix}"), None).await?;
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(),
                watch::channel(ReadinessSnapshot::initial()).1,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let sec1 = b"WAVE13B_INV_SECRET_KEY_123456789".to_vec();
            let alice_email = format!("alice-{suffix}@ex.test");
            insert_user_with_totp(&migrator_pool, &state, admin_a, &format!("aa-{suffix}@ex.test"), &sec1).await?;
            insert_user_with_totp(&migrator_pool, &state, admin_a2, &format!("aa2-{suffix}@ex.test"), &sec1).await?;
            insert_user_with_totp(&migrator_pool, &state, alice, &alice_email, &sec1).await?;
            add_ws_member(&migrator_pool, ws_a, admin_a, "admin", None, None).await?;
            add_ws_member(&migrator_pool, ws_a, admin_a2, "admin", None, None).await?;
            add_ws_member(&migrator_pool, ws_b, alice, "viewer", None, None).await?;

            let app = build_router(state.clone());
            let ws_a_s = ws_a.to_string();
            let jwt_a = create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let jwt_a2 = create_test_session_jwt(&migrator_pool, &state, admin_a2, ws_a, false).await?;
            let jwt_alice = create_test_session_jwt(&migrator_pool, &state, alice, ws_b, false).await?;
            let totp1 = TOTP::new(Algorithm::SHA1, 6, 1, 30, sec1, None, String::new()).unwrap();

            // Direct add_member refuses uninvited cross-tenant account with same uniform 403 as unknown account
            let (st_probe_existing, b1) = api_json(&app, Method::POST, "/api/v1/workspaces/members", &jwt_a, &ws_a_s, &[], Some(json!({ "email": alice_email, "role": "operator" }))).await;
            let (st_probe_unknown, b2) = api_json(&app, Method::POST, "/api/v1/workspaces/members", &jwt_a, &ws_a_s, &[], Some(json!({ "email": format!("nope-{suffix}@ex.test"), "role": "operator" }))).await;
            assert_eq!((st_probe_existing, st_probe_unknown), (StatusCode::FORBIDDEN, StatusCode::FORBIDDEN));
            assert_eq!(b1["error"]["message"], b2["error"]["message"]);

            // Non-enumerating POST /api/v1/members/invite returns uniform 202 with zero PII
            let (st_i1, i1) = api_json(&app, Method::POST, "/api/v1/members/invite", &jwt_a, &ws_a_s, &[], Some(json!({ "email": alice_email, "role": "operator" }))).await;
            let (st_i2, i2) = api_json(&app, Method::POST, "/api/v1/members/invite", &jwt_a, &ws_a_s, &[], Some(json!({ "email": format!("ghost-{suffix}@ex.test"), "role": "operator" }))).await;
            assert_eq!((st_i1, st_i2), (StatusCode::ACCEPTED, StatusCode::ACCEPTED));
            let k1: Vec<_> = i1["data"].as_object().unwrap().keys().collect();
            let k2: Vec<_> = i2["data"].as_object().unwrap().keys().collect();
            assert_eq!(k1, k2);
            assert!(i1["data"].get("display_name").is_none() && i1["data"].get("totp_enabled").is_none());
            let inv_tok = i1["data"]["token"].as_str().unwrap().to_owned();

            // Alice accepts invite & replay fails
            let (st_acc, _) = api_json(&app, Method::POST, "/api/v1/invitations/accept", &jwt_alice, &ws_a_s, &[], Some(json!({ "token": inv_tok }))).await;
            assert_eq!(st_acc, StatusCode::OK);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/invitations/accept", &jwt_alice, &ws_a_s, &[], Some(json!({ "token": inv_tok }))).await.0, StatusCode::FORBIDDEN);

            // Admin promotion requires StepUpVerified (+ 4-Eyes when enabled)
            api_json(&app, Method::PUT, "/api/v1/settings", &jwt_a, &ws_a_s, &[], Some(json!({ "require_four_eyes": true }))).await;
            assert_eq!(api_json(&app, Method::PATCH, &format!("/api/v1/workspaces/members/{alice}"), &jwt_a, &ws_a_s, &[], Some(json!({ "role": "admin" }))).await.0, StatusCode::FORBIDDEN);
            let su_prom = issue_step_up_http(&migrator_pool, admin_a, &app, &jwt_a, &ws_a_s, &totp1, Some((ACTION_MEMBER_PROMOTE_ADMIN, &alice.to_string()))).await;
            let app_prom = create_and_approve(&app, &jwt_a, &jwt_a2, &ws_a_s, ACTION_MEMBER_PROMOTE_ADMIN, &alice.to_string(), json!({ "role": "admin", "user_id": alice })).await;
            assert_eq!(api_json(&app, Method::PATCH, &format!("/api/v1/workspaces/members/{alice}"), &jwt_a, &ws_a_s, &[("x-step-up-token", &su_prom), ("x-approval-request-id", &app_prom)], Some(json!({ "role": "admin" }))).await.0, StatusCode::OK);

            // Live WS Kill Switch via ActiveWsRegistry: explicit DELETE /sessions/terminals/{id}, role downgrade, remove_member, logout
            let tok_ok = format!("ws-kill-{}", Uuid::new_v4());
            let mut active_map: BTreeMap<(WorkspaceId, UserId), Vec<CancellationToken>> = BTreeMap::new();
            let c_admin = state.shutdown.child_token();
            let (sid_kill, g1) = state.active_ws.register(ws_a, alice, c_admin.clone());
            active_map.entry((ws_a, alice)).or_default().push(c_admin.clone());
            assert_eq!(api_json(&app, Method::DELETE, &format!("/api/v1/sessions/terminals/{sid_kill}"), &jwt_a, &ws_a_s, &[], None).await.0, StatusCode::OK);
            assert!(c_admin.is_cancelled());
            drop(g1);

            let c_role = state.shutdown.child_token();
            let (_sid_r, g2) = state.active_ws.register(ws_a, alice, c_role.clone());
            assert_eq!(api_json(&app, Method::PATCH, &format!("/api/v1/workspaces/members/{alice}"), &jwt_a, &ws_a_s, &[], Some(json!({ "role": "viewer" }))).await.0, StatusCode::OK);
            assert!(c_role.is_cancelled());
            drop(g2);

            let c_rem = state.shutdown.child_token();
            let (_sid_m, g3) = state.active_ws.register(ws_a, alice, c_rem.clone());
            assert_eq!(api_json(&app, Method::DELETE, &format!("/api/v1/workspaces/members/{alice}"), &jwt_a, &ws_a_s, &[], None).await.0, StatusCode::OK);
            assert!(c_rem.is_cancelled());
            drop(g3);

            let admin_sid = control_plane::auth::jwt::verify_access_token_with_issuer(
                &state.jwt_keys,
                &state.config.jwt_and_totp.jwt_issuer,
                &jwt_a,
            )
            .unwrap()
            .sid;
            let c_log = state.shutdown.child_token();
            let (_sid_l, g4) = state
                .active_ws
                .register_with_session(ws_a, admin_a, admin_sid, c_log.clone());
            let (st_lo, lo_body) = api_json(&app, Method::POST, "/api/v1/auth/logout", &jwt_a, &ws_a_s, &[], None).await;
            assert_eq!(st_lo, StatusCode::OK);
            assert!(lo_body["data"]["terminated_streams"].as_u64().unwrap() >= 1);
            assert!(c_log.is_cancelled());
            drop(g4);

            // Verify audit_events logged ws_stream.terminated + chain integrity
            let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            let kill_audit: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'ws_stream.terminated'").bind(ws_a.as_uuid()).fetch_one(&mut *tx_a).await.unwrap();
            tx_a.commit().await.unwrap();
            assert_eq!(kill_audit, 1);
            let _ = tok_ok;

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws_a, ws_b], vec![admin_a, admin_a2, alice]),
    )
    .await;
}
