#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;
mod k8s_test_helpers;
mod pg_test_helpers;
mod wave13b_helpers;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State as AxumState};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::routing::put;
use chrono::Utc;
use common::{BackupRunId, ClusterId, ErrorCode, NodeId, PolicyId, UserId, WorkspaceId};
use control_plane::approvals::{
    ACTION_APIKEY_CREATE, ACTION_BACKUP_POLICY_DELETE, ACTION_BACKUP_RESTORE, ACTION_HOST_DRAIN,
    ACTION_K8S_KUBE_SYSTEM_MUTATE, ACTION_MEMBER_INVITE_ADMIN, ACTION_MEMBER_REMOVE_ADMIN,
    ACTION_SETTINGS_SECURITY_DOWNGRADE,
};
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::auth::{StepUpVerified, WorkspaceRole, WsScope};
use control_plane::automation::AuditSiemExporter;
use control_plane::config::{AppConfig, RetentionConfig};
use control_plane::db::{
    AuditEventInsert, AuditHashFields, begin_workspace_tx, compute_audit_entry_hash,
    ensure_upcoming_partitions, record_audit_event, verify_workspace_audit_chain,
};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::RuntimeKind;
use control_plane::workloads::docker::exec_stream_router_with_timeout;
use control_plane::{AppState, EphemeralTokenPayload, build_router};
use host_docker_helpers::{get_json_with_ticket, layered_app, mk_ticket, post_json};
use k8s_test_helpers::{
    MockK8sState, build_real_k8s_state, layered_k8s_app, seed_mock_k8s_cluster,
    spawn_mock_k8s_server, test_config_for_url,
};
use pg_test_helpers::{
    create_test_node, create_test_session_jwt, live_db_urls, live_pg_pools,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Error as WsError;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, TOTP};
use uuid::Uuid;
use wave13b_helpers::{
    add_ws_member, api_json, create_and_approve, insert_user_with_totp, issue_step_up_http,
    spawn_router_server,
};

#[derive(Clone, Default)]
struct MockSiemS3 {
    puts: Arc<Mutex<Vec<(String, String)>>>,
}

async fn mock_s3_put(
    AxumState(store): AxumState<MockSiemS3>,
    AxumPath((bucket, key)): AxumPath<(String, String)>,
    body: Bytes,
) -> StatusCode {
    store.puts.lock().unwrap().push((
        format!("{bucket}/{key}"),
        String::from_utf8_lossy(&body).into_owned(),
    ));
    StatusCode::OK
}

async fn spawn_mock_s3(shutdown: CancellationToken) -> (SocketAddr, MockSiemS3) {
    let store = MockSiemS3::default();
    let app = Router::new()
        .route("/{bucket}/{*key}", put(mock_s3_put))
        .with_state(store.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    (addr, store)
}

#[tokio::test]
async fn pg16_scoped_reads_drain_logs_kubesystem_settings_and_policy_stepup_preservation() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let (admin1, admin2, op_scoped, inactive_uid, outsider_uid) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let (cid_a, cid_b) = (ClusterId::new_v4(), ClusterId::new_v4());
    let (node_a, node_b) = (NodeId::new_v4(), NodeId::new_v4());
    let policy_id = PolicyId::new_v4();
    let run_id = BackupRunId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("w13b-r1-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            let state = AppState::try_new(
                app_pool.clone(),
                test_config_for_url(&app_url, true),
                watch::channel(ReadinessSnapshot::initial()).1,
                Arc::new(AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let sec1 = b"WAVE13B_REM_SECRET_KEY_123456789".to_vec();
            let sec2 = b"WAVE13B_REM_SECRET_KEY_987654321".to_vec();
            for (uid, em, sec) in [
                (admin1, format!("a1-{suffix}@ex.test"), &sec1),
                (admin2, format!("a2-{suffix}@ex.test"), &sec2),
                (op_scoped, format!("op-{suffix}@ex.test"), &sec1),
                (inactive_uid, format!("in-{suffix}@ex.test"), &sec2),
                (outsider_uid, format!("out-{suffix}@ex.test"), &sec2),
            ] {
                insert_user_with_totp(&migrator_pool, &state, uid, &em, sec).await?;
            }
            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(inactive_uid.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();
            add_ws_member(&migrator_pool, ws, admin1, "admin", None, None).await?;
            add_ws_member(&migrator_pool, ws, admin2, "admin", None, None).await?;
            add_ws_member(&migrator_pool, ws, op_scoped, "operator", Some(&["app-ns"]), Some(&[cid_a.into()])).await?;
            add_ws_member(&migrator_pool, ws, inactive_uid, "viewer", None, None).await?;

            let k8s_addr = spawn_mock_k8s_server(MockK8sState::new(Some("tok")), state.shutdown.child_token()).await;
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid_a, "c-a", k8s_addr, "tok").await;
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid_b, "c-b", k8s_addr, "tok").await;

            let mut tx_seed = begin_workspace_tx(&app_pool, ws).await.unwrap();
            for (nid, cid, hn) in [(node_a, cid_a, "n-a"), (node_b, cid_b, "n-b")] {
                sqlx::query("INSERT INTO nodes (id, workspace_id, cluster_id, hostname, agent_token_hash, runtime_kind, status, host_shell_enabled) VALUES ($1, $2, $3, $4, $5, 'kubernetes', 'online', true)")
                    .bind(nid.as_uuid()).bind(ws.as_uuid()).bind(cid.as_uuid()).bind(hn).bind(format!("th-{hn}-{suffix}")).execute(&mut *tx_seed).await.unwrap();
            }
            sqlx::query("INSERT INTO backup_policies (id, workspace_id, node_id, name, driver, target_path_or_db, secret_ref, x25519_public_key, dest_kind, dest_uri, cron_expr, retention_count, enabled, next_run_at) VALUES ($1, $2, $3, 'p-lock', 'volume_dir', '/var/lib/a', 'env:K', $4, 'local_nfs', '/var/backups', '0 * * * *', 3, true, now())")
                .bind(policy_id.as_uuid()).bind(ws.as_uuid()).bind(node_a.as_uuid()).bind("11".repeat(32)).execute(&mut *tx_seed).await.unwrap();
            sqlx::query("INSERT INTO backup_runs (id, workspace_id, policy_id, node_id, trigger_kind, status) VALUES ($1, $2, $3, $4, 'manual', 'succeeded')")
                .bind(run_id.as_uuid()).bind(ws.as_uuid()).bind(policy_id.as_uuid()).bind(node_a.as_uuid()).execute(&mut *tx_seed).await.unwrap();
            tx_seed.commit().await.unwrap();

            let app = build_router(state.clone());
            let ws_s = ws.to_string();
            let jwt1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_op = create_test_session_jwt(&migrator_pool, &state, op_scoped, ws, false).await?;
            let totp1 = TOTP::new(Algorithm::SHA1, 6, 1, 30, sec1, None, String::new()).unwrap();
            let totp2 = TOTP::new(Algorithm::SHA1, 6, 1, 30, sec2, None, String::new()).unwrap();

            // 1. Scoped RBAC reads across unified K8s, Docker/Swarm reads, logs query/histogram, and drain_host
            let plain_app = build_router(state.clone());
            let unknown_cid = ClusterId::new_v4();
            assert_eq!(api_json(&app, Method::GET, "/api/v1/workloads?namespace=default", &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&app, Method::GET, &format!("/api/v1/workloads?cluster_id={cid_b}"), &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&plain_app, Method::GET, &format!("/api/v1/workloads?cluster_id={unknown_cid}"), &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&plain_app, Method::GET, &format!("/api/v1/workloads?cluster_id={unknown_cid}"), &jwt1, &ws_s, &[], None).await.0, StatusCode::NOT_FOUND);
            let (st_wl, b_wl) = api_json(&app, Method::GET, &format!("/api/v1/workloads?cluster_id={cid_a}"), &jwt_op, &ws_s, &[], None).await;
            assert_eq!(st_wl, StatusCode::OK);
            assert!(b_wl["data"]["items"].as_array().unwrap().is_empty());
            assert_eq!(api_json(&app, Method::GET, &format!("/api/v1/workloads/k8s/deployment:default:web-api?cluster_id={cid_a}"), &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&app, Method::GET, &format!("/api/v1/workloads/k8s/deployment:app-ns:web-api?cluster_id={cid_a}"), &jwt_op, &ws_s, &[], None).await.0, StatusCode::OK);

            for uri in [
                format!("/api/v1/workloads/docker/containers?node_id={node_b}"),
                format!("/api/v1/workloads/docker/containers/c1?node_id={node_b}"),
                format!("/api/v1/workloads/swarm/services?node_id={node_b}"),
                format!("/api/v1/workloads/swarm/services/s1?node_id={node_b}"),
                format!("/api/v1/workloads/swarm/nodes?node_id={node_b}"),
                format!("/api/v1/logs/query?node_id={node_b}"),
                format!("/api/v1/logs/histogram?node_id={node_b}"),
            ] {
                assert_eq!(api_json(&app, Method::GET, &uri, &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN, "expected 403 for {uri}");
            }
            assert_ne!(api_json(&app, Method::GET, &format!("/api/v1/logs/query?node_id={node_a}"), &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);
            assert_ne!(api_json(&app, Method::GET, &format!("/api/v1/logs/histogram?node_id={node_a}"), &jwt_op, &ws_s, &[], None).await.0, StatusCode::FORBIDDEN);

            let su_drain = issue_step_up_http(&migrator_pool, op_scoped, &app, &jwt_op, &ws_s, &totp1, Some((ACTION_HOST_DRAIN, &node_a.to_string()))).await;
            assert_eq!(api_json(&app, Method::POST, &format!("/api/v1/hosts/{node_a}/drain"), &jwt_op, &ws_s, &[("x-step-up-token", &su_drain)], None).await.0, StatusCode::FORBIDDEN);

            // 2. logs_stream_ws enforces active user, workspace membership, and node cluster scope
            let srv = spawn_router_server(app.clone(), state.shutdown.child_token()).await;
            for (u, nid) in [(inactive_uid, node_a), (outsider_uid, node_a), (op_scoped, node_b)] {
                let tk = issue_ws_ticket(&state, u, false, ws, None, WsScope::Logs, false, None).await.unwrap();
                let mut req = format!("ws://{srv}/api/v1/logs/stream?workspace_id={ws}&node_id={nid}").into_client_request().unwrap();
                req.headers_mut().insert("sec-websocket-protocol", format!("k8sagents-v1, k8sagents-ticket.{tk}").parse().unwrap());
                assert!(matches!(connect_async(req).await.unwrap_err(), WsError::Http(r) if r.status() == StatusCode::FORBIDDEN));
            }

            // 3. kube-system 4-eyes binds cluster_id + settings downgrade guard
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt1, &ws_s, &[], Some(json!({ "require_four_eyes": true, "require_mfa": true }))).await.0, StatusCode::OK);
            let ks_tgt = format!("{cid_a}:deployment:kube-system:coredns");
            let ks_app = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_K8S_KUBE_SYSTEM_MUTATE, &ks_tgt, json!({ "action": "scale", "replicas": 2, "cluster_id": cid_a })).await;
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/kube-system:coredns/scale", &jwt1, &ws_s, &[("x-approval-request-id", &ks_app)], Some(json!({ "replicas": 2, "cluster_id": cid_b }))).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workloads/k8s/kube-system:coredns/scale", &jwt1, &ws_s, &[("x-approval-request-id", &ks_app)], Some(json!({ "replicas": 2, "cluster_id": cid_a }))).await.0, StatusCode::OK);

            // Disabling require_four_eyes requires bound StepUp + 4-Eyes
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt1, &ws_s, &[], Some(json!({ "require_four_eyes": false }))).await.0, StatusCode::FORBIDDEN);
            let su_set1 = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_s))).await;
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt1, &ws_s, &[("x-step-up-token", &su_set1)], Some(json!({ "require_four_eyes": false }))).await.0, StatusCode::FORBIDDEN);
            let app_set = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_s, json!({ "require_four_eyes": false, "require_mfa": true })).await;
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt1, &ws_s, &[("x-step-up-token", &su_set1), ("x-approval-request-id", &app_set)], Some(json!({ "require_four_eyes": false }))).await.0, StatusCode::OK);
            // Disabling require_mfa now also requires bound StepUp even when 4-eyes is off
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt2, &ws_s, &[], Some(json!({ "require_mfa": false }))).await.0, StatusCode::FORBIDDEN);
            let su_set2 = issue_step_up_http(&migrator_pool, admin2, &app, &jwt2, &ws_s, &totp2, Some((ACTION_SETTINGS_SECURITY_DOWNGRADE, &ws_s))).await;
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt2, &ws_s, &[("x-step-up-token", &su_set2)], Some(json!({ "require_mfa": false }))).await.0, StatusCode::OK);

            // 4. DELETE policy with backup_runs returns 409 CONFLICT and preserves valid StepUp + concurrent verify-chain
            let su_del = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_BACKUP_POLICY_DELETE, &policy_id.to_string()))).await;
            let (st_409, b_409) = api_json(&app, Method::DELETE, &format!("/api/v1/backups/policies/{policy_id}"), &jwt1, &ws_s, &[("x-step-up-token", &su_del)], None).await;
            assert_eq!((st_409, b_409["error"]["code"].as_str()), (StatusCode::CONFLICT, Some("CONFLICT")));
            let mut tx_del_r = begin_workspace_tx(&migrator_pool, ws).await.unwrap();
            let del_r = sqlx::query("DELETE FROM backup_runs WHERE id = $1").bind(run_id.as_uuid()).execute(&mut *tx_del_r).await.unwrap();
            assert_eq!(del_r.rows_affected(), 1);
            tx_del_r.commit().await.unwrap();
            let (st_200, _) = api_json(&app, Method::DELETE, &format!("/api/v1/backups/policies/{policy_id}"), &jwt1, &ws_s, &[("x-step-up-token", &su_del)], None).await;
            assert_eq!(st_200, StatusCode::OK);

            let (r_ver, _) = tokio::join!(
                api_json(&app, Method::GET, "/api/v1/audit/verify-chain", &jwt1, &ws_s, &[], None),
                api_json(&app, Method::GET, "/api/v1/audit/verify-chain", &jwt2, &ws_s, &[], None),
            );
            assert_eq!((r_ver.0, r_ver.1["data"]["verified"].as_bool()), (StatusCode::OK, Some(true)));

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin1, admin2, op_scoped, inactive_uid, outsider_uid]),
    )
    .await;
}

#[tokio::test]
async fn pg16_invitations_anti_oracle_siem_watermark_redaction_and_pruned_chain() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let suffix = Uuid::new_v4();
    let (ws, ws_pruned) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (admin1, admin2, uninvited_uid, inactive_uid) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let cancel = CancellationToken::new();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("w13b-r2-{suffix}"), None).await?;
            setup_ws_and_user(&migrator_pool, ws_pruned, &format!("w13b-rp-{suffix}"), None).await?;
            ensure_upcoming_partitions(&migrator_pool, Utc::now(), &RetentionConfig::for_test())
                .await
                .map_err(|e| format!("partitions: {e}"))?;
            let (s3_addr, s3_store) = spawn_mock_s3(cancel.child_token()).await;
            let mut cfg_vars = vec![
                ("DATABASE_URL", app_url.as_str()),
                ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                ("MASTER_ENCRYPTION_KEY", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
                ("APP_CORS_ORIGINS", "https://console.example.com"),
                ("AWS_REGION", "us-east-1"),
                ("AWS_ACCESS_KEY_ID", "AKIATESTSIEMKEY12345"),
                ("AWS_SECRET_ACCESS_KEY", "test-siem-secret-access-key-0123456789abcdef"),
                ("AUDIT_SIEM_S3_URI", "s3://siem-audit-bucket/rem"),
            ];
            let ep = format!("http://{s3_addr}");
            cfg_vars.push(("AUDIT_SIEM_ENDPOINT_URL", &ep));
            let state = AppState::try_new(
                app_pool.clone(),
                Arc::new(AppConfig::from_vars(cfg_vars).unwrap()),
                watch::channel(ReadinessSnapshot::initial()).1,
                Arc::new(AtomicBool::new(true)),
                cancel.clone(),
            )
            .unwrap();

            let sec = b"WAVE13B_REM_INV_SECRET_KEY_12345".to_vec();
            let uninv_email = format!("uninv-{suffix}@ex.test");
            let inact_email = format!("inact-{suffix}@ex.test");
            for (uid, em) in [
                (admin1, format!("ia1-{suffix}@ex.test")),
                (admin2, format!("ia2-{suffix}@ex.test")),
                (uninvited_uid, uninv_email.clone()),
                (inactive_uid, inact_email.clone()),
            ] {
                insert_user_with_totp(&migrator_pool, &state, uid, &em, &sec).await?;
            }
            sqlx::query("UPDATE users SET is_active = false WHERE id = $1")
                .bind(inactive_uid.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();
            add_ws_member(&migrator_pool, ws, admin1, "admin", None, None).await?;
            add_ws_member(&migrator_pool, ws, admin2, "admin", None, None).await?;

            let app = build_router(state.clone());
            let ws_s = ws.to_string();
            let jwt1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let jwt_uninv = create_test_session_jwt(&migrator_pool, &state, uninvited_uid, ws, false).await?;
            let totp1 = TOTP::new(Algorithm::SHA1, 6, 1, 30, sec, None, String::new()).unwrap();

            // 1. add_member blocks unaffiliated (0 workspaces) & inactive with uniform 403 matching missing user
            let (_, e_uninv) = api_json(&app, Method::POST, "/api/v1/workspaces/members", &jwt1, &ws_s, &[], Some(json!({ "email": uninv_email, "role": "operator" }))).await;
            let (_, e_inact) = api_json(&app, Method::POST, "/api/v1/workspaces/members", &jwt1, &ws_s, &[], Some(json!({ "email": inact_email, "role": "operator" }))).await;
            let (st_miss, e_miss) = api_json(&app, Method::POST, "/api/v1/workspaces/members", &jwt1, &ws_s, &[], Some(json!({ "email": format!("miss-{suffix}@ex.test"), "role": "operator" }))).await;
            assert_eq!(st_miss, StatusCode::FORBIDDEN);
            assert_eq!((&e_uninv["error"]["code"], &e_uninv["error"]["message"]), (&e_miss["error"]["code"], &e_miss["error"]["message"]));
            assert_eq!((&e_inact["error"]["code"], &e_inact["error"]["message"]), (&e_miss["error"]["code"], &e_miss["error"]["message"]));

            // 2. Admin invite requires StepUp (+ 4-Eyes); API key cannot accept invite; remove_member revokes invite
            assert_eq!(api_json(&app, Method::PUT, "/api/v1/settings", &jwt1, &ws_s, &[], Some(json!({ "require_four_eyes": true }))).await.0, StatusCode::OK);
            let su_inv = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_MEMBER_INVITE_ADMIN, &uninv_email))).await;
            assert_eq!(api_json(&app, Method::POST, "/api/v1/members/invite", &jwt1, &ws_s, &[("x-step-up-token", &su_inv)], Some(json!({ "email": uninv_email, "role": "admin" }))).await.0, StatusCode::FORBIDDEN);
            let app_inv = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_MEMBER_INVITE_ADMIN, &uninv_email, json!({ "email": uninv_email, "role": "admin" })).await;
            let (st_inv_ok, inv_b) = api_json(&app, Method::POST, "/api/v1/members/invite", &jwt1, &ws_s, &[("x-step-up-token", &su_inv), ("x-approval-request-id", &app_inv)], Some(json!({ "email": uninv_email, "role": "admin" }))).await;
            assert_eq!(st_inv_ok, StatusCode::ACCEPTED);
            let inv_tok = inv_b["data"]["token"].as_str().unwrap().to_owned();

            let su_ak = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_APIKEY_CREATE, "k"))).await;
            let app_ak = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_APIKEY_CREATE, "k", json!({ "label": "k", "expires_at": null, "max_role": null, "allowed_cidrs": null })).await;
            let (st_ak, ak_b) = api_json(&app, Method::POST, "/api/v1/auth/api-keys", &jwt1, &ws_s, &[("x-step-up-token", &su_ak), ("x-approval-request-id", &app_ak)], Some(json!({ "label": "k" }))).await;
            assert_eq!(st_ak, StatusCode::CREATED);
            let api_key = ak_b["data"]["api_key"].as_str().unwrap();
            assert_eq!(api_json(&app, Method::POST, "/api/v1/invitations/accept", api_key, &ws_s, &[], Some(json!({ "token": inv_tok }))).await.0, StatusCode::FORBIDDEN);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/invitations/accept", &jwt_uninv, &ws_s, &[], Some(json!({ "token": inv_tok }))).await.0, StatusCode::OK);
            let su_rm = issue_step_up_http(&migrator_pool, admin1, &app, &jwt1, &ws_s, &totp1, Some((ACTION_MEMBER_REMOVE_ADMIN, &uninvited_uid.to_string()))).await;
            let app_rm = create_and_approve(&app, &jwt1, &jwt2, &ws_s, ACTION_MEMBER_REMOVE_ADMIN, &uninvited_uid.to_string(), json!({ "previous_role": "admin", "user_id": uninvited_uid })).await;
            assert_eq!(api_json(&app, Method::DELETE, &format!("/api/v1/workspaces/members/{uninvited_uid}"), &jwt1, &ws_s, &[("x-step-up-token", &su_rm), ("x-approval-request-id", &app_rm)], None).await.0, StatusCode::OK);
            assert_eq!(api_json(&app, Method::POST, "/api/v1/workspaces/members", &jwt1, &ws_s, &[], Some(json!({ "email": uninv_email, "role": "operator" }))).await.0, StatusCode::FORBIDDEN);

            // 3. SIEM persistent siem_last_seq watermark + redaction across fresh restart
            let mut tx_s = begin_workspace_tx(&app_pool, ws).await.unwrap();
            record_audit_event(&mut tx_s, state.audit_chain_key.as_bytes(), AuditEventInsert {
                workspace_id: ws, actor_user_id: Some(admin1), request_id: None, step_up: false,
                action: "siem.test", target_type: "host", target_id: "node-1",
                metadata: json!({ "note": "Authorization: Bearer supersecret_siem_123" }), ip_addr: None,
            }).await.unwrap();
            tx_s.commit().await.unwrap();

            let exporter = AuditSiemExporter::from_state(&state, state.config.audit_siem_s3_uri.as_deref().unwrap()).unwrap();
            let mut wm = HashMap::new();
            assert!(exporter.export_cycle_once(&state, &mut wm).await.unwrap() >= 1);
            let puts = s3_store.puts.lock().unwrap().clone();
            assert!(puts.iter().any(|(_, body)| body.contains("[REDACTED]") && !body.contains("supersecret_siem_123")));
            let mut empty_after_restart = HashMap::new();
            assert_eq!(exporter.export_cycle_once(&state, &mut empty_after_restart).await.unwrap(), 0);

            // 4. Partition-pruned chain verification (first_seq = 2 > 1)
            let anchor_prev = [7_u8; 32];
            let t2 = Utc::now();
            let h2 = compute_audit_entry_hash(state.audit_chain_key.as_bytes(), &AuditHashFields {
                workspace_id: ws_pruned, chain_seq: 2, prev_hash: &anchor_prev, occurred_at_micros: t2.timestamp_micros(),
                actor_user_id: None, request_id: None, step_up: false, action: "p.a", target_type: "ws", target_id: "1", metadata: &json!({}), ip_addr: None,
            });
            let t3 = t2 + chrono::Duration::milliseconds(10);
            let h3 = compute_audit_entry_hash(state.audit_chain_key.as_bytes(), &AuditHashFields {
                workspace_id: ws_pruned, chain_seq: 3, prev_hash: &h2, occurred_at_micros: t3.timestamp_micros(),
                actor_user_id: None, request_id: None, step_up: false, action: "p.b", target_type: "ws", target_id: "2", metadata: &json!({}), ip_addr: None,
            });
            let mut tx_seed_pr = begin_workspace_tx(&migrator_pool, ws_pruned).await.unwrap();
            for (seq, ts, ph, eh, act, tid) in [(2_i64, t2, &anchor_prev[..], &h2[..], "p.a", "1"), (3, t3, &h2[..], &h3[..], "p.b", "2")] {
                sqlx::query("INSERT INTO audit_events (workspace_id, chain_seq, prev_hash, entry_hash, step_up, action, target_type, target_id, metadata, occurred_at) VALUES ($1, $2, $3, $4, false, $5, 'ws', $6, '{}'::jsonb, $7)")
                    .bind(ws_pruned.as_uuid()).bind(seq).bind(ph).bind(eh).bind(act).bind(tid).bind(ts).execute(&mut *tx_seed_pr).await.unwrap();
            }
            sqlx::query("INSERT INTO audit_chain_state (workspace_id, last_seq, last_hash) VALUES ($1, 3, $2)")
                .bind(ws_pruned.as_uuid()).bind(&h3[..]).execute(&mut *tx_seed_pr).await.unwrap();
            tx_seed_pr.commit().await.unwrap();
            let mut tx_pr = begin_workspace_tx(&app_pool, ws_pruned).await.unwrap();
            let rep = verify_workspace_audit_chain(&mut tx_pr, state.audit_chain_key.as_bytes(), ws_pruned).await.unwrap();
            tx_pr.commit().await.unwrap();
            assert_eq!((rep.verified, rep.checked_events, rep.last_seq), (true, 2, 3));

            cancel.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws, ws_pruned], vec![admin1, admin2, uninvited_uid, inactive_uid]),
    )
    .await;
}

#[tokio::test]
async fn step_up_fail_closed_binding_peek_and_ws_ticket_target_enforcement() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let sid = Uuid::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("w13b-su-{ws}"),
                Some((uid, &format!("w13b-su-{ws}@example.test"))),
            )
            .await?;
            let (node_a, _) =
                create_test_node(&app_pool, ws, "pty-node-a", RuntimeKind::BareMetal, true).await?;
            let (node_b, _) =
                create_test_node(&app_pool, ws, "pty-node-b", RuntimeKind::BareMetal, true).await?;
            let state = build_real_k8s_state(app_pool.clone(), &app_url, true);
            let base_tokens = state.ephemeral_tokens.active_len_async().await;

            // 1. Unbound step-up token MUST fail closed on action-bound operations.
            let su_unbound = format!("su-unbound-{ws}");
            state
                .ephemeral_tokens
                .insert_async(
                    &su_unbound,
                    EphemeralTokenPayload::step_up(uid, ws, sid),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let mut unbound_hdrs = HeaderMap::new();
            unbound_hdrs.insert(
                "x-step-up-token",
                HeaderValue::from_str(&su_unbound).unwrap(),
            );
            let err = StepUpVerified::consume_for_action_from_headers(
                &state.ephemeral_tokens,
                &unbound_hdrs,
                uid,
                ws,
                Some((ACTION_BACKUP_RESTORE, "run-1")),
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::StepUpRequired);

            // 2. Peek validates binding without consuming token across target mismatch, leaving token consumable.
            let su_bound = format!("su-bound-r1-{ws}");
            let bind_r1 = step_up_binding_sha256(ACTION_BACKUP_RESTORE, "run-1");
            state
                .ephemeral_tokens
                .insert_async(
                    &su_bound,
                    EphemeralTokenPayload::step_up_with_binding(uid, ws, sid, Some(bind_r1)),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let mut bound_hdrs = HeaderMap::new();
            bound_hdrs.insert("x-step-up-token", HeaderValue::from_str(&su_bound).unwrap());
            assert_eq!(
                StepUpVerified::peek_for_action_from_headers(
                    &state.ephemeral_tokens,
                    &bound_hdrs,
                    uid,
                    ws,
                    Some((ACTION_BACKUP_RESTORE, "run-2")),
                )
                .await
                .unwrap_err()
                .code(),
                ErrorCode::StepUpRequired
            );
            assert_eq!(
                state.ephemeral_tokens.active_len_async().await,
                base_tokens + 1
            );
            assert!(
                StepUpVerified::peek_for_action_from_headers(
                    &state.ephemeral_tokens,
                    &bound_hdrs,
                    uid,
                    ws,
                    Some((ACTION_BACKUP_RESTORE, "run-1")),
                )
                .await
                .is_ok()
            );
            assert_eq!(
                state.ephemeral_tokens.active_len_async().await,
                base_tokens + 1
            );
            assert!(
                StepUpVerified::consume_for_action_from_headers(
                    &state.ephemeral_tokens,
                    &bound_hdrs,
                    uid,
                    ws,
                    Some((ACTION_BACKUP_RESTORE, "run-1")),
                )
                .await
                .is_ok()
            );
            assert_eq!(state.ephemeral_tokens.active_len_async().await, base_tokens);

            // 3. POST /api/v1/auth/ws-ticket requires non-empty target_id for Exec and Pty.
            let app_admin = layered_app(state.clone(), uid, ws, WorkspaceRole::Admin, None);
            let (st_pty_missing, j_pty_m) = post_json(
                app_admin.clone(),
                "/api/v1/auth/ws-ticket",
                Some(json!({ "scope": "pty" })),
                Some("su-unused"),
            )
            .await;
            assert_eq!(
                (st_pty_missing, j_pty_m["error"]["code"].as_str()),
                (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
            );
            let (st_exec_missing, j_exec_m) = post_json(
                app_admin,
                "/api/v1/auth/ws-ticket",
                Some(json!({ "scope": "exec", "target_id": "   " })),
                Some("su-unused"),
            )
            .await;
            assert_eq!(
                (st_exec_missing, j_exec_m["error"]["code"].as_str()),
                (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
            );

            // 4. WS upgrade rejects cross-target tickets with 403 Forbidden (PTY, Docker Exec, K8s Exec).
            let t_pty_a = mk_ticket(
                &state,
                uid,
                ws,
                WsScope::Pty,
                true,
                Some(&node_a.to_string()),
            )
            .await;
            let (st_pty_b, j_pty_b) = get_json_with_ticket(
                layered_app(state.clone(), uid, ws, WorkspaceRole::Admin, None),
                &format!("/api/v1/hosts/{node_b}/pty?workspace_id={ws}"),
                &t_pty_a,
            )
            .await;
            assert_eq!(
                (st_pty_b, j_pty_b["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
            );

            let t_doc_c1 = mk_ticket(&state, uid, ws, WsScope::Exec, true, Some("c1")).await;
            let (st_doc_c2, j_doc_c2) = get_json_with_ticket(
                layered_app(
                    state.clone(),
                    uid,
                    ws,
                    WorkspaceRole::Operator,
                    Some(exec_stream_router_with_timeout(Duration::from_secs(5))),
                ),
                &format!(
                    "/api/v1/workloads/docker/containers/c2/exec?workspace_id={ws}&node_id={node_a}"
                ),
                &t_doc_c1,
            )
            .await;
            assert_eq!(
                (st_doc_c2, j_doc_c2["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
            );

            let mock_addr =
                spawn_mock_k8s_server(MockK8sState::new(Some("tok")), state.shutdown.child_token())
                    .await;
            let cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state, ws, cid, "rem-k8s", mock_addr, "tok").await;
            let k8s_app = layered_k8s_app(state.clone(), uid, ws, WorkspaceRole::Operator, None);
            let t_k8s_0 = issue_ws_ticket(
                &state,
                uid,
                false,
                ws,
                None,
                WsScope::Exec,
                true,
                Some("pod:app-ns:web-0"),
            )
            .await
            .unwrap();
            let (st_k8s_1, j_k8s_1) = get_json_with_ticket(
                k8s_app,
                &format!("/api/v1/workloads/k8s/app-ns:web-1/exec?workspace_id={ws}"),
                &t_k8s_0,
            )
            .await;
            assert_eq!(
                (st_k8s_1, j_k8s_1["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
            );
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
