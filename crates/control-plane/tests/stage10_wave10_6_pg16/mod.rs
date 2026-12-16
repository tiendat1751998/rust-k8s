#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 10 Wave 10.6 — Real-Boundary PG16 (`app_user` `NOBYPASSRLS`) Integration Tests:
//! 1. Graceful partial-failure isolation in `GET /api/v1/workloads` (`runtime=all` / implicit vs fail-fast `?runtime=k8s`).
//! 2. Admin-only local user provisioning (`POST /api/v1/workspaces/members` w/ `password` + `display_name`),
//!    concurrent duplicate race (`201` + `409`), delegated non-admin `403`, and `DELETE ...?purge_orphan_user=true`
//!    (`SAVEPOINT` + `23503` deactivation fallback, IAM grant cleanup, superadmin `403`, multi-workspace safety,
//!    and audit hash-chain verification).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::{StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ClusterId, DockerContainerSummary, FrameKind, RpcResponse,
    SwarmServiceSummary, TUNNEL_PROTOCOL_VERSION, TunnelFrame, TunnelHeartbeat, UserId,
    WorkspaceId,
};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use futures_util::{SinkExt, StreamExt};
use reqwest::{Client, Method};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::k8s_test_helpers::{MockK8sState, seed_mock_k8s_cluster, spawn_mock_k8s_server};
use super::pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use super::send_req;
use super::stage6_t3b_support::{
    build_s6b_test_state, create_test_session_jwt, setup_ws_and_user, spawn_http_server,
    wait_node_online,
};

fn wave10_6_pw(tag: &str) -> String {
    format!("{}{tag}_9z!", concat!("Wave106", "_LocalUser_"))
}

async fn spawn_failing_k8s_apiserver(
    status_line: &'static str,
    body_json: &'static str,
    shutdown: CancellationToken,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut sock, _)) = accept_res else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
                    body_json.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_docker_swarm_agent_peer(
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
            .expect("docker/swarm agent peer WS connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-w10-6".to_owned(),
            os_arch: "linux/amd64".to_owned(),
            host_shell_enabled: false,
            dropped_logs_total: 0,
            sent_at_ms: Some(Utc::now().timestamp_millis()),
            docker_available: Some(true),
            swarm_active: Some(true),
            script_runner_enabled: false,
            file_manager_enabled: false,
            sysops_enabled: false,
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
                    swarm_active: true,
                    containers: vec![DockerContainerSummary {
                        id: "c0ffee1234567890".to_owned(),
                        names: vec!["/api-gateway".to_owned()],
                        image: "nginx:1.27".to_owned(),
                        state: "running".to_owned(),
                        status: "Up 2 hours".to_owned(),
                        created_at: None,
                        ports: Vec::new(),
                        labels: BTreeMap::new(),
                    }],
                },
                AgentCommand::ListSwarmServices {} => AgentResponse::SwarmServicesList {
                    docker_available: true,
                    swarm_active: true,
                    services: vec![SwarmServiceSummary {
                        id: "svc123456789".to_owned(),
                        name: "billing-svc".to_owned(),
                        image: "ghcr.io/example/billing:1.2".to_owned(),
                        mode: "replicated".to_owned(),
                        replicas_desired: Some(2),
                        replicas_running: Some(2),
                        version_index: Some(1),
                        labels: BTreeMap::new(),
                    }],
                },
                _ => AgentResponse::Error {
                    code: common::ErrorCode::InvalidInput,
                    message: "unexpected command in w10-6 test peer".to_owned(),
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

#[tokio::test]
async fn wave10_6_unified_workloads_partial_failure_degrades_all_and_fails_fast_explicit() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let ws_broken_k8s = WorkspaceId::new_v4();
    let ws_healthy_k8s = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let admin_h = UserId::new_v4();
    let denied_user = UserId::new_v4();
    let ws_ids = vec![ws_broken_k8s, ws_healthy_k8s];
    let user_ids = vec![admin, admin_h, denied_user];

    let mp = migrator_pool.clone();
    let ap = app_pool.clone();
    let cleanup_ws = ws_ids.clone();
    let cleanup_users = user_ids.clone();

    run_with_lifo_cleanup(
        || async move {
            let state = build_s6b_test_state(ap.clone(), &app_url, true);
            setup_ws_and_user(
                &mp,
                ws_broken_k8s,
                admin,
                &format!("w106-wk-adm-{ws_broken_k8s}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_broken_k8s,
                denied_user,
                &format!("w106-wk-deny-{ws_broken_k8s}@example.test"),
                "viewer",
            )
            .await
            .unwrap();
            sqlx::query(
                "UPDATE workspace_members SET custom_policy_only = true \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_broken_k8s.as_uuid())
            .bind(denied_user.as_uuid())
            .execute(&mp)
            .await
            .unwrap();

            setup_ws_and_user(
                &mp,
                ws_healthy_k8s,
                admin_h,
                &format!("w106-wk-admh-{ws_healthy_k8s}@example.test"),
                "admin",
            )
            .await
            .unwrap();

            // 1. Seed a broken K8s cluster returning HTTP 403 (e.g., missing kubeadm:cluster-admins CRB).
            let broken_k8s_addr = spawn_failing_k8s_apiserver(
                "403 Forbidden",
                r#"{"kind":"Status","status":"Failure","message":"deployments.apps is forbidden","code":403}"#,
                state.shutdown.child_token(),
            )
            .await;
            let broken_cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(
                &ap,
                &state,
                ws_broken_k8s,
                broken_cid,
                "broken-k8s",
                broken_k8s_addr,
                "k8s-broken-tok",
            )
            .await;

            // 2. Connect a real Docker/Swarm agent peer in `ws_broken_k8s`.
            let (docker_node, docker_tok) = create_test_node(
                &ap,
                ws_broken_k8s,
                "w106-docker-swarm-01",
                RuntimeKind::DockerSwarm,
                false,
            )
            .await
            .unwrap();

            let (addr, _srv_handle) =
                spawn_http_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let jwt_admin = create_test_session_jwt(&mp, &state, ws_broken_k8s, admin).await;
            let jwt_denied =
                create_test_session_jwt(&mp, &state, ws_broken_k8s, denied_user).await;

            let peer_stop = state.shutdown.child_token();
            let _peer = spawn_docker_swarm_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                docker_tok,
                peer_stop,
            )
            .await;
            wait_node_online(&client, &base, &jwt_admin, ws_broken_k8s, docker_node).await;

            // 3. Implicit `GET /api/v1/workloads` degrades broken K8s into `warnings[]` while returning Docker + Swarm!
            let (st_imp, _, body_imp) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads"),
                Some(&jwt_admin),
                Some(ws_broken_k8s),
                &[],
                None,
            )
            .await;
            assert_eq!(st_imp, StatusCode::OK, "implicit runtime=all must degrade cleanly: {body_imp}");
            let items = body_imp["data"]["items"].as_array().unwrap();
            assert!(
                items.iter().any(|i| i["runtime"] == "docker" && i["name"] == "api-gateway"),
                "expected docker container in degraded unified response: {body_imp}"
            );
            assert!(
                items.iter().any(|i| i["runtime"] == "swarm" && i["name"] == "billing-svc"),
                "expected swarm service in degraded unified response: {body_imp}"
            );
            let warnings = body_imp["data"]["warnings"].as_array().unwrap();
            assert!(
                warnings
                    .iter()
                    .any(|w| w.as_str().is_some_and(|s| s.starts_with("kubernetes:"))),
                "expected kubernetes warning in degraded response: {body_imp}"
            );
            assert!(
                warnings
                    .iter()
                    .all(|w| w.as_str().is_some_and(|s| s.chars().count() <= 256)),
                "every warning entry must be clamped to <= 256 chars: {warnings:?}"
            );

            // 4. Explicit `?runtime=all` behaves identically (200 + warnings[]).
            let (st_all, _, body_all) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads?runtime=all"),
                Some(&jwt_admin),
                Some(ws_broken_k8s),
                &[],
                None,
            )
            .await;
            assert_eq!(st_all, StatusCode::OK);
            assert!(
                body_all["data"]["warnings"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|w| w.as_str().is_some_and(|s| s.starts_with("kubernetes:")))
            );

            // 5. Explicit `?runtime=k8s` MUST still fail fast with 502 BAD_GATEWAY!
            let (st_k8s, _, body_k8s) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads?runtime=k8s"),
                Some(&jwt_admin),
                Some(ws_broken_k8s),
                &[],
                None,
            )
            .await;
            assert_eq!(
                st_k8s,
                StatusCode::BAD_GATEWAY,
                "explicit ?runtime=k8s must fail fast 502: {body_k8s}"
            );

            // 6. Control-plane IAM denial MUST stay fail-closed 403 (never swallowed into warnings[]).
            let (st_deny, _, _) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads"),
                Some(&jwt_denied),
                Some(ws_broken_k8s),
                &[],
                None,
            )
            .await;
            assert_eq!(st_deny, StatusCode::FORBIDDEN);

            // 7. Symmetric check: healthy K8s + offline explicit Docker `node_id` degrades Docker/Swarm into warnings[] on implicit all,
            //    while explicit `?runtime=docker&node_id=...` fails fast with 502!
            let mock_state = MockK8sState::new(Some("k8s-healthy-tok"));
            let healthy_k8s_addr =
                spawn_mock_k8s_server(mock_state, state.shutdown.child_token()).await;
            let healthy_cid = ClusterId::new_v4();
            seed_mock_k8s_cluster(
                &ap,
                &state,
                ws_healthy_k8s,
                healthy_cid,
                "healthy-k8s",
                healthy_k8s_addr,
                "k8s-healthy-tok",
            )
            .await;
            let (offline_node, _) = create_test_node(
                &ap,
                ws_healthy_k8s,
                "w106-offline-docker",
                RuntimeKind::Docker,
                false,
            )
            .await
            .unwrap();
            let jwt_admin_h = create_test_session_jwt(&mp, &state, ws_healthy_k8s, admin_h).await;

            let (st_sym, _, body_sym) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads?node_id={offline_node}"),
                Some(&jwt_admin_h),
                Some(ws_healthy_k8s),
                &[],
                None,
            )
            .await;
            assert_eq!(st_sym, StatusCode::OK, "symmetric docker degradation failed: {body_sym}");
            assert!(
                body_sym["data"]["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| i["runtime"] == "k8s"),
                "expected healthy K8s workloads preserved: {body_sym}"
            );
            let sym_warnings = body_sym["data"]["warnings"].as_array().unwrap();
            assert!(
                sym_warnings
                    .iter()
                    .any(|w| w.as_str().is_some_and(|s| s.starts_with("docker:"))),
                "expected docker warning when explicit node_id is offline under implicit all: {body_sym}"
            );

            let (st_doc_fail, _, _) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads?runtime=docker&node_id={offline_node}"),
                Some(&jwt_admin_h),
                Some(ws_healthy_k8s),
                &[],
                None,
            )
            .await;
            assert_eq!(st_doc_fail, StatusCode::BAD_GATEWAY);

            state.shutdown.cancel();
            Ok(())
        },
        move || async move {
            teardown_lifo(migrator_pool, cleanup_ws, cleanup_users).await;
        },
    )
    .await;
}

#[tokio::test]
async fn wave10_6_admin_local_user_provisioning_concurrency_and_orphan_purge_savepoint() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a = UserId::new_v4();
    let super_admin_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let delegated_iam = UserId::new_v4();
    let super_user = UserId::new_v4();
    let uninvited_other = UserId::new_v4();

    let extra_created_users: Arc<tokio::sync::Mutex<Vec<UserId>>> =
        Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let extra_for_cleanup = Arc::clone(&extra_created_users);

    let mp = migrator_pool.clone();
    let ap = app_pool.clone();
    let base_users = vec![
        admin_a,
        super_admin_a,
        admin_b,
        delegated_iam,
        super_user,
        uninvited_other,
    ];
    let ws_ids = vec![ws_a, ws_b];

    run_with_lifo_cleanup(
        || async move {
            let state = build_s6b_test_state(ap.clone(), &app_url, false);
            setup_ws_and_user(
                &mp,
                ws_a,
                admin_a,
                &format!("w106-adm-a-{ws_a}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                super_admin_a,
                &format!("w106-sadm-a-{ws_a}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_ws_and_user(
                &mp,
                ws_b,
                admin_b,
                &format!("w106-adm-b-{ws_b}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                delegated_iam,
                &format!("w106-del-{ws_a}@example.test"),
                "viewer",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                super_user,
                &format!("w106-super-{ws_a}@example.test"),
                "viewer",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_b,
                uninvited_other,
                &format!("w106-uninv-{ws_b}@example.test"),
                "viewer",
            )
            .await
            .unwrap();

            // Mark `super_admin_a` and `super_user` as is_superadmin = true, and give `delegated_iam` custom iam:manage ONLY.
            sqlx::query("UPDATE users SET is_superadmin = true WHERE id = ANY($1)")
                .bind(vec![super_admin_a.as_uuid(), super_user.as_uuid()])
                .execute(&mp)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE workspace_members SET custom_policy_only = true \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(delegated_iam.as_uuid())
            .execute(&mp)
            .await
            .unwrap();
            {
                let mut tx_g = begin_workspace_tx(&ap, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO iam_resource_grants \
                     (workspace_id, user_id, effect, capability, resource_kind, resource_id, granted_by) \
                     VALUES ($1, $2, 'allow', 'iam:manage', '*', NULL, $3)",
                )
                .bind(ws_a.as_uuid())
                .bind(delegated_iam.as_uuid())
                .bind(admin_a.as_uuid())
                .execute(&mut *tx_g)
                .await
                .unwrap();
                tx_g.commit().await.unwrap();
            }

            let (addr, _srv_handle) =
                spawn_http_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let jwt_admin_a = create_test_session_jwt(&mp, &state, ws_a, admin_a).await;
            let jwt_super_admin_a =
                create_test_session_jwt(&mp, &state, ws_a, super_admin_a).await;
            let jwt_del = create_test_session_jwt(&mp, &state, ws_a, delegated_iam).await;

            // 1. Delegated non-admin `iam:manage` user MUST get 403 when supplying `password`!
            let (st_del_pw, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                Some(&jwt_del),
                Some(ws_a),
                &[],
                Some(json!({
                    "email": format!("del-blocked-{ws_a}@example.test"),
                    "role": "viewer",
                    "password": wave10_6_pw("DelBlock"),
                })),
            )
            .await;
            assert_eq!(st_del_pw, StatusCode::FORBIDDEN);

            // 1b. Non-superadmin Workspace Admin (`is_superadmin = false, role = admin`) MUST ALSO get 403 when supplying `password`!
            let (st_adm_pw, _, body_adm_pw) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                Some(json!({
                    "email": format!("adm-blocked-{ws_a}@example.test"),
                    "role": "viewer",
                    "password": wave10_6_pw("AdmBlock"),
                })),
            )
            .await;
            assert_eq!(
                st_adm_pw,
                StatusCode::FORBIDDEN,
                "non-superadmin workspace admin must be blocked from creating global local users: {body_adm_pw}"
            );

            // 2. Omitting `password` preserves existing uninvited cross-tenant 403 error!
            let (st_uninv, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                Some(json!({
                    "email": format!("w106-uninv-{ws_b}@example.test"),
                    "role": "viewer",
                })),
            )
            .await;
            assert_eq!(st_uninv, StatusCode::FORBIDDEN);

            // 3. Platform Superadmin creates local user with `password` + `display_name` -> 201 -> login 200!
            let orphan_email = format!("w106-orphan-{ws_a}@example.test");
            let orphan_pw = wave10_6_pw("Orphan");
            let (st_create, _, body_create) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                Some(&jwt_super_admin_a),
                Some(ws_a),
                &[],
                Some(json!({
                    "email": orphan_email,
                    "role": "operator",
                    "display_name": "Wave10.6 Operator",
                    "password": orphan_pw,
                })),
            )
            .await;
            assert_eq!(st_create, StatusCode::CREATED, "local user create failed: {body_create}");
            assert_eq!(body_create["data"]["display_name"], "Wave10.6 Operator");
            assert_eq!(body_create["data"]["role"], "operator");
            assert!(!body_create.to_string().contains(&orphan_pw));
            let orphan_uid: UserId =
                body_create["data"]["user_id"].as_str().unwrap().parse().unwrap();
            extra_created_users.lock().await.push(orphan_uid);

            let (st_login, _, body_login) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_a),
                &[],
                Some(json!({ "email": orphan_email, "password": orphan_pw })),
            )
            .await;
            assert_eq!(st_login, StatusCode::OK, "newly created local user login failed: {body_login}");
            assert!(body_login["data"]["access_token"].as_str().is_some());

            // 4. Duplicate email with `password` -> 409 Conflict!
            let (st_dup, _, body_dup) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                Some(&jwt_super_admin_a),
                Some(ws_a),
                &[],
                Some(json!({
                    "email": orphan_email,
                    "role": "viewer",
                    "password": wave10_6_pw("DupAttempt"),
                })),
            )
            .await;
            assert_eq!(st_dup, StatusCode::CONFLICT, "duplicate local user must return 409: {body_dup}");

            // 5. Class 3 Concurrency: parallel duplicate POST produces exactly 1x 201 + 1x 409!
            let race_email = format!("w106-race-{ws_a}@example.test");
            let race_pw = wave10_6_pw("Race");
            let url_members = format!("{base}/api/v1/workspaces/members");
            let (r1, r2) = tokio::join!(
                send_req(
                    &client,
                    Method::POST,
                    &url_members,
                    Some(&jwt_super_admin_a),
                    Some(ws_a),
                    &[],
                    Some(json!({ "email": race_email, "role": "viewer", "password": race_pw })),
                ),
                send_req(
                    &client,
                    Method::POST,
                    &url_members,
                    Some(&jwt_super_admin_a),
                    Some(ws_a),
                    &[],
                    Some(json!({ "email": race_email, "role": "viewer", "password": race_pw })),
                ),
            );
            let mut race_statuses = [r1.0, r2.0];
            race_statuses.sort_by_key(|s| s.as_u16());
            assert_eq!(
                race_statuses,
                [StatusCode::CREATED, StatusCode::CONFLICT],
                "concurrent duplicate local user create must produce 1x 201 + 1x 409; got {:?} / {:?}",
                r1.2,
                r2.2
            );
            let race_uid: UserId = if r1.0 == StatusCode::CREATED {
                r1.2["data"]["user_id"].as_str().unwrap().parse().unwrap()
            } else {
                r2.2["data"]["user_id"].as_str().unwrap().parse().unwrap()
            };
            extra_created_users.lock().await.push(race_uid);

            // 6. Delegated non-admin `iam:manage` user CANNOT call `?purge_orphan_user=true` (403)!
            let (st_del_purge, _, _) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/workspaces/members/{race_uid}?purge_orphan_user=true"),
                Some(&jwt_del),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_del_purge, StatusCode::FORBIDDEN);

            // 7. Attach custom IAM role + grant to `orphan_uid`, then hard-purge via `?purge_orphan_user=true`!
            {
                let mut tx_iam = begin_workspace_tx(&ap, ws_a).await.unwrap();
                let role_id: Uuid = sqlx::query_scalar(
                    "INSERT INTO iam_roles (workspace_id, slug, name, capabilities, created_by) \
                     VALUES ($1, 'w106-custom', 'W106 Custom', ARRAY['hosts:read']::text[], $2) \
                     RETURNING id",
                )
                .bind(ws_a.as_uuid())
                .bind(admin_a.as_uuid())
                .fetch_one(&mut *tx_iam)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO iam_member_roles (workspace_id, user_id, role_id, assigned_by) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(ws_a.as_uuid())
                .bind(orphan_uid.as_uuid())
                .bind(role_id)
                .bind(admin_a.as_uuid())
                .execute(&mut *tx_iam)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO iam_resource_grants \
                     (workspace_id, user_id, effect, capability, resource_kind, resource_id, granted_by) \
                     VALUES ($1, $2, 'allow', 'logs:read', '*', NULL, $3)",
                )
                .bind(ws_a.as_uuid())
                .bind(orphan_uid.as_uuid())
                .bind(admin_a.as_uuid())
                .execute(&mut *tx_iam)
                .await
                .unwrap();
                tx_iam.commit().await.unwrap();
            }

            let (st_purge, _, body_purge) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/workspaces/members/{orphan_uid}?purge_orphan_user=true"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_purge, StatusCode::OK, "clean orphan purge failed: {body_purge}");
            assert_eq!(body_purge["data"]["removed"], true);
            assert_eq!(body_purge["data"]["user_purged"], true);
            assert_eq!(body_purge["data"]["user_deactivated"], false);

            let user_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE id = $1")
                .bind(orphan_uid.as_uuid())
                .fetch_one(&mp)
                .await
                .unwrap();
            assert_eq!(user_cnt, 0, "clean orphan user must be hard-deleted from users");
            let mut tx_chk = begin_workspace_tx(&ap, ws_a).await.unwrap();
            let role_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM iam_member_roles WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(orphan_uid.as_uuid())
            .fetch_one(&mut *tx_chk)
            .await
            .unwrap();
            let grant_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM iam_resource_grants WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(orphan_uid.as_uuid())
            .fetch_one(&mut *tx_chk)
            .await
            .unwrap();
            tx_chk.commit().await.unwrap();
            assert_eq!(role_cnt, 0);
            assert_eq!(grant_cnt, 0);

            // 8. `23503` FK fallback: create a change_requests row referencing `race_uid` (`requested_by` FK without CASCADE),
            //    then purge -> SAVEPOINT rolls back DELETE, deactivates user (`is_active = false`), login returns 401!
            {
                let mut tx_fk = begin_workspace_tx(&ap, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO change_requests \
                     (workspace_id, action_kind, target_id, payload_sha256, requested_by, status, expires_at) \
                     VALUES ($1, 'host.systemd.stop', 'node-fk-test', $2, $3, 'pending', now() + interval '1 hour')",
                )
                .bind(ws_a.as_uuid())
                .bind(&[0_u8; 32][..])
                .bind(race_uid.as_uuid())
                .execute(&mut *tx_fk)
                .await
                .unwrap();
                tx_fk.commit().await.unwrap();
            }

            let (st_fk_purge, _, body_fk_purge) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/workspaces/members/{race_uid}?purge_orphan_user=true"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(
                st_fk_purge,
                StatusCode::OK,
                "23503 fallback deactivation must return 200 OK: {body_fk_purge}"
            );
            assert_eq!(body_fk_purge["data"]["removed"], true);
            assert_eq!(body_fk_purge["data"]["user_purged"], false);
            assert_eq!(body_fk_purge["data"]["user_deactivated"], true);

            let is_active_after: bool =
                sqlx::query_scalar("SELECT is_active FROM users WHERE id = $1")
                    .bind(race_uid.as_uuid())
                    .fetch_one(&mp)
                    .await
                    .unwrap();
            assert!(!is_active_after, "23503 fallback must set users.is_active = false");
            let (st_deact_login, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_a),
                &[],
                Some(json!({ "email": race_email, "password": race_pw })),
            )
            .await;
            assert_eq!(st_deact_login, StatusCode::UNAUTHORIZED);

            // 9. Purging a superadmin MUST return 403 Forbidden and leave superadmin & membership intact!
            let (st_super_purge, _, body_super_purge) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/workspaces/members/{super_user}?purge_orphan_user=true"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(
                st_super_purge,
                StatusCode::FORBIDDEN,
                "purging superadmin must return 403: {body_super_purge}"
            );
            let super_still_member: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM workspace_members WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(super_user.as_uuid())
            .fetch_one(&mp)
            .await
            .unwrap();
            assert_eq!(super_still_member, 1);

            // 10. Multi-workspace user MUST NOT be purged or deactivated when removed from ws_a while still in ws_b!
            let multi_email = format!("w106-multi-{ws_a}@example.test");
            let (st_mc, _, body_mc) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workspaces/members"),
                Some(&jwt_super_admin_a),
                Some(ws_a),
                &[],
                Some(json!({
                    "email": multi_email,
                    "role": "viewer",
                    "password": wave10_6_pw("Multi"),
                })),
            )
            .await;
            assert_eq!(st_mc, StatusCode::CREATED);
            let multi_uid: UserId = body_mc["data"]["user_id"].as_str().unwrap().parse().unwrap();
            extra_created_users.lock().await.push(multi_uid);
            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'viewer')",
            )
            .bind(ws_b.as_uuid())
            .bind(multi_uid.as_uuid())
            .execute(&mp)
            .await
            .unwrap();

            let (st_multi_del, _, body_multi_del) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/workspaces/members/{multi_uid}?purge_orphan_user=true"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_multi_del, StatusCode::OK);
            assert_eq!(body_multi_del["data"]["removed"], true);
            assert_eq!(body_multi_del["data"]["user_purged"], false);
            assert_eq!(body_multi_del["data"]["user_deactivated"], false);
            let multi_active: bool =
                sqlx::query_scalar("SELECT is_active FROM users WHERE id = $1")
                    .bind(multi_uid.as_uuid())
                    .fetch_one(&mp)
                    .await
                    .unwrap();
            assert!(multi_active, "multi-workspace member must stay active");

            // 11. Audit hash-chain remains intact (`verified: true`) after local user creation & orphan purge!
            let (st_chain, _, body_chain) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/audit/verify-chain"),
                Some(&jwt_admin_a),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_chain, StatusCode::OK, "verify-chain failed: {body_chain}");
            assert_eq!(body_chain["data"]["verified"], true);

            state.shutdown.cancel();
            Ok(())
        },
        move || async move {
            let mut all_users = base_users;
            let extras = extra_for_cleanup.lock().await.clone();
            all_users.extend(extras);
            teardown_lifo(migrator_pool, ws_ids, all_users).await;
        },
    )
    .await;
}
