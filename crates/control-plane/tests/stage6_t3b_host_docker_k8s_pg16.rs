#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
mod pg_test_helpers;
mod stage6_t3b_support;

use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
use axum::http::{StatusCode, header};
use axum::routing::get;
use axum::{Json, Router};
use common::{ClusterId, UserId, WorkspaceId, sha256_hex};
use control_plane::approvals::{
    ACTION_DOCKER_CONTAINER_BIND_MOUNT, ACTION_HOST_FILE_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::workloads::k8s_configmaps::STEP_UP_K8S_CONFIGMAP_UPDATE;
use k8s_test_helpers::seed_mock_k8s_cluster;
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::Client;
use serde_json::{Value, json};
use stage6_t3b_support::{
    PeerTrace, build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, spawn_workbench_agent_peer,
    wait_node_online,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// 1. Host file ext routes (`read` w/ `from_end`, `search`, `move`, `copy`, `chmod` RBAC, `compress`, `extract` RBAC) + audit.
#[tokio::test]
async fn t1_host_file_ext_routes_rbac_and_audit() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    let cleanup_ws = vec![ws];
    let cleanup_users = vec![admin1, admin2, oper, viewer];

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("a1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, admin2, &format!("a2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("op_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("vw_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, false);
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            let oper_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;
            let viewer_jwt = create_test_session_jwt(&mig, &state, ws, viewer).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "host-files-ext-1", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();

            let shutdown = CancellationToken::new();
            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                None,
                trace.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            wait_node_online(&client, &base, &admin1_jwt, ws, node_id).await;

            // 1a. GET /files/read?from_end=true: Viewer/Operator 403; Admin 200
            let read_vw = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/files/read?path=/var/log/app.log&offset=0&length=4096&from_end=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(read_vw.status(), StatusCode::FORBIDDEN);
            let read_resp = client
                .get(format!(
                    "{base}/api/v1/hosts/{node_id}/files/read?path=/var/log/app.log&offset=0&length=4096&from_end=true"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(read_resp.status(), StatusCode::OK);
            assert!(trace.lock().unwrap().saw_from_end_true);

            // 1b. POST /files/search: Operator 403; Admin 200
            let search_op = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/search"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "root_path": "/var/log", "name_query": "app.log" }))
                .send()
                .await
                .unwrap();
            assert_eq!(search_op.status(), StatusCode::FORBIDDEN);
            let search_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/search"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "root_path": "/var/log", "name_query": "app.log" }))
                .send()
                .await
                .unwrap();
            assert_eq!(search_resp.status(), StatusCode::OK);
            let search_json: Value = search_resp.json().await.unwrap();
            assert_eq!(search_json["data"]["hits"][0]["name"], "app.log");

            let target = node_id.to_string();

            // 1c. POST /files/move (Admin + Step-Up + 4-Eyes)
            let move_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "move",
                    "node_id": node_id,
                    "src_path": "/tmp/a.txt",
                    "dst_path": "/tmp/b.txt",
                    "overwrite": false,
                }),
            )
            .await;
            let move_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target)
                    .await;
            let move_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/move"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, move_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, move_approval)
                .json(&json!({ "src_path": "/tmp/a.txt", "dst_path": "/tmp/b.txt" }))
                .send()
                .await
                .unwrap();
            assert_eq!(move_resp.status(), StatusCode::OK);

            // 1d. POST /files/copy (Admin + Step-Up + 4-Eyes)
            let copy_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "copy",
                    "node_id": node_id,
                    "src_path": "/tmp/b.txt",
                    "dst_path": "/tmp/c.txt",
                    "recursive": false,
                    "overwrite": false,
                }),
            )
            .await;
            let copy_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target)
                    .await;
            let copy_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/copy"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, copy_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, copy_approval)
                .json(&json!({ "src_path": "/tmp/b.txt", "dst_path": "/tmp/c.txt" }))
                .send()
                .await
                .unwrap();
            assert_eq!(copy_resp.status(), StatusCode::OK);

            // 1e. POST /files/chmod: Operator MUST get 403; Admin + Step-Up + 4-Eyes gets 200
            let chmod_op_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/chmod"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "path": "/tmp/c.txt", "mode": 0o640 }))
                .send()
                .await
                .unwrap();
            assert_eq!(chmod_op_resp.status(), StatusCode::FORBIDDEN);

            let chmod_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({ "op": "chmod", "node_id": node_id, "path": "/tmp/c.txt", "mode": 0o640 }),
            )
            .await;
            let chmod_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target).await;
            let chmod_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/chmod"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, chmod_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, chmod_approval)
                .json(&json!({ "path": "/tmp/c.txt", "mode": 0o640 }))
                .send()
                .await
                .unwrap();
            assert_eq!(chmod_resp.status(), StatusCode::OK);

            // 1f. POST /files/compress (Admin + Step-Up + 4-Eyes parity)
            let comp_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "compress",
                    "node_id": node_id,
                    "source_paths": ["/tmp/c.txt"],
                    "archive_path": "/tmp/bundle.tar.gz",
                    "overwrite": false,
                }),
            )
            .await;
            let comp_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target)
                    .await;
            let comp_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/compress"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, comp_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, comp_approval)
                .json(&json!({
                    "source_paths": ["/tmp/c.txt"],
                    "archive_path": "/tmp/bundle.tar.gz",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(comp_resp.status(), StatusCode::OK);

            // 1g. POST /files/extract: Operator 403; Admin + Step-Up + 4-Eyes 200
            let ext_op_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/extract"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "archive_path": "/tmp/bundle.tar.gz",
                    "destination_dir": "/tmp/out",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(ext_op_resp.status(), StatusCode::FORBIDDEN);

            let ext_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_FILE_MUTATE,
                &target,
                json!({
                    "op": "extract",
                    "node_id": node_id,
                    "archive_path": "/tmp/bundle.tar.gz",
                    "destination_dir": "/tmp/out",
                    "overwrite": false,
                }),
            )
            .await;
            let ext_su =
                mint_bound_step_up_token(&state, ws, admin1, ACTION_HOST_FILE_MUTATE, &target).await;
            let ext_resp = client
                .post(format!("{base}/api/v1/hosts/{node_id}/files/extract"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, ext_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, ext_approval)
                .json(&json!({
                    "archive_path": "/tmp/bundle.tar.gz",
                    "destination_dir": "/tmp/out",
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(ext_resp.status(), StatusCode::OK);

            // Verify all 5 audit actions landed in PG16 audit_events
            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            let actions: Vec<String> = sqlx::query_scalar(
                "SELECT action FROM audit_events WHERE workspace_id = $1 AND action LIKE 'host.file.%'",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            for expected in [
                "host.file.moved",
                "host.file.copied",
                "host.file.chmod",
                "host.file.compressed",
                "host.file.extracted",
            ] {
                assert!(
                    actions.iter().any(|a| a == expected),
                    "missing audit action {expected} in {actions:?}"
                );
            }

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), cleanup_ws, cleanup_users),
    )
    .await;
}

/// 2. Docker pause/unpause/stats/recreate/volume usage/network detail + Compose restart/down-guard + K8s logs & ConfigMaps.
#[tokio::test]
async fn t2_docker_workbench_recreate_compose_and_k8s_configmaps_logs() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig, app) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let oper = UserId::new_v4();
    let viewer = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&mig, ws, admin1, &format!("da1_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, admin2, &format!("da2_{ws}@test.local"), "admin")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, oper, &format!("dop_{ws}@test.local"), "operator")
                .await
                .unwrap();
            setup_user_and_member(&mig, ws, viewer, &format!("dvw_{ws}@test.local"), "viewer")
                .await
                .unwrap();

            let state = build_s6b_test_state(app.clone(), &app_url, true);
            let admin1_jwt = create_test_session_jwt(&mig, &state, ws, admin1).await;
            let admin2_jwt = create_test_session_jwt(&mig, &state, ws, admin2).await;
            let oper_jwt = create_test_session_jwt(&mig, &state, ws, oper).await;
            let viewer_jwt = create_test_session_jwt(&mig, &state, ws, viewer).await;

            let (node_id, agent_token) =
                create_test_node(&app, ws, "docker-wb-1", RuntimeKind::Docker, false)
                    .await
                    .unwrap();

            // Seed real loopback K8s wire server for pod logs (`previous`/`timestamps`) & ConfigMaps!
            #[derive(Default)]
            struct K8sWireState {
                log_query: Option<String>,
                cm_data: BTreeMap<String, String>,
            }
            let k8s_state = Arc::new(Mutex::new(K8sWireState {
                log_query: None,
                cm_data: BTreeMap::from([("LOG_LEVEL".to_owned(), "info".to_owned())]),
            }));
            let k8s_router = Router::new()
                .route(
                    "/api/v1/namespaces/{ns}/pods/{pod}/log",
                    get(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumQuery(q): AxumQuery<BTreeMap<String, String>>| async move {
                        let rendered = q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
                        st.lock().unwrap().log_query = Some(rendered);
                        "previous-pod-crash-line\n"
                    }),
                )
                .route(
                    "/api/v1/namespaces/{ns}/configmaps",
                    get(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumPath(ns): AxumPath<String>| async move {
                        let data = st.lock().unwrap().cm_data.clone();
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "ConfigMapList",
                            "items": [{
                                "apiVersion": "v1",
                                "kind": "ConfigMap",
                                "metadata": { "name": "app-cfg", "namespace": ns, "resourceVersion": "7" },
                                "data": data,
                            }]
                        }))
                    }),
                )
                .route(
                    "/api/v1/namespaces/{ns}/configmaps/{name}",
                    get(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumPath((ns, name)): AxumPath<(String, String)>| async move {
                        let data = st.lock().unwrap().cm_data.clone();
                        Json(json!({
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "metadata": { "name": name, "namespace": ns, "resourceVersion": "7" },
                            "data": data,
                        }))
                    })
                    .put(|AxumState(st): AxumState<Arc<Mutex<K8sWireState>>>, AxumPath((ns, name)): AxumPath<(String, String)>, Json(mut body): Json<Value>| async move {
                        let mut next = BTreeMap::new();
                        if let Some(obj) = body.get("data").and_then(Value::as_object) {
                            for (k, v) in obj {
                                if let Some(s) = v.as_str() {
                                    next.insert(k.clone(), s.to_owned());
                                }
                            }
                        }
                        st.lock().unwrap().cm_data = next;
                        body["metadata"]["namespace"] = json!(ns);
                        body["metadata"]["name"] = json!(name);
                        body["metadata"]["resourceVersion"] = json!("8");
                        Json(body)
                    }),
                )
                .with_state(k8s_state.clone());

            let shutdown = CancellationToken::new();
            let (k8s_addr, k8s_h) = spawn_http_server(k8s_router, shutdown.clone()).await;
            let cluster_id = ClusterId::new_v4();
            let k8s_tok = format!("{}{}", concat!("k8s_test_", "bearer_"), Uuid::new_v4().simple());
            seed_mock_k8s_cluster(&app, &state, ws, cluster_id, "test-eks", k8s_addr, &k8s_tok).await;

            let (addr, srv_h) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
            let base = format!("http://{addr}");
            let trace = Arc::new(Mutex::new(PeerTrace::default()));
            let peer_h = spawn_workbench_agent_peer(
                format!("ws://{addr}/api/v1/agents/tunnel"),
                agent_token,
                None,
                trace.clone(),
                shutdown.clone(),
            )
            .await;

            let client = Client::new();
            wait_node_online(&client, &base, &admin1_jwt, ws, node_id).await;

            // 2a. Pause / Unpause / Stats
            let pause_r = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/pause?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(pause_r.status(), StatusCode::OK);
            let pause_v: Value = pause_r.json().await.unwrap();
            assert_eq!(pause_v["data"]["status"], "paused");

            let unpause_r = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/unpause?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(unpause_r.status(), StatusCode::OK);
            let unpause_v: Value = unpause_r.json().await.unwrap();
            assert_eq!(unpause_v["data"]["status"], "running");

            let stats_r = client
                .get(format!("{base}/api/v1/workloads/docker/containers/web-1/stats?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(stats_r.status(), StatusCode::OK);
            let stats_v: Value = stats_r.json().await.unwrap();
            assert_eq!(stats_v["data"]["container_id"], "web-1");

            // 2b. Recreate w/ allow_privileged_ports: Operator 403; Admin + Step-Up + 4-Eyes 200
            let rec_op = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/recreate?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({
                    "allow_privileged_ports": true,
                    "port_bindings": [{ "host_ip": "127.0.0.1", "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(rec_op.status(), StatusCode::FORBIDDEN);

            let rec_target = format!("{node_id}:web-1");
            let rec_approval = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_DOCKER_CONTAINER_BIND_MOUNT,
                &rec_target,
                json!({
                    "node_id": node_id,
                    "container_id": "web-1",
                    "new_image": "nginx:1.27-alpine",
                    "pull_image": true,
                    "stop_timeout_secs": 10,
                    "registry_id": null,
                    "allow_bind_mounts": false,
                    "allow_privileged_ports": true,
                    "env_override_keys": ["APP_MODE"],
                    "env_overrides_sha256": sha256_hex(b"APP_MODE=prod\n"),
                    "port_bindings": [{ "host_ip": "127.0.0.1", "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                    "restart_policy": "unless_stopped",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                }),
            )
            .await;
            let rec_su = mint_bound_step_up_token(
                &state,
                ws,
                admin1,
                ACTION_DOCKER_CONTAINER_BIND_MOUNT,
                &rec_target,
            )
            .await;
            let rec_admin = client
                .post(format!("{base}/api/v1/workloads/docker/containers/web-1/recreate?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, rec_su)
                .header(&X_APPROVAL_REQUEST_ID_HEADER, rec_approval)
                .json(&json!({
                    "new_image": "nginx:1.27-alpine",
                    "allow_privileged_ports": true,
                    "env_overrides": [{ "key": "APP_MODE", "value": "prod" }],
                    "port_bindings": [{ "host_ip": "127.0.0.1", "host_port": 80, "container_port": 8080, "protocol": "tcp" }],
                    "restart_policy": "unless_stopped",
                    "memory_mb": 512,
                    "cpu_millicores": 1000,
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(rec_admin.status(), StatusCode::OK);
            assert!(trace.lock().unwrap().saw_recreate_priv_ports);
            assert_eq!(trace.lock().unwrap().saw_recreate_mem_mb, Some(512));

            // 2c. Volume usage & Network detail
            let vol_r = client
                .get(format!("{base}/api/v1/workloads/docker/volumes/pgdata/usage?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(vol_r.status(), StatusCode::OK);
            let vol_v: Value = vol_r.json().await.unwrap();
            assert_eq!(vol_v["data"]["name"], "pgdata");

            let net_r = client
                .get(format!("{base}/api/v1/workloads/docker/networks/app-net/detail?node_id={node_id}"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(net_r.status(), StatusCode::OK);
            let net_v: Value = net_r.json().await.unwrap();
            assert_eq!(net_v["data"]["name"], "app-net");

            // 2d. Compose stack restart & service-on-down rejection
            let stack_id = Uuid::new_v4();
            let mut tx = begin_workspace_tx(&app, ws).await.unwrap();
            sqlx::query(
                "INSERT INTO docker_stacks (id, workspace_id, node_id, name, stack_kind, compose_yaml, normalized_spec, spec_sha256, status, services_count) \
                 VALUES ($1, $2, $3, 'demo-stack', 'compose_yaml', $4, $5, $6, 'running', 1)",
            )
            .bind(stack_id)
            .bind(ws.as_uuid())
            .bind(node_id.as_uuid())
            .bind("services:\n  api:\n    image: nginx:1.27\n")
            .bind(json!({ "services": { "api": { "image": "nginx:1.27" } } }))
            .bind(sha256_hex(b"services:\n  api:\n    image: nginx:1.27\n"))
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let restart_r = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/{stack_id}/compose/restart"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "service": "api" }))
                .send()
                .await
                .unwrap();
            assert_eq!(restart_r.status(), StatusCode::OK);
            assert_eq!(
                trace.lock().unwrap().saw_compose_restart_service.as_deref(),
                Some("api")
            );

            let bad_down_r = client
                .post(format!("{base}/api/v1/workloads/docker/stacks/{stack_id}/compose/down"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "service": "api" }))
                .send()
                .await
                .unwrap();
            assert_eq!(bad_down_r.status(), StatusCode::BAD_REQUEST);

            // 2e. K8s Pod Logs (previous=true&timestamps=false) & K8s ConfigMaps list/update
            let logs_r = client
                .get(format!(
                    "{base}/api/v1/workloads/k8s/pods/default/api-0/logs?previous=true&timestamps=false&follow=false&cluster_id={cluster_id}"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(logs_r.status(), StatusCode::OK);
            let sse_text = logs_r.text().await.unwrap();
            assert!(sse_text.contains("previous-pod-crash-line"));
            let seen_q = k8s_state.lock().unwrap().log_query.clone().unwrap_or_default();
            assert!(seen_q.contains("previous=true"), "missing previous=true in {seen_q}");
            assert!(seen_q.contains("timestamps=false"), "missing timestamps=false in {seen_q}");

            let cm_list_r = client
                .get(format!("{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/default/configmaps"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(cm_list_r.status(), StatusCode::OK);
            let cm_list_v: Value = cm_list_r.json().await.unwrap();
            assert_eq!(cm_list_v["data"]["items"][0]["name"], "app-cfg");

            // Viewer forbidden to mutate ConfigMap
            let cm_vw = client
                .put(format!("{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/default/configmaps/app-cfg"))
                .header(header::AUTHORIZATION, format!("Bearer {viewer_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .json(&json!({ "data": { "LOG_LEVEL": "debug" } }))
                .send()
                .await
                .unwrap();
            assert_eq!(cm_vw.status(), StatusCode::FORBIDDEN);

            // Operator + Step-Up updates ConfigMap + writes audit
            let cm_target = format!("{cluster_id}:default:app-cfg");
            let cm_su = mint_bound_step_up_token(
                &state,
                ws,
                oper,
                STEP_UP_K8S_CONFIGMAP_UPDATE,
                &cm_target,
            )
            .await;
            let cm_put_r = client
                .put(format!("{base}/api/v1/workloads/k8s/clusters/{cluster_id}/namespaces/default/configmaps/app-cfg"))
                .header(header::AUTHORIZATION, format!("Bearer {oper_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .header(&X_STEP_UP_TOKEN_HEADER, cm_su)
                .json(&json!({
                    "expected_resource_version": "7",
                    "data": { "LOG_LEVEL": "debug", "FEATURE_X": "on" },
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(cm_put_r.status(), StatusCode::OK);
            let cm_put_v: Value = cm_put_r.json().await.unwrap();
            assert_eq!(cm_put_v["data"]["data"]["LOG_LEVEL"], "debug");

            shutdown.cancel();
            let _ = peer_h.await;
            let _ = srv_h.await;
            let _ = k8s_h.await;
            Ok(())
        },
        || teardown_lifo(mig.clone(), vec![ws], vec![admin1, admin2, oper, viewer]),
    )
    .await;
}
