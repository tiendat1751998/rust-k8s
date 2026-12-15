#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;
mod pg_test_helpers;

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{ErrorCode, TerminalStreamFrame, UserId, ValidatedUnitName, WorkspaceId};
use control_plane::auth::{WorkspaceRole, WsScope};
use control_plane::db::{begin_workspace_tx, verify_workspace_audit_chain};
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::pty_proxy::{
    PtyAuditMeta, build_pty_close_audit, build_pty_open_audit, pty_stream_router_with_timeout,
};
use control_plane::terminal_relay::RelayOutcome;
use control_plane::workloads::docker::DockerWorkloadsAdapter;
use control_plane::{EphemeralTokenPayload, build_router};
use futures_util::{SinkExt, StreamExt};
use host_docker_helpers::{
    agent_cfg, await_ws_close, connect_ws_with_ticket, get_json, get_json_with_ticket, layered_app,
    mk_ticket, post_json, pty_echo_stdin_bytes, pty_test_shell_spec, spawn_agent, spawn_server,
    verify_docker_exec_idle_and_rbac_gates, wait_agent_online,
};
use k8s_agent::dispatcher::AgentDispatcher;
use k8s_agent::docker_ops::DockerOps;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls, live_pg_pools,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::{Value, json};
use sqlx::postgres::PgPoolOptions;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[tokio::test]
async fn validated_unit_name_and_swarm_scale_enforce_strict_bounds() {
    for bad in [
        "",
        ".",
        "..",
        "nginx;id",
        "nginx|cat",
        "$(whoami)",
        "foo/bar",
        "-evil",
        &"x".repeat(129),
    ] {
        assert!(ValidatedUnitName::parse(bad).is_err(), "accepted {bad:?}");
    }

    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("hd-bounds-{ws}"),
                Some((uid, &format!("hd-b-{ws}@example.test"))),
            )
            .await?;
            let state = build_real_test_state(app_pool, base_test_config(&app_url, None));

            for bad_replicas in [-1_i64, 501] {
                let (st, body) = post_json(
                    layered_app(state.clone(), uid, ws, WorkspaceRole::Operator, None),
                    "/api/v1/workloads/swarm/services/web/scale",
                    Some(json!({ "replicas": bad_replicas })),
                    None,
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST);
                assert_eq!(body["error"]["code"], "INVALID_INPUT");
            }

            let (vst, _) = post_json(
                layered_app(state, uid, ws, WorkspaceRole::Viewer, None),
                "/api/v1/workloads/swarm/services/web/scale",
                Some(json!({ "replicas": 2 })),
                None,
            )
            .await;
            assert_eq!(vst, StatusCode::FORBIDDEN);
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn bare_metal_missing_docker_socket_degrades_gracefully_across_rest_and_adapter() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("hd-bm-{ws}"),
                Some((uid, &format!("hd-bm-{ws}@example.test"))),
            )
            .await?;
            let (node_id, token) = create_test_node(
                &app_pool,
                ws,
                "bare-metal-01",
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let state = build_real_test_state(app_pool, base_test_config(&app_url, None));

            let addr =
                spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let disp = Arc::new(AgentDispatcher::from_config_with_docker(
                &agent_cfg(
                    "bare-metal-01",
                    false,
                    &token,
                    &state.command_verify_pubkey_hex(),
                ),
                DockerOps::unavailable(),
            ));
            let agent_shutdown = CancellationToken::new();
            spawn_agent(
                addr,
                token,
                "bare-metal-01",
                false,
                disp,
                agent_shutdown.clone(),
            )
            .await;
            wait_agent_online(&state.tunnel_hub, ws, node_id).await;

            let app = layered_app(state.clone(), uid, ws, WorkspaceRole::Operator, None);

            let (st_c, body_c) = get_json(app.clone(), "/api/v1/workloads/docker/containers").await;
            assert_eq!(st_c, StatusCode::OK);
            assert_eq!(body_c["data"]["docker_available"], false);
            assert_eq!(body_c["data"]["items"], json!([]));

            let (st_s, body_s) = get_json(app.clone(), "/api/v1/workloads/swarm/services").await;
            assert_eq!(st_s, StatusCode::OK);
            assert_eq!(body_s["data"]["swarm_active"], false);
            assert_eq!(body_s["data"]["items"], json!([]));

            let (st_r, err_json) = post_json(
                app,
                &format!("/api/v1/workloads/docker/containers/api-1/restart?node_id={node_id}"),
                None,
                None,
            )
            .await;
            assert_eq!(st_r, StatusCode::BAD_GATEWAY);
            assert_eq!(err_json["error"]["code"], "AGENT_UNREACHABLE");
            assert!(
                err_json["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("RUNTIME_UNAVAILABLE")
            );

            let drain_err = DockerWorkloadsAdapter::new(state.clone())
                .drain_swarm_node(ws, node_id)
                .await
                .unwrap_err();
            assert_eq!(drain_err.code(), ErrorCode::AgentUnreachable);
            assert!(state.tunnel_hub.is_connected_in_workspace(ws, node_id));

            agent_shutdown.cancel();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn triple_gate_pty_matrix_enforces_shell_flag_admin_step_up_and_audit() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let op_id = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("hd-pty-{ws}"),
                Some((admin_id, &format!("hd-adm-{ws}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                op_id,
                &format!("hd-op-{ws}@example.test"),
                "operator",
            )
            .await?;
            let (node_off, _) =
                create_test_node(&app_pool, ws, "host-off", RuntimeKind::BareMetal, false).await?;
            let (node_on, tok_on) =
                create_test_node(&app_pool, ws, "host-on", RuntimeKind::BareMetal, true).await?;

            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), Arc::clone(&cfg));

            let meta = PtyAuditMeta {
                request_id: Some(Uuid::new_v4()),
                ip_addr: None,
            };
            let target_str = node_on.to_string();
            let open_evt = build_pty_open_audit(ws, admin_id, meta, node_on, &target_str);
            assert!(open_evt.step_up && open_evt.action == "host.pty.opened");
            let close_evt = build_pty_close_audit(
                ws,
                admin_id,
                meta,
                node_on,
                &target_str,
                RelayOutcome {
                    duration_secs: 12,
                    exit_code: 0,
                },
            );
            assert!(close_evt.step_up && close_evt.action == "host.pty.closed");
            assert_eq!(
                (
                    &close_evt.metadata["duration_secs"],
                    &close_evt.metadata["exit_code"]
                ),
                (&json!(12), &json!(0))
            );

            let ws_srv_addr =
                spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let mut disp = AgentDispatcher::from_config_with_docker(
                &agent_cfg("host-on", true, &tok_on, &state.command_verify_pubkey_hex()),
                DockerOps::unavailable(),
            );
            disp.pty_command_override = Some(pty_test_shell_spec(5));
            let agent_shutdown = CancellationToken::new();
            spawn_agent(
                ws_srv_addr,
                tok_on,
                "host-on",
                true,
                Arc::new(disp),
                agent_shutdown.clone(),
            )
            .await;
            wait_agent_online(&state.tunnel_hub, ws, node_on).await;

            // Gate 1: host_shell_enabled == false -> 403 HOST_SHELL_DISABLED
            let node_off_s = node_off.to_string();
            let node_on_s = node_on.to_string();
            let t1 = mk_ticket(&state, admin_id, ws, WsScope::Pty, true, Some(&node_off_s)).await;
            let (st1, j1) = get_json_with_ticket(
                layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None),
                &format!("/api/v1/hosts/{node_off}/pty?workspace_id={ws}"),
                &t1,
            )
            .await;
            assert_eq!(
                (st1, j1["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("HOST_SHELL_DISABLED"))
            );

            // Gate 2: operator -> 403 FORBIDDEN (on ws-ticket & /pty)
            let (st_op, _) = post_json(
                layered_app(state.clone(), op_id, ws, WorkspaceRole::Operator, None),
                "/api/v1/auth/ws-ticket",
                Some(json!({ "scope": "pty", "target_id": &node_on_s })),
                None,
            )
            .await;
            assert_eq!(st_op, StatusCode::FORBIDDEN);

            let t2 = mk_ticket(&state, op_id, ws, WsScope::Pty, true, Some(&node_on_s)).await;
            let (st2, j2) = get_json_with_ticket(
                layered_app(state.clone(), op_id, ws, WorkspaceRole::Operator, None),
                &format!("/api/v1/hosts/{node_on}/pty?workspace_id={ws}"),
                &t2,
            )
            .await;
            assert_eq!(
                (st2, j2["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
            );

            // Gate 3: admin without step-up -> 403 STEP_UP_REQUIRED (on ws-ticket & /pty)
            let (st3a, j3a) = post_json(
                layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None),
                "/api/v1/auth/ws-ticket",
                Some(json!({ "scope": "pty", "target_id": &node_on_s })),
                None,
            )
            .await;
            assert_eq!(
                (st3a, j3a["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
            );

            let t3 = mk_ticket(&state, admin_id, ws, WsScope::Pty, false, Some(&node_on_s)).await;
            let (st3b, j3b) = get_json_with_ticket(
                layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None),
                &format!("/api/v1/hosts/{node_on}/pty?workspace_id={ws}"),
                &t3,
            )
            .await;
            assert_eq!(
                (st3b, j3b["error"]["code"].as_str()),
                (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
            );

            // Query-param ?ticket= must be strictly rejected with 401
            let t_q = mk_ticket(&state, admin_id, ws, WsScope::Pty, true, Some(&node_on_s)).await;
            let (st_q, _) = get_json(
                layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None),
                &format!("/api/v1/hosts/{node_on}/pty?ticket={t_q}&workspace_id={ws}"),
            )
            .await;
            assert_eq!(st_q, StatusCode::UNAUTHORIZED);

            // Gate 4a: fail-closed production PostgreSQL audit — closed PG pool aborts WS immediately
            let fail_t =
                mk_ticket(&state, admin_id, ws, WsScope::Pty, true, Some(&node_on_s)).await;
            let closed_pool = PgPoolOptions::new()
                .max_connections(1)
                .connect(&app_url)
                .await
                .unwrap();
            let mut fail_state = build_real_test_state(closed_pool.clone(), Arc::clone(&cfg));
            fail_state.tunnel_hub = Arc::clone(&state.tunnel_hub);
            let fail_app = layered_app(fail_state, admin_id, ws, WorkspaceRole::Admin, None);
            let fail_addr = spawn_server(fail_app, state.shutdown.child_token()).await;
            closed_pool.close().await;
            let err_or_ws = tokio_tungstenite::connect_async({
                let mut req = tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(
                    format!("ws://{fail_addr}/api/v1/hosts/{node_on}/pty?workspace_id={ws}"),
                )
                .unwrap();
                req.headers_mut().insert(
                    "sec-websocket-protocol",
                    format!("k8sagents-v1, k8sagents-ticket.{fail_t}")
                        .parse()
                        .unwrap(),
                );
                req
            })
            .await;
            assert!(
                err_or_ws.is_err(),
                "expected fail-closed HTTP rejection when PG pool is closed"
            );

            // Gate 4b: all 3 gates pass via POST /api/v1/auth/ws-ticket -> live WS PTY I/O + real PG open/close audit
            let step_tok = format!("sup-valid-{ws}");
            state
                .ephemeral_tokens
                .insert_async(
                    &step_tok,
                    EphemeralTokenPayload::step_up_with_binding(
                        admin_id,
                        ws,
                        Uuid::new_v4(),
                        Some(
                            control_plane::auth::step_up_handlers::step_up_binding_sha256(
                                "host.pty", &node_on_s,
                            ),
                        ),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let app_admin = layered_app(
                state.clone(),
                admin_id,
                ws,
                WorkspaceRole::Admin,
                Some(pty_stream_router_with_timeout(Duration::from_secs(30))),
            );
            let (st_t, t_body) = post_json(
                app_admin.clone(),
                "/api/v1/auth/ws-ticket",
                Some(json!({ "scope": "pty", "target_id": &node_on_s })),
                Some(&step_tok),
            )
            .await;
            assert_eq!(st_t, StatusCode::OK);
            let ticket = t_body["data"]["ticket"].as_str().unwrap().to_owned();

            let pty_addr = spawn_server(app_admin.clone(), state.shutdown.child_token()).await;
            let mut pty_ws = connect_ws_with_ticket(
                format!("ws://{pty_addr}/api/v1/hosts/{node_on}/pty?workspace_id={ws}"),
                &ticket,
            )
            .await;

            let (replay_st, _) = get_json_with_ticket(
                app_admin,
                &format!("/api/v1/hosts/{node_on}/pty?workspace_id={ws}"),
                &ticket,
            )
            .await;
            assert_eq!(replay_st, StatusCode::UNAUTHORIZED);

            let resize = serde_json::to_string(&TerminalStreamFrame::Resize {
                cols: 120,
                rows: 36,
            })
            .unwrap();
            pty_ws.send(Message::Text(resize.into())).await.unwrap();
            let stdin = serde_json::to_string(&TerminalStreamFrame::Stdin {
                data_b64: B64.encode(pty_echo_stdin_bytes("pty-ok password=verysecret")),
            })
            .unwrap();
            pty_ws.send(Message::Text(stdin.into())).await.unwrap();

            let mut out = String::new();
            tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(Ok(Message::Text(txt))) = pty_ws.next().await {
                    if let Ok(TerminalStreamFrame::Stdout { data_b64 }) =
                        serde_json::from_str::<TerminalStreamFrame>(&txt)
                    {
                        let bytes = B64.decode(&data_b64).unwrap();
                        out.push_str(&String::from_utf8_lossy(&bytes));
                        if out.contains("pty-ok") {
                            break;
                        }
                    }
                }
            })
            .await
            .unwrap();
            assert!(
                out.contains("pty-ok") && !out.contains("verysecret"),
                "got: {out:?}"
            );

            let _ = pty_ws.close(None).await;
            drop(pty_ws);
            let audits = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                    let rows: Vec<(String, bool, Value)> = sqlx::query_as(
                        "SELECT action, step_up, metadata FROM audit_events \
                         WHERE workspace_id = $1 AND action IN ('host.pty.opened', 'host.pty.closed') \
                         ORDER BY chain_seq ASC",
                    )
                    .bind(ws.as_uuid())
                    .fetch_all(&mut *tx)
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    if rows.len() >= 2 {
                        break rows;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(audits[0].0, "host.pty.opened");
            assert!(audits[0].1);
            assert_eq!(audits[1].0, "host.pty.closed");
            assert!(audits[1].1 && audits[1].2.get("duration_secs").is_some());
            let mut vtx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let verified =
                verify_workspace_audit_chain(&mut vtx, state.audit_chain_key.as_bytes(), ws)
                    .await
                    .unwrap()
                    .verified;
            vtx.commit().await.unwrap();
            assert!(verified);

            agent_shutdown.cancel();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![admin_id, op_id]),
    )
    .await;
}

#[tokio::test]
async fn pty_max_duration_exec_idle_timeout_and_ws_close_reap_children() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let op_id = UserId::new_v4();
    let viewer_id = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("hd-life-{ws}"),
                Some((admin_id, &format!("hd-ladm-{ws}@example.test"))),
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                op_id,
                &format!("hd-lop-{ws}@example.test"),
                "operator",
            )
            .await?;
            setup_user_and_member(
                &migrator_pool,
                ws,
                viewer_id,
                &format!("hd-lvw-{ws}@example.test"),
                "viewer",
            )
            .await?;
            let (node_id, tok) =
                create_test_node(&app_pool, ws, "host-life", RuntimeKind::BareMetal, true).await?;
            let (exec_node_id, tok_e) =
                create_test_node(&app_pool, ws, "docker-exec-01", RuntimeKind::Docker, false)
                    .await?;
            let cfg = base_test_config(&app_url, None);
            let state = build_real_test_state(app_pool.clone(), Arc::clone(&cfg));

            let tunnel_addr =
                spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let mut disp = AgentDispatcher::from_config_with_docker(
                &agent_cfg("host-life", true, &tok, &state.command_verify_pubkey_hex()),
                DockerOps::unavailable(),
            );
            disp.pty_command_override = Some(pty_test_shell_spec(60));
            let sh = CancellationToken::new();
            spawn_agent(
                tunnel_addr,
                tok,
                "host-life",
                true,
                Arc::new(disp),
                sh.clone(),
            )
            .await;
            wait_agent_online(&state.tunnel_hub, ws, node_id).await;

            // 1) PTY max_duration (250ms) terminates session and closes WS
            let short_pty = layered_app(
                state.clone(),
                admin_id,
                ws,
                WorkspaceRole::Admin,
                Some(pty_stream_router_with_timeout(Duration::from_millis(250))),
            );
            let node_s = node_id.to_string();
            let pty_srv = spawn_server(short_pty, state.shutdown.child_token()).await;
            let t1 = mk_ticket(&state, admin_id, ws, WsScope::Pty, true, Some(&node_s)).await;
            let mut ws1 = connect_ws_with_ticket(
                format!("ws://{pty_srv}/api/v1/hosts/{node_id}/pty?workspace_id={ws}"),
                &t1,
            )
            .await;
            let t_start = Instant::now();
            await_ws_close(&mut ws1).await;
            assert!(t_start.elapsed() < Duration::from_secs(3));

            // 2) Client WS disconnect on long-lived child completes immediately
            let long_pty = layered_app(
                state.clone(),
                admin_id,
                ws,
                WorkspaceRole::Admin,
                Some(pty_stream_router_with_timeout(Duration::from_secs(60))),
            );
            let long_srv = spawn_server(long_pty, state.shutdown.child_token()).await;
            let t2 = mk_ticket(&state, admin_id, ws, WsScope::Pty, true, Some(&node_s)).await;
            let mut ws2 = connect_ws_with_ticket(
                format!("ws://{long_srv}/api/v1/hosts/{node_id}/pty?workspace_id={ws}"),
                &t2,
            )
            .await;
            let close_t = Instant::now();
            ws2.close(None).await.unwrap();
            drop(ws2);
            assert!(close_t.elapsed() < Duration::from_secs(2));
            sh.cancel();

            // 3) ExecContainer WS idle timeout (250ms) + Viewer 403 FORBIDDEN + real bollard HTTP Docker Engine check
            verify_docker_exec_idle_and_rbac_gates(
                app_pool,
                cfg,
                ws,
                viewer_id,
                op_id,
                exec_node_id,
                tok_e,
            )
            .await;
            state.shutdown.cancel();
            Ok(())
        },
        || {
            teardown_lifo(
                cleanup_pool.clone(),
                vec![ws],
                vec![admin_id, op_id, viewer_id],
            )
        },
    )
    .await;
}
