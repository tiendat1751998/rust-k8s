#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{ErrorCode, TerminalStreamFrame, UserId, ValidatedUnitName, WorkspaceId};
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::{WorkspaceRole, WsScope};
use control_plane::inventory::InMemoryNodeStore;
use control_plane::inventory::pty_proxy::{
    InMemoryAuditCollector, PtyAuditBackend, PtyAuditMeta, build_pty_close_audit,
    build_pty_open_audit, pty_stream_router_with_options,
};
use control_plane::terminal_relay::RelayOutcome;
use control_plane::workloads::docker::{DockerWorkloadsAdapter, exec_stream_router_with_timeout};
use control_plane::{EphemeralTokenPayload, build_router};
use futures_util::{SinkExt, StreamExt};
use host_docker_helpers::{
    MockExecAgent, agent_cfg, await_ws_close, connect_ws, get_json, layered_app, make_state,
    post_json, pty_echo_stdin_bytes, pty_test_shell_spec, seed_node, spawn_agent, spawn_server,
    wait_agent_online,
};
use k8s_agent::dispatcher::AgentDispatcher;
use k8s_agent::docker_ops::DockerOps;
use serde_json::json;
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

    let store = Arc::new(InMemoryNodeStore::new());
    let state = make_state(store);
    let ws = WorkspaceId::default_workspace();
    let uid = UserId::new_v4();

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
}

#[tokio::test]
async fn bare_metal_missing_docker_socket_degrades_gracefully_across_rest_and_adapter() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::default_workspace();
    let (node_id, token) = seed_node(&store, ws, "bare-metal-01", false);
    let state = make_state(store);
    let uid = UserId::new_v4();

    let addr = spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;
    let disp = Arc::new(AgentDispatcher::from_config_with_docker(
        &agent_cfg("bare-metal-01", false),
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
}

#[tokio::test]
async fn triple_gate_pty_matrix_enforces_shell_flag_admin_step_up_and_audit() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::default_workspace();
    let (node_off, _) = seed_node(&store, ws, "host-off", false);
    let (node_on, tok_on) = seed_node(&store, ws, "host-on", true);
    let state = make_state(store);
    let admin_id = UserId::new_v4();
    let op_id = UserId::new_v4();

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
    assert_eq!(close_evt.metadata["duration_secs"], 12);
    assert_eq!(close_evt.metadata["exit_code"], 0);

    let ws_srv_addr = spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;
    let mut disp = AgentDispatcher::from_config_with_docker(
        &agent_cfg("host-on", true),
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
    let t1 = issue_ws_ticket(&state, admin_id, false, ws, None, WsScope::Pty, true).unwrap();
    let (st1, j1) = get_json(
        layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None),
        &format!("/api/v1/hosts/{node_off}/pty?ticket={t1}&workspace_id={ws}"),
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
        Some(json!({ "scope": "pty" })),
        None,
    )
    .await;
    assert_eq!(st_op, StatusCode::FORBIDDEN);

    let t2 = issue_ws_ticket(&state, op_id, false, ws, None, WsScope::Pty, true).unwrap();
    let (st2, j2) = get_json(
        layered_app(state.clone(), op_id, ws, WorkspaceRole::Operator, None),
        &format!("/api/v1/hosts/{node_on}/pty?ticket={t2}&workspace_id={ws}"),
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
        Some(json!({ "scope": "pty" })),
        None,
    )
    .await;
    assert_eq!(
        (st3a, j3a["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
    );

    let t3 = issue_ws_ticket(&state, admin_id, false, ws, None, WsScope::Pty, false).unwrap();
    let (st3b, j3b) = get_json(
        layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None),
        &format!("/api/v1/hosts/{node_on}/pty?ticket={t3}&workspace_id={ws}"),
    )
    .await;
    assert_eq!(
        (st3b, j3b["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
    );

    // Gate 4a: fail-closed production PostgreSQL audit — unreachable PG aborts WS immediately without relay
    let fail_app = layered_app(state.clone(), admin_id, ws, WorkspaceRole::Admin, None);
    let fail_addr = spawn_server(fail_app, state.shutdown.child_token()).await;
    let fail_t = issue_ws_ticket(&state, admin_id, false, ws, None, WsScope::Pty, true).unwrap();
    let mut fail_ws = connect_ws(format!(
        "ws://{fail_addr}/api/v1/hosts/{node_on}/pty?ticket={fail_t}&workspace_id={ws}"
    ))
    .await;
    let fail_msg = tokio::time::timeout(Duration::from_secs(3), fail_ws.next())
        .await
        .unwrap();
    assert!(
        matches!(fail_msg, None | Some(Ok(Message::Close(_))) | Some(Err(_))),
        "expected fail-closed close when host.pty.opened audit cannot persist, got: {fail_msg:?}"
    );

    // Gate 4b: all 3 gates pass via POST /api/v1/auth/ws-ticket -> live WS PTY I/O + open/close audit
    let audit_sink: InMemoryAuditCollector = Arc::default();
    state
        .ephemeral_tokens
        .insert(
            "sup-valid-admin",
            EphemeralTokenPayload::step_up(admin_id, ws, Uuid::new_v4()),
            Duration::from_secs(30),
        )
        .unwrap();
    let app_admin = layered_app(
        state.clone(),
        admin_id,
        ws,
        WorkspaceRole::Admin,
        Some(pty_stream_router_with_options(
            Duration::from_secs(30),
            PtyAuditBackend::InMemory(audit_sink.clone()),
        )),
    );
    let (st_t, t_body) = post_json(
        app_admin.clone(),
        "/api/v1/auth/ws-ticket",
        Some(json!({ "scope": "pty" })),
        Some("sup-valid-admin"),
    )
    .await;
    assert_eq!(st_t, StatusCode::OK);
    let ticket = t_body["data"]["ticket"].as_str().unwrap().to_owned();

    let pty_addr = spawn_server(app_admin.clone(), state.shutdown.child_token()).await;
    let mut pty_ws = connect_ws(format!(
        "ws://{pty_addr}/api/v1/hosts/{node_on}/pty?ticket={ticket}&workspace_id={ws}"
    ))
    .await;

    let (replay_st, _) = get_json(
        app_admin,
        &format!("/api/v1/hosts/{node_on}/pty?ticket={ticket}&workspace_id={ws}"),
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
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if audit_sink.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    let audits = audit_sink.lock().unwrap();
    assert_eq!(audits[0].action, "host.pty.opened");
    assert!(audits[0].step_up);
    assert_eq!(audits[1].action, "host.pty.closed");
    assert!(audits[1].step_up && audits[1].metadata.get("duration_secs").is_some());

    agent_shutdown.cancel();
    state.shutdown.cancel();
}

#[tokio::test]
async fn pty_max_duration_exec_idle_timeout_and_ws_close_reap_children() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::default_workspace();
    let (node_id, tok) = seed_node(&store, ws, "host-life", true);
    let state = make_state(store);
    let admin_id = UserId::new_v4();

    let tunnel_addr = spawn_server(build_router(state.clone()), state.shutdown.child_token()).await;
    let mut disp = AgentDispatcher::from_config_with_docker(
        &agent_cfg("host-life", true),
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
        Some(pty_stream_router_with_options(
            Duration::from_millis(250),
            PtyAuditBackend::InMemory(Arc::default()),
        )),
    );
    let pty_srv = spawn_server(short_pty, state.shutdown.child_token()).await;
    let t1 = issue_ws_ticket(&state, admin_id, false, ws, None, WsScope::Pty, true).unwrap();
    let mut ws1 = connect_ws(format!(
        "ws://{pty_srv}/api/v1/hosts/{node_id}/pty?ticket={t1}&workspace_id={ws}"
    ))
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
        Some(pty_stream_router_with_options(
            Duration::from_secs(60),
            PtyAuditBackend::InMemory(Arc::default()),
        )),
    );
    let long_srv = spawn_server(long_pty, state.shutdown.child_token()).await;
    let t2 = issue_ws_ticket(&state, admin_id, false, ws, None, WsScope::Pty, true).unwrap();
    let mut ws2 = connect_ws(format!(
        "ws://{long_srv}/api/v1/hosts/{node_id}/pty?ticket={t2}&workspace_id={ws}"
    ))
    .await;
    let close_t = Instant::now();
    ws2.close(None).await.unwrap();
    drop(ws2);
    assert!(close_t.elapsed() < Duration::from_secs(2));
    sh.cancel();

    // 3) ExecContainer WS idle timeout (250ms) + Viewer 403 FORBIDDEN check
    let exec_closed = Arc::new(AtomicBool::new(false));
    let store2 = Arc::new(InMemoryNodeStore::new());
    let (node_e, tok_e) = seed_node(&store2, ws, "docker-exec-01", false);
    let state2 = make_state(store2);
    let t_srv2 = spawn_server(build_router(state2.clone()), state2.shutdown.child_token()).await;
    let sh2 = CancellationToken::new();
    spawn_agent(
        t_srv2,
        tok_e,
        "docker-exec-01",
        false,
        Arc::new(MockExecAgent {
            closed_flag: exec_closed.clone(),
        }),
        sh2.clone(),
    )
    .await;
    wait_agent_online(&state2.tunnel_hub, ws, node_e).await;

    let vt = issue_ws_ticket(&state2, admin_id, false, ws, None, WsScope::Exec, false).unwrap();
    let (v_st, _) = get_json(
        layered_app(
            state2.clone(),
            admin_id,
            ws,
            WorkspaceRole::Viewer,
            Some(exec_stream_router_with_timeout(Duration::from_millis(250))),
        ),
        &format!(
            "/api/v1/workloads/docker/containers/c1/exec?ticket={vt}&workspace_id={ws}&node_id={node_e}"
        ),
    )
    .await;
    assert_eq!(v_st, StatusCode::FORBIDDEN);

    let op_exec = layered_app(
        state2.clone(),
        admin_id,
        ws,
        WorkspaceRole::Operator,
        Some(exec_stream_router_with_timeout(Duration::from_millis(250))),
    );
    let exec_srv = spawn_server(op_exec, state2.shutdown.child_token()).await;
    let et = issue_ws_ticket(&state2, admin_id, false, ws, None, WsScope::Exec, false).unwrap();
    let mut exec_ws = connect_ws(format!(
        "ws://{exec_srv}/api/v1/workloads/docker/containers/c1/exec?ticket={et}&workspace_id={ws}&node_id={node_e}"
    ))
    .await;

    await_ws_close(&mut exec_ws).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !exec_closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    sh2.cancel();
    state.shutdown.cancel();
    state2.shutdown.cancel();
}
