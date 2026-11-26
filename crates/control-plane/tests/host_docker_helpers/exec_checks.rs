use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::http::StatusCode;
use common::{UserId, WorkspaceId};
use control_plane::auth::{WorkspaceRole, WsScope};
use control_plane::inventory::InMemoryNodeStore;
use control_plane::workloads::docker::exec_stream_router_with_timeout;
use tokio_util::sync::CancellationToken;

use super::{
    MockExecAgent, await_ws_close, connect_ws_with_ticket, get_json_with_ticket, layered_app,
    make_state, mk_ticket, seed_node, spawn_agent, spawn_server, wait_agent_online,
};
use control_plane::build_router;

pub async fn verify_docker_exec_idle_and_rbac_gates(ws: WorkspaceId, admin_id: UserId) {
    let exec_closed = Arc::new(AtomicBool::new(false));
    let store2 = Arc::new(InMemoryNodeStore::new());
    let (node_e, tok_e) = seed_node(&store2, ws, "docker-exec-01", false);
    let state2 = make_state(store2);
    let t_srv2 = spawn_server(build_router(state2.clone()), state2.shutdown.child_token()).await;
    let sh2 = CancellationToken::new();
    let handler = Arc::new(MockExecAgent {
        closed_flag: exec_closed.clone(),
    });
    spawn_agent(t_srv2, tok_e, "docker-exec-01", false, handler, sh2.clone()).await;
    wait_agent_online(&state2.tunnel_hub, ws, node_e).await;

    let exec_url =
        format!("/api/v1/workloads/docker/containers/c1/exec?workspace_id={ws}&node_id={node_e}");
    let exec_opt = || Some(exec_stream_router_with_timeout(Duration::from_millis(250)));

    let vt = mk_ticket(&state2, admin_id, ws, WsScope::Exec, true, Some("c1")).await;
    let (v_st, _) = get_json_with_ticket(
        layered_app(
            state2.clone(),
            admin_id,
            ws,
            WorkspaceRole::Viewer,
            exec_opt(),
        ),
        &exec_url,
        &vt,
    )
    .await;
    assert_eq!(v_st, StatusCode::FORBIDDEN);

    let no_su = mk_ticket(&state2, admin_id, ws, WsScope::Exec, false, Some("c1")).await;
    let (su_st, su_j) = get_json_with_ticket(
        layered_app(
            state2.clone(),
            admin_id,
            ws,
            WorkspaceRole::Operator,
            exec_opt(),
        ),
        &exec_url,
        &no_su,
    )
    .await;
    assert_eq!(
        (su_st, su_j["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
    );

    let op_exec = layered_app(
        state2.clone(),
        admin_id,
        ws,
        WorkspaceRole::Operator,
        exec_opt(),
    );
    let exec_srv = spawn_server(op_exec, state2.shutdown.child_token()).await;
    let et = mk_ticket(&state2, admin_id, ws, WsScope::Exec, true, Some("c1")).await;
    let mut exec_ws = connect_ws_with_ticket(format!("ws://{exec_srv}{exec_url}"), &et).await;
    await_ws_close(&mut exec_ws).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !exec_closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    sh2.cancel();
    state2.shutdown.cancel();
}
