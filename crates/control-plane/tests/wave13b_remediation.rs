#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;
mod k8s_test_helpers;

use std::sync::Arc;
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use common::{ErrorCode, UserId, WorkspaceId};
use control_plane::EphemeralTokenPayload;
use control_plane::approvals::ACTION_BACKUP_RESTORE;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::auth::{StepUpVerified, WorkspaceRole, WsScope};
use control_plane::inventory::InMemoryNodeStore;
use control_plane::workloads::docker::exec_stream_router_with_timeout;
use control_plane::workloads::k8s::K8sTestOverride;
use host_docker_helpers::{
    get_json_with_ticket, layered_app, make_state, mk_ticket, post_json, seed_node,
};
use k8s_test_helpers::{MockK8sState, layered_k8s_app, spawn_mock_k8s_server, test_k8s_client};
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn step_up_fail_closed_binding_peek_and_ws_ticket_target_enforcement() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let sid = Uuid::new_v4();
    let (node_a, _) = seed_node(&store, ws, "pty-node-a", true);
    let (node_b, _) = seed_node(&store, ws, "pty-node-b", true);
    let state = make_state(store);

    // 1. Unbound step-up token MUST fail closed on action-bound operations.
    state
        .ephemeral_tokens
        .insert_async(
            "su-unbound",
            EphemeralTokenPayload::step_up(uid, ws, sid),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let mut unbound_hdrs = HeaderMap::new();
    unbound_hdrs.insert("x-step-up-token", HeaderValue::from_static("su-unbound"));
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
    let bind_r1 = step_up_binding_sha256(ACTION_BACKUP_RESTORE, "run-1");
    state
        .ephemeral_tokens
        .insert_async(
            "su-bound-r1",
            EphemeralTokenPayload::step_up_with_binding(uid, ws, sid, Some(bind_r1)),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let mut bound_hdrs = HeaderMap::new();
    bound_hdrs.insert("x-step-up-token", HeaderValue::from_static("su-bound-r1"));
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
    assert_eq!(state.ephemeral_tokens.active_len(), 1);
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
    assert_eq!(state.ephemeral_tokens.active_len(), 1);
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
    assert_eq!(state.ephemeral_tokens.active_len(), 0);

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
        &format!("/api/v1/workloads/docker/containers/c2/exec?workspace_id={ws}&node_id={node_a}"),
        &t_doc_c1,
    )
    .await;
    assert_eq!(
        (st_doc_c2, j_doc_c2["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("FORBIDDEN"))
    );

    let mock_addr =
        spawn_mock_k8s_server(MockK8sState::new(Some("tok")), state.shutdown.child_token()).await;
    let k8s_app = layered_k8s_app(
        state.clone(),
        uid,
        ws,
        WorkspaceRole::Operator,
        Some(K8sTestOverride::Client(test_k8s_client(mock_addr, "tok"))),
        None,
    );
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
}
