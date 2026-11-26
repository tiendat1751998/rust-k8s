#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{ClusterId, TerminalStreamFrame, UserId, WorkspaceId};
use control_plane::EphemeralTokenPayload;
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::{WorkspaceRole, WsScope};
use control_plane::inventory::{InMemoryNodeStore, RuntimeKind};
use control_plane::workloads::k8s::K8sTestOverride;
use futures_util::{SinkExt, StreamExt};
use k8s_test_helpers::{
    MockK8sState, layered_k8s_app, make_in_memory_state, req_json, seed_in_memory_node,
    spawn_mock_k8s_server, test_k8s_client,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use uuid::Uuid;

#[tokio::test]
async fn unconfigured_k8s_mock_6443_workloads_masking_apply_scale_rollback_drain_sse_exec() {
    let store = Arc::new(InMemoryNodeStore::new());
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let k8s_node = seed_in_memory_node(&store, ws, "k8s-worker-01", RuntimeKind::Kubernetes);
    let bare_node = seed_in_memory_node(&store, ws, "bare-01", RuntimeKind::BareMetal);
    let state = make_in_memory_state(store);

    // 1. Unconfigured K8s (Option<K8sClient> = None) -> k8s_configured: false, empty items
    let unconf_app = layered_k8s_app(
        state.clone(),
        uid,
        ws,
        WorkspaceRole::Viewer,
        Some(K8sTestOverride::Unconfigured),
        None,
    );
    let (st_unconf, body_unconf) =
        req_json(unconf_app, Method::GET, "/api/v1/workloads", None, None).await;
    assert_eq!(st_unconf, StatusCode::OK);
    assert_eq!(body_unconf["data"]["k8s_configured"], false);
    assert_eq!(body_unconf["data"]["items"], json!([]));
    assert_eq!(body_unconf["meta"]["has_more"], false);
    assert_eq!(body_unconf["meta"]["limit"], 50);
    assert!(body_unconf["meta"]["next_cursor"].is_null());

    // 2. Live mock :6443 server
    let mock_state = MockK8sState::new(Some("k8s-lan-token-1"));
    let mock_addr = spawn_mock_k8s_server(mock_state.clone(), state.shutdown.child_token()).await;
    let client = test_k8s_client(mock_addr, "k8s-lan-token-1");
    assert_eq!(client.probe_version().await.unwrap(), "v1.31.2");

    let op_app = layered_k8s_app(
        state.clone(),
        uid,
        ws,
        WorkspaceRole::Operator,
        Some(K8sTestOverride::Client(client.clone())),
        None,
    );
    let viewer_app = layered_k8s_app(
        state.clone(),
        uid,
        ws,
        WorkspaceRole::Viewer,
        Some(K8sTestOverride::Client(client.clone())),
        None,
    );

    // List workloads with limit=2 & cursor pagination -> emits meta.next_cursor & meta.has_more
    let (st_p1, p1) = req_json(
        viewer_app.clone(),
        Method::GET,
        "/api/v1/workloads?limit=2",
        None,
        None,
    )
    .await;
    assert_eq!(st_p1, StatusCode::OK);
    assert_eq!(p1["data"]["k8s_configured"], true);
    assert_eq!(p1["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(p1["meta"]["has_more"], true);
    assert_eq!(p1["meta"]["limit"], 2);
    let cursor = p1["meta"]["next_cursor"].as_str().unwrap();

    let (st_p2, p2) = req_json(
        viewer_app.clone(),
        Method::GET,
        &format!("/api/v1/workloads?limit=2&cursor={cursor}"),
        None,
        None,
    )
    .await;
    assert_eq!(st_p2, StatusCode::OK);
    assert_eq!(p2["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(p2["meta"]["has_more"], false);
    assert!(p2["meta"]["next_cursor"].is_null());
    assert_ne!(p1["data"]["items"][1]["id"], p2["data"]["items"][0]["id"]);

    // Inspect Deployment -> sensitive env vars masked "***", last-applied stripped
    let (st_dep, dep_b) = req_json(
        viewer_app.clone(),
        Method::GET,
        "/api/v1/workloads/k8s/deployment:default:web-api",
        None,
        None,
    )
    .await;
    assert_eq!(st_dep, StatusCode::OK);
    let dep_txt = dep_b.to_string();
    for secret in [
        "raw-db-secret-99",
        "tok-raw-value",
        "pem-key-material",
        "dont-leak",
    ] {
        assert!(!dep_txt.contains(secret));
    }
    assert!(dep_txt.contains("***"));

    // Inspect Secret -> ALL .data & .stringData values masked "***"
    let (st_sec, sec_b) = req_json(
        viewer_app.clone(),
        Method::GET,
        "/api/v1/workloads/k8s/secret:default:db-creds",
        None,
        None,
    )
    .await;
    assert_eq!(st_sec, StatusCode::OK);
    let sec_txt = sec_b.to_string();
    assert!(!sec_txt.contains("c3VwZXItc2VjcmV0LXB3"));
    assert!(!sec_txt.contains("raw-token-in-stringdata"));
    assert_eq!(sec_b["data"]["masked_manifest"]["data"]["password"], "***");
    assert_eq!(
        sec_b["data"]["masked_manifest"]["stringData"]["api_token"],
        "***"
    );

    // Inspect ConfigMap -> sensitive key masked "***", non-sensitive preserved
    let (st_cm, cm_b) = req_json(
        viewer_app.clone(),
        Method::GET,
        "/api/v1/workloads/k8s/configmap:default:app-cfg",
        None,
        None,
    )
    .await;
    assert_eq!(st_cm, StatusCode::OK);
    assert_eq!(
        cm_b["data"]["masked_manifest"]["data"]["WEBHOOK_SECRET"],
        "***"
    );
    assert_eq!(cm_b["data"]["masked_manifest"]["data"]["APP_MODE"], "prod");

    // Scale bounds: -1 and 501 -> 400 INVALID_INPUT; 3 -> 200 OK; Viewer -> 403
    for bad_rep in [-1_i64, 501] {
        let (st_b, eb) = req_json(
            op_app.clone(),
            Method::POST,
            "/api/v1/workloads/k8s/deployment:default:web-api/scale",
            Some(json!({ "replicas": bad_rep })),
            None,
        )
        .await;
        assert_eq!(
            (st_b, eb["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
        );
    }
    let (st_vw, _) = req_json(
        viewer_app.clone(),
        Method::POST,
        "/api/v1/workloads/k8s/deployment:default:web-api/scale",
        Some(json!({ "replicas": 3 })),
        None,
    )
    .await;
    assert_eq!(st_vw, StatusCode::FORBIDDEN);
    let (st_sc, _) = req_json(
        op_app.clone(),
        Method::POST,
        "/api/v1/workloads/k8s/deployment:default:web-api/scale",
        Some(json!({ "replicas": 3 })),
        None,
    )
    .await;
    assert_eq!(st_sc, StatusCode::OK);
    assert_eq!(
        mock_state.scale_replicas.lock().unwrap().as_slice(),
        &[("web-api".into(), 3)]
    );

    // Restart & Rollback
    let (st_rst, _) = req_json(
        op_app.clone(),
        Method::POST,
        "/api/v1/workloads/k8s/deployment:default:web-api/restart",
        None,
        None,
    )
    .await;
    assert_eq!(st_rst, StatusCode::OK);
    assert_eq!(mock_state.restarted_annotations.lock().unwrap().len(), 1);

    let (st_rb_pod, b_rb_pod) = req_json(
        op_app.clone(),
        Method::POST,
        "/api/v1/workloads/k8s/pod:default:web-pod-1/rollback",
        Some(json!({ "revision": 1 })),
        None,
    )
    .await;
    assert_eq!(
        (st_rb_pod, b_rb_pod["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
    );

    let (st_rb, _) = req_json(
        op_app.clone(),
        Method::POST,
        "/api/v1/workloads/k8s/deployment:default:web-api/rollback",
        Some(json!({ "revision": 1 })),
        None,
    )
    .await;
    assert_eq!(st_rb, StatusCode::OK);
    assert_eq!(
        mock_state.rollback_templates.lock().unwrap()[0]["spec"]["containers"][0]["image"],
        "ghcr.io/acme/api:v1"
    );

    // Apply manifest kind allowlist & privileged / CAP_SYS_ADMIN rejection
    for forbidden_yaml in [
        "apiVersion: v1\nkind: Secret\nmetadata:\n  name: bad\n",
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: bad-crb\n",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: priv\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n      - name: c\n        image: alpine\n",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: priv2\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: alpine\n        securityContext:\n          privileged: true\n",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: cap\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: alpine\n        securityContext:\n          capabilities:\n            add:\n            - CAP_SYS_ADMIN\n",
    ] {
        let (st_bad, b_bad) = req_json(
            op_app.clone(),
            Method::POST,
            "/api/v1/workloads/k8s/apply",
            Some(json!({ "manifest": forbidden_yaml })),
            None,
        )
        .await;
        assert_eq!(
            (st_bad, b_bad["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
        );
    }

    let valid_cm = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app-cfg\n  namespace: default\ndata:\n  LOG_FORMAT: json\n";
    let (st_ok_apply, _) = req_json(
        op_app.clone(),
        Method::POST,
        "/api/v1/workloads/k8s/apply",
        Some(json!({ "manifest": valid_cm })),
        None,
    )
    .await;
    assert_eq!(st_ok_apply, StatusCode::OK);
    assert_eq!(mock_state.applied_objects.lock().unwrap().len(), 1);

    // StepUpVerified gates on DELETE /clusters/{id} and POST /hosts/{id}/drain
    let admin_app = layered_k8s_app(
        state.clone(),
        uid,
        ws,
        WorkspaceRole::Admin,
        Some(K8sTestOverride::Client(client.clone())),
        None,
    );
    let (st_del_no_su, b_del) = req_json(
        admin_app,
        Method::DELETE,
        &format!("/api/v1/clusters/{}", ClusterId::new_v4()),
        None,
        None,
    )
    .await;
    assert_eq!(
        (st_del_no_su, b_del["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
    );

    let (st_dr_no_su, b_dr) = req_json(
        op_app.clone(),
        Method::POST,
        &format!("/api/v1/hosts/{k8s_node}/drain"),
        None,
        None,
    )
    .await;
    assert_eq!(
        (st_dr_no_su, b_dr["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("STEP_UP_REQUIRED"))
    );

    let b_d1 = control_plane::auth::step_up_handlers::step_up_binding_sha256(
        "host.drain",
        &k8s_node.to_string(),
    );
    state
        .ephemeral_tokens
        .insert(
            "su-drain-1",
            EphemeralTokenPayload::step_up_with_binding(uid, ws, Uuid::new_v4(), Some(b_d1)),
            Duration::from_secs(30),
        )
        .unwrap();
    let (st_dr_ok, dr_b) = req_json(
        op_app.clone(),
        Method::POST,
        &format!("/api/v1/hosts/{k8s_node}/drain"),
        None,
        Some("su-drain-1"),
    )
    .await;
    assert_eq!(st_dr_ok, StatusCode::OK);
    assert_eq!(dr_b["data"]["cordoned"], true);
    assert_eq!(dr_b["data"]["evicted_pods"], 1);
    assert_eq!(
        mock_state.cordoned_nodes.lock().unwrap().as_slice(),
        &["k8s-worker-01"]
    );
    assert_eq!(
        mock_state.evicted_pods.lock().unwrap().as_slice(),
        &["default/web-pod-1"]
    );

    let b_d2 = control_plane::auth::step_up_handlers::step_up_binding_sha256(
        "host.drain",
        &bare_node.to_string(),
    );
    state
        .ephemeral_tokens
        .insert(
            "su-drain-2",
            EphemeralTokenPayload::step_up_with_binding(uid, ws, Uuid::new_v4(), Some(b_d2)),
            Duration::from_secs(30),
        )
        .unwrap();
    let (st_bare, _) = req_json(
        op_app,
        Method::POST,
        &format!("/api/v1/hosts/{bare_node}/drain"),
        None,
        Some("su-drain-2"),
    )
    .await;
    assert_eq!(st_bare, StatusCode::BAD_REQUEST);

    // Live TCP server using production workloads stream_router() (SSE logs + unified Exec WS)
    let sse_app = layered_k8s_app(
        state.clone(),
        uid,
        ws,
        WorkspaceRole::Operator,
        Some(K8sTestOverride::Client(client)),
        None,
    );
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = srv_listener.local_addr().unwrap();
    let srv_shutdown = state.shutdown.child_token();
    tokio::spawn(async move {
        let _ = axum::serve(srv_listener, sse_app)
            .with_graceful_shutdown(srv_shutdown.cancelled_owned())
            .await;
    });

    // SSE Pod logs: scrubs secrets inline + drop triggers CancellationToken abort < 100ms
    let mut tcp = TcpStream::connect(srv_addr).await.unwrap();
    tcp.write_all(
        b"GET /api/v1/workloads/k8s/pods/default/web-pod-1/logs?tail_lines=50 HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await
    .unwrap();
    let mut buf = [0u8; 4096];
    let mut sse_text = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        while !sse_text.contains("Bearer [REDACTED]") {
            let n = tcp.read(&mut buf).await.unwrap();
            assert!(n > 0);
            sse_text.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    })
    .await
    .unwrap();
    assert!(!sse_text.contains("pod_leak_secret_123"));
    drop(tcp);
    tokio::time::timeout(Duration::from_millis(500), async {
        while !mock_state.log_stream_dropped.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    // WS Pod Exec: ws-ticket (step_up=true + target_id + Sec-WebSocket-Protocol) single-use + stdin/stdout relay + close
    let ticket = issue_ws_ticket(
        &state,
        uid,
        false,
        ws,
        None,
        WsScope::Exec,
        true,
        Some("pod:default:web-pod-1"),
    )
    .await
    .unwrap();
    let mut exec_req =
        format!("ws://{srv_addr}/api/v1/workloads/k8s/default:web-pod-1/exec?workspace_id={ws}")
            .into_client_request()
            .unwrap();
    exec_req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{ticket}")
            .parse()
            .unwrap(),
    );
    let (mut ws_cli, ws_resp) = connect_async(exec_req).await.unwrap();
    assert_eq!(
        ws_resp
            .headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("k8sagents-v1")
    );
    ws_cli
        .send(Message::Text(
            serde_json::to_string(&TerminalStreamFrame::Resize {
                cols: 100,
                rows: 40,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    ws_cli
        .send(Message::Text(
            serde_json::to_string(&TerminalStreamFrame::Stdin {
                data_b64: B64.encode(b"id\n"),
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(Ok(Message::Text(txt))) = ws_cli.next().await
                && let Ok(TerminalStreamFrame::Stdout { data_b64 }) = serde_json::from_str(&txt)
            {
                break String::from_utf8_lossy(&B64.decode(data_b64).unwrap()).into_owned();
            }
        }
    })
    .await
    .unwrap();
    assert!(echoed.contains("id"));
    let _ = ws_cli.close(None).await;
    drop(ws_cli);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !mock_state.exec_closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    state.shutdown.cancel();
}
