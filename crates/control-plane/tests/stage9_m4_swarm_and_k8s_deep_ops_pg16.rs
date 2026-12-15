#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 9 — Wave 9.2B (`M9.4`): Full Docker Swarm Operations, Kubernetes Secret Create,
//! Kubernetes Multi-Pod SSE Log Multiplexer, 5-Kind K8s Explorer Structured Details, and
//! `auto_drain` Maintenance Window Hooks PG16 Suite.
//!
//! 3-Class Real-Boundary PG16 (`app_user` `NOBYPASSRLS`) + real loopback `:6443` K8s HTTP
//! listener + real WebSocket `TunnelFrame` agent peer:
//! - Class 1: Swarm `tasks` / `update` (zero plaintext in audit) / `logs/stream` SSE scrubbing /
//!   `availability` (`Drain` w/ `v14` 4-Eyes -> `auto_drain` window created -> `Active` cancels it),
//!   legacy `POST /api/v1/hosts/{id}/drain` Swarm `auto_drain` hook, K8s `POST /secrets`
//!   (`Opaque`, `kubernetes.io/dockerconfigjson`, `kubernetes.io/tls` w/ `v16` 4-Eyes & `no-store`),
//!   Multi-Pod SSE Log Multiplexer (`event: pods` + `event: log` across multiple pods w/ redaction),
//!   5-Kind K8s Explorer (`Job`, `StatefulSet`, `DaemonSet`, `Ingress`, `Pvc`), and K8s Node live
//!   `drain` -> `Node`-scoped `auto_drain` window -> `uncordon` cancels it.
//! - Class 2: Namespace RBAC & `custom_policy_only` `403` rejection on K8s Secret Create & Multi-Pod
//!   logs, Operator `403` & tampered `v14`/`v16` 4-Eyes `403`/`409` rejection, invalid TLS PEM /
//!   `.dockerconfigjson` / RFC-1123 name `400` rejection.
//! - Class 3: `StreamQuotaLimiter` `ReadSse` cap (`429`) & session-revocation disconnect cleanup
//!   across Multi-Pod SSE Log Multiplexer + concurrent dual-consume `v16` Secret Create race
//!   asserting exact single execution (`1x 201`, `1x 409`, `1` K8s API `POST /secrets`).

mod pg_test_helpers;

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::{Path as AxumPath, Query as AxumQuery, State as AxumState};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ClusterId, ErrorCode, FrameKind, NodeId, RpcResponse, StreamFd,
    StreamOutputChunk, SwarmNodeAvailability, SwarmTaskSummary, TUNNEL_PROTOCOL_VERSION,
    TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
};
use control_plane::approvals::{
    ACTION_HOST_DRAIN, ACTION_IAM_MEMBER_POLICY_UPDATE, ACTION_K8S_SECRET_MUTATE,
    ACTION_SWARM_NODE_AVAILABILITY, X_APPROVAL_REQUEST_ID_HEADER,
    build_k8s_secret_create_approval_payload, build_swarm_node_availability_approval_payload,
};
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::clusters::encrypt_kubeconfig_with_cipher;
use control_plane::workloads::k8s_secrets::STEP_UP_K8S_SECRET_MUTATE;
use control_plane::{AppState, build_router};
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, mint_bound_step_up_token, run_with_lifo_cleanup,
    setup_user_and_member, setup_ws_and_user, teardown_lifo,
};
use reqwest::{Client, Method};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tokio::net::TcpListener;
use tokio::sync::{Barrier, Notify};
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;
use zeroize::Zeroizing;

fn synth_ghp_token(suffix: &str) -> String {
    format!("{}{suffix}", concat!("ghp_", "0123456789abcdefghij"))
}

fn synth_secret_val(tag: &str) -> String {
    format!(
        "{}{tag}_{}",
        concat!("s9m4_", "sec_"),
        Uuid::new_v4().simple()
    )
}

async fn count_active_auto_drain_windows(pool: &PgPool, ws: WorkspaceId, node_id: NodeId) -> i64 {
    let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
    let cnt: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alert_maintenance_windows \
         WHERE workspace_id = $1 AND scope_kind = 'node' AND scope_target_id = $2 \
           AND source_kind = 'auto_drain' AND cancelled_at IS NULL",
    )
    .bind(ws.as_uuid())
    .bind(node_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    cnt
}

async fn cleanup_m94_ws(migrator: PgPool, ws_ids: Vec<WorkspaceId>, user_ids: Vec<UserId>) {
    for ws in &ws_ids {
        if let Ok(mut tx) = begin_workspace_tx(&migrator, *ws).await {
            let _ = sqlx::query("DELETE FROM alert_maintenance_windows WHERE workspace_id = $1")
                .bind(ws.as_uuid())
                .execute(&mut *tx)
                .await;
            let _ = tx.commit().await;
        }
    }
    teardown_lifo(migrator, ws_ids, user_ids).await;
}

async fn spawn_http_server(
    app: Router,
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown.cancelled_owned())
        .await;
    });
    (addr, handle)
}

async fn wait_node_online(
    client: &Client,
    base: &str,
    jwt: &str,
    ws: WorkspaceId,
    node_id: NodeId,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let resp = client
            .get(format!("{base}/api/v1/hosts/{node_id}"))
            .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(X_WORKSPACE_ID_HEADER, ws.to_string())
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::OK {
            let body: Value = resp.json().await.unwrap();
            if body["data"]["status"] == "online" {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("node {node_id} did not become online within 10s");
}

async fn enable_team_four_eyes(pool: &PgPool, ws: WorkspaceId) {
    let mut tx = begin_workspace_tx(pool, ws).await.unwrap();
    sqlx::query(
        "UPDATE workspaces \
         SET governance_mode = 'team_four_eyes', \
             settings = jsonb_set(COALESCE(settings, '{}'::jsonb), '{require_four_eyes}', 'true'::jsonb, true) \
         WHERE id = $1",
    )
    .bind(ws.as_uuid())
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn create_and_approve_four_eyes(
    client: &Client,
    base: &str,
    ws: WorkspaceId,
    jwts: (&str, &str),
    action: &str,
    target_id: &str,
    payload: Value,
) -> String {
    let (requester_jwt, approver_jwt) = jwts;
    let create_resp = client
        .post(format!("{base}/api/v1/approvals"))
        .header(header::AUTHORIZATION, format!("Bearer {requester_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({
            "action_kind": action,
            "target_id": target_id,
            "payload": payload,
            "reason": "stage9 m9.4 integration test",
        }))
        .send()
        .await
        .unwrap();
    let st = create_resp.status();
    let body: Value = create_resp.json().await.unwrap();
    assert_eq!(st, StatusCode::CREATED, "create approval failed: {body}");
    let approval_id = body["data"]["id"].as_str().unwrap().to_owned();

    let approve_resp = client
        .post(format!("{base}/api/v1/approvals/{approval_id}/approve"))
        .header(header::AUTHORIZATION, format!("Bearer {approver_jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string())
        .json(&json!({ "decision_note": "approved for stage9 m9.4 test" }))
        .send()
        .await
        .unwrap();
    let ast = approve_resp.status();
    let abody: Value = approve_resp.json().await.unwrap();
    assert_eq!(ast, StatusCode::OK, "approve failed: {abody}");
    approval_id
}

#[allow(clippy::too_many_arguments)]
async fn mint_gov_pair(
    state: &AppState,
    client: &Client,
    base: &str,
    ws: WorkspaceId,
    actor: UserId,
    jwts: (&str, &str),
    action: &str,
    step_up_action: &str,
    target_id: &str,
    payload: Value,
) -> (String, String) {
    let appr =
        create_and_approve_four_eyes(client, base, ws, jwts, action, target_id, payload).await;
    let su = mint_bound_step_up_token(state, actor, ws, step_up_action, target_id).await;
    (su, appr)
}

async fn send_json(
    client: &Client,
    method: Method,
    url: &str,
    jwt: &str,
    ws: WorkspaceId,
    gov: (Option<&str>, Option<&str>),
    body: Option<Value>,
) -> (StatusCode, reqwest::header::HeaderMap, Value) {
    let (step_up, approval_id) = gov;
    let mut rb = client
        .request(method, url)
        .header(header::AUTHORIZATION, format!("Bearer {jwt}"))
        .header(X_WORKSPACE_ID_HEADER, ws.to_string());
    if let Some(su) = step_up {
        rb = rb.header(X_STEP_UP_TOKEN_HEADER, su);
    }
    if let Some(aid) = approval_id {
        rb = rb.header(X_APPROVAL_REQUEST_ID_HEADER, aid);
    }
    if let Some(b) = body {
        rb = rb.json(&b);
    }
    let resp = rb.send().await.unwrap();
    let st = resp.status();
    let hdrs = resp.headers().clone();
    let text = resp.text().await.unwrap();
    let val = serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }));
    (st, hdrs, val)
}

async fn seed_k8s_cluster(
    app_pool: &PgPool,
    state: &AppState,
    ws: WorkspaceId,
    cluster_id: ClusterId,
    name: &str,
    k8s_addr: SocketAddr,
) {
    let endpoint = format!("http://{k8s_addr}");
    let bearer = synth_secret_val("k8s_bearer");
    let kubeconfig_yaml = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n- name: s9\n  cluster:\n    server: {endpoint}\ncontexts:\n- name: s9\n  context:\n    cluster: s9\n    user: s9\ncurrent-context: s9\nusers:\n- name: s9\n  user:\n    token: {bearer}\n"
    );
    let sealed =
        encrypt_kubeconfig_with_cipher(&state.crypto, ws, cluster_id, kubeconfig_yaml.as_bytes())
            .await
            .unwrap();
    let mut tx = begin_workspace_tx(app_pool, ws).await.unwrap();
    sqlx::query(
        "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, kubeconfig_key_version, status) \
         VALUES ($1, $2, $3, 'kubernetes', $4, $5, $6, 'healthy')",
    )
    .bind(cluster_id.as_uuid())
    .bind(ws.as_uuid())
    .bind(name)
    .bind(&endpoint)
    .bind(&sealed.ciphertext)
    .bind(sealed.key_version)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

// =============================================================================
// Real WebSocket `TunnelFrame` Swarm Agent Peer
// =============================================================================

#[derive(Default)]
struct SwarmAgentTrace {
    commands: Vec<String>,
    received_env_values: Vec<(String, String)>,
    availability_calls: Vec<(String, SwarmNodeAvailability)>,
    fail_next_availability: bool,
}

async fn spawn_swarm_agent_peer(
    ws_url: String,
    agent_token: String,
    log_token_sentinel: String,
    trace: Arc<Mutex<SwarmAgentTrace>>,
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
            .expect("swarm agent tunnel WS connect must succeed");
        let (mut sink, mut stream) = ws_stream.split();

        let hb = TunnelHeartbeat {
            agent_version: "0.1.0-s9m4".to_owned(),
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
            let sid = frame.stream_id;

            if let AgentCommand::StreamSwarmServiceLogs {
                service_id,
                tail_lines,
                follow: _,
            } = rpc.cmd
            {
                trace
                    .lock()
                    .unwrap()
                    .commands
                    .push(format!("StreamSwarmServiceLogs:{service_id}:{tail_lines}"));
                let opened = TunnelFrame {
                    version: TUNNEL_PROTOCOL_VERSION,
                    kind: FrameKind::RpcResponse,
                    stream_id: sid,
                    payload: serde_json::to_vec(&RpcResponse {
                        id: rpc.id,
                        resp: AgentResponse::StreamOpened { stream_id: sid },
                    })
                    .unwrap(),
                }
                .encode()
                .unwrap();
                if sink.send(Message::Binary(opened.into())).await.is_err() {
                    break;
                }
                let log_chunk = StreamOutputChunk::Log {
                    seq: 1,
                    fd: StreamFd::Stdout,
                    data: format!("swarm-svc={service_id} auth={log_token_sentinel} ready\n"),
                };
                let data_frame = TunnelFrame {
                    version: TUNNEL_PROTOCOL_VERSION,
                    kind: FrameKind::StreamData,
                    stream_id: sid,
                    payload: serde_json::to_vec(&log_chunk).unwrap(),
                }
                .encode()
                .unwrap();
                let _ = sink.send(Message::Binary(data_frame.into())).await;
                let done_frame = TunnelFrame {
                    version: TUNNEL_PROTOCOL_VERSION,
                    kind: FrameKind::StreamData,
                    stream_id: sid,
                    payload: serde_json::to_vec(&StreamOutputChunk::Done {
                        seq: 2,
                        exit_code: 0,
                        summary_json: Some(json!({ "service_id": service_id })),
                    })
                    .unwrap(),
                }
                .encode()
                .unwrap();
                let _ = sink.send(Message::Binary(done_frame.into())).await;
                continue;
            }

            let resp = match rpc.cmd {
                AgentCommand::ListSwarmTasks { service_id } => {
                    trace
                        .lock()
                        .unwrap()
                        .commands
                        .push(format!("ListSwarmTasks:{service_id}"));
                    AgentResponse::SwarmTasks {
                        tasks: vec![SwarmTaskSummary {
                            id: "task-001".to_owned(),
                            service_id,
                            node_id: Some("swarm-node-1".to_owned()),
                            node_hostname: Some("swarm-worker-02".to_owned()),
                            slot: Some(1),
                            desired_state: "running".to_owned(),
                            current_state: "running".to_owned(),
                            message: Some(format!("started with token={log_token_sentinel}")),
                            error: None,
                            container_id: Some("abc123456789".to_owned()),
                            image: "nginx:1.27-alpine".to_owned(),
                            updated_at: Some(Utc::now()),
                        }],
                    }
                }
                AgentCommand::UpdateSwarmService(update_req) => {
                    let mut g = trace.lock().unwrap();
                    g.commands
                        .push(format!("UpdateSwarmService:{}", update_req.service_id));
                    if let Some(envs) = update_req.env {
                        for e in envs {
                            g.received_env_values
                                .push((e.key, e.value.expose_secret().to_owned()));
                        }
                    }
                    AgentResponse::SwarmServiceUpdated {
                        service_id: update_req.service_id,
                        warnings: vec!["rolling update converged".to_owned()],
                    }
                }
                AgentCommand::SetSwarmNodeAvailability {
                    target_node,
                    availability,
                } => {
                    let mut g = trace.lock().unwrap();
                    g.commands.push(format!(
                        "SetSwarmNodeAvailability:{target_node}:{}",
                        availability.as_str()
                    ));
                    g.availability_calls
                        .push((target_node.clone(), availability));
                    if g.fail_next_availability {
                        g.fail_next_availability = false;
                        AgentResponse::Error {
                            code: ErrorCode::AgentUnreachable,
                            message: "simulated swarm manager error".to_owned(),
                        }
                    } else {
                        let resolved_target = if target_node == "swarm-unenrolled-99" {
                            // Real Docker Engine returns a 25-char Swarm node ID.
                            "24ifsmvkjbyhk1234567890ab".to_owned()
                        } else {
                            target_node
                        };
                        AgentResponse::SwarmNodeAvailabilityUpdated {
                            target_node: resolved_target,
                            availability,
                        }
                    }
                }
                AgentCommand::DrainNode { target_node } => {
                    trace
                        .lock()
                        .unwrap()
                        .commands
                        .push(format!("DrainNode:{target_node}"));
                    AgentResponse::CommandOk {
                        message: Some("swarm node drained".to_owned()),
                        detail: None,
                    }
                }
                other => AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: format!("unhandled swarm test RPC: {other:?}"),
                },
            };

            let reply = TunnelFrame::encode_rpc_response(&RpcResponse { id: rpc.id, resp })
                .unwrap()
                .encode()
                .unwrap();
            if sink.send(Message::Binary(reply.into())).await.is_err() {
                break;
            }
        }
    })
}

// =============================================================================
// Real Loopback `:6443`-Style Kubernetes API HTTP Server
// =============================================================================

struct LoopbackK8sState {
    secrets: Mutex<HashMap<(String, String), Value>>,
    secret_create_calls: AtomicUsize,
    last_label_selector: Mutex<Option<String>>,
    pod_log_containers: Mutex<Vec<(String, Option<String>)>>,
    node_unschedulable: Mutex<HashMap<String, bool>>,
    active_log_streams: Arc<AtomicUsize>,
    log_token_sentinel: String,
    log_stream_release: Arc<Notify>,
}

impl LoopbackK8sState {
    fn new(log_token_sentinel: String) -> Self {
        let mut nodes = HashMap::new();
        nodes.insert("k8s-worker-01".to_owned(), false);
        Self {
            secrets: Mutex::new(HashMap::new()),
            secret_create_calls: AtomicUsize::new(0),
            last_label_selector: Mutex::new(None),
            pod_log_containers: Mutex::new(Vec::new()),
            node_unschedulable: Mutex::new(nodes),
            active_log_streams: Arc::new(AtomicUsize::new(0)),
            log_token_sentinel,
            log_stream_release: Arc::new(Notify::new()),
        }
    }
}

struct ActiveStreamCounterGuard(Arc<AtomicUsize>);

impl Drop for ActiveStreamCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

async fn k8s_create_secret(
    AxumState(st): AxumState<Arc<LoopbackK8sState>>,
    AxumPath(ns): AxumPath<String>,
    body: Bytes,
) -> Response {
    st.secret_create_calls.fetch_add(1, Ordering::SeqCst);
    let mut obj: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let name = obj
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let mut guard = st.secrets.lock().unwrap();
    if guard.contains_key(&(ns.clone(), name.clone())) {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "status": "Failure", "reason": "AlreadyExists", "message": "secret already exists" })),
        )
            .into_response();
    }
    if let Some(m) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
        m.insert("namespace".to_owned(), json!(ns));
        m.insert("resourceVersion".to_owned(), json!("42"));
    }
    guard.insert((ns, name), obj.clone());
    (StatusCode::CREATED, Json(obj)).into_response()
}

async fn k8s_get_deployment(AxumPath((ns, name)): AxumPath<(String, String)>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": name, "namespace": ns, "resourceVersion": "10" },
            "spec": {
                "replicas": 2,
                "selector": {
                    "matchLabels": { "app": "web-api" },
                    "matchExpressions": [{ "key": "tier", "operator": "In", "values": ["frontend", "api"] }]
                },
                "template": { "spec": { "containers": [{ "name": "api", "image": "app:1.0" }] } }
            },
            "status": { "readyReplicas": 2, "availableReplicas": 2 }
        })),
    )
        .into_response()
}

async fn k8s_list_ns_pods(
    AxumState(st): AxumState<Arc<LoopbackK8sState>>,
    AxumPath(ns): AxumPath<String>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
) -> Response {
    *st.last_label_selector.lock().unwrap() = q.get("labelSelector").cloned();
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "v1",
            "kind": "PodList",
            "items": [
                {
                    "metadata": { "name": "api-pending", "namespace": ns, "creationTimestamp": "2026-12-13T10:00:00Z" },
                    "spec": { "containers": [{ "name": "api", "image": "app:1.0" }] },
                    "status": { "phase": "Pending", "containerStatuses": [{ "name": "api", "ready": false, "started": false }] }
                },
                {
                    "metadata": { "name": "api-0", "namespace": ns, "creationTimestamp": "2026-12-13T10:02:00Z" },
                    "spec": { "containers": [{ "name": "api", "image": "app:1.0" }, { "name": "sidecar", "image": "envoy:1.30" }] },
                    "status": { "phase": "Running", "containerStatuses": [{ "name": "api", "ready": true, "started": true }, { "name": "sidecar", "ready": true, "started": true }] }
                },
                {
                    "metadata": { "name": "api-1", "namespace": ns, "creationTimestamp": "2026-12-13T10:01:00Z" },
                    "spec": { "containers": [{ "name": "api", "image": "app:1.0" }] },
                    "status": { "phase": "Running", "containerStatuses": [{ "name": "api", "ready": true, "started": true }] }
                }
            ]
        })),
    )
        .into_response()
}

async fn k8s_pod_log_stream(
    AxumState(st): AxumState<Arc<LoopbackK8sState>>,
    AxumPath((_ns, pod)): AxumPath<(String, String)>,
    AxumQuery(q): AxumQuery<HashMap<String, String>>,
) -> Response {
    let container = q.get("container").cloned();
    st.pod_log_containers
        .lock()
        .unwrap()
        .push((pod.clone(), container.clone()));
    if pod == "api-0" && container.is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "message": "a container name must be specified for pod api-0, choose one of: [api sidecar]" })),
        )
            .into_response();
    }
    let follow = q.get("follow").is_some_and(|v| v == "true");
    st.active_log_streams.fetch_add(1, Ordering::SeqCst);
    let guard = ActiveStreamCounterGuard(Arc::clone(&st.active_log_streams));
    let sentinel = st.log_token_sentinel.clone();
    let release = Arc::clone(&st.log_stream_release);
    let first_line = format!(
        "2026-12-13T12:00:00Z pod={pod} started secret={sentinel}\n2026-12-13T12:00:01Z pod={pod} ready\n"
    );

    let stream = async_stream_body(first_line, follow, release, guard);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from_stream(stream))
        .unwrap()
}

fn async_stream_body(
    first_line: String,
    follow: bool,
    release: Arc<Notify>,
    guard: ActiveStreamCounterGuard,
) -> impl futures_util::Stream<Item = Result<Bytes, Infallible>> + Send + 'static {
    futures_util::stream::unfold(
        (Some(first_line), follow, release, guard),
        |(mut initial, keep_open, rel, g)| async move {
            if let Some(chunk) = initial.take() {
                return Some((Ok(Bytes::from(chunk)), (None, keep_open, rel, g)));
            }
            if keep_open {
                // Hold the upstream pod stream open cleanly until client drops or notify triggers.
                tokio::select! {
                    () = rel.notified() => None,
                    () = tokio::time::sleep(Duration::from_secs(30)) => None,
                }
            } else {
                drop(g);
                None
            }
        },
    )
}

async fn k8s_get_job(AxumPath((ns, name)): AxumPath<(String, String)>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": { "name": name, "namespace": ns, "uid": "job-uid-1", "resourceVersion": "11", "labels": { "job": "etl" } },
            "spec": {
                "completions": 2,
                "parallelism": 1,
                "backoffLimit": 3,
                "activeDeadlineSeconds": 600,
                "ttlSecondsAfterFinished": 300,
                "completionMode": "NonIndexed",
                "template": { "spec": { "containers": [{ "name": "etl", "image": "etl:2.0" }] } }
            },
            "status": {
                "active": 0,
                "succeeded": 2,
                "failed": 0,
                "startTime": "2026-12-13T11:00:00Z",
                "completionTime": "2026-12-13T11:05:00Z",
                "conditions": [{ "type": "Complete", "status": "True", "reason": "Finished" }]
            }
        })),
    )
        .into_response()
}

async fn k8s_get_statefulset(AxumPath((ns, name)): AxumPath<(String, String)>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": { "name": name, "namespace": ns, "uid": "sts-uid-1", "resourceVersion": "12" },
            "spec": {
                "serviceName": "pg-headless",
                "podManagementPolicy": "OrderedReady",
                "replicas": 3,
                "updateStrategy": { "type": "RollingUpdate" },
                "volumeClaimTemplates": [{
                    "metadata": { "name": "pgdata" },
                    "spec": {
                        "storageClassName": "gp3",
                        "accessModes": ["ReadWriteOnce"],
                        "resources": { "requests": { "storage": "100Gi" } }
                    }
                }],
                "template": { "spec": { "containers": [{ "name": "postgres", "image": "postgres:16" }] } }
            },
            "status": {
                "readyReplicas": 3,
                "currentReplicas": 3,
                "updatedReplicas": 3,
                "availableReplicas": 3,
                "currentRevision": "pg-rev-1",
                "updateRevision": "pg-rev-1"
            }
        })),
    )
        .into_response()
}

async fn k8s_get_daemonset(AxumPath((ns, name)): AxumPath<(String, String)>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": { "name": name, "namespace": ns, "uid": "ds-uid-1", "resourceVersion": "13" },
            "spec": {
                "updateStrategy": { "type": "RollingUpdate" },
                "template": {
                    "spec": {
                        "nodeSelector": { "kubernetes.io/os": "linux" },
                        "tolerations": [{ "operator": "Exists" }],
                        "containers": [{ "name": "node-exporter", "image": "prom/node-exporter:v1.8" }]
                    }
                }
            },
            "status": {
                "desiredNumberScheduled": 4,
                "currentNumberScheduled": 4,
                "numberReady": 4,
                "updatedNumberScheduled": 4,
                "numberAvailable": 4,
                "numberMisscheduled": 0
            }
        })),
    )
        .into_response()
}

async fn k8s_get_ingress(AxumPath((ns, name)): AxumPath<(String, String)>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": { "name": name, "namespace": ns, "uid": "ing-uid-1", "resourceVersion": "14" },
            "spec": {
                "ingressClassName": "nginx",
                "tls": [{ "hosts": ["api.example.test"], "secretName": "edge-tls" }],
                "rules": [{
                    "host": "api.example.test",
                    "http": {
                        "paths": [{
                            "path": "/v1",
                            "pathType": "Prefix",
                            "backend": { "service": { "name": "web-api", "port": { "number": 8080 } } }
                        }]
                    }
                }]
            },
            "status": {
                "loadBalancer": { "ingress": [{ "hostname": "edge-lb.example.test" }] }
            }
        })),
    )
        .into_response()
}

async fn k8s_get_pvc(AxumPath((ns, name)): AxumPath<(String, String)>) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": { "name": name, "namespace": ns, "uid": "pvc-uid-1", "resourceVersion": "15" },
            "spec": {
                "volumeName": "pv-gp3-01",
                "storageClassName": "gp3",
                "volumeMode": "Filesystem",
                "accessModes": ["ReadWriteOnce"],
                "resources": { "requests": { "storage": "50Gi" } }
            },
            "status": {
                "phase": "Bound",
                "accessModes": ["ReadWriteOnce"],
                "capacity": { "storage": "50Gi" }
            }
        })),
    )
        .into_response()
}

async fn k8s_list_all_pods() -> Response {
    // Empty pod list on node so live node drain cordons cleanly without blockers.
    (
        StatusCode::OK,
        Json(json!({ "apiVersion": "v1", "kind": "PodList", "items": [] })),
    )
        .into_response()
}

async fn k8s_patch_node(
    AxumState(st): AxumState<Arc<LoopbackK8sState>>,
    AxumPath(name): AxumPath<String>,
    body: Bytes,
) -> Response {
    let incoming: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
    let unsched = incoming
        .pointer("/spec/unschedulable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    st.node_unschedulable
        .lock()
        .unwrap()
        .insert(name.clone(), unsched);
    (
        StatusCode::OK,
        Json(json!({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": { "name": name, "resourceVersion": "99" },
            "spec": { "unschedulable": unsched }
        })),
    )
        .into_response()
}

async fn spawn_loopback_k8s_server(
    st: Arc<LoopbackK8sState>,
    shutdown: CancellationToken,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let app = Router::new()
        .route("/api/v1/namespaces/{ns}/secrets", post(k8s_create_secret))
        .route(
            "/apis/apps/v1/namespaces/{ns}/deployments/{name}",
            get(k8s_get_deployment),
        )
        .route("/api/v1/namespaces/{ns}/pods", get(k8s_list_ns_pods))
        .route(
            "/api/v1/namespaces/{ns}/pods/{pod}/log",
            get(k8s_pod_log_stream),
        )
        .route(
            "/apis/batch/v1/namespaces/{ns}/jobs/{name}",
            get(k8s_get_job),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}",
            get(k8s_get_statefulset),
        )
        .route(
            "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}",
            get(k8s_get_daemonset),
        )
        .route(
            "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}",
            get(k8s_get_ingress),
        )
        .route(
            "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}",
            get(k8s_get_pvc),
        )
        .route("/api/v1/pods", get(k8s_list_all_pods))
        .route("/api/v1/nodes/{name}", patch(k8s_patch_node))
        .with_state(st);
    spawn_http_server(app, shutdown).await
}

// =============================================================================
// Class 1: Real-Boundary Happy Paths (Swarm Ops, K8s Secret Create, Multi-Pod
//          SSE Logs, 5-Kind Explorer, Swarm & K8s `auto_drain` Maintenance Hooks)
// =============================================================================

#[tokio::test]
async fn c1_swarm_ops_k8s_secret_create_multiplex_logs_5kind_explorer_and_auto_drain() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let operator = UserId::new_v4();
    let slug = format!("s9m4-c1-{}", ws.as_uuid().simple());
    setup_ws_and_user(
        &migrator,
        ws,
        &slug,
        Some((admin1, &format!("a1-{slug}@t.local"))),
    )
    .await
    .unwrap();
    for (uid, prefix, role) in [(admin2, "a2", "admin"), (operator, "op", "operator")] {
        setup_user_and_member(
            &migrator,
            ws,
            uid,
            &format!("{prefix}-{slug}@t.local"),
            role,
        )
        .await
        .unwrap();
    }
    enable_team_four_eyes(&app_pool, ws).await;

    let shutdown = CancellationToken::new();
    let cleanup_mig = migrator.clone();
    let cleanup_sd = shutdown.clone();
    let cleanup_users = vec![admin1, admin2, operator];

    run_with_lifo_cleanup(
        || async {
            let mut cfg = (*base_test_config(&app_url, None)).clone();
            cfg.allow_loopback_k8s_http_for_tests = true;
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));

            let admin1_jwt = create_test_session_jwt(&migrator, &state, admin1, ws, false)
                .await
                .unwrap();
            let admin2_jwt = create_test_session_jwt(&migrator, &state, admin2, ws, false)
                .await
                .unwrap();
            let op_jwt = create_test_session_jwt(&migrator, &state, operator, ws, false)
                .await
                .unwrap();

            let log_sentinel = synth_ghp_token("c1stream99");
            let k8s_state = Arc::new(LoopbackK8sState::new(log_sentinel.clone()));
            let (k8s_addr, _k8s_h) =
                spawn_loopback_k8s_server(Arc::clone(&k8s_state), shutdown.clone()).await;

            let cluster_id = ClusterId::new_v4();
            seed_k8s_cluster(&app_pool, &state, ws, cluster_id, "s9-c1-k8s", k8s_addr).await;

            // Register Swarm manager node, Swarm worker node row, and K8s worker node row in PG16.
            let (swarm_mgr_id, swarm_mgr_tok) =
                create_test_node(&app_pool, ws, "swarm-mgr-01", RuntimeKind::DockerSwarm, false)
                    .await
                    .unwrap();
            let (swarm_worker_id, _) = create_test_node(
                &app_pool,
                ws,
                "swarm-worker-02",
                RuntimeKind::DockerSwarm,
                false,
            )
            .await
            .unwrap();
            // Insert a BareMetal node (`cluster_id IS NULL`) whose hostname collides with a K8s node name
            // to prove live K8s drain never silences non-Kubernetes hosts.
            let (bare_metal_collision_id, _) = create_test_node(
                &app_pool,
                ws,
                "bare-k8s-collision",
                RuntimeKind::BareMetal,
                false,
            )
            .await
            .unwrap();
            let (k8s_worker_id, _) =
                create_test_node(&app_pool, ws, "k8s-worker-01", RuntimeKind::Kubernetes, false)
                    .await
                    .unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query("UPDATE nodes SET cluster_id = $1 WHERE id = $2")
                    .bind(cluster_id.as_uuid())
                    .bind(k8s_worker_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            let app = build_router(state.clone());
            let (cp_addr, _cp_h) = spawn_http_server(app, shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap();

            let trace = Arc::new(Mutex::new(SwarmAgentTrace::default()));
            let _agent_h = spawn_swarm_agent_peer(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                swarm_mgr_tok,
                log_sentinel.clone(),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &admin1_jwt, ws, swarm_mgr_id).await;

            // 1. Swarm GET /services/{id}/tasks (scrubs secret from task message)
            let (st, _, tasks_body) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads/swarm/services/web_api/tasks?node_id={swarm_mgr_id}"),
                &op_jwt,
                ws,
                (None, None),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "list swarm tasks failed: {tasks_body}");
            let tasks = tasks_body["data"]["tasks"].as_array().unwrap();
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0]["id"], "task-001");
            assert!(
                !tasks[0]["message"].as_str().unwrap().contains(&log_sentinel),
                "secret must be scrubbed from swarm task message"
            );

            // 2. Swarm POST /services/{id}/update (zero plaintext in audit_events & response)
            let env_secret = synth_secret_val("swarm_env");
            let (st, _, upd_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/services/web_api/update"),
                &op_jwt,
                ws,
                (None, None),
                Some(json!({
                    "node_id": swarm_mgr_id,
                    "image": "nginx:1.27.3-alpine",
                    "replicas": 3,
                    "env": [{ "key": "API_SECRET", "value": env_secret }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "update swarm service failed: {upd_body}");
            assert_eq!(upd_body["data"]["service_id"], "web_api");
            assert!(!upd_body.to_string().contains(&env_secret));
            assert!(
                trace
                    .lock()
                    .unwrap()
                    .received_env_values
                    .iter()
                    .any(|(k, v)| k == "API_SECRET" && v == &env_secret),
                "edge agent must receive decrypted env over TunnelFrame"
            );
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let meta: Value = sqlx::query_scalar(
                    "SELECT metadata FROM audit_events WHERE workspace_id = $1 AND action = 'docker.swarm.service.updated' ORDER BY occurred_at DESC LIMIT 1",
                )
                .bind(ws.as_uuid())
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert!(!meta.to_string().contains(&env_secret));
                assert_eq!(meta["env_keys"], json!(["API_SECRET"]));
            }

            // 3. Swarm GET /services/{id}/logs/stream SSE (verifies InStreamRedactor scrubbing)
            let sse_resp = client
                .get(format!(
                    "{base}/api/v1/workloads/swarm/services/web_api/logs/stream?node_id={swarm_mgr_id}&tail_lines=50&follow=false"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(sse_resp.status(), StatusCode::OK);
            let sse_text = sse_resp.text().await.unwrap();
            assert!(sse_text.contains("event: log"), "expected SSE log event: {sse_text}");
            assert!(sse_text.contains("swarm-svc=web_api"), "missing swarm service log text");
            assert!(
                !sse_text.contains(&log_sentinel),
                "synthetic token MUST be redacted in Swarm SSE stream"
            );

            // 4. Swarm POST /nodes/{swarm_node_id}/availability (Drain w/ v14 4-Eyes -> auto_drain -> Active cancels!)
            let swarm_target_binding = format!("{swarm_mgr_id}:swarm-worker-02");
            let drain_payload = build_swarm_node_availability_approval_payload(
                swarm_mgr_id,
                "swarm-worker-02",
                SwarmNodeAvailability::Drain,
            );
            let (drain_su, drain_approval) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_SWARM_NODE_AVAILABILITY,
                ACTION_SWARM_NODE_AVAILABILITY,
                &swarm_target_binding,
                drain_payload,
            )
            .await;
            let (st, _, drain_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/nodes/swarm-worker-02/availability"),
                &admin1_jwt,
                ws,
                (Some(&drain_su), Some(&drain_approval)),
                Some(json!({ "node_id": swarm_mgr_id, "availability": "drain" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "swarm drain failed: {drain_body}");
            let swarm_win_id = Uuid::parse_str(
                drain_body["data"]["maintenance_window_id"].as_str().unwrap(),
            )
            .unwrap();
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let row = sqlx::query(
                    "SELECT scope_kind, scope_target_id, source_kind, cancelled_at FROM alert_maintenance_windows WHERE id = $1",
                )
                .bind(swarm_win_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert_eq!(row.try_get::<String, _>("scope_kind").unwrap(), "node");
                assert_eq!(
                    row.try_get::<Option<Uuid>, _>("scope_target_id").unwrap(),
                    Some(swarm_worker_id.as_uuid())
                );
                assert_eq!(row.try_get::<String, _>("source_kind").unwrap(), "auto_drain");
                assert!(
                    row.try_get::<Option<chrono::DateTime<Utc>>, _>("cancelled_at")
                        .unwrap()
                        .is_none()
                );
            }

            // Active as Operator cancels the auto_drain window without Step-Up/4-Eyes!
            let (st, _, act_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/nodes/swarm-worker-02/availability"),
                &op_jwt,
                ws,
                (None, None),
                Some(json!({ "node_id": swarm_mgr_id, "availability": "active" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "swarm active failed: {act_body}");
            assert!(act_body["data"]["cancelled_auto_windows"].as_u64().unwrap() >= 1);
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let cancelled: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
                    "SELECT cancelled_at FROM alert_maintenance_windows WHERE id = $1",
                )
                .bind(swarm_win_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert!(cancelled.is_some(), "Swarm Active must cancel auto_drain window");
            }

            // Swarm Drain immediate RPC failure MUST immediately cancel the opened auto_drain window!
            trace.lock().unwrap().fail_next_availability = true;
            let (fail_su, fail_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_SWARM_NODE_AVAILABILITY,
                ACTION_SWARM_NODE_AVAILABILITY,
                &swarm_target_binding,
                build_swarm_node_availability_approval_payload(
                    swarm_mgr_id,
                    "swarm-worker-02",
                    SwarmNodeAvailability::Drain,
                ),
            )
            .await;
            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/nodes/swarm-worker-02/availability"),
                &admin1_jwt,
                ws,
                (Some(&fail_su), Some(&fail_appr)),
                Some(json!({ "node_id": swarm_mgr_id, "availability": "drain" })),
            )
            .await;
            assert!(st.is_server_error(), "simulated RPC failure must fail, got {st}");
            assert_eq!(
                count_active_auto_drain_windows(&app_pool, ws, swarm_worker_id).await,
                0,
                "failed Swarm drain RPC must cancel its auto_drain window"
            );

            // Legacy POST /api/v1/hosts/{id}/drain on Swarm node also opens auto_drain window!
            let (legacy_su, legacy_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_DRAIN,
                ACTION_HOST_DRAIN,
                &swarm_mgr_id.to_string(),
                json!({ "node_id": swarm_mgr_id }),
            )
            .await;
            let (st, _, legacy_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{swarm_mgr_id}/drain"),
                &admin1_jwt,
                ws,
                (Some(&legacy_su), Some(&legacy_appr)),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "legacy swarm host drain failed: {legacy_body}");
            assert_eq!(
                count_active_auto_drain_windows(&app_pool, ws, swarm_mgr_id).await,
                1,
                "legacy swarm drain must attach auto_drain window"
            );

            // Regression (P0): Active on an unenrolled worker returning a real 25-char Swarm ID
            // must NOT fall back to cancelling the Swarm manager's active `auto_drain` window!
            let (st, _, unenr_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/nodes/swarm-unenrolled-99/availability"),
                &op_jwt,
                ws,
                (None, None),
                Some(json!({ "node_id": swarm_mgr_id, "availability": "active" })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "unenrolled worker active failed: {unenr_body}");
            assert_eq!(unenr_body["data"]["cancelled_auto_windows"], 0);
            assert_eq!(
                count_active_auto_drain_windows(&app_pool, ws, swarm_mgr_id).await,
                1,
                "unenrolled 25-char Swarm worker Active must preserve manager auto_drain window"
            );

            // 5. K8s POST /secrets (Opaque + TLS + DockerConfigJson w/ v16 4-Eyes, zero plaintext!)
            let opaque_val = synth_secret_val("opaque_db");
            let opaque_entries = BTreeMap::from([(
                "DB_PASS".to_owned(),
                Zeroizing::new(opaque_val.as_bytes().to_vec()),
            )]);
            let opaque_target = format!("{cluster_id}:app-prod:db-secret");
            let (opaque_su, opaque_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_K8S_SECRET_MUTATE,
                STEP_UP_K8S_SECRET_MUTATE,
                &opaque_target,
                build_k8s_secret_create_approval_payload(
                    cluster_id,
                    "app-prod",
                    "db-secret",
                    "Opaque",
                    &opaque_entries,
                ),
            )
            .await;
            let (st, hdrs, sec_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (Some(&opaque_su), Some(&opaque_appr)),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "db-secret",
                    "secret_type": "Opaque",
                    "entries": [{ "key": "DB_PASS", "encoding": "utf8", "value": opaque_val }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "Opaque secret create failed: {sec_body}");
            assert_eq!(
                hdrs.get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            assert_eq!(sec_body["data"]["keys"], json!(["DB_PASS"]));
            assert_eq!(sec_body["data"]["resource_version"], "42");
            assert!(!sec_body.to_string().contains(&opaque_val));

            // TLS Secret using ephemeral real X.509 cert & private key
            let ca = common::pki::generate_ca_cert("edge.example.test", 30).unwrap();
            let tls_entries = BTreeMap::from([
                ("tls.crt".to_owned(), Zeroizing::new(ca.cert_pem.as_bytes().to_vec())),
                ("tls.key".to_owned(), Zeroizing::new(ca.key_pem.as_bytes().to_vec())),
            ]);
            let tls_target = format!("{cluster_id}:app-prod:edge-tls");
            let (tls_su, tls_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_K8S_SECRET_MUTATE,
                STEP_UP_K8S_SECRET_MUTATE,
                &tls_target,
                build_k8s_secret_create_approval_payload(
                    cluster_id,
                    "app-prod",
                    "edge-tls",
                    "kubernetes.io/tls",
                    &tls_entries,
                ),
            )
            .await;
            let (st, _, tls_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (Some(&tls_su), Some(&tls_appr)),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "edge-tls",
                    "secret_type": "kubernetes.io/tls",
                    "entries": [
                        { "key": "tls.crt", "encoding": "base64", "value": B64.encode(ca.cert_pem.as_bytes()) },
                        { "key": "tls.key", "encoding": "base64", "value": B64.encode(ca.key_pem.as_bytes()) }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "TLS secret create failed: {tls_body}");
            assert_eq!(tls_body["data"]["secret_type"], "kubernetes.io/tls");
            assert_eq!(tls_body["data"]["keys"], json!(["tls.crt", "tls.key"]));
            assert!(!tls_body.to_string().contains(ca.key_pem.as_str()));
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let audit_meta: Value = sqlx::query_scalar(
                    "SELECT metadata FROM audit_events WHERE workspace_id = $1 AND action = 'k8s.secret.created' AND target_id = $2 ORDER BY occurred_at DESC LIMIT 1",
                )
                .bind(ws.as_uuid())
                .bind(&tls_target)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                assert!(!audit_meta.to_string().contains(ca.key_pem.as_str()));
                assert_eq!(audit_meta["keys"], json!(["tls.crt", "tls.key"]));
            }

            // DockerConfigJson Secret with valid `{"auths":{...}}` + v16 4-Eyes
            let docker_cfg = format!(
                "{{\"auths\":{{\"ghcr.io\":{{\"auth\":\"{}\"}}}}}}",
                B64.encode(format!("bot:{}", synth_secret_val("reg_pull")).as_bytes())
            );
            let dcfg_entries = BTreeMap::from([(
                ".dockerconfigjson".to_owned(),
                Zeroizing::new(docker_cfg.as_bytes().to_vec()),
            )]);
            let dcfg_target = format!("{cluster_id}:app-prod:reg-pull");
            let (dcfg_su, dcfg_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_K8S_SECRET_MUTATE,
                STEP_UP_K8S_SECRET_MUTATE,
                &dcfg_target,
                build_k8s_secret_create_approval_payload(
                    cluster_id,
                    "app-prod",
                    "reg-pull",
                    "kubernetes.io/dockerconfigjson",
                    &dcfg_entries,
                ),
            )
            .await;
            let (st, _, dcfg_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (Some(&dcfg_su), Some(&dcfg_appr)),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "reg-pull",
                    "secret_type": "kubernetes.io/dockerconfigjson",
                    "entries": [{ "key": ".dockerconfigjson", "encoding": "utf8", "value": docker_cfg }]
                })),
            )
            .await;
            assert_eq!(
                st,
                StatusCode::CREATED,
                "dockerconfigjson secret create failed: {dcfg_body}"
            );
            assert_eq!(
                dcfg_body["data"]["secret_type"],
                "kubernetes.io/dockerconfigjson"
            );
            assert!(!dcfg_body.to_string().contains(&docker_cfg));

            // 6. K8s Multi-Pod SSE Log Multiplexer across 2+ loopback pods
            let mp_resp = client
                .get(format!(
                    "{base}/api/v1/workloads/k8s/workloads/deployment/app-prod/web-api/logs?cluster_id={cluster_id}&tail_lines=50&follow=false"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {op_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(mp_resp.status(), StatusCode::OK);
            let mp_text = mp_resp.text().await.unwrap();
            assert!(
                mp_text.contains("event: pods"),
                "missing initial event: pods frame: {mp_text}"
            );
            assert!(
                mp_text.contains("\"matched_pods\":3") && mp_text.contains("\"streaming_pods\":3"),
                "unexpected pods header payload: {mp_text}"
            );
            assert!(mp_text.contains("event: log"), "missing event: log frames");
            assert!(mp_text.contains("\"pod\":\"api-0\"") && mp_text.contains("\"pod\":\"api-1\""));
            assert!(
                mp_text.contains("\"ts\":\"2026-12-13T12:00:00Z\""),
                "expected parsed RFC3339 ts field in event: log"
            );
            assert!(
                !mp_text.contains(&log_sentinel),
                "InStreamRedactor MUST scrub secrets from Multi-Pod SSE log lines"
            );
            assert_eq!(
                k8s_state.last_label_selector.lock().unwrap().as_deref(),
                Some("app=web-api,tier in (frontend,api)")
            );
            assert!(
                k8s_state
                    .pod_log_containers
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|(p, c)| p == "api-0" && c.as_deref() == Some("api")),
                "multi-container pod api-0 must receive explicit &container=api when ?container= is omitted"
            );

            // 7. K8s 5-Kind Explorer Structured Details (`Job`, `StatefulSet`, `DaemonSet`, `Ingress`, `Pvc`)
            for (kind, name, expected_detail_kind, expected_field, expected_val) in [
                ("job", "nightly-etl", "job", "succeeded", json!(2)),
                ("statefulset", "pg-main", "stateful_set", "service_name", json!("pg-headless")),
                ("daemonset", "node-exp", "daemon_set", "desired_number_scheduled", json!(4)),
                ("ingress", "edge-gw", "ingress", "ingress_class_name", json!("nginx")),
                ("pvc", "pg-data-0", "pvc", "phase", json!("Bound")),
            ] {
                let (st, _, detail_body) = send_json(
                    &client,
                    Method::GET,
                    &format!("{base}/api/v1/workloads/k8s/explorer/{kind}/app-prod/{name}?cluster_id={cluster_id}"),
                    &op_jwt,
                    ws,
                    (None, None),
                    None,
                )
                .await;
                assert_eq!(st, StatusCode::OK, "explorer detail {kind} failed: {detail_body}");
                assert_eq!(detail_body["data"]["details"]["detail_kind"], expected_detail_kind);
                assert_eq!(detail_body["data"]["details"][expected_field], expected_val);
            }

            // 8. K8s Node live drain -> Node-scoped auto_drain window on Kubernetes node only
            //    (colliding BareMetal `cluster_id IS NULL` node MUST NOT be silenced) -> uncordon cancels it!
            for (k8s_node, row_id, expected_wins) in [
                ("k8s-worker-01", k8s_worker_id, 1),
                ("bare-k8s-collision", bare_metal_collision_id, 0),
            ] {
                let (drain_su, drain_appr) = mint_gov_pair(
                    &state,
                    &client,
                    &base,
                    ws,
                    admin1,
                    (&admin1_jwt, &admin2_jwt),
                    ACTION_HOST_DRAIN,
                    ACTION_HOST_DRAIN,
                    k8s_node,
                    json!({
                        "action": "drain",
                        "cluster_id": cluster_id,
                        "node": k8s_node,
                        "ignore_empty_dir": false,
                        "force_delete_standalone": false,
                        "grace_period_secs": null,
                        "timeout_secs": 60,
                    }),
                )
                .await;
                let (st, _, kd_body) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/workloads/k8s/nodes/{k8s_node}/drain"),
                    &admin1_jwt,
                    ws,
                    (Some(&drain_su), Some(&drain_appr)),
                    Some(json!({ "cluster_id": cluster_id, "dry_run": false, "timeout_secs": 60 })),
                )
                .await;
                assert_eq!(st, StatusCode::OK, "k8s live drain {k8s_node} failed: {kd_body}");
                assert_eq!(
                    count_active_auto_drain_windows(&app_pool, ws, row_id).await,
                    expected_wins,
                    "unexpected auto_drain window count for {k8s_node}"
                );
            }

            let (uncordon_su, uncordon_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_HOST_DRAIN,
                ACTION_HOST_DRAIN,
                "k8s-worker-01",
                json!({
                    "action": "uncordon",
                    "cluster_id": cluster_id,
                    "node": "k8s-worker-01",
                }),
            )
            .await;
            let (st, _, unc_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/nodes/k8s-worker-01/uncordon?cluster_id={cluster_id}"),
                &admin1_jwt,
                ws,
                (Some(&uncordon_su), Some(&uncordon_appr)),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::OK, "k8s uncordon failed: {unc_body}");
            assert_eq!(unc_body["data"]["cancelled_auto_windows"], 1);
            assert_eq!(
                count_active_auto_drain_windows(&app_pool, ws, k8s_worker_id).await,
                0,
                "K8s uncordon must cancel auto_drain window"
            );

            Ok(())
        },
        || async {
            cleanup_sd.cancel();
            cleanup_m94_ws(cleanup_mig, vec![ws], cleanup_users).await;
        },
    )
    .await;
}

// =============================================================================
// Class 2: Adversarial RBAC, `custom_policy_only` Namespace Isolation, Tampered
//          `v14`/`v16` 4-Eyes Payloads, and Invalid TLS/JSON/RFC-1123 Inputs
// =============================================================================

#[tokio::test]
async fn c2_rbac_namespace_custom_policy_tampered_approvals_and_input_validation() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let operator = UserId::new_v4();
    let ns_scoped_admin = UserId::new_v4();
    let custom_denied_user = UserId::new_v4();
    let slug = format!("s9m4-c2-{}", ws.as_uuid().simple());
    setup_ws_and_user(
        &migrator,
        ws,
        &slug,
        Some((admin1, &format!("a1-{slug}@t.local"))),
    )
    .await
    .unwrap();
    for (uid, prefix, role) in [
        (admin2, "a2", "admin"),
        (operator, "op", "operator"),
        (ns_scoped_admin, "nsa", "admin"),
        (custom_denied_user, "cdu", "operator"),
    ] {
        setup_user_and_member(
            &migrator,
            ws,
            uid,
            &format!("{prefix}-{slug}@t.local"),
            role,
        )
        .await
        .unwrap();
    }
    enable_team_four_eyes(&app_pool, ws).await;

    let shutdown = CancellationToken::new();
    let cleanup_mig = migrator.clone();
    let cleanup_sd = shutdown.clone();
    let cleanup_users = vec![
        admin1,
        admin2,
        operator,
        ns_scoped_admin,
        custom_denied_user,
    ];

    run_with_lifo_cleanup(
        || async {
            let mut cfg = (*base_test_config(&app_url, None)).clone();
            cfg.allow_loopback_k8s_http_for_tests = true;
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));

            let admin1_jwt = create_test_session_jwt(&migrator, &state, admin1, ws, false)
                .await
                .unwrap();
            let admin2_jwt = create_test_session_jwt(&migrator, &state, admin2, ws, false)
                .await
                .unwrap();
            let op_jwt = create_test_session_jwt(&migrator, &state, operator, ws, false)
                .await
                .unwrap();
            let ns_admin_jwt =
                create_test_session_jwt(&migrator, &state, ns_scoped_admin, ws, false)
                    .await
                    .unwrap();
            let custom_denied_jwt =
                create_test_session_jwt(&migrator, &state, custom_denied_user, ws, false)
                    .await
                    .unwrap();

            let k8s_state = Arc::new(LoopbackK8sState::new(synth_ghp_token("c2tok")));
            let (k8s_addr, _k8s_h) =
                spawn_loopback_k8s_server(Arc::clone(&k8s_state), shutdown.clone()).await;
            let cluster_id = ClusterId::new_v4();
            seed_k8s_cluster(&app_pool, &state, ws, cluster_id, "s9-c2-k8s", k8s_addr).await;

            let (swarm_mgr_id, swarm_mgr_tok) =
                create_test_node(&app_pool, ws, "swarm-mgr-c2", RuntimeKind::DockerSwarm, false)
                    .await
                    .unwrap();

            let app = build_router(state.clone());
            let (cp_addr, _cp_h) = spawn_http_server(app, shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap();

            let trace = Arc::new(Mutex::new(SwarmAgentTrace::default()));
            let _agent_h = spawn_swarm_agent_peer(
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
                swarm_mgr_tok,
                synth_ghp_token("c2log"),
                Arc::clone(&trace),
                shutdown.clone(),
            )
            .await;
            wait_node_online(&client, &base, &admin1_jwt, ws, swarm_mgr_id).await;

            // Configure `ns_scoped_admin` restricted to `allowed_namespaces = ['staging']`,
            // and `custom_denied_user` as `custom_policy_only = true` with zero grants (Deny-by-Default)!
            {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                sqlx::query(
                    "UPDATE workspace_members SET allowed_namespaces = ARRAY['staging'] \
                     WHERE workspace_id = $1 AND user_id = $2",
                )
                .bind(ws.as_uuid())
                .bind(ns_scoped_admin.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let policy_req = json!({
                "custom_policy_only": true,
                "role_ids": [],
                "grants": [],
            });
            let pol_target = custom_denied_user.to_string();
            let (pol_su, pol_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_IAM_MEMBER_POLICY_UPDATE,
                ACTION_IAM_MEMBER_POLICY_UPDATE,
                &pol_target,
                json!({
                    "custom_policy_only": true,
                    "grants": [],
                    "role_ids": [],
                    "user_id": custom_denied_user,
                }),
            )
            .await;
            let (pst, _, pbody) = send_json(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/iam/members/{custom_denied_user}/policy"),
                &admin1_jwt,
                ws,
                (Some(&pol_su), Some(&pol_appr)),
                Some(policy_req),
            )
            .await;
            assert_eq!(pst, StatusCode::OK, "assign custom policy failed: {pbody}");

            // 1a. Namespace RBAC denies (403 FORBIDDEN) Secret Create & Multi-Pod logs in `app-prod`,
            //     while permitting Multi-Pod logs in `staging`!
            let (st, _, b) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &ns_admin_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "forbidden-sec",
                    "secret_type": "Opaque",
                    "entries": [{ "key": "K", "encoding": "utf8", "value": "v" }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "cross-ns secret create must be 403: {b}");
            assert_eq!(b["error"]["code"], "FORBIDDEN");

            let (st, _, b) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads/k8s/workloads/deployment/app-prod/web-api/logs?cluster_id={cluster_id}&follow=false"),
                &ns_admin_jwt,
                ws,
                (None, None),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "cross-ns multi-pod logs must be 403: {b}");
            assert_eq!(b["error"]["code"], "FORBIDDEN");

            let staging_resp = client
                .get(format!("{base}/api/v1/workloads/k8s/workloads/deployment/staging/web-api/logs?cluster_id={cluster_id}&follow=false"))
                .header(header::AUTHORIZATION, format!("Bearer {ns_admin_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(staging_resp.status(), StatusCode::OK);

            // 1b. `custom_policy_only` Deny-by-Default denies (403 FORBIDDEN) Secret Create, Multi-Pod logs & Swarm tasks!
            let (st, _, b) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &custom_denied_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "staging",
                    "name": "cdu-sec",
                    "secret_type": "Opaque",
                    "entries": [{ "key": "K", "encoding": "utf8", "value": "v" }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "custom_policy_only secret create must be 403: {b}");
            assert_eq!(b["error"]["code"], "FORBIDDEN");

            let (st, _, b) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads/k8s/workloads/deployment/staging/web-api/logs?cluster_id={cluster_id}&follow=false"),
                &custom_denied_jwt,
                ws,
                (None, None),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "custom_policy_only multi-pod logs must be 403: {b}");
            assert_eq!(b["error"]["code"], "FORBIDDEN");

            let (st, _, b) = send_json(
                &client,
                Method::GET,
                &format!("{base}/api/v1/workloads/swarm/services/web_api/tasks?node_id={swarm_mgr_id}"),
                &custom_denied_jwt,
                ws,
                (None, None),
                None,
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "custom_policy_only swarm tasks must be 403: {b}");
            assert_eq!(b["error"]["code"], "FORBIDDEN");

            // 2. Operator denied (403) on Swarm Drain & Pause and K8s Secret Create!
            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/nodes/worker-02/availability"),
                &op_jwt,
                ws,
                (None, None),
                Some(json!({ "node_id": swarm_mgr_id, "availability": "drain" })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "operator swarm drain must be 403");

            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &op_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "op-sec",
                    "secret_type": "Opaque",
                    "entries": [{ "key": "K", "encoding": "utf8", "value": "v" }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::FORBIDDEN, "operator secret create must be 403");

            // 3. Tampered v14 approval (approved for Pause, submitted as Drain) -> 403/409, ZERO RPC & ZERO window!
            let sw_target = format!("{swarm_mgr_id}:worker-tamper");
            let (sw_su, pause_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_SWARM_NODE_AVAILABILITY,
                ACTION_SWARM_NODE_AVAILABILITY,
                &sw_target,
                build_swarm_node_availability_approval_payload(
                    swarm_mgr_id,
                    "worker-tamper",
                    SwarmNodeAvailability::Pause,
                ),
            )
            .await;
            let (st, _, tamper_sw_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/swarm/nodes/worker-tamper/availability"),
                &admin1_jwt,
                ws,
                (Some(&sw_su), Some(&pause_appr)),
                Some(json!({ "node_id": swarm_mgr_id, "availability": "drain" })),
            )
            .await;
            assert!(
                matches!(st, StatusCode::CONFLICT | StatusCode::FORBIDDEN),
                "tampered v14 payload must reject with 409/403, got {st}: {tamper_sw_body}"
            );
            assert!(trace.lock().unwrap().availability_calls.is_empty());

            // 4. Tampered v16 approval (different Secret value) -> 403/409, ZERO K8s POST!
            let approved_entries = BTreeMap::from([(
                "KEY".to_owned(),
                Zeroizing::new(b"approved-value".to_vec()),
            )]);
            let sec_target = format!("{cluster_id}:app-prod:tamper-sec");
            let (sec_su, sec_appr) = mint_gov_pair(
                &state,
                &client,
                &base,
                ws,
                admin1,
                (&admin1_jwt, &admin2_jwt),
                ACTION_K8S_SECRET_MUTATE,
                STEP_UP_K8S_SECRET_MUTATE,
                &sec_target,
                build_k8s_secret_create_approval_payload(
                    cluster_id,
                    "app-prod",
                    "tamper-sec",
                    "Opaque",
                    &approved_entries,
                ),
            )
            .await;
            let (st, _, tamper_sec_body) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (Some(&sec_su), Some(&sec_appr)),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "tamper-sec",
                    "secret_type": "Opaque",
                    "entries": [{ "key": "KEY", "encoding": "utf8", "value": "tampered-value" }]
                })),
            )
            .await;
            assert!(
                matches!(st, StatusCode::CONFLICT | StatusCode::FORBIDDEN),
                "tampered v16 payload must reject with 409/403, got {st}: {tamper_sec_body}"
            );
            assert_eq!(k8s_state.secret_create_calls.load(Ordering::SeqCst), 0);

            // 5. Invalid TLS PEM, invalid .dockerconfigjson, and invalid RFC-1123 name -> 400 INVALID_INPUT!
            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "bad-tls",
                    "secret_type": "kubernetes.io/tls",
                    "entries": [
                        { "key": "tls.crt", "encoding": "utf8", "value": "garbage-not-pem" },
                        { "key": "tls.key", "encoding": "utf8", "value": "garbage-not-key" }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "invalid TLS PEM must be 400");

            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "bad-docker-cfg",
                    "secret_type": "kubernetes.io/dockerconfigjson",
                    "entries": [{ "key": ".dockerconfigjson", "encoding": "utf8", "value": "{\"not_auths\":{}}" }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "invalid dockerconfigjson must be 400");

            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "Bad_Upper_Name",
                    "secret_type": "Opaque",
                    "entries": [{ "key": "A", "encoding": "utf8", "value": "1" }]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "invalid RFC-1123 name must be 400");

            // 6. Regressions: inline Swarm `!tls_verify` / cleartext `http://`, non-Base64 `tls.key`, stray non-cert PEM in `tls.crt` -> 400!
            let inline_reg_sec = synth_secret_val("inline_reg");
            for (label, server_address, tls_verify) in [
                ("tls_verify=false", "registry.internal.local:5000", false),
                ("http://", "http://registry.internal.local:5000", true),
            ] {
                let (st, _, reg_err_body) = send_json(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/workloads/swarm/services/web_api/update"),
                    &op_jwt,
                    ws,
                    (None, None),
                    Some(json!({
                        "node_id": swarm_mgr_id,
                        "image": "registry.internal.local:5000/app:1.0",
                        "registry": { "server_address": server_address, "username": "bot", "secret": inline_reg_sec, "tls_verify": tls_verify }
                    })),
                )
                .await;
                let msg = reg_err_body["error"]["message"].as_str().unwrap_or("");
                assert_eq!(st, StatusCode::BAD_REQUEST, "inline {label} must be 400: {reg_err_body}");
                assert_eq!(reg_err_body["error"]["code"], "INVALID_INPUT");
                assert!(
                    msg.contains("tls_verify=true") && msg.contains("HTTPS"),
                    "inline {label} must reach validate_inline_swarm_registry: {reg_err_body}"
                );
                assert!(!reg_err_body.to_string().contains(&inline_reg_sec));
            }
            assert!(trace.lock().unwrap().commands.is_empty());

            let ca_bad = common::pki::generate_ca_cert("bad-tls.example.test", 7).unwrap();
            let bad_key_pem = format!(
                "{}\n!!!not-base64!!!\n{}\n",
                concat!("-----BEGIN ", "PRIVATE KEY-----"),
                concat!("-----END ", "PRIVATE KEY-----")
            );
            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "bad-b64-key",
                    "secret_type": "kubernetes.io/tls",
                    "entries": [
                        { "key": "tls.crt", "encoding": "utf8", "value": ca_bad.cert_pem },
                        { "key": "tls.key", "encoding": "utf8", "value": bad_key_pem }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "malformed non-Base64 tls.key must be 400");

            let mixed_crt_pem = format!(
                "{}\n{}\nAAAA\n{}\n",
                ca_bad.cert_pem,
                concat!("-----BEGIN ", "PUBLIC KEY-----"),
                concat!("-----END ", "PUBLIC KEY-----")
            );
            let (st, _, _) = send_json(
                &client,
                Method::POST,
                &format!("{base}/api/v1/workloads/k8s/secrets"),
                &admin1_jwt,
                ws,
                (None, None),
                Some(json!({
                    "cluster_id": cluster_id,
                    "namespace": "app-prod",
                    "name": "stray-pem-crt",
                    "secret_type": "kubernetes.io/tls",
                    "entries": [
                        { "key": "tls.crt", "encoding": "utf8", "value": mixed_crt_pem },
                        { "key": "tls.key", "encoding": "utf8", "value": ca_bad.key_pem.as_str() }
                    ]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST, "stray non-CERTIFICATE PEM in tls.crt must be 400");
            assert_eq!(k8s_state.secret_create_calls.load(Ordering::SeqCst), 0);

            Ok(())
        },
        || async {
            cleanup_sd.cancel();
            cleanup_m94_ws(cleanup_mig, vec![ws], cleanup_users).await;
        },
    )
    .await;
}

// =============================================================================
// Class 3: Concurrency, StreamQuotaLimiter Cap, Session Revocation Cleanup &
//          Dual-Consume `v16` K8s Secret Create Race
// =============================================================================

#[tokio::test]
async fn c3_stream_quota_session_revocation_and_concurrent_v16_secret_create_race() {
    let (_mig_url, app_url) = live_db_urls();
    let (migrator, app_pool) = live_pg_pools_with_partitions().await;
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let slug = format!("s9m4-c3-{}", ws.as_uuid().simple());
    setup_ws_and_user(
        &migrator,
        ws,
        &slug,
        Some((admin1, &format!("a1-{slug}@t.local"))),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator,
        ws,
        admin2,
        &format!("a2-{slug}@t.local"),
        "admin",
    )
    .await
    .unwrap();
    enable_team_four_eyes(&app_pool, ws).await;

    let shutdown = CancellationToken::new();
    let cleanup_mig = migrator.clone();
    let cleanup_sd = shutdown.clone();
    let cleanup_users = vec![admin1, admin2];

    run_with_lifo_cleanup(
        || async {
            let mut cfg = AppConfig::from_vars([
                ("DATABASE_URL", app_url.as_str()),
                ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
                ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
                (
                    "MASTER_ENCRYPTION_KEY",
                    "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                ),
                ("APP_CORS_ORIGINS", "https://console.example.com"),
                ("STREAM_MAX_PER_USER", "1"),
                ("STREAM_MAX_PER_WORKSPACE", "1"),
                ("STREAM_MAX_READ_STREAMS", "2"),
            ])
            .unwrap();
            cfg.allow_loopback_k8s_http_for_tests = true;
            let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));

            let admin1_jwt = create_test_session_jwt(&migrator, &state, admin1, ws, false)
                .await
                .unwrap();
            let admin2_jwt = create_test_session_jwt(&migrator, &state, admin2, ws, false)
                .await
                .unwrap();

            let k8s_state = Arc::new(LoopbackK8sState::new(synth_ghp_token("c3tok")));
            let (k8s_addr, _k8s_h) =
                spawn_loopback_k8s_server(Arc::clone(&k8s_state), shutdown.clone()).await;
            let cluster_id = ClusterId::new_v4();
            seed_k8s_cluster(&app_pool, &state, ws, cluster_id, "s9-c3-k8s", k8s_addr).await;

            let app = build_router(state.clone());
            let (cp_addr, _cp_h) = spawn_http_server(app, shutdown.clone()).await;
            let base = format!("http://{cp_addr}");
            let client = Client::builder()
                .timeout(Duration::from_secs(15))
                .build()
                .unwrap();

            // 1. StreamQuotaLimiter `ReadSse` cap (1) + session revocation cleanup on Multi-Pod SSE!
            let url = format!(
                "{base}/api/v1/workloads/k8s/workloads/deployment/app-prod/web-api/logs?cluster_id={cluster_id}&follow=true"
            );
            let mut stream_resp = client
                .get(&url)
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(stream_resp.status(), StatusCode::OK);
            // Read initial `event: pods` chunk to confirm multiplexer & upstream pod streams are live.
            let first_chunk = tokio::time::timeout(Duration::from_secs(5), stream_resp.chunk())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let first_str = String::from_utf8_lossy(&first_chunk);
            assert!(first_str.contains("event: pods"), "expected pods event: {first_str}");

            // 2nd simultaneous Multi-Pod SSE stream MUST hit 429 ReadSse quota cap!
            let second_resp = client
                .get(&url)
                .header(header::AUTHORIZATION, format!("Bearer {admin1_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(
                second_resp.status(),
                StatusCode::TOO_MANY_REQUESTS,
                "2nd concurrent Multi-Pod SSE must fail closed with 429"
            );

            // Trigger session revocation -> SSE stream MUST terminate and release quota & child streams!
            let revoked = state.active_ws.cancel_session(admin1, None);
            assert!(revoked >= 1, "active SSE stream must be tracked in ActiveWsRegistry");

            let drain_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < drain_deadline {
                match tokio::time::timeout(Duration::from_secs(2), stream_resp.chunk()).await {
                    Ok(Ok(Some(_))) => continue,
                    Ok(Ok(None)) | Ok(Err(_)) => break,
                    Err(_) => panic!("SSE stream did not terminate after session revocation"),
                }
            }
            drop(stream_resp);

            // Wait briefly for upstream loopback pod streams to drop back to 0 and quota to release.
            let cleanup_deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < cleanup_deadline
                && k8s_state.active_log_streams.load(Ordering::SeqCst) > 0
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert_eq!(
                k8s_state.active_log_streams.load(Ordering::SeqCst),
                0,
                "all upstream pod log tasks must cancel and close on SSE session revocation"
            );

            // Quota permit must now be free so a follow-up request succeeds with 200!
            let after_resp = client
                .get(format!(
                    "{base}/api/v1/workloads/k8s/workloads/deployment/app-prod/web-api/logs?cluster_id={cluster_id}&follow=false"
                ))
                .header(header::AUTHORIZATION, format!("Bearer {admin2_jwt}"))
                .header(X_WORKSPACE_ID_HEADER, ws.to_string())
                .send()
                .await
                .unwrap();
            assert_eq!(after_resp.status(), StatusCode::OK);
            let _ = after_resp.text().await.unwrap();

            // 2. Concurrent dual-consume `v16` K8s Secret Create race (`Barrier(2)`) -> 1x 201, 1x 409, exact 1 K8s POST!
            let race_val = synth_secret_val("race_v16");
            let race_entries = BTreeMap::from([(
                "TOKEN".to_owned(),
                Zeroizing::new(race_val.as_bytes().to_vec()),
            )]);
            let race_target = format!("{cluster_id}:app-prod:race-secret");
            let race_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws,
                (&admin1_jwt, &admin2_jwt),
                ACTION_K8S_SECRET_MUTATE,
                &race_target,
                build_k8s_secret_create_approval_payload(
                    cluster_id,
                    "app-prod",
                    "race-secret",
                    "Opaque",
                    &race_entries,
                ),
            )
            .await;
            let su1 = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                STEP_UP_K8S_SECRET_MUTATE,
                &race_target,
            )
            .await;
            let su2 = mint_bound_step_up_token(
                &state,
                admin1,
                ws,
                STEP_UP_K8S_SECRET_MUTATE,
                &race_target,
            )
            .await;

            let barrier = Arc::new(Barrier::new(2));
            let body = json!({
                "cluster_id": cluster_id,
                "namespace": "app-prod",
                "name": "race-secret",
                "secret_type": "Opaque",
                "entries": [{ "key": "TOKEN", "encoding": "utf8", "value": race_val }]
            });
            let (r1, r2) = tokio::join!(
                {
                    let b = Arc::clone(&barrier);
                    let c = client.clone();
                    let u = format!("{base}/api/v1/workloads/k8s/secrets");
                    let jwt = admin1_jwt.clone();
                    let appr = race_appr.clone();
                    let bd = body.clone();
                    async move {
                        b.wait().await;
                        send_json(&c, Method::POST, &u, &jwt, ws, (Some(&su1), Some(&appr)), Some(bd))
                            .await
                    }
                },
                {
                    let b = Arc::clone(&barrier);
                    let c = client.clone();
                    let u = format!("{base}/api/v1/workloads/k8s/secrets");
                    let jwt = admin1_jwt.clone();
                    let appr = race_appr.clone();
                    let bd = body.clone();
                    async move {
                        b.wait().await;
                        send_json(&c, Method::POST, &u, &jwt, ws, (Some(&su2), Some(&appr)), Some(bd))
                            .await
                    }
                }
            );
            let mut statuses = vec![r1.0.as_u16(), r2.0.as_u16()];
            statuses.sort();
            assert_eq!(
                statuses,
                vec![StatusCode::CREATED.as_u16(), StatusCode::CONFLICT.as_u16()],
                "concurrent v16 dual-consume must yield exact 1x 201 and 1x 409 (r1={:?}, r2={:?})",
                r1.2,
                r2.2
            );
            assert_eq!(
                k8s_state.secret_create_calls.load(Ordering::SeqCst),
                1,
                "K8s API POST /secrets must be executed strictly ONCE"
            );

            Ok(())
        },
        || async {
            cleanup_sd.cancel();
            cleanup_m94_ws(cleanup_mig, vec![ws], cleanup_users).await;
        },
    )
    .await;
}
