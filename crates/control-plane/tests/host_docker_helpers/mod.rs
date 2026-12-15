#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode};
use axum::{Extension, Router};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::auth::jwt::issue_ws_ticket;
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole, WsScope};
use control_plane::config::AppConfig;
use control_plane::inventory::{TunnelHub, stream_router as inventory_stream_router};
use control_plane::workloads::docker::exec_stream_router_with_timeout;
use control_plane::workloads::rest_router as workloads_rest_router;
use control_plane::{AppState, build_router, build_router_with};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use uuid::Uuid;

use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::pty_session::PtyCommandSpec;
use k8s_agent::tunnel_client::{TunnelClientConfig, connect_once};

pub type TestWs = WebSocketStream<MaybeTlsStream<TcpStream>>;

pub async fn connect_ws(url: String) -> TestWs {
    let (ws, _) = connect_async(url.into_client_request().unwrap())
        .await
        .unwrap();
    ws
}

pub async fn connect_ws_with_ticket(url: String, ticket: &str) -> TestWs {
    let mut req = url.into_client_request().unwrap();
    req.headers_mut().insert(
        "sec-websocket-protocol",
        format!("k8sagents-v1, k8sagents-ticket.{ticket}")
            .parse()
            .unwrap(),
    );
    let (ws, resp) = connect_async(req).await.unwrap();
    assert_eq!(
        resp.headers()
            .get("sec-websocket-protocol")
            .and_then(|v| v.to_str().ok()),
        Some("k8sagents-v1")
    );
    ws
}

pub async fn await_ws_close(ws: &mut TestWs) {
    use futures_util::StreamExt;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(msg) = ws.next().await {
            if matches!(msg, Ok(Message::Close(_)) | Err(_)) {
                break;
            }
        }
    })
    .await
    .unwrap();
}

pub fn agent_cfg(
    hostname: &str,
    host_shell: bool,
    agent_token: &str,
    verify_pubkey_hex: &str,
) -> AgentConfig {
    AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", agent_token),
        ("AGENT_HOSTNAME", hostname),
        ("AGENT_COMMAND_VERIFY_PUBKEY", verify_pubkey_hex),
        (
            "AGENT_ENABLE_HOST_SHELL",
            if host_shell { "true" } else { "false" },
        ),
    ])
    .unwrap()
}

pub async fn get_json(app: Router, uri: &str) -> (StatusCode, Value) {
    let resp = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub async fn get_json_with_ticket(app: Router, uri: &str, ticket: &str) -> (StatusCode, Value) {
    let resp = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(
                    "sec-websocket-protocol",
                    format!("k8sagents-v1, k8sagents-ticket.{ticket}"),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

pub async fn post_json(
    app: Router,
    uri: &str,
    body: Option<Value>,
    step_up: Option<&str>,
) -> (StatusCode, Value) {
    let mut b = Request::builder().method(Method::POST).uri(uri);
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    if let Some(tok) = step_up {
        b = b.header("x-step-up-token", tok);
    }
    let req = b
        .body(match body {
            Some(v) => Body::from(v.to_string()),
            None => Body::empty(),
        })
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 65536).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn docker_multiplex_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(stream_type);
    frame.extend_from_slice(&[0_u8, 0, 0]);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

pub struct LoopbackDockerEngine {
    pub addr: SocketAddr,
    pub shutdown: CancellationToken,
    pub restart_hits: Arc<AtomicUsize>,
    pub resize_hits: Arc<AtomicUsize>,
    pub exec_closed: Arc<AtomicBool>,
}

/// Deterministic loopback HTTP/1.1 Docker Engine daemon implementing `bollard` wire contracts.
pub async fn spawn_loopback_docker_engine() -> LoopbackDockerEngine {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let srv_stop = shutdown.child_token();
    let restart_hits = Arc::new(AtomicUsize::new(0));
    let resize_hits = Arc::new(AtomicUsize::new(0));
    let exec_closed = Arc::new(AtomicBool::new(false));
    let restart_srv = Arc::clone(&restart_hits);
    let resize_srv = Arc::clone(&resize_hits);
    let closed_srv = Arc::clone(&exec_closed);

    tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                () = srv_stop.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((mut sock, _)) = accept_res else {
                break;
            };
            let restart_srv = Arc::clone(&restart_srv);
            let resize_srv = Arc::clone(&resize_srv);
            let closed_srv = Arc::clone(&closed_srv);
            let conn_stop = srv_stop.child_token();
            tokio::spawn(async move {
                loop {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let hdr_end = loop {
                        let read_res = tokio::select! {
                            () = conn_stop.cancelled() => return,
                            r = sock.read(&mut tmp) => r,
                        };
                        let Ok(n) = read_res else { return };
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                    let content_len: usize = head
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < hdr_end + content_len {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }

                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let route = path.split('?').next().unwrap_or(path);

                    let write_json = |body: String, status: &str| {
                        format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        )
                    };

                    if method == "GET" && (route.ends_with("/version") || route == "/_ping") {
                        let body = json!({
                            "Version": "27.1.1",
                            "ApiVersion": "1.45",
                            "MinAPIVersion": "1.24"
                        })
                        .to_string();
                        if sock
                            .write_all(write_json(body, "200 OK").as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "GET" && route.ends_with("/info") {
                        let body = json!({
                            "ID": "docker-loopback",
                            "Swarm": { "LocalNodeState": "inactive" }
                        })
                        .to_string();
                        if sock
                            .write_all(write_json(body, "200 OK").as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "GET" && route.ends_with("/containers/json") {
                        let body = json!([{
                            "Id": "c1",
                            "Names": ["/api-1"],
                            "Image": "nginx:1.27",
                            "State": "running",
                            "Status": "Up 5m",
                            "Created": 1732680000,
                            "Ports": [{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
                            "Labels": {"app": "api"}
                        }])
                        .to_string();
                        if sock
                            .write_all(write_json(body, "200 OK").as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "GET" && route.ends_with("/containers/c1/json") {
                        let body = json!({
                            "Id": "c1",
                            "Name": "/api-1",
                            "State": {"Status": "running"},
                            "RestartCount": 1,
                            "Created": "2026-11-27T00:00:00Z",
                            "Config": {
                                "Image": "nginx:1.27",
                                "Cmd": ["nginx", "-g", "daemon off;"],
                                "Env": ["PORT=8080", "DB_PASSWORD=topsecret"]
                            },
                            "Mounts": [{"Source": "/var/data", "Destination": "/data"}],
                            "NetworkSettings": {"Networks": {"bridge": {}}}
                        })
                        .to_string();
                        if sock
                            .write_all(write_json(body, "200 OK").as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "POST" && route.ends_with("/containers/c1/restart") {
                        restart_srv.fetch_add(1, Ordering::SeqCst);
                        if sock
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "POST" && route.ends_with("/containers/c1/exec") {
                        let body = json!({"Id": "exec-1"}).to_string();
                        if sock
                            .write_all(write_json(body, "201 Created").as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "POST" && route.ends_with("/exec/exec-1/start") {
                        let mut upgrade = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/vnd.docker.multiplexed-stream\r\n\r\n".to_vec();
                        upgrade.extend_from_slice(&docker_multiplex_frame(
                            1,
                            b"exec-stdout Bearer execsecret99\n",
                        ));
                        upgrade.extend_from_slice(&docker_multiplex_frame(
                            2,
                            b"exec-stderr tok=execerrsecret\n",
                        ));
                        if sock.write_all(&upgrade).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                        let mut stdin_buf = [0u8; 1024];
                        loop {
                            let n = tokio::select! {
                                () = conn_stop.cancelled() => break,
                                res = sock.read(&mut stdin_buf) => match res {
                                    Ok(n) if n > 0 => n,
                                    _ => break,
                                }
                            };
                            let echo = docker_multiplex_frame(1, &stdin_buf[..n]);
                            if sock.write_all(&echo).await.is_err() {
                                break;
                            }
                        }
                        closed_srv.store(true, Ordering::SeqCst);
                        return;
                    } else if method == "POST" && route.ends_with("/exec/exec-1/resize") {
                        resize_srv.fetch_add(1, Ordering::SeqCst);
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else if method == "GET" && route.ends_with("/exec/exec-1/json") {
                        let body = json!({"Running": false, "ExitCode": 0}).to_string();
                        if sock
                            .write_all(write_json(body, "200 OK").as_bytes())
                            .await
                            .is_err()
                        {
                            return;
                        }
                    } else {
                        let body =
                            json!({"message": format!("unhandled {method} {route}")}).to_string();
                        let _ = sock
                            .write_all(write_json(body, "404 Not Found").as_bytes())
                            .await;
                        return;
                    }
                }
            });
        }
    });

    LoopbackDockerEngine {
        addr,
        shutdown,
        restart_hits,
        resize_hits,
        exec_closed,
    }
}

pub async fn verify_docker_exec_idle_and_rbac_gates(
    app_pool: PgPool,
    cfg: Arc<AppConfig>,
    ws: WorkspaceId,
    viewer_id: UserId,
    operator_id: UserId,
    node_id: NodeId,
    tok_e: String,
) {
    let (_tx, readiness) =
        tokio::sync::watch::channel(control_plane::http::probes::ReadinessSnapshot::initial());
    let state2 = AppState::try_new(
        app_pool,
        cfg,
        readiness,
        Arc::new(AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap();
    let docker = spawn_loopback_docker_engine().await;
    let t_srv2 = spawn_server(build_router(state2.clone()), state2.shutdown.child_token()).await;
    let sh2 = CancellationToken::new();
    let docker_ops = DockerOps::connect_http_for_tests(
        &format!("http://{}", docker.addr),
        Duration::from_millis(250),
    )
    .unwrap();
    let handler = Arc::new(AgentDispatcher::from_config_with_docker(
        &agent_cfg(
            "docker-exec-01",
            false,
            &tok_e,
            &state2.command_verify_pubkey_hex(),
        ),
        docker_ops,
    ));
    spawn_agent(t_srv2, tok_e, "docker-exec-01", false, handler, sh2.clone()).await;
    wait_agent_online(&state2.tunnel_hub, ws, node_id).await;

    // Verify real Docker REST roundtrips through AgentDispatcher + bollard HTTP engine
    let op_app = layered_app(
        state2.clone(),
        operator_id,
        ws,
        WorkspaceRole::Operator,
        None,
    );
    let (lc_st, lc_j) = get_json(
        op_app.clone(),
        &format!("/api/v1/workloads/docker/containers?node_id={node_id}"),
    )
    .await;
    assert_eq!(
        (lc_st, lc_j["data"]["items"][0]["id"].as_str()),
        (StatusCode::OK, Some("c1"))
    );
    let (ins_st, ins_j) = get_json(
        op_app.clone(),
        &format!("/api/v1/workloads/docker/containers/c1?node_id={node_id}"),
    )
    .await;
    assert_eq!(ins_st, StatusCode::OK);
    assert!(!ins_j["data"]["env"].to_string().contains("topsecret"));
    let (rst_st, _) = post_json(
        op_app,
        &format!("/api/v1/workloads/docker/containers/c1/restart?node_id={node_id}"),
        None,
        None,
    )
    .await;
    assert_eq!(rst_st, StatusCode::OK);
    assert_eq!(docker.restart_hits.load(Ordering::SeqCst), 1);

    let exec_url =
        format!("/api/v1/workloads/docker/containers/c1/exec?workspace_id={ws}&node_id={node_id}");
    let exec_opt = || Some(exec_stream_router_with_timeout(Duration::from_millis(250)));

    let vt = mk_ticket(&state2, viewer_id, ws, WsScope::Exec, true, Some("c1")).await;
    let (v_st, _) = get_json_with_ticket(
        layered_app(
            state2.clone(),
            viewer_id,
            ws,
            WorkspaceRole::Viewer,
            exec_opt(),
        ),
        &exec_url,
        &vt,
    )
    .await;
    assert_eq!(v_st, StatusCode::FORBIDDEN);

    let no_su = mk_ticket(&state2, operator_id, ws, WsScope::Exec, false, Some("c1")).await;
    let (su_st, su_j) = get_json_with_ticket(
        layered_app(
            state2.clone(),
            operator_id,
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
        operator_id,
        ws,
        WorkspaceRole::Operator,
        exec_opt(),
    );
    let exec_srv = spawn_server(op_exec, state2.shutdown.child_token()).await;
    let et = mk_ticket(&state2, operator_id, ws, WsScope::Exec, true, Some("c1")).await;
    let mut exec_ws = connect_ws_with_ticket(format!("ws://{exec_srv}{exec_url}"), &et).await;
    await_ws_close(&mut exec_ws).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !docker.exec_closed.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert!(docker.resize_hits.load(Ordering::SeqCst) >= 1);

    docker.shutdown.cancel();
    sh2.cancel();
    state2.shutdown.cancel();
}

pub async fn spawn_server(app: Router, shutdown: CancellationToken) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await;
    });
    addr
}

pub fn layered_app(
    state: AppState,
    user_id: UserId,
    ws: WorkspaceId,
    role: WorkspaceRole,
    custom_streams: Option<Router<AppState>>,
) -> Router {
    let auth = AuthUser {
        user_id,
        is_superadmin: false,
        session_id: Some(Uuid::new_v4()),
        token_session_id: None,
    };
    let wctx = WorkspaceContext {
        workspace_id: ws,
        role,
    };
    let auth_router = control_plane::auth::router_with_runtime(Arc::new(
        control_plane::auth::AuthRuntime::with_rate_limiter(
            control_plane::auth::AuthRateLimiter::with_pool(
                state.config.auth_rate_limit,
                state.pool.clone(),
            ),
        ),
    ));
    let rest = workloads_rest_router()
        .nest("/api/v1/auth", auth_router)
        .layer(Extension(wctx))
        .layer(Extension(auth.clone()));
    let streams = custom_streams
        .unwrap_or_else(inventory_stream_router)
        .layer(Extension(wctx))
        .layer(Extension(auth));
    build_router_with(state, rest, streams)
}

pub fn pty_test_shell_spec(_sleep_secs: u16) -> PtyCommandSpec {
    #[cfg(windows)]
    return PtyCommandSpec {
        program: "cmd.exe".into(),
        args: vec!["/Q".into(), "/K".into()],
    };
    #[cfg(unix)]
    return PtyCommandSpec {
        program: "/bin/cat".into(),
        args: Vec::new(),
    };
}

pub fn pty_echo_stdin_bytes(msg: &str) -> Vec<u8> {
    #[cfg(windows)]
    return format!("echo {msg}\r\n").into_bytes();
    #[cfg(unix)]
    return format!("{msg}\n").into_bytes();
}

pub async fn spawn_agent<H: CommandHandler + 'static>(
    addr: SocketAddr,
    token: String,
    hostname: &str,
    enable_host_shell: bool,
    handler: Arc<H>,
    shutdown: CancellationToken,
) {
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            format!("ws://{addr}/api/v1/agents/tunnel").as_str(),
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", hostname),
        (
            "AGENT_ENABLE_HOST_SHELL",
            if enable_host_shell { "true" } else { "false" },
        ),
    ])
    .unwrap();
    let telemetry = Arc::new(AgentTelemetryState::new());
    tokio::spawn(async move {
        let _ = connect_once(
            &cfg,
            telemetry,
            handler,
            TunnelClientConfig::default(),
            shutdown,
        )
        .await;
    });
}

pub async fn wait_agent_online(hub: &TunnelHub, ws: WorkspaceId, node_id: NodeId) {
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if hub.is_connected_in_workspace(ws, node_id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
}

pub async fn mk_ticket(
    s: &AppState,
    uid: UserId,
    ws: WorkspaceId,
    scope: WsScope,
    step_up: bool,
    target_id: Option<&str>,
) -> String {
    issue_ws_ticket(s, uid, false, ws, None, scope, step_up, target_id)
        .await
        .unwrap()
}
