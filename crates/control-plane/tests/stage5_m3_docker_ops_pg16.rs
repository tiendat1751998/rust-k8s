#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 M3 Wave 3B — 3-Class Real-Boundary PG16 + Live `k8s-agent` + Loopback Docker Engine Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod pg_test_helpers;

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::approvals::{ACTION_DOCKER_STACK_REMOVE_VOLUMES, X_APPROVAL_REQUEST_ID_HEADER};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use control_plane::terminal_relay::{WS_SUBPROTOCOL_V1, WS_TICKET_PROTO_PREFIX};
use futures_util::StreamExt;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::run_tunnel_client;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMsg;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synth_secret(tag: &str) -> String {
    format!(
        "{}{tag}_{}",
        concat!("s5m3_", "sentinel_"),
        Uuid::new_v4().simple()
    )
}

fn compile_fake_docker_shim(dir: &Path, slow_flag: &Path) -> PathBuf {
    let rs_path = dir.join("fake_docker.rs");
    let bin_name = if cfg!(windows) {
        "fake_docker.exe"
    } else {
        "fake_docker"
    };
    let bin_path = dir.join(bin_name);
    let slow_lit = format!("{:?}", slow_flag.to_string_lossy());
    let src = r##"
use std::fs;
use std::path::Path;
use std::time::Duration;

fn read_dotenv_val(dir: &str, key: &str) -> Option<String> {
    let raw = fs::read_to_string(Path::new(dir).join(".env")).ok()?;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == key {
                return Some(v.trim().trim_matches('"').trim_matches('\'').to_owned());
            }
        }
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let project = args.windows(2).find(|w| w[0] == "--project-name").map(|w| w[1].clone()).unwrap_or_default();
    let proj_dir = args.windows(2).find(|w| w[0] == "--project-directory").map(|w| w[1].clone()).unwrap_or_default();
    let subcmd = args.iter().skip(1).find(|a| matches!(a.as_str(), "up" | "pull" | "down" | "logs" | "ps")).map(String::as_str).unwrap_or("");
    let echo_val = read_dotenv_val(&proj_dir, "ECHO_SENTINEL");

    match subcmd {
        "up" => {
            if Path::new(__SLOW_FLAG__).exists() {
                std::thread::sleep(Duration::from_millis(950));
            }
            println!("Creating {project}-web-1 ... done");
            if let Some(ref s) = echo_val {
                println!("boot-stdout secret={s}");
                eprintln!("boot-stderr secret={s}");
            }
        }
        "pull" => {
            println!("Pulling web ... done");
        }
        "logs" => {
            println!("{project}-web-1 | ready");
            if let Some(ref s) = echo_val {
                println!("{project}-web-1 | runtime={s}");
            }
        }
        "ps" => {
            println!("{{\"Service\":\"web\",\"Name\":\"{project}-web-1\",\"ID\":\"abc123456789\",\"Image\":\"nginx:1.27\",\"State\":\"running\",\"Status\":\"Up 5 seconds\",\"Publishers\":[{{\"PublishedPort\":8080,\"TargetPort\":80,\"Protocol\":\"tcp\"}}]}}");
        }
        "down" => {
            let has_v = args.iter().any(|a| a == "--volumes");
            let has_env = Path::new(&proj_dir).join(".env").exists();
            println!("Removing {project}-web-1 volumes={has_v} env_present={has_env} ... done");
        }
        other => {
            eprintln!("unexpected subcmd: {other}");
            std::process::exit(2);
        }
    }
}
"##.replace("__SLOW_FLAG__", &slow_lit);
    fs::write(&rs_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .args(["--edition=2021", "-O"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile fake_docker shim");
    assert!(
        out.status.success(),
        "rustc fake_docker failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[derive(Debug, Clone)]
struct EngineContainer {
    id: String,
    name: String,
    image: String,
    running: bool,
    exit_code: i64,
    hostname: String,
    env: Vec<String>,
    labels: HashMap<String, String>,
    host_config: Value,
    networks: HashMap<String, Value>,
    cmd: Vec<String>,
    entrypoint: Vec<String>,
}

struct LoopbackDockerState {
    containers: Vec<EngineContainer>,
    images: Vec<String>,
    next_seq: AtomicUsize,
    fail_start_for_new: AtomicBool,
    fail_all_starts: AtomicBool,
    recreate_delay_ms: AtomicU64,
    exec_bash_available: AtomicBool,
    exec_cmds_seen: Vec<Vec<String>>,
    exec_seq: AtomicUsize,
    exec_results: HashMap<String, (Vec<String>, i64)>,
    protected_orig_ids: Vec<String>,
}

impl LoopbackDockerState {
    fn new() -> Self {
        Self {
            containers: Vec::new(),
            images: vec![
                "nginx:1.27".to_owned(),
                "nginx:1.28".to_owned(),
                "alpine:3.20".to_owned(),
            ],
            next_seq: AtomicUsize::new(1),
            fail_start_for_new: AtomicBool::new(false),
            fail_all_starts: AtomicBool::new(false),
            recreate_delay_ms: AtomicU64::new(0),
            exec_bash_available: AtomicBool::new(false),
            exec_cmds_seen: Vec::new(),
            exec_seq: AtomicUsize::new(1),
            exec_results: HashMap::new(),
            protected_orig_ids: Vec::new(),
        }
    }
}

fn strip_version_prefix(route: &str) -> &str {
    if let Some(rest) = route.strip_prefix("/v1.")
        && let Some((_, tail)) = rest.split_once('/')
    {
        return tail;
    }
    route.trim_start_matches('/')
}

fn parse_query(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

async fn spawn_loopback_docker() -> (SocketAddr, Arc<Mutex<LoopbackDockerState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(LoopbackDockerState::new()));
    let srv_state = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&srv_state);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let content_length = head
                    .lines()
                    .skip(1)
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().unwrap_or(0))
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_length {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body_bytes = &buf[hdr_end..(hdr_end + content_length).min(buf.len())];
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let (route_raw, query_raw) = raw_target.split_once('?').unwrap_or((raw_target, ""));
                let endpoint = strip_version_prefix(route_raw);
                let query = parse_query(query_raw);

                if method == "POST" && endpoint.starts_with("exec/") && endpoint.ends_with("/start")
                {
                    let exec_id = endpoint
                        .strip_prefix("exec/")
                        .and_then(|s| s.strip_suffix("/start"))
                        .unwrap_or("");
                    let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                    let is_tty = payload.get("Tty").and_then(Value::as_bool).unwrap_or(false);
                    let exit_code = st
                        .lock()
                        .unwrap()
                        .exec_results
                        .get(exec_id)
                        .map_or(0, |(_, c)| *c);
                    if !is_tty {
                        let _ = sock
                            .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                            .await;
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nshell_ready code={exit_code}\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let _ = sock.shutdown().await;
                    return;
                }

                if method == "POST"
                    && endpoint.starts_with("containers/")
                    && endpoint.ends_with("/stop")
                {
                    let delay_ms = st.lock().unwrap().recreate_delay_ms.load(Ordering::SeqCst);
                    if delay_ms > 0 {
                        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    }
                }

                let (status_line, resp_body) = match (method, endpoint) {
                    ("POST", "images/create") => {
                        let from = query.get("fromImage").cloned().unwrap_or_default();
                        let tag = query.get("tag").cloned().unwrap_or_default();
                        let full = if tag.is_empty() {
                            from
                        } else {
                            format!("{from}:{tag}")
                        };
                        let mut g = st.lock().unwrap();
                        if !g.images.contains(&full) {
                            g.images.push(full);
                        }
                        (
                            "200 OK",
                            json!({"status": "Status: Downloaded"}).to_string(),
                        )
                    }
                    ("GET", p) if p.starts_with("images/") && p.ends_with("/json") => {
                        let raw_img = p
                            .strip_prefix("images/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let img = url::form_urlencoded::parse(format!("k={raw_img}").as_bytes())
                            .next()
                            .map(|(_, v)| v.into_owned())
                            .unwrap_or_else(|| raw_img.to_owned());
                        let g = st.lock().unwrap();
                        if g.images.iter().any(|i| i == &img) {
                            ("200 OK", json!({"Id": format!("sha256:{img}"), "RepoTags": [img], "Size": 1024}).to_string())
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": format!("No such image: {img}")}).to_string(),
                            )
                        }
                    }
                    ("POST", "containers/create") => {
                        let name = query.get("name").cloned().unwrap_or_default();
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let mut g = st.lock().unwrap();
                        if g.containers.iter().any(|c| c.name == name) {
                            (
                                "409 Conflict",
                                json!({"message": format!("name '{name}' already in use")})
                                    .to_string(),
                            )
                        } else {
                            let seq = g.next_seq.fetch_add(1, Ordering::SeqCst);
                            let id = format!("{seq:012x}deadbeef00000000");
                            let hostname = payload
                                .get("Hostname")
                                .and_then(Value::as_str)
                                .map(str::to_owned)
                                .unwrap_or_else(|| id[..12].to_owned());
                            let image = payload
                                .get("Image")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned();
                            let env = payload
                                .get("Env")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let cmd = payload
                                .get("Cmd")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let entrypoint = payload
                                .get("Entrypoint")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let labels = payload
                                .get("Labels")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let host_config = payload
                                .get("HostConfig")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            let mut networks = HashMap::new();
                            if let Some(ep) = payload
                                .get("NetworkingConfig")
                                .and_then(|n| n.get("EndpointsConfig"))
                                .and_then(Value::as_object)
                            {
                                for (k, v) in ep {
                                    networks.insert(k.clone(), v.clone());
                                }
                            }
                            g.containers.push(EngineContainer {
                                id: id.clone(),
                                name,
                                image,
                                running: false,
                                exit_code: 0,
                                hostname,
                                env,
                                labels,
                                host_config,
                                networks,
                                cmd,
                                entrypoint,
                            });
                            ("201 Created", json!({"Id": id, "Warnings": []}).to_string())
                        }
                    }
                    ("GET", p) if p.starts_with("containers/") && p.ends_with("/json") => {
                        let id = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let g = st.lock().unwrap();
                        if let Some(c) = g.containers.iter().find(|c| c.id == id || c.name == id) {
                            let body = json!({
                                "Id": c.id, "Name": format!("/{}", c.name),
                                "State": { "Status": if c.running { "running" } else { "exited" }, "Running": c.running, "ExitCode": c.exit_code },
                                "Config": { "Hostname": c.hostname, "Image": c.image, "Env": c.env, "Cmd": c.cmd, "Entrypoint": c.entrypoint, "Labels": c.labels },
                                "HostConfig": c.host_config,
                                "NetworkSettings": { "Networks": c.networks },
                            }).to_string();
                            ("200 OK", body)
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": "no such container"}).to_string(),
                            )
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/start") => {
                        let id = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/start"))
                            .unwrap_or("");
                        let mut g = st.lock().unwrap();
                        let is_orig = g.protected_orig_ids.iter().any(|x| x == id);
                        if g.fail_all_starts.load(Ordering::SeqCst)
                            || (!is_orig && g.fail_start_for_new.load(Ordering::SeqCst))
                        {
                            (
                                "500 Internal Server Error",
                                json!({"message": "OCI runtime start failed: port already bound"})
                                    .to_string(),
                            )
                        } else if let Some(c) =
                            g.containers.iter_mut().find(|c| c.id == id || c.name == id)
                        {
                            c.running = true;
                            c.exit_code = 0;
                            ("204 No Content", String::new())
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": "no such container"}).to_string(),
                            )
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/stop") => {
                        let id = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/stop"))
                            .unwrap_or("");
                        let mut g = st.lock().unwrap();
                        if let Some(c) =
                            g.containers.iter_mut().find(|c| c.id == id || c.name == id)
                        {
                            c.running = false;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/rename") => {
                        let id = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/rename"))
                            .unwrap_or("");
                        let new_name = query.get("name").cloned().unwrap_or_default();
                        let mut g = st.lock().unwrap();
                        if g.containers.iter().any(|c| c.name == new_name) {
                            (
                                "409 Conflict",
                                json!({"message": "rename target exists"}).to_string(),
                            )
                        } else if let Some(c) =
                            g.containers.iter_mut().find(|c| c.id == id || c.name == id)
                        {
                            c.name = new_name;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("DELETE", p) if p.starts_with("containers/") => {
                        let id = p.strip_prefix("containers/").unwrap_or("");
                        let mut g = st.lock().unwrap();
                        let before = g.containers.len();
                        g.containers.retain(|c| c.id != id && c.name != id);
                        if g.containers.len() < before {
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", p) if p.starts_with("networks/") && p.ends_with("/connect") => {
                        ("200 OK", String::new())
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/exec") => {
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let cmd: Vec<String> = payload
                            .get("Cmd")
                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                            .unwrap_or_default();
                        let mut g = st.lock().unwrap();
                        let seq = g.exec_seq.fetch_add(1, Ordering::SeqCst);
                        let eid = format!("exec-{seq}");
                        let bash_ok = g.exec_bash_available.load(Ordering::SeqCst);
                        let code =
                            if cmd.first().map(String::as_str) == Some("/bin/bash") && !bash_ok {
                                127
                            } else {
                                0
                            };
                        g.exec_cmds_seen.push(cmd.clone());
                        g.exec_results.insert(eid.clone(), (cmd, code));
                        ("201 Created", json!({"Id": eid}).to_string())
                    }
                    ("POST", p) if p.starts_with("exec/") && p.ends_with("/resize") => {
                        ("200 OK", String::new())
                    }
                    ("GET", p) if p.starts_with("exec/") && p.ends_with("/json") => {
                        let eid = p
                            .strip_prefix("exec/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let code = st
                            .lock()
                            .unwrap()
                            .exec_results
                            .get(eid)
                            .map_or(0, |(_, c)| *c);
                        (
                            "200 OK",
                            json!({"Running": false, "ExitCode": code}).to_string(),
                        )
                    }
                    _ => (
                        "404 Not Found",
                        json!({"message": format!("unhandled {method} {endpoint}")}).to_string(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, state)
}

struct HttpHarness {
    client: reqwest::Client,
    base_url: String,
    ws: WorkspaceId,
}

impl HttpHarness {
    async fn call_ws(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        ws_id: WorkspaceId,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.expect("HTTP request failed");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read HTTP body");
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_ws(method, path, bearer, self.ws, extra_headers, body)
            .await
    }

    async fn approve_four_eyes(
        &self,
        ws_id: WorkspaceId,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st_c, create_body) = self
            .call_ws(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                ws_id,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage5 m3 real-boundary governance test",
                })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED, "create approval: {create_body}");
        let approval_id = create_body["data"]["id"].as_str().unwrap().to_owned();
        let (st_a, approve_body) = self
            .call_ws(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{approval_id}/approve"),
                approver_jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_a, StatusCode::OK, "approve 4-eyes: {approve_body}");
        approval_id
    }
}

async fn create_session_jwt(
    pool: &PgPool,
    state: &AppState,
    user_id: UserId,
    ws_id: WorkspaceId,
) -> (Uuid, String) {
    let sid = Uuid::new_v4();
    let exp = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(ws_id.as_uuid())
    .bind(format!("s5m3-sess-{sid}"))
    .bind(exp)
    .execute(pool)
    .await
    .unwrap();
    let jwt = sign_access_token(&state.jwt_keys, user_id, false, Some(sid)).unwrap();
    (sid, jwt)
}

async fn mint_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    pg_test_helpers::mint_bound_step_up_token(state, user_id, ws, action, target_id).await
}

async fn spawn_http_router(state: AppState) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop.cancelled().await;
        })
        .await;
    });
    (addr, shutdown, handle)
}

struct LiveAgentSpec<'a> {
    cp_addr: SocketAddr,
    verify_pubkey_hex: &'a str,
    docker_addr: SocketAddr,
    agent_token: String,
    hostname: &'a str,
    stacks_dir: &'a Path,
    proc_root: &'a Path,
    fake_docker_bin: &'a Path,
    stop: CancellationToken,
}

fn spawn_live_docker_agent(spec: LiveAgentSpec<'_>) -> JoinHandle<()> {
    let cfg = AgentConfig::from_vars(vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            format!("ws://{}/api/v1/agents/tunnel", spec.cp_addr),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), spec.agent_token),
        ("AGENT_HOSTNAME".to_owned(), spec.hostname.to_owned()),
        (
            "AGENT_COMMAND_VERIFY_PUBKEY".to_owned(),
            spec.verify_pubkey_hex.to_owned(),
        ),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
        (
            "AGENT_PROC_ROOT".to_owned(),
            spec.proc_root.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_COMPOSE_STACKS_DIR".to_owned(),
            spec.stacks_dir.to_string_lossy().into_owned(),
        ),
    ])
    .expect("valid live docker ops k8s-agent config");
    let cfg = Arc::new(cfg);
    let docker = DockerOps::connect_http_for_tests(
        &format!("http://{}", spec.docker_addr),
        Duration::from_secs(5),
    )
    .expect("connect loopback docker engine");
    let dispatcher = Arc::new(
        AgentDispatcher::from_config_with_docker(&cfg, docker)
            .with_docker_compose_bin_override(spec.fake_docker_bin.to_string_lossy().into_owned()),
    );
    let telemetry = Arc::new(AgentTelemetryState::new());
    let stop = spec.stop;
    tokio::spawn(async move {
        run_tunnel_client(
            cfg,
            telemetry,
            dispatcher,
            TunnelClientConfig::default(),
            stop,
        )
        .await;
    })
}

async fn scope_existing_superadmins_as_viewers(migrator_pool: &PgPool, ws: WorkspaceId) {
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, user_id, role) \
         SELECT $1, u.id, 'viewer' FROM users u \
         WHERE u.is_active = true AND u.is_superadmin = true \
         ON CONFLICT (workspace_id, user_id) DO NOTHING",
    )
    .bind(ws.as_uuid())
    .execute(migrator_pool)
    .await
    .unwrap();
}

async fn wait_for_host_online(http: &HttpHarness, ws_id: WorkspaceId, jwt: &str, node_id: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        let (st, body) = http
            .call_ws(
                reqwest::Method::GET,
                &format!("/api/v1/hosts/{node_id}"),
                jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        if st == StatusCode::OK && body["data"]["status"] == "online" {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "live k8s-agent failed to bring node {node_id} online; last=({st}, {body})"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[tokio::test]
async fn class1_migration_0017_env_vault_container_ops_compose_studio_and_solo_exec() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tmp = TempDirGuard::new("s5m3_class1");
    let stacks_dir = tmp.path().join("stacks");
    let proc_root = tmp.path().join("proc");
    let shims_dir = tmp.path().join("shims");
    let slow_flag = tmp.path().join("slow_up.flag");
    fs::create_dir_all(&stacks_dir).unwrap();
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&shims_dir).unwrap();
    let fake_docker = compile_fake_docker_shim(&shims_dir, &slow_flag);

    let (docker_addr, docker_state) = spawn_loopback_docker().await;
    let state = build_real_test_state(
        app_pool.clone(),
        base_test_config(&app_url, Some(&migrator_url)),
    );
    let (cp_addr, cp_stop, cp_handle) = spawn_http_router(state.clone()).await;

    let suf = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    let op_uid = UserId::new_v4();
    let viewer_uid = UserId::new_v4();
    setup_ws_and_user(
        &migrator_pool,
        ws,
        &format!("s5m3-c1-{suf}"),
        Some((admin_uid, &format!("c1-a-{suf}@ex.test"))),
    )
    .await
    .unwrap();
    scope_existing_superadmins_as_viewers(&migrator_pool, ws).await;
    setup_user_and_member(
        &migrator_pool,
        ws,
        op_uid,
        &format!("c1-o-{suf}@ex.test"),
        "operator",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws,
        viewer_uid,
        &format!("c1-v-{suf}@ex.test"),
        "viewer",
    )
    .await
    .unwrap();
    let (node_id, agent_token) = create_test_node(
        &app_pool,
        ws,
        &format!("s5m3-c1-host-{suf}"),
        RuntimeKind::Docker,
        false,
    )
    .await
    .unwrap();

    let agent_stop = CancellationToken::new();
    let cp_pk = state.command_verify_pubkey_hex();
    let agent_handle = spawn_live_docker_agent(LiveAgentSpec {
        cp_addr,
        verify_pubkey_hex: &cp_pk,
        docker_addr,
        agent_token,
        hostname: &format!("s5m3-c1-host-{suf}"),
        stacks_dir: &stacks_dir,
        proc_root: &proc_root,
        fake_docker_bin: &fake_docker,
        stop: agent_stop.clone(),
    });

    run_with_lifo_cleanup(
        || async {
            let (_a_sid, admin_jwt) = create_session_jwt(&migrator_pool, &state, admin_uid, ws).await;
            let (_o_sid, op_jwt) = create_session_jwt(&migrator_pool, &state, op_uid, ws).await;
            let (_v_sid, viewer_jwt) = create_session_jwt(&migrator_pool, &state, viewer_uid, ws).await;
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws,
            };
            wait_for_host_online(&http, ws, &admin_jwt, node_id).await;

            // 1. Verify Migration 0017 preserves 37 logical tables / 28 FORCE-RLS + new columns & CHECK.
            let logical_tables: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_class c \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') \
                   AND NOT c.relispartition AND c.relname <> '_sqlx_migrations'",
            )
            .fetch_one(&migrator_pool)
            .await
            .unwrap();
            let force_rls_tables: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pg_class c \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') \
                   AND NOT c.relispartition AND c.relforcerowsecurity",
            )
            .fetch_one(&migrator_pool)
            .await
            .unwrap();
        assert!(
            logical_tables >= 37,
            "Migration 0017+ must have at least 37 logical tables; got {logical_tables}"
        );
        assert!(
            force_rls_tables >= 28,
            "Migration 0017+ must have at least 28 FORCE-RLS tables; got {force_rls_tables}"
        );

        let mut chk_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
        let chk_err = sqlx::query(
            "INSERT INTO docker_stacks \
             (workspace_id, node_id, name, stack_kind, compose_yaml, normalized_spec, spec_sha256, status, services_count, env_enc, env_keys) \
             VALUES ($1, $2, 'bad-env-chk', 'compose_yaml', 'services: {}', '{}'::jsonb, 'deadbeef', 'pending', 0, NULL, ARRAY['ORPHAN_KEY'])",
        )
        .bind(ws.as_uuid())
        .bind(node_id.as_uuid())
        .execute(&mut *chk_tx)
        .await;
        assert!(
            chk_err.is_err(),
            "docker_stacks_env_consistency_chk must reject env_keys without env_enc"
        );
        chk_tx.rollback().await.unwrap();

        // 2. Standalone Container Create & Recreate happy path + audit hygiene (env_keys only!).
        let ctr_secret = synth_secret("ctr_env");
        let (st_cr, cr_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/containers",
                &op_jwt,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "web-alpha",
                    "image": "nginx:1.27",
                    "pull_policy": "missing",
                    "restart_policy": "unless_stopped",
                    "env": [
                        { "key": "APP_MODE", "value": "prod" },
                        { "key": "API_TOKEN", "value": ctr_secret }
                    ],
                    "ports": [{ "host_port": 8081, "container_port": 80, "protocol": "tcp" }],
                    "start": true
                })),
            )
            .await;
        assert_eq!(st_cr, StatusCode::CREATED, "create container: {cr_body}");
        let created_id = cr_body["data"]["id"].as_str().unwrap().to_owned();
        assert_eq!(cr_body["data"]["name"], "web-alpha");
        assert_eq!(cr_body["data"]["started"], true);

        let mut atx = begin_workspace_tx(&app_pool, ws).await.unwrap();
        let create_meta: Value = sqlx::query_scalar(
            "SELECT metadata FROM audit_events WHERE workspace_id = $1 AND action = 'docker.container.created' ORDER BY chain_seq DESC LIMIT 1",
        )
        .bind(ws.as_uuid())
        .fetch_one(&mut *atx)
        .await
        .unwrap();
        atx.commit().await.unwrap();
        assert_eq!(create_meta["env_count"], 2);
        let create_meta_str = create_meta.to_string();
        assert!(create_meta_str.contains("API_TOKEN") && create_meta_str.contains("APP_MODE"));
        assert!(
            !create_meta_str.contains(&ctr_secret),
            "container env secret must NEVER appear in audit_events"
        );

        let (st_rec, rec_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/containers/{created_id}/recreate"),
                &op_jwt,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "new_image": "nginx:1.28",
                    "pull_image": true,
                    "stop_timeout_secs": 10
                })),
            )
            .await;
        assert_eq!(st_rec, StatusCode::OK, "recreate container: {rec_body}");
        assert_eq!(rec_body["data"]["recreated"], true);
        assert_eq!(rec_body["data"]["rolled_back"], false);
        assert_eq!(rec_body["data"]["image"], "nginx:1.28");
        let recreated_id = rec_body["data"]["new_container_id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_ne!(recreated_id, created_id);

        // 3. Compose Studio: encrypted .env vault (`replace` + partial preserve + `keep` + `clear`), deploy, logs, ps, deploy-log.
        let yaml_v1 = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n";
        let db_secret = synth_secret("compose_db");
        let (st_save, save_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &op_jwt,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "studio-web",
                    "compose_yaml": yaml_v1,
                    "env_mode": "replace",
                    "env_entries": [
                        { "key": "DB_PASS", "value": db_secret },
                        { "key": "APP_MODE", "value": "staging" }
                    ],
                    "deploy": false
                })),
            )
            .await;
        assert_eq!(st_save, StatusCode::OK, "compose save: {save_body}");
        let stack_id = save_body["data"]["stack"]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(save_body["data"]["stack"]["stack_kind"], "compose_yaml");
        assert_eq!(save_body["data"]["stack"]["has_env"], true);
        assert_eq!(
            save_body["data"]["stack"]["env_keys"],
            json!(["APP_MODE", "DB_PASS"])
        );
        assert!(!save_body.to_string().contains(&db_secret));

        // Partial secret preservation (`DB_PASS: null` keeps encrypted value while updating `APP_MODE`) + `deploy: true`.
        let (st_dep, dep_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &op_jwt,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "studio-web",
                    "compose_yaml": yaml_v1,
                    "env_mode": "replace",
                    "env_entries": [
                        { "key": "DB_PASS", "value": null },
                        { "key": "APP_MODE", "value": "prod" }
                    ],
                    "deploy": true
                })),
            )
            .await;
        assert_eq!(st_dep, StatusCode::OK, "compose deploy: {dep_body}");
        assert_eq!(dep_body["data"]["stack"]["status"], "running");
        assert_eq!(dep_body["data"]["stack"]["last_deploy_status"], "succeeded");
        assert_eq!(dep_body["data"]["result"]["status"], "succeeded");
        assert!(!dep_body.to_string().contains(&db_secret));
        let disk_dotenv = fs::read_to_string(stacks_dir.join("studio-web").join(".env")).unwrap();
        assert!(
            disk_dotenv.contains(&format!("DB_PASS={db_secret}")),
            "partial replace must preserve DB_PASS on disk"
        );
        assert!(disk_dotenv.contains("APP_MODE=prod"));

        // SEC-P1-1: Operator mutating YAML while preserving existing encrypted `.env` MUST fail 403!
        let yaml_v2 = "services:\n  web:\n    image: nginx:1.28\n    ports:\n      - \"8080:80\"\n";
        let (st_op_keep, op_keep_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &op_jwt,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "studio-web",
                    "compose_yaml": yaml_v2,
                    "env_mode": "keep",
                    "deploy": false
                })),
            )
            .await;
        assert_eq!(
            st_op_keep,
            StatusCode::FORBIDDEN,
            "operator YAML edit keeping .env must fail 403: {op_keep_body}"
        );

        // Admin + Step-Up with `env_mode: keep` preserves encrypted env_keys on YAML-only edit.
        let keep_target = format!("{node_id}:studio-web");
        let keep_step_up = mint_bound_step_up(
            &state,
            admin_uid,
            ws,
            control_plane::approvals::ACTION_DOCKER_STACK_BIND_MOUNT,
            &keep_target,
        )
        .await;
        let (st_keep, keep_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &admin_jwt,
                vec![(X_STEP_UP_TOKEN_HEADER.as_str(), keep_step_up)],
                Some(json!({
                    "node_id": node_id,
                    "name": "studio-web",
                    "compose_yaml": yaml_v2,
                    "env_mode": "keep",
                    "deploy": false
                })),
            )
            .await;
        assert_eq!(st_keep, StatusCode::OK, "compose keep: {keep_body}");
        assert_eq!(keep_body["data"]["stack"]["has_env"], true);
        assert_eq!(
            keep_body["data"]["stack"]["env_keys"],
            json!(["APP_MODE", "DB_PASS"])
        );

        // List / Get / Deploy-Log never leak plaintext .env; List excludes 256 KiB last_deploy_log.
        let (st_ls, ls_body) = http
            .call(
                reqwest::Method::GET,
                "/api/v1/workloads/docker/stacks",
                &viewer_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_ls, StatusCode::OK, "list stacks: {ls_body}");
        assert!(!ls_body.to_string().contains(&db_secret));
        let listed = ls_body["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == stack_id)
            .unwrap();
        assert_eq!(listed["stack_kind"], "compose_yaml");
        assert_eq!(listed["has_env"], true);
        assert_eq!(listed["last_deploy_status"], "succeeded");
        assert!(
            listed.get("last_deploy_log").is_none(),
            "GET /stacks list must remain lean without last_deploy_log"
        );

        let (st_get, get_body) = http
            .call(
                reqwest::Method::GET,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}"),
                &viewer_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_get, StatusCode::OK, "get stack: {get_body}");
        assert!(!get_body.to_string().contains(&db_secret));

        let (st_dl, dl_body) = http
            .call(
                reqwest::Method::GET,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}/deploy-log"),
                &viewer_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_dl, StatusCode::OK, "deploy-log: {dl_body}");
        assert_eq!(dl_body["data"]["last_deploy_status"], "succeeded");
        assert!(
            dl_body["data"]["last_deploy_log"]
                .as_str()
                .unwrap()
                .contains("studio-web-web-1")
        );
        assert!(!dl_body.to_string().contains(&db_secret));

        let (st_logs, logs_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/logs"),
                &viewer_jwt,
                vec![],
                Some(json!({"tail_lines": 50})),
            )
            .await;
        assert_eq!(st_logs, StatusCode::OK, "compose logs: {logs_body}");
        assert!(
            logs_body["data"]["output"]
                .as_str()
                .unwrap()
                .contains("studio-web-web-1 | ready")
        );

        let (st_ps, ps_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/ps"),
                &viewer_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_ps, StatusCode::OK, "compose ps: {ps_body}");
        assert_eq!(ps_body["data"]["services"][0]["service"], "web");

        // `env_mode: clear` clears encrypted .env cleanly.
        let (st_clr, clr_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &op_jwt,
                vec![],
                Some(json!({
                    "node_id": node_id,
                    "name": "studio-web",
                    "compose_yaml": yaml_v2,
                    "env_mode": "clear",
                    "deploy": false
                })),
            )
            .await;
        assert_eq!(st_clr, StatusCode::OK, "compose clear: {clr_body}");
        assert_eq!(clr_body["data"]["stack"]["has_env"], false);
        assert_eq!(clr_body["data"]["stack"]["env_keys"], json!([]));

        // 4. Solo DevOps 1-Click Container Shell Preset (`?shell=auto` + `/bin/sh` fallback + honest `step_up: false`).
        let (st_sw, sw_body) = http
            .call(
                reqwest::Method::PUT,
                "/api/v1/settings",
                &admin_jwt,
                vec![],
                Some(json!({"governance_mode": "solo_devops"})),
            )
            .await;
        assert_eq!(st_sw, StatusCode::OK, "switch solo_devops: {sw_body}");

        let (st_tk, tk_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/auth/ws-ticket",
                &admin_jwt,
                vec![],
                Some(json!({ "scope": "exec", "target_id": recreated_id })),
            )
            .await;
        assert_eq!(
            st_tk,
            StatusCode::OK,
            "solo admin exec ws-ticket: {tk_body}"
        );
        let ticket = tk_body["data"]["ticket"].as_str().unwrap();

        let ws_url = format!(
            "ws://{cp_addr}/api/v1/workloads/docker/containers/{recreated_id}/exec?workspace_id={ws}&node_id={node_id}&shell=auto"
        );
        let mut ws_req = ws_url.into_client_request().unwrap();
        ws_req.headers_mut().insert(
            "Sec-WebSocket-Protocol",
            format!("{WS_SUBPROTOCOL_V1}, {WS_TICKET_PROTO_PREFIX}{ticket}")
                .parse()
                .unwrap(),
        );
        let (mut ws_stream, _) = connect_async(ws_req)
            .await
            .expect("Solo DevOps exec WS must connect without TOTP");
        let mut got_output = String::new();
        while let Some(Ok(frame)) = tokio::time::timeout(Duration::from_secs(3), ws_stream.next())
            .await
            .ok()
            .flatten()
        {
            if let WsMsg::Text(t) = frame
                && let Ok(v) = serde_json::from_str::<Value>(&t)
            {
                if let Some(b64) = v.get("data_b64").and_then(Value::as_str)
                    && let Ok(raw) =
                        base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64)
                {
                    got_output.push_str(&String::from_utf8_lossy(&raw));
                }
                if got_output.contains("shell_ready") {
                    break;
                }
            }
        }
        assert!(
            got_output.contains("shell_ready"),
            "expected live decoded shell_ready over WS, got: {got_output}"
        );
        let cmds_seen = docker_state.lock().unwrap().exec_cmds_seen.clone();
        assert!(
            cmds_seen
                .iter()
                .any(|c| c.first().map(String::as_str) == Some("/bin/bash"))
                && cmds_seen
                    .iter()
                    .any(|c| c == &vec!["/bin/sh".to_owned(), "-i".to_owned()]),
            "expected /bin/bash probe followed by /bin/sh -i fallback, saw: {cmds_seen:?}"
        );

        let mut etx = begin_workspace_tx(&app_pool, ws).await.unwrap();
        let exec_step_up: bool = sqlx::query_scalar(
            "SELECT step_up FROM audit_events WHERE workspace_id = $1 AND action = 'exec.opened' ORDER BY chain_seq DESC LIMIT 1",
        )
        .bind(ws.as_uuid())
        .fetch_one(&mut *etx)
        .await
        .unwrap();
        etx.commit().await.unwrap();
        assert!(
            !exec_step_up,
            "Solo DevOps exec.opened audit must honestly record step_up=false"
        );
        Ok(())
    },
    || async {
        agent_stop.cancel();
        cp_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), agent_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), cp_handle).await;
        teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_uid, op_uid, viewer_uid]).await;
    })
    .await;
}

#[tokio::test]
async fn class2_rls_isolation_recreate_rollback_compose_guard_rbac_and_secret_scrubbing() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tmp = TempDirGuard::new("s5m3_class2");
    let stacks_dir = tmp.path().join("stacks");
    let proc_root = tmp.path().join("proc");
    let shims_dir = tmp.path().join("shims");
    let slow_flag = tmp.path().join("slow_up.flag");
    fs::create_dir_all(&stacks_dir).unwrap();
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&shims_dir).unwrap();
    let fake_docker = compile_fake_docker_shim(&shims_dir, &slow_flag);

    let (docker_addr, docker_state) = spawn_loopback_docker().await;
    let state = build_real_test_state(
        app_pool.clone(),
        base_test_config(&app_url, Some(&migrator_url)),
    );
    let (cp_addr, cp_stop, cp_handle) = spawn_http_router(state.clone()).await;

    let suf = Uuid::new_v4();
    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin_a1 = UserId::new_v4();
    let admin_a2 = UserId::new_v4();
    let op_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    setup_ws_and_user(
        &migrator_pool,
        ws_a,
        &format!("s5m3-c2a-{suf}"),
        Some((admin_a1, &format!("c2-a1-{suf}@ex.test"))),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_a,
        admin_a2,
        &format!("c2-a2-{suf}@ex.test"),
        "admin",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &migrator_pool,
        ws_a,
        op_a,
        &format!("c2-op-{suf}@ex.test"),
        "operator",
    )
    .await
    .unwrap();
    setup_ws_and_user(
        &migrator_pool,
        ws_b,
        &format!("s5m3-c2b-{suf}"),
        Some((admin_b, &format!("c2-b-{suf}@ex.test"))),
    )
    .await
    .unwrap();
    let (node_a, agent_token) = create_test_node(
        &app_pool,
        ws_a,
        &format!("s5m3-c2-host-{suf}"),
        RuntimeKind::Docker,
        false,
    )
    .await
    .unwrap();

    let agent_stop = CancellationToken::new();
    let cp_pk = state.command_verify_pubkey_hex();
    let agent_handle = spawn_live_docker_agent(LiveAgentSpec {
        cp_addr,
        verify_pubkey_hex: &cp_pk,
        docker_addr,
        agent_token,
        hostname: &format!("s5m3-c2-host-{suf}"),
        stacks_dir: &stacks_dir,
        proc_root: &proc_root,
        fake_docker_bin: &fake_docker,
        stop: agent_stop.clone(),
    });

    run_with_lifo_cleanup(
        || async {
            let (_, jwt_a1) = create_session_jwt(&migrator_pool, &state, admin_a1, ws_a).await;
            let (_, jwt_a2) = create_session_jwt(&migrator_pool, &state, admin_a2, ws_a).await;
            let (_, jwt_op) = create_session_jwt(&migrator_pool, &state, op_a, ws_a).await;
            let (_, jwt_b) = create_session_jwt(&migrator_pool, &state, admin_b, ws_b).await;
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws: ws_a,
            };
            wait_for_host_online(&http, ws_a, &jwt_a1, node_a).await;

        // 1. Deploy stack with echoed synthetic .env secret and verify `[REDACTED]` everywhere!
        let yaml = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8082:80\"\n";
        let echo_secret = synth_secret("echo_leak");
        let (st_dep, dep_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_a,
                    "name": "sec-stack",
                    "compose_yaml": yaml,
                    "env_mode": "replace",
                    "env_entries": [{ "key": "ECHO_SENTINEL", "value": echo_secret }],
                    "deploy": true
                })),
            )
            .await;
        assert_eq!(st_dep, StatusCode::OK, "deploy sec-stack: {dep_body}");
        let stack_id = dep_body["data"]["stack"]["id"].as_str().unwrap().to_owned();
        let dep_out = dep_body["data"]["result"]["output"].as_str().unwrap();
        assert!(
            dep_out.contains("[REDACTED]"),
            "expected [REDACTED] in deploy output: {dep_out}"
        );
        assert!(
            !dep_out.contains(&echo_secret),
            "raw secret leaked in deploy HTTP output!"
        );

        let mut pg_tx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
        let (db_log, spec_sha256): (String, String) = sqlx::query_as(
            "SELECT last_deploy_log, spec_sha256 FROM docker_stacks WHERE id = $1",
        )
        .bind(Uuid::parse_str(&stack_id).unwrap())
        .fetch_one(&mut *pg_tx)
        .await
        .unwrap();
        let audit_leaks: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND metadata::text LIKE $2",
        )
        .bind(ws_a.as_uuid())
        .bind(format!("%{echo_secret}%"))
        .fetch_one(&mut *pg_tx)
        .await
        .unwrap();
        pg_tx.commit().await.unwrap();
        assert!(db_log.contains("[REDACTED]") && !db_log.contains(&echo_secret));
        assert_eq!(
            audit_leaks, 0,
            "audit_events must contain ZERO occurrences of .env secret"
        );

        let (st_logs, logs_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/logs"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_logs, StatusCode::OK);
        let logs_out = logs_body["data"]["output"].as_str().unwrap();
        assert!(logs_out.contains("[REDACTED]") && !logs_out.contains(&echo_secret));

        // 2. Cross-workspace FORCE-RLS isolation -> 404 everywhere.
        for (method, path, payload) in [
            (
                reqwest::Method::GET,
                format!("/api/v1/workloads/docker/stacks/{stack_id}"),
                None,
            ),
            (
                reqwest::Method::GET,
                format!("/api/v1/workloads/docker/stacks/{stack_id}/deploy-log"),
                None,
            ),
            (
                reqwest::Method::POST,
                format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/logs"),
                None,
            ),
            (
                reqwest::Method::POST,
                "/api/v1/workloads/docker/containers".to_owned(),
                Some(json!({ "node_id": node_a, "name": "xws-ctr", "image": "nginx:1.27" })),
            ),
        ] {
            let (st_x, x_body) = http
                .call_ws(method, &path, &jwt_b, ws_b, vec![], payload)
                .await;
            assert_eq!(
                st_x,
                StatusCode::NOT_FOUND,
                "cross-workspace {path} must 404: {x_body}"
            );
        }

        // 3. Compose guard rejections -> 400 INVALID_INPUT.
        for bad_yaml in [
            "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n",
            "services:\n  web:\n    image: nginx:1.27\n    label_file: .env\n",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ${HOST}:/etc\n",
        ] {
            let (st_bad, bad_body) = http
                .call(
                    reqwest::Method::POST,
                    "/api/v1/workloads/docker/stacks/compose",
                    &jwt_a1,
                    vec![],
                    Some(json!({ "node_id": node_a, "name": "bad-guard", "compose_yaml": bad_yaml, "deploy": false })),
                )
                .await;
            assert_eq!(
                st_bad,
                StatusCode::BAD_REQUEST,
                "compose guard must reject {bad_yaml}: {bad_body}"
            );
        }

        // 4. RBAC & Governance checks: Operator forbidden on bind mounts & remove_volumes; Admin + 4-Eyes + Step-Up succeeds.
        let (st_op_b1, _) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/containers",
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_a,
                    "name": "op-bind-ctr",
                    "image": "nginx:1.27",
                    "mounts": [{ "kind": "bind", "source": "/srv/data", "target": "/data", "read_only": true }]
                })),
            )
            .await;
        assert_eq!(
            st_op_b1,
            StatusCode::FORBIDDEN,
            "Operator bind mount container must 403"
        );

        let bind_yaml =
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /srv/data:/data:ro\n";
        let (st_op_b2, _) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_a, "name": "op-bind-st", "compose_yaml": bind_yaml, "deploy": false })),
            )
            .await;
        assert_eq!(
            st_op_b2,
            StatusCode::FORBIDDEN,
            "Operator compose bind mount must 403"
        );

        let (st_op_rv, _) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/down"),
                &jwt_op,
                vec![],
                Some(json!({ "remove_volumes": true })),
            )
            .await;
        assert_eq!(
            st_op_rv,
            StatusCode::FORBIDDEN,
            "Operator compose down remove_volumes must 403"
        );

        // Admin in team_four_eyes with 4-Eyes + Step-Up succeeds on remove_volumes=true (honest step_up=true!).
        let approval_id = http
            .approve_four_eyes(
                ws_a,
                &jwt_a1,
                &jwt_a2,
                ACTION_DOCKER_STACK_REMOVE_VOLUMES,
                &stack_id,
                json!({
                    "node_id": node_a,
                    "stack_id": stack_id,
                    "action": "down",
                    "spec_sha256": spec_sha256,
                    "bind_sources": [],
                    "service": null,
                    "remove_volumes": true,
                    "remove_files": false,
                    "registry_ids": []
                }),
            )
            .await;
        let step_up_tok = mint_bound_step_up(
            &state,
            admin_a1,
            ws_a,
            ACTION_DOCKER_STACK_REMOVE_VOLUMES,
            &stack_id,
        )
        .await;
        let (st_down, down_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/down"),
                &jwt_a1,
                vec![
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), approval_id),
                    (X_STEP_UP_TOKEN_HEADER.as_str(), step_up_tok),
                ],
                Some(json!({ "remove_volumes": true })),
            )
            .await;
        assert_eq!(
            st_down,
            StatusCode::OK,
            "admin 4-eyes compose down remove_volumes: {down_body}"
        );
        let down_out = down_body["data"]["output"].as_str().unwrap();
        assert!(
            down_out.contains("volumes=true") && down_out.contains("env_present=true"),
            "compose down must run with .env intact and --volumes: {down_out}"
        );
        assert!(
            !stacks_dir.join("sec-stack").join(".env").exists(),
            "compose down must unlink .env after subprocess completes"
        );

        // 4b. P0 fail-closed allow_bind_mounts on RecreateContainer:
        // Operator attempting recreate on an existing bind-mounted container MUST get 403 BOTH when
        // allow_bind_mounts is omitted (false -> agent rejects!) AND when allow_bind_mounts=true (CP RBAC rejects!).
        let bind_cid = "bbbb11112222deadbeef00000000".to_owned();
        docker_state.lock().unwrap().containers.push(EngineContainer {
            id: bind_cid.clone(),
            name: "existing-bind-ctr".to_owned(),
            image: "nginx:1.27".to_owned(),
            running: true,
            exit_code: 0,
            hostname: "existing-bind".to_owned(),
            env: Vec::new(),
            labels: HashMap::new(),
            host_config: json!({
                "Privileged": false,
                "Mounts": [{ "Type": "bind", "Source": "/srv/data", "Target": "/data", "ReadOnly": true }]
            }),
            networks: HashMap::new(),
            cmd: Vec::new(),
            entrypoint: Vec::new(),
        });
        let (st_op_rc_false, rc_false_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/containers/{bind_cid}/recreate"),
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_a, "new_image": "nginx:1.28" })),
            )
            .await;
        assert_eq!(
            st_op_rc_false,
            StatusCode::FORBIDDEN,
            "Operator recreate of bind-mounted container without allow_bind_mounts MUST fail closed 403: {rc_false_body}"
        );
        let (st_op_rc_true, rc_true_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/containers/{bind_cid}/recreate"),
                &jwt_op,
                vec![],
                Some(json!({
                    "node_id": node_a,
                    "new_image": "nginx:1.28",
                    "allow_bind_mounts": true
                })),
            )
            .await;
        assert_eq!(
            st_op_rc_true,
            StatusCode::FORBIDDEN,
            "Operator recreate with allow_bind_mounts=true MUST fail closed 403: {rc_true_body}"
        );
        {
            let g = docker_state.lock().unwrap();
            let orig = g.containers.iter().find(|c| c.id == bind_cid).unwrap();
            assert!(orig.running, "rejected bind-mount recreate must not stop container");
            assert_eq!(orig.image, "nginx:1.27");
        }

        // 4c. P2 cross-kind stack_kind guards & P1 DELETE /stacks/{id} on compose_yaml (long_ops_router).
        let legacy_stack_id = Uuid::new_v4();
        let legacy_sha = "a".repeat(64);
        {
            let mut ltx = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
            sqlx::query(
                "INSERT INTO docker_stacks \
                 (id, workspace_id, node_id, name, stack_kind, normalized_spec, compose_yaml, \
                  spec_sha256, status, services_count) \
                 VALUES ($1, $2, $3, 'legacy-struct', 'structured', '{}'::jsonb, $4, $5, 'running', 1)",
            )
            .bind(legacy_stack_id)
            .bind(ws_a.as_uuid())
            .bind(node_a.as_uuid())
            .bind(yaml)
            .bind(&legacy_sha)
            .execute(&mut *ltx)
            .await
            .unwrap();
            ltx.commit().await.unwrap();
        }
        let (st_xkind_upsert, xk_up_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_a, "name": "legacy-struct", "compose_yaml": yaml, "deploy": false })),
            )
            .await;
        assert_eq!(
            st_xkind_upsert,
            StatusCode::CONFLICT,
            "compose upsert colliding with structured stack must return 409: {xk_up_body}"
        );
        let (st_xkind_act, xk_act_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/stacks/{legacy_stack_id}/compose/up"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
        assert_eq!(
            st_xkind_act,
            StatusCode::BAD_REQUEST,
            "compose action on structured stack must return 400: {xk_act_body}"
        );
        let (st_del_compose, del_compose_body) = http
            .call(
                reqwest::Method::DELETE,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
        assert_eq!(
            st_del_compose,
            StatusCode::OK,
            "DELETE compose_yaml stack via long_ops_router must succeed: {del_compose_body}"
        );
        assert!(
            !stacks_dir.join("sec-stack").exists(),
            "DELETE compose_yaml stack must purge stack directory on disk"
        );
        let (st_gone, _) = http
            .call(
                reqwest::Method::GET,
                &format!("/api/v1/workloads/docker/stacks/{stack_id}"),
                &jwt_op,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_gone, StatusCode::NOT_FOUND);

        // 5. Recreate automatic rollback (200 with rolled_back=true) AND double-failure (502).
        let (st_c, c_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/containers",
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_a, "name": "rb-web", "image": "nginx:1.27", "start": true })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED);
        let orig_cid = c_body["data"]["id"].as_str().unwrap().to_owned();
        {
            let mut g = docker_state.lock().unwrap();
            g.protected_orig_ids.push(orig_cid.clone());
            g.fail_start_for_new.store(true, Ordering::SeqCst);
        }

        let (st_rb, rb_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/containers/{orig_cid}/recreate"),
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_a, "new_image": "nginx:1.28" })),
            )
            .await;
        assert_eq!(
            st_rb,
            StatusCode::OK,
            "recreate rollback must return structured 200: {rb_body}"
        );
        assert_eq!(rb_body["data"]["recreated"], false);
        assert_eq!(rb_body["data"]["rolled_back"], true);
        assert!(rb_body["data"]["failure_reason"].as_str().is_some());

        docker_state
            .lock()
            .unwrap()
            .fail_all_starts
            .store(true, Ordering::SeqCst);
        let (st_df, df_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/containers/{orig_cid}/recreate"),
                &jwt_op,
                vec![],
                Some(json!({ "node_id": node_a, "new_image": "nginx:1.28" })),
            )
            .await;
        assert_eq!(
            st_df,
            StatusCode::BAD_GATEWAY,
            "double recreate+rollback failure must return 502: {df_body}"
        );
        assert_eq!(df_body["error"]["details"]["rolled_back"], false);
        Ok(())
    },
    || async {
        agent_stop.cancel();
        cp_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), agent_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), cp_handle).await;
        teardown_lifo(
            migrator_pool.clone(),
            vec![ws_a, ws_b],
            vec![admin_a1, admin_a2, op_a, admin_b],
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn class3_parallel_recreate_and_compose_up_enforce_409_lease_and_release_cleanly() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let tmp = TempDirGuard::new("s5m3_class3");
    let stacks_dir = tmp.path().join("stacks");
    let proc_root = tmp.path().join("proc");
    let shims_dir = tmp.path().join("shims");
    let slow_flag = tmp.path().join("slow_up.flag");
    fs::create_dir_all(&stacks_dir).unwrap();
    fs::create_dir_all(&proc_root).unwrap();
    fs::create_dir_all(&shims_dir).unwrap();
    let fake_docker = compile_fake_docker_shim(&shims_dir, &slow_flag);

    let (docker_addr, docker_state) = spawn_loopback_docker().await;
    let state = build_real_test_state(
        app_pool.clone(),
        base_test_config(&app_url, Some(&migrator_url)),
    );
    let (cp_addr, cp_stop, cp_handle) = spawn_http_router(state.clone()).await;

    let suf = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_uid = UserId::new_v4();
    setup_ws_and_user(
        &migrator_pool,
        ws,
        &format!("s5m3-c3-{suf}"),
        Some((admin_uid, &format!("c3-a-{suf}@ex.test"))),
    )
    .await
    .unwrap();
    let (node_id, agent_token) = create_test_node(
        &app_pool,
        ws,
        &format!("s5m3-c3-host-{suf}"),
        RuntimeKind::Docker,
        false,
    )
    .await
    .unwrap();

    let agent_stop = CancellationToken::new();
    let cp_pk = state.command_verify_pubkey_hex();
    let agent_handle = spawn_live_docker_agent(LiveAgentSpec {
        cp_addr,
        verify_pubkey_hex: &cp_pk,
        docker_addr,
        agent_token,
        hostname: &format!("s5m3-c3-host-{suf}"),
        stacks_dir: &stacks_dir,
        proc_root: &proc_root,
        fake_docker_bin: &fake_docker,
        stop: agent_stop.clone(),
    });

    run_with_lifo_cleanup(
        || async {
            let (_, jwt) = create_session_jwt(&migrator_pool, &state, admin_uid, ws).await;
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws,
            };
            wait_for_host_online(&http, ws, &jwt, node_id).await;

        // 1. Parallel `recreate_container` -> 1 succeeds (200) + 1 gets 409 CONFLICT, then follow-up succeeds!
        let (st_c, c_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/containers",
                &jwt,
                vec![],
                Some(json!({ "node_id": node_id, "name": "race-web", "image": "nginx:1.27", "start": true })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED);
        let cid = c_body["data"]["id"].as_str().unwrap().to_owned();

        docker_state
            .lock()
            .unwrap()
            .recreate_delay_ms
            .store(900, Ordering::SeqCst);
        let rec_path = format!("/api/v1/workloads/docker/containers/{cid}/recreate");
        let rec_payload = json!({ "node_id": node_id, "new_image": "nginx:1.28" });
        let (r1, r2) = tokio::join!(
            http.call(
                reqwest::Method::POST,
                &rec_path,
                &jwt,
                vec![],
                Some(rec_payload.clone())
            ),
            async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                http.call(
                    reqwest::Method::POST,
                    &rec_path,
                    &jwt,
                    vec![],
                    Some(rec_payload.clone()),
                )
                .await
            }
        );
        let mut statuses = [r1.0, r2.0];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CONFLICT],
            "parallel recreate: r1={r1:?}, r2={r2:?}"
        );

        let new_cid = if r1.0 == StatusCode::OK {
            r1.1["data"]["new_container_id"]
                .as_str()
                .unwrap()
                .to_owned()
        } else {
            r2.1["data"]["new_container_id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        docker_state
            .lock()
            .unwrap()
            .recreate_delay_ms
            .store(0, Ordering::SeqCst);
        let (st_next, next_body) = http
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/workloads/docker/containers/{new_cid}/recreate"),
                &jwt,
                vec![],
                Some(json!({ "node_id": node_id, "new_image": "nginx:1.27" })),
            )
            .await;
        assert_eq!(
            st_next,
            StatusCode::OK,
            "follow-up recreate after lease release must succeed: {next_body}"
        );

        // 2. Parallel `compose up` on same stack -> 1 succeeds (200) + 1 gets 409 CONFLICT, then follow-up succeeds!
        let yaml = "services:\n  web:\n    image: nginx:1.27\n";
        let (st_sv, sv_body) = http
            .call(
                reqwest::Method::POST,
                "/api/v1/workloads/docker/stacks/compose",
                &jwt,
                vec![],
                Some(json!({ "node_id": node_id, "name": "race-stack", "compose_yaml": yaml, "deploy": false })),
            )
            .await;
        assert_eq!(st_sv, StatusCode::OK);
        let stack_id = sv_body["data"]["stack"]["id"].as_str().unwrap().to_owned();

        fs::write(&slow_flag, "1").unwrap();
        let up_path = format!("/api/v1/workloads/docker/stacks/{stack_id}/compose/up");
        let (u1, u2) = tokio::join!(
            http.call(reqwest::Method::POST, &up_path, &jwt, vec![], None),
            async {
                tokio::time::sleep(Duration::from_millis(80)).await;
                http.call(reqwest::Method::POST, &up_path, &jwt, vec![], None)
                    .await
            }
        );
        let mut up_statuses = [u1.0, u2.0];
        up_statuses.sort();
        assert_eq!(
            up_statuses,
            [StatusCode::OK, StatusCode::CONFLICT],
            "parallel compose up: u1={u1:?}, u2={u2:?}"
        );

        let _ = fs::remove_file(&slow_flag);
        let (st_fu, fu_body) = http
            .call(reqwest::Method::POST, &up_path, &jwt, vec![], None)
            .await;
        assert_eq!(
            st_fu,
            StatusCode::OK,
            "follow-up compose up after lease release must succeed: {fu_body}"
        );
        Ok(())
    },
    || async {
        agent_stop.cancel();
        cp_stop.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(3), agent_handle).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), cp_handle).await;
        teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin_uid]).await;
    })
    .await;
}
