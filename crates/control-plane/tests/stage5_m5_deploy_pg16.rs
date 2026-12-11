#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 Milestone 5 Wave 5B — Pillar A (Coolify Git-to-Deploy CI/CD)
//! 3-Class Real-Boundary PG16 + Connected `k8s-agent` + Loopback Docker & K8s Test Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod k8s_test_helpers;
mod pg_test_helpers;

use std::collections::HashMap;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{HeaderName, StatusCode};
use chrono::{Duration as ChronoDuration, Utc};
use common::{ClusterId, DEPLOY_IMAGE_PREFIX, NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::EphemeralTokenPayload;
use control_plane::approvals::{
    ACTION_DEPLOY_APP_DELETE, ACTION_DEPLOY_APP_MUTATE, ACTION_DEPLOY_APP_ROLLBACK,
    ACTION_DEPLOY_APP_TRIGGER, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::deploy::reconcile_stale_deploy_releases_in_workspace;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use hmac::{Hmac, Mac};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::run_tunnel_client;
use k8s_test_helpers::{MockK8sState, seed_mock_k8s_cluster, spawn_mock_k8s_server};
use pg_test_helpers::{
    build_real_test_state, create_test_node, live_db_urls, live_pg_pools_with_partitions,
    run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::Sha256;
use sqlx::{PgPool, Row};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

const SHA_V1: &str = "1111111111111111111111111111111111111111";
const SHA_V2: &str = "2222222222222222222222222222222222222222";
const SHA_CLUSTER_RB: &str = "3333333333333333333333333333333333333333";
const SHA_WRONG_NS: &str = "4444444444444444444444444444444444444444";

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
        concat!("s5m5_", "deploy_val_"),
        Uuid::new_v4().simple()
    )
}

fn build_deploy_test_state(app_pool: PgPool, app_url: &str) -> AppState {
    let mut cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("DEPLOY_MAX_CONCURRENT_BUILDS", "4"),
        ("DEPLOY_BUILD_RPC_TIMEOUT_SECS", "45"),
    ])
    .unwrap();
    cfg.allow_loopback_k8s_http_for_tests = true;
    build_real_test_state(app_pool, Arc::new(cfg))
}

fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs_path = dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = dir.join(bin_name);
    fs::write(&rs_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .args(["--edition=2021", "-O"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile deploy test shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

fn compile_git_shim(
    bin_dir: &Path,
    git_log_path: &Path,
    head_file: &Path,
    pat_leak: &str,
) -> PathBuf {
    let src = format!(
        r##"
use std::env;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

fn write_repo_files(dest: &Path, sha: &str) {{
    fs::create_dir_all(dest.join("deploy")).unwrap();
    fs::write(dest.join("Dockerfile"), "FROM alpine:3.20\nEXPOSE 8080\n").unwrap();
    let manifest = if sha.starts_with("3333") {{
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: bad-crb\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects: []\n".to_owned()
    }} else if sha.starts_with("4444") {{
        format!("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: bad-ns-cfg\n  namespace: other-ns\ndata:\n  commit: {{sha}}\n")
    }} else {{
        let ver = if sha.starts_with("1111") {{ "v1" }} else {{ "v2" }};
        format!(
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web-cfg\n  namespace: default\ndata:\n  release: {{ver}}\n  commit: {{sha}}\n"
        )
    }};
    fs::write(dest.join("deploy").join("manifest.yaml"), manifest).unwrap();
    fs::write(dest.join(".test_sha"), sha).unwrap();
}}

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let mut f = OpenOptions::new().create(true).append(true).open(r"{git_log}").unwrap();
    let extra_hdr = env::var("GIT_CONFIG_VALUE_0").unwrap_or_default();
    writeln!(f, "ARGS={{}} || HAS_HDR={{}}", args.join(" "), !extra_hdr.is_empty()).unwrap();
    if args.iter().any(|a| a == "clone") {{
        let dest = Path::new(args.last().unwrap());
        let sha = fs::read_to_string(r"{head_file}").unwrap_or_else(|_| "{sha1}".to_owned());
        write_repo_files(dest, sha.trim());
        println!("Cloning repo ok leak_pat={pat_leak}");
    }} else if args.iter().any(|a| a == "checkout") {{
        let work = args.windows(2).find(|w| w[0] == "-C").map(|w| w[1].clone()).unwrap();
        let sha = args.last().unwrap();
        write_repo_files(Path::new(&work), sha);
    }} else if args.iter().any(|a| a == "rev-parse") {{
        let work = args.windows(2).find(|w| w[0] == "-C").map(|w| w[1].clone()).unwrap();
        let sha = fs::read_to_string(Path::new(&work).join(".test_sha"))
            .unwrap_or_else(|_| "{sha1}".to_owned());
        println!("{{}}", sha.trim());
    }}
}}
"##,
        git_log = git_log_path.display(),
        head_file = head_file.display(),
        sha1 = SHA_V1,
        pat_leak = pat_leak,
    );
    compile_rust_shim(bin_dir, "fake_git", &src)
}

fn compile_docker_shim(
    bin_dir: &Path,
    slow_flag: &Path,
    pat_leak: &str,
    env_leak: &str,
) -> PathBuf {
    let src = format!(
        r##"
use std::path::Path;
use std::time::Duration;

fn main() {{
    if Path::new(r"{slow}").exists() {{
        std::thread::sleep(Duration::from_millis(1200));
    }}
    println!("docker build step ok leaked_pat={pat_leak} leaked_env={env_leak}");
}}
"##,
        slow = slow_flag.display(),
        pat_leak = pat_leak,
        env_leak = env_leak,
    );
    compile_rust_shim(bin_dir, "fake_docker", &src)
}

#[derive(Debug, Clone)]
struct FakeContainer {
    id: String,
    name: String,
    image: String,
    running: bool,
    env: Vec<String>,
    host_config: Value,
}

struct LoopbackDockerState {
    containers: Vec<FakeContainer>,
    seq: AtomicUsize,
}

fn strip_docker_ver(route: &str) -> &str {
    if let Some(rest) = route.strip_prefix("/v1.")
        && let Some((_, tail)) = rest.split_once('/')
    {
        return tail;
    }
    route.trim_start_matches('/')
}

fn parse_query(q: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(q.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

async fn spawn_loopback_docker() -> (SocketAddr, Arc<Mutex<LoopbackDockerState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = probe_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = probe_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                let _ = tokio::time::timeout(Duration::from_millis(200), s.read(&mut buf)).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK",
                    )
                    .await;
            });
        }
    });
    let state = Arc::new(Mutex::new(LoopbackDockerState {
        containers: Vec::new(),
        seq: AtomicUsize::new(1),
    }));
    let srv = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&srv);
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
                let content_len = head
                    .lines()
                    .skip(1)
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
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
                let body = &buf[hdr_end..(hdr_end + content_len).min(buf.len())];
                let mut parts = head.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let (route, qstr) = raw_path.split_once('?').unwrap_or((raw_path, ""));
                let query = parse_query(qstr);
                let endpoint = strip_docker_ver(route);

                let (status, resp_body) = match (method, endpoint) {
                    ("GET", "_ping") => ("200 OK", "OK".to_owned()),
                    ("GET", "version") => ("200 OK", json!({"ApiVersion":"1.47"}).to_string()),
                    ("GET", p) if p.starts_with("images/") && p.ends_with("/json") => {
                        let img = p
                            .strip_prefix("images/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        (
                            "200 OK",
                            json!({"Id":"sha256:abc","RepoTags":[img]}).to_string(),
                        )
                    }
                    ("GET", p) if p.starts_with("containers/") && p.ends_with("/json") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let g = st.lock().unwrap();
                        if let Some(c) = g.containers.iter().find(|c| c.id == key || c.name == key)
                        {
                            let mut ports_map = serde_json::Map::new();
                            if let Some(pb) =
                                c.host_config.get("PortBindings").and_then(Value::as_object)
                            {
                                for (k, v) in pb {
                                    let resolved = v
                                        .as_array()
                                        .map(|arr| {
                                            arr.iter()
                                                .map(|item| {
                                                    let hp = item
                                                        .get("HostPort")
                                                        .and_then(Value::as_str)
                                                        .unwrap_or("0");
                                                    let mapped_hp = if hp == "0" || hp.is_empty() {
                                                        probe_port.to_string()
                                                    } else {
                                                        hp.to_owned()
                                                    };
                                                    json!({
                                                        "HostIp": item.get("HostIp").and_then(Value::as_str).unwrap_or("127.0.0.1"),
                                                        "HostPort": mapped_hp,
                                                    })
                                                })
                                                .collect::<Vec<_>>()
                                        })
                                        .unwrap_or_default();
                                    ports_map.insert(k.clone(), Value::Array(resolved));
                                }
                            }
                            (
                                "200 OK",
                                json!({
                                    "Id": c.id,
                                    "Name": format!("/{}", c.name),
                                    "Config": { "Image": c.image, "Env": c.env },
                                    "State": { "Running": c.running, "Status": if c.running { "running" } else { "exited" } },
                                    "HostConfig": c.host_config,
                                    "NetworkSettings": { "Networks": {}, "Ports": Value::Object(ports_map) }
                                })
                                .to_string(),
                            )
                        } else {
                            ("404 Not Found", json!({"message":"not found"}).to_string())
                        }
                    }
                    ("POST", "containers/create") => {
                        let name = query.get("name").cloned().unwrap_or_else(|| "c".to_owned());
                        let val: Value = serde_json::from_slice(body).unwrap_or_default();
                        let image = val["Image"].as_str().unwrap_or("").to_owned();
                        let env = val["Env"]
                            .as_array()
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut g = st.lock().unwrap();
                        let cid = format!("cid_{}", g.seq.fetch_add(1, Ordering::SeqCst));
                        g.containers.push(FakeContainer {
                            id: cid.clone(),
                            name,
                            image,
                            running: false,
                            env,
                            host_config: val.get("HostConfig").cloned().unwrap_or(json!({})),
                        });
                        (
                            "201 Created",
                            json!({"Id": cid, "Warnings": []}).to_string(),
                        )
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/start") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/start"))
                            .unwrap_or("");
                        let mut g = st.lock().unwrap();
                        if let Some(c) = g
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.running = true;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message":"not found"}).to_string())
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/stop") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/stop"))
                            .unwrap_or("");
                        let mut g = st.lock().unwrap();
                        if let Some(c) = g
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.running = false;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message":"not found"}).to_string())
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/rename") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/rename"))
                            .unwrap_or("");
                        let new_name = query.get("name").cloned().unwrap_or_default();
                        let mut g = st.lock().unwrap();
                        if let Some(c) = g
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.name = new_name;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message":"not found"}).to_string())
                        }
                    }
                    ("DELETE", p) if p.starts_with("containers/") => {
                        let key = p.strip_prefix("containers/").unwrap_or("");
                        let mut g = st.lock().unwrap();
                        g.containers.retain(|c| c.id != key && c.name != key);
                        ("204 No Content", String::new())
                    }
                    _ => ("404 Not Found", json!({"message":"unhandled"}).to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, state)
}

async fn spawn_cp_server(state: AppState) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_bg = stop.clone();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop_bg.cancelled().await;
        })
        .await;
    });
    (addr, stop, handle)
}

#[allow(clippy::too_many_arguments)]
fn spawn_live_deploy_agent(
    cp_addr: SocketAddr,
    docker_addr: SocketAddr,
    agent_token: String,
    hostname: &str,
    apps_dir: &Path,
    proc_root: &Path,
    git_shim: &Path,
    docker_shim: &Path,
    stop: CancellationToken,
) -> JoinHandle<()> {
    let cfg = Arc::new(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL".to_owned(),
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
            ),
            ("AGENT_AUTH_TOKEN".to_owned(), agent_token),
            ("AGENT_HOSTNAME".to_owned(), hostname.to_owned()),
            ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
            (
                "AGENT_PROC_ROOT".to_owned(),
                proc_root.to_string_lossy().into_owned(),
            ),
            ("AGENT_ENABLE_GIT_DEPLOY".to_owned(), "true".to_owned()),
            (
                "AGENT_DEPLOY_APPS_DIR".to_owned(),
                apps_dir.to_string_lossy().into_owned(),
            ),
        ])
        .unwrap(),
    );
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{docker_addr}"), Duration::from_secs(5))
            .unwrap();
    let dispatcher = Arc::new(
        AgentDispatcher::from_config_with_docker(&cfg, docker).with_git_deploy_overrides(
            Some(git_shim.to_string_lossy().into_owned()),
            Some(docker_shim.to_string_lossy().into_owned()),
            None,
            Some(Duration::from_secs(30)),
        ),
    );
    let telemetry = Arc::new(AgentTelemetryState::new());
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

async fn create_session_jwt(
    pool: &PgPool,
    state: &AppState,
    user_id: UserId,
    ws_id: WorkspaceId,
) -> String {
    let sid = Uuid::new_v4();
    let exp = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(ws_id.as_uuid())
    .bind(format!("s5m5d-sess-{sid}"))
    .bind(exp)
    .execute(pool)
    .await
    .unwrap();
    sign_access_token(&state.jwt_keys, user_id, false, Some(sid)).unwrap()
}

async fn create_api_key_token(pool: &PgPool, user_id: UserId, ws_id: WorkspaceId) -> String {
    let raw = generate_opaque_token("k8s_");
    let hash = common::sha256_hex(raw.as_bytes());
    let exp = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, max_role, expires_at) \
         VALUES ($1, $2, $3, 'api_key', $4, 'admin', $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.as_uuid())
    .bind(ws_id.as_uuid())
    .bind(hash)
    .bind(exp)
    .execute(pool)
    .await
    .unwrap();
    raw
}

async fn mint_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    let tok = generate_opaque_token("stp_");
    let binding = step_up_binding_sha256(action, target_id);
    state
        .ephemeral_tokens
        .insert_async(
            &tok,
            EphemeralTokenPayload::step_up_with_binding(user_id, ws, Uuid::new_v4(), Some(binding)),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    tok
}

struct ApiClient {
    http: reqwest::Client,
    base: String,
    ws: WorkspaceId,
}

impl ApiClient {
    async fn call_ws(
        &self,
        method: reqwest::Method,
        path: &str,
        jwt: &str,
        ws_id: WorkspaceId,
        headers: Vec<(HeaderName, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.base, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in headers {
            req = req.header(k, v);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let st = resp.status();
        let bytes = resp.bytes().await.unwrap();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (st, val)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        jwt: &str,
        headers: Vec<(HeaderName, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_ws(method, path, jwt, self.ws, headers, body)
            .await
    }

    async fn approve_four_eyes(
        &self,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st, cr) = self
            .call(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage5 m5 deploy governance test",
                })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "create approval: {cr}");
        let id = cr["data"]["id"].as_str().unwrap().to_owned();
        let (st2, ap) = self
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{id}/approve"),
                approver_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st2, StatusCode::OK, "approve 4-eyes: {ap}");
        id
    }
}

async fn wait_agent_connected(api: &ApiClient, jwt: &str, node_id: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let (st, body) = api
            .call(
                reqwest::Method::GET,
                &format!("/api/v1/hosts/{node_id}"),
                jwt,
                vec![],
                None,
            )
            .await;
        if st == StatusCode::OK && body["data"]["status"] == "online" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("agent {node_id} did not come online within 12s");
}

async fn poll_release_terminal(api: &ApiClient, jwt: &str, app_id: &str, rid: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        let (st, body) = api
            .call(
                reqwest::Method::GET,
                &format!("/api/v1/deploy/apps/{app_id}/releases"),
                jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "list releases: {body}");
        if let Some(rel) = body["data"]
            .as_array()
            .and_then(|arr| arr.iter().find(|r| r["id"].as_str() == Some(rid)))
        {
            let status = rel["status"].as_str().unwrap_or("");
            if matches!(status, "succeeded" | "failed" | "rolled_back") {
                return rel.clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("release {rid} did not reach terminal state within 20s");
}

fn github_sig_header(secret: &str, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[tokio::test]
async fn stage5_m5_deploy_pillar_a_3class_real_boundary_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let op_a = UserId::new_v4();
    let viewer_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();

    setup_ws_and_user(
        &mig_pool,
        ws_a,
        &format!("s5m5a-{}", &tag[..10]),
        Some((admin1, &format!("a1-{}@ex.test", &tag[..10]))),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &mig_pool,
        ws_a,
        admin2,
        &format!("a2-{}@ex.test", &tag[..10]),
        "admin",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &mig_pool,
        ws_a,
        op_a,
        &format!("op-{}@ex.test", &tag[..10]),
        "operator",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &mig_pool,
        ws_a,
        viewer_a,
        &format!("vw-{}@ex.test", &tag[..10]),
        "viewer",
    )
    .await
    .unwrap();
    setup_ws_and_user(
        &mig_pool,
        ws_b,
        &format!("s5m5b-{}", &tag[..10]),
        Some((admin_b, &format!("b1-{}@ex.test", &tag[..10]))),
    )
    .await
    .unwrap();

    let all_ws = vec![ws_a, ws_b];
    let all_users = vec![admin1, admin2, op_a, viewer_a, admin_b];

    let mp_clean = mig_pool.clone();
    let ws_clean = all_ws.clone();
    let usr_clean = all_users.clone();

    run_with_lifo_cleanup(
        || async move {
            let tmp = TempDirGuard::new("s5m5_deploy_pg16");
            let apps_dir = tmp.path().join("apps");
            let bin_dir = tmp.path().join("bin");
            let proc_dir = tmp.path().join("proc");
            fs::create_dir_all(&apps_dir).unwrap();
            fs::create_dir_all(&bin_dir).unwrap();
            fs::create_dir_all(&proc_dir).unwrap();

            let git_log = tmp.path().join("git_calls.log");
            let head_file = tmp.path().join("head_sha.txt");
            let slow_flag = tmp.path().join("slow_docker.flag");
            fs::write(&head_file, SHA_V1).unwrap();

            let deploy_pat = synth_secret("gitpat");
            let secret_env_val = synth_secret("envsec");

            let git_shim = compile_git_shim(&bin_dir, &git_log, &head_file, &deploy_pat);
            let docker_shim = compile_docker_shim(&bin_dir, &slow_flag, &deploy_pat, &secret_env_val);

            let (docker_addr, docker_state) = spawn_loopback_docker().await;
            let k8s_stop = CancellationToken::new();
            let k8s_state = MockK8sState::new(Some("m5-k8s-bearer"));
            let k8s_addr = spawn_mock_k8s_server(k8s_state.clone(), k8s_stop.clone()).await;

            let state = build_deploy_test_state(app_pool.clone(), &app_url);
            let (cp_addr, cp_stop, cp_handle) = spawn_cp_server(state.clone()).await;

            let (node_id, agent_token) = create_test_node(
                &app_pool,
                ws_a,
                &format!("edge-m5-{}", &tag[..8]),
                RuntimeKind::Docker,
                false,
            )
            .await
            .unwrap();
            let cluster_id = ClusterId::new_v4();
            seed_mock_k8s_cluster(&app_pool, &state, ws_a, cluster_id, "m5-eks", k8s_addr, "m5-k8s-bearer").await;

            let agent_stop = CancellationToken::new();
            let agent_handle = spawn_live_deploy_agent(
                cp_addr,
                docker_addr,
                agent_token,
                &format!("edge-m5-{}", &tag[..8]),
                &apps_dir,
                &proc_dir,
                &git_shim,
                &docker_shim,
                agent_stop.clone(),
            );
            let jwt_a1 = create_session_jwt(&mig_pool, &state, admin1, ws_a).await;
            let jwt_a2 = create_session_jwt(&mig_pool, &state, admin2, ws_a).await;
            let jwt_op = create_session_jwt(&mig_pool, &state, op_a, ws_a).await;
            let jwt_vw = create_session_jwt(&mig_pool, &state, viewer_a, ws_a).await;
            let jwt_b = create_session_jwt(&mig_pool, &state, admin_b, ws_b).await;

            let api = ApiClient {
                http: reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap(),
                base: format!("http://{cp_addr}"),
                ws: ws_a,
            };
            wait_agent_connected(&api, &jwt_a1, node_id).await;

            // =========================================================================
            // CLASS 2 (Pre-check): SSRF repo URL rejections (IMDS, file://, RFC1918)
            // =========================================================================
            for bad_url in [
                "http://169.254.169.254/latest/meta-data",
                "file:///etc/passwd",
                "https://10.0.0.5/internal/app.git",
            ] {
                let (st, body) = api
                    .call(
                        reqwest::Method::POST,
                        "/api/v1/deploy/apps",
                        &jwt_op,
                        vec![],
                        Some(json!({
                            "name": "Bad SSRF App",
                            "slug": "bad-ssrf",
                            "build_kind": "dockerfile",
                            "node_id": node_id,
                            "repo_url": bad_url,
                        })),
                    )
                    .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "SSRF {bad_url} must 400: {body}");
            }

            // =========================================================================
            // CLASS 1: Create Dockerfile app + encrypted deploy_token + one-time webhook_secret
            // =========================================================================
            let (st_c, app_resp) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/deploy/apps",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "name": "Web API",
                        "slug": "web-api",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "repo_url": "https://git.example.com/acme/web-api.git",
                        "branch": "main",
                        "git_username": "deploy-bot",
                        "deploy_token": deploy_pat,
                        "target_port": 8080,
                        "host_port": 18080,
                        "auto_deploy": true,
                    })),
                )
                .await;
            assert_eq!(st_c, StatusCode::CREATED, "create dockerfile app: {app_resp}");
            let app_id = app_resp["data"]["id"].as_str().unwrap().to_owned();
            let wh_secret = app_resp["data"]["webhook_secret"].as_str().unwrap().to_owned();
            assert_eq!(wh_secret.len(), 64);
            assert_eq!(app_resp["data"]["has_deploy_token"], true);
            assert!(!app_resp.to_string().contains(&deploy_pat), "PAT leaked on create");

            // GET detail & list NEVER expose webhook_secret or deploy_token
            let (st_g, got_app) = api
                .call(reqwest::Method::GET, &format!("/api/v1/deploy/apps/{app_id}"), &jwt_vw, vec![], None)
                .await;
            assert_eq!(st_g, StatusCode::OK, "get app: {got_app}");
            assert!(got_app["data"].get("webhook_secret").is_none());
            assert!(!got_app.to_string().contains(&wh_secret));
            assert!(!got_app.to_string().contains(&deploy_pat));

            // =========================================================================
            // CLASS 1 + 2: Encrypted Env Vars (is_secret masked, is_secret && is_build_arg -> 400)
            // =========================================================================
            let (st_bad_env, _) = api
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/deploy/apps/{app_id}/env"),
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "entries": [{ "key": "SECRET_ARG", "value": "x", "is_secret": true, "is_build_arg": true }]
                    })),
                )
                .await;
            assert_eq!(st_bad_env, StatusCode::BAD_REQUEST, "is_secret && is_build_arg must 400");

            let (st_env, env_resp) = api
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/deploy/apps/{app_id}/env"),
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "entries": [
                            { "key": "API_SECRET", "value": secret_env_val, "is_secret": true, "is_build_arg": false },
                            { "key": "NODE_ENV", "value": "production", "is_secret": false, "is_build_arg": true },
                            { "key": "APP_MODE", "value": "fast", "is_secret": false, "is_build_arg": false }
                        ]
                    })),
                )
                .await;
            assert_eq!(st_env, StatusCode::OK, "put env: {env_resp}");
            assert!(!env_resp.to_string().contains(&secret_env_val), "secret env leaked in PUT");

            let (st_list_env, listed_env) = api
                .call(reqwest::Method::GET, &format!("/api/v1/deploy/apps/{app_id}/env"), &jwt_vw, vec![], None)
                .await;
            assert_eq!(st_list_env, StatusCode::OK);
            let env_arr = listed_env["data"].as_array().unwrap();
            let sec_row = env_arr.iter().find(|e| e["env_key"] == "API_SECRET").unwrap();
            assert_eq!(sec_row["has_value"], true);
            assert!(sec_row["value"].is_null(), "secret env value must be null on GET");
            let plain_row = env_arr.iter().find(|e| e["env_key"] == "NODE_ENV").unwrap();
            assert_eq!(plain_row["value"], "production");

            // =========================================================================
            // CLASS 1: Trigger Deploy (202 Accepted) -> Async Succeeded + Scrubbed Log
            // =========================================================================
            let (st_d1, rel1_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{app_id}/deploy"),
                    &jwt_op,
                    vec![],
                    Some(json!({})),
                )
                .await;
            assert_eq!(st_d1, StatusCode::ACCEPTED, "trigger deploy v1: {rel1_resp}");
            let rel1_id = rel1_resp["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(rel1_resp["data"]["release_number"], 1);

            let rel1_done = poll_release_terminal(&api, &jwt_vw, &app_id, &rel1_id).await;
            assert_eq!(rel1_done["status"], "succeeded", "rel1 outcome: {rel1_done}");
            assert_eq!(rel1_done["commit_sha"], SHA_V1);
            let expected_img1 = format!("{DEPLOY_IMAGE_PREFIX}web-api:{}", &SHA_V1[..12]);
            assert_eq!(rel1_done["image_tag"], expected_img1);

            let (st_log, log_resp) = api
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/deploy/apps/{app_id}/releases/{rel1_id}/log"),
                    &jwt_vw,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_log, StatusCode::OK);
            let build_log = log_resp["data"]["build_log"].as_str().unwrap();
            assert!(build_log.contains("docker build step ok"), "log: {build_log}");
            assert!(!build_log.contains(&deploy_pat), "PAT leaked into build_log");
            assert!(!build_log.contains(&secret_env_val), "secret env leaked into build_log");
            assert!(build_log.contains("[REDACTED]"), "expected [REDACTED] in scrubbed log");

            // Trigger v2 so we can test 1-click Dockerfile rollback back to rel1 without git re-clone!
            fs::write(&head_file, SHA_V2).unwrap();
            let (st_d2, rel2_resp) = api
                .call(reqwest::Method::POST, &format!("/api/v1/deploy/apps/{app_id}/deploy"), &jwt_op, vec![], None)
                .await;
            assert_eq!(st_d2, StatusCode::ACCEPTED);
            let rel2_id = rel2_resp["data"]["id"].as_str().unwrap().to_owned();
            let rel2_done = poll_release_terminal(&api, &jwt_vw, &app_id, &rel2_id).await;
            assert_eq!(rel2_done["status"], "succeeded");
            assert_eq!(rel2_done["commit_sha"], SHA_V2);

            // =========================================================================
            // CLASS 1 + 2: 1-Click Dockerfile Rollback (default team_four_eyes 403 w/o ticket,
            //              failed rolled_back target -> 400, valid rollback updates last_commit_sha!)
            // =========================================================================
            // Default team_four_eyes workspace (`settings = '{}'`) MUST block rollback without 2nd-Admin ticket!
            let rb_binding = format!("{app_id}:{rel1_id}");
            let rb_stp_no_4e =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_ROLLBACK, &rb_binding).await;
            let (st_rb_no4e, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{app_id}/rollback/{rel1_id}"),
                    &jwt_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, rb_stp_no_4e)],
                    None,
                )
                .await;
            assert_eq!(
                st_rb_no4e,
                StatusCode::FORBIDDEN,
                "default team_four_eyes (settings={{}}) must block rollback without 4-Eyes ticket"
            );

            // Rollback targeting a `rolled_back` (failed auto-rollback) release MUST fail 400 INVALID_INPUT!
            let failed_rb_rel_id = Uuid::new_v4();
            {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO deploy_releases \
                     (id, workspace_id, app_id, release_number, trigger_kind, status, branch, commit_sha, image_tag, finished_at) \
                     VALUES ($1, $2, $3, 888, 'manual', 'rolled_back', 'main', $4, $5, now())",
                )
                .bind(failed_rb_rel_id)
                .bind(ws_a.as_uuid())
                .bind(Uuid::parse_str(&app_id).unwrap())
                .bind(SHA_V1)
                .bind(&expected_img1)
                .execute(&mut *tx_a)
                .await
                .unwrap();
                tx_a.commit().await.unwrap();
            }
            let (st_rb_bad_target, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{app_id}/rollback/{failed_rb_rel_id}"),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(
                st_rb_bad_target,
                StatusCode::BAD_REQUEST,
                "rollback to `rolled_back` failed release must return 400 INVALID_INPUT"
            );

            let git_lines_before_rb = fs::read_to_string(&git_log).unwrap_or_default().lines().count();
            let rb_approval = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DEPLOY_APP_ROLLBACK,
                    &rb_binding,
                    json!({
                        "app_id": app_id,
                        "release_id": rel1_id,
                        "commit_sha": SHA_V1,
                        "image_tag": expected_img1,
                        "repo_url": "https://git.example.com/acme/web-api.git",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "target_port": 8080,
                        "host_port": 18080,
                    }),
                )
                .await;
            let rb_stp = mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_ROLLBACK, &rb_binding).await;
            let (st_rb, rb_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{app_id}/rollback/{rel1_id}"),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, rb_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, rb_approval),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_rb, StatusCode::ACCEPTED, "rollback dockerfile: {rb_resp}");
            let rel3_id = rb_resp["data"]["id"].as_str().unwrap().to_owned();
            let rel3_done = poll_release_terminal(&api, &jwt_vw, &app_id, &rel3_id).await;
            assert_eq!(rel3_done["status"], "succeeded", "rollback outcome: {rel3_done}");
            assert_eq!(rel3_done["trigger_kind"], "rollback");
            assert_eq!(rel3_done["image_tag"], expected_img1);
            assert_eq!(rel3_done["commit_sha"], SHA_V1, "Dockerfile rollback must carry target commit_sha");
            let (_, app_after_rb) = api
                .call(reqwest::Method::GET, &format!("/api/v1/deploy/apps/{app_id}"), &jwt_vw, vec![], None)
                .await;
            assert_eq!(app_after_rb["data"]["last_commit_sha"], SHA_V1, "deploy_apps.last_commit_sha must match rolled-back SHA");
            let git_lines_after_rb = fs::read_to_string(&git_log).unwrap_or_default().lines().count();
            assert_eq!(git_lines_before_rb, git_lines_after_rb, "Dockerfile rollback must NOT re-clone git");
            {
                let g = docker_state.lock().unwrap();
                let running = g.containers.iter().find(|c| c.running && c.image == expected_img1);
                assert!(running.is_some(), "loopback Docker must be running rolled-back image {expected_img1}");
            }

            // =========================================================================
            // CLASS 1 + 2 + 3: HMAC Webhook Auto-Deploy, Uniform 401, Wrong Branch, Delivery Dedup, Rotate Secret
            // =========================================================================
            let wh_url = format!("{}/api/v1/deploy/webhooks/{ws_a}/{app_id}", api.base);
            let push_body = serde_json::to_vec(&json!({ "ref": "refs/heads/main", "after": SHA_V1 })).unwrap();

            // Bad HMAC -> uniform 401
            let bad_resp = api
                .http
                .post(&wh_url)
                .header("x-hub-signature-256", "sha256=0000000000000000000000000000000000000000000000000000000000000000")
                .body(push_body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

            // Wrong branch -> 200 ignored_branch
            let wrong_br = serde_json::to_vec(&json!({ "ref": "refs/heads/staging", "after": SHA_V1 })).unwrap();
            let wr_resp = api
                .http
                .post(&wh_url)
                .header("x-hub-signature-256", github_sig_header(&wh_secret, &wrong_br))
                .header("x-github-delivery", "deliv-wrong-branch")
                .body(wrong_br)
                .send()
                .await
                .unwrap();
            assert_eq!(wr_resp.status(), StatusCode::OK);
            let wr_json: Value = wr_resp.json().await.unwrap();
            assert_eq!(wr_json["data"]["status"], "ignored_branch");

            // Valid HMAC + delivery ID -> 202 queued, duplicate delivery -> 200 duplicate_ignored!
            let sig = github_sig_header(&wh_secret, &push_body);
            let ok_wh = api
                .http
                .post(&wh_url)
                .header("x-hub-signature-256", &sig)
                .header("x-github-delivery", "deliv-m5-001")
                .body(push_body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(ok_wh.status(), StatusCode::ACCEPTED);
            let wh_json: Value = ok_wh.json().await.unwrap();
            let wh_rel_id = wh_json["data"]["release"]["id"].as_str().unwrap().to_owned();

            let dup_wh = api
                .http
                .post(&wh_url)
                .header("x-hub-signature-256", &sig)
                .header("x-github-delivery", "deliv-m5-001")
                .body(push_body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(dup_wh.status(), StatusCode::OK);
            let dup_json: Value = dup_wh.json().await.unwrap();
            assert_eq!(dup_json["data"]["status"], "duplicate_ignored");

            // Replay with identical signed payload & MUTATED X-GitHub-Delivery MUST also be deduplicated!
            let mutated_dup_wh = api
                .http
                .post(&wh_url)
                .header("x-hub-signature-256", &sig)
                .header("x-github-delivery", "deliv-m5-mutated-replay-999")
                .body(push_body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(mutated_dup_wh.status(), StatusCode::OK);
            let mutated_dup_json: Value = mutated_dup_wh.json().await.unwrap();
            assert_eq!(
                mutated_dup_json["data"]["status"], "duplicate_ignored",
                "mutated X-GitHub-Delivery replay must be deduplicated via keyed MAC digest"
            );

            let wh_done = poll_release_terminal(&api, &jwt_vw, &app_id, &wh_rel_id).await;
            assert_eq!(wh_done["status"], "succeeded");
            assert_eq!(wh_done["trigger_kind"], "webhook");

            // Rotate webhook secret -> old secret fails 401, new secret succeeds via X-Gitlab-Token!
            let rot_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DEPLOY_APP_MUTATE,
                    &app_id,
                    json!({ "app_id": app_id, "op": "rotate_webhook_secret" }),
                )
                .await;
            let rot_stp = mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_MUTATE, &app_id).await;
            let (st_rot, rot_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{app_id}/rotate-webhook-secret"),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, rot_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, rot_ap),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_rot, StatusCode::OK, "rotate secret: {rot_resp}");
            let new_wh_secret = rot_resp["data"]["webhook_secret"].as_str().unwrap().to_owned();
            assert_ne!(new_wh_secret, wh_secret);

            let old_rej = api
                .http
                .post(&wh_url)
                .header("x-hub-signature-256", &sig)
                .header("x-github-delivery", "deliv-m5-002")
                .body(push_body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(old_rej.status(), StatusCode::UNAUTHORIZED);

            let gl_ok = api
                .http
                .post(&wh_url)
                .header("x-gitlab-token", &new_wh_secret)
                .header("x-gitlab-event-uuid", "gl-m5-003")
                .body(push_body)
                .send()
                .await
                .unwrap();
            assert_eq!(gl_ok.status(), StatusCode::ACCEPTED);
            let gl_json: Value = gl_ok.json().await.unwrap();
            let gl_rel_id = gl_json["data"]["release"]["id"].as_str().unwrap().to_owned();
            assert_eq!(poll_release_terminal(&api, &jwt_vw, &app_id, &gl_rel_id).await["status"], "succeeded");

            // =========================================================================
            // CLASS 3: Concurrent POST /deploy on same app -> 1x 202, 1x 409 CONFLICT (PG lease!)
            // =========================================================================
            fs::write(&slow_flag, "1").unwrap();
            let deploy_path = format!("/api/v1/deploy/apps/{app_id}/deploy");
            let (c1, c2) = tokio::join!(
                api.call(reqwest::Method::POST, &deploy_path, &jwt_op, vec![], None),
                api.call(reqwest::Method::POST, &deploy_path, &jwt_op, vec![], None),
            );
            let mut codes = [c1.0, c2.0];
            codes.sort();
            assert_eq!(codes, [StatusCode::ACCEPTED, StatusCode::CONFLICT], "concurrent deploy: c1={c1:?}, c2={c2:?}");
            let winner_id = if c1.0 == StatusCode::ACCEPTED {
                c1.1["data"]["id"].as_str().unwrap().to_owned()
            } else {
                c2.1["data"]["id"].as_str().unwrap().to_owned()
            };
            let _ = fs::remove_file(&slow_flag);
            assert_eq!(poll_release_terminal(&api, &jwt_vw, &app_id, &winner_id).await["status"], "succeeded");

            // =========================================================================
            // CLASS 1: K8s Manifest App Deploy + SSA Apply + Pinned Rollback
            // =========================================================================
            let (st_kc, kapp_resp) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/deploy/apps",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "name": "K8s Manifest App",
                        "slug": "k8s-manifest-app",
                        "build_kind": "k8s_manifest",
                        "node_id": node_id,
                        "cluster_id": cluster_id,
                        "k8s_namespace": "default",
                        "manifest_path": "deploy/manifest.yaml",
                        "repo_url": "https://git.example.com/acme/k8s-app.git",
                    })),
                )
                .await;
            assert_eq!(st_kc, StatusCode::CREATED, "create k8s app: {kapp_resp}");
            let kapp_id = kapp_resp["data"]["id"].as_str().unwrap().to_owned();
            fs::write(&head_file, SHA_V1).unwrap();
            let (st_kd1, krel1) = api
                .call(reqwest::Method::POST, &format!("/api/v1/deploy/apps/{kapp_id}/deploy"), &jwt_op, vec![], None)
                .await;
            assert_eq!(st_kd1, StatusCode::ACCEPTED);
            let krel1_id = krel1["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(poll_release_terminal(&api, &jwt_vw, &kapp_id, &krel1_id).await["status"], "succeeded");
            assert!(!k8s_state.applied_objects.lock().unwrap().is_empty(), "K8s SSA must apply ConfigMap");

            // Deploy v2 on k8s_manifest app, then rollback to v1 pinned commit_sha via SSA!
            fs::write(&head_file, SHA_V2).unwrap();
            let (st_kd2, krel2) = api
                .call(reqwest::Method::POST, &format!("/api/v1/deploy/apps/{kapp_id}/deploy"), &jwt_op, vec![], None)
                .await;
            assert_eq!(st_kd2, StatusCode::ACCEPTED);
            let krel2_id = krel2["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(poll_release_terminal(&api, &jwt_vw, &kapp_id, &krel2_id).await["commit_sha"], SHA_V2);

            let krb_binding = format!("{kapp_id}:{krel1_id}");
            let krb_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DEPLOY_APP_ROLLBACK,
                    &krb_binding,
                    json!({
                        "app_id": kapp_id,
                        "release_id": krel1_id,
                        "commit_sha": SHA_V1,
                        "image_tag": null,
                        "repo_url": "https://git.example.com/acme/k8s-app.git",
                        "build_kind": "k8s_manifest",
                        "node_id": node_id,
                        "cluster_id": cluster_id,
                        "k8s_namespace": "default",
                        "dockerfile_path": null,
                        "compose_path": null,
                        "manifest_path": "deploy/manifest.yaml",
                        "build_context_dir": ".",
                        "allow_bind_mounts": false,
                        "target_port": null,
                        "host_port": null,
                    }),
                )
                .await;
            let krb_stp = mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_ROLLBACK, &krb_binding).await;
            let (st_krb, krb_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{kapp_id}/rollback/{krel1_id}"),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, krb_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, krb_ap),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_krb, StatusCode::ACCEPTED, "k8s rollback: {krb_resp}");
            let krel3_id = krb_resp["data"]["id"].as_str().unwrap().to_owned();
            let krel3_done = poll_release_terminal(&api, &jwt_vw, &kapp_id, &krel3_id).await;
            assert_eq!(krel3_done["status"], "succeeded");
            assert_eq!(krel3_done["commit_sha"], SHA_V1, "k8s rollback must redeploy pinned v1 commit_sha");

            // CLASS 2: k8s_manifest scope lockdown — reject ClusterRoleBinding & cross-namespace docs!
            let applied_before_bad = k8s_state.applied_objects.lock().unwrap().len();
            let (st_crb, crb_rel) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{kapp_id}/deploy"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "commit_sha": SHA_CLUSTER_RB })),
                )
                .await;
            assert_eq!(st_crb, StatusCode::ACCEPTED);
            let crb_done = poll_release_terminal(
                &api,
                &jwt_vw,
                &kapp_id,
                crb_rel["data"]["id"].as_str().unwrap(),
            )
            .await;
            assert_eq!(crb_done["status"], "failed", "ClusterRoleBinding must fail: {crb_done}");
            assert!(
                crb_done["error_message"]
                    .as_str()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains("cluster-scoped"),
                "expected cluster-scoped rejection: {crb_done}"
            );

            let (st_wns, wns_rel) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{kapp_id}/deploy"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "commit_sha": SHA_WRONG_NS })),
                )
                .await;
            assert_eq!(st_wns, StatusCode::ACCEPTED);
            let wns_done = poll_release_terminal(
                &api,
                &jwt_vw,
                &kapp_id,
                wns_rel["data"]["id"].as_str().unwrap(),
            )
            .await;
            assert_eq!(wns_done["status"], "failed", "cross-namespace manifest must fail: {wns_done}");
            assert!(
                wns_done["error_message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("other-ns"),
                "expected namespace mismatch rejection: {wns_done}"
            );
            assert_eq!(
                k8s_state.applied_objects.lock().unwrap().len(),
                applied_before_bad,
                "forbidden k8s manifests must never reach K8s SSA"
            );

            // =========================================================================
            // CLASS 2: `require_approval=true` Protection, Webhook -> Approve -> Consume Ticket,
            //          Default team_four_eyes Enforcement & solo_devops API-Key Non-Bypass
            // =========================================================================
            let (st_gc, gov_resp) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/deploy/apps",
                    &jwt_a1,
                    vec![],
                    Some(json!({
                        "name": "Gov Protected App",
                        "slug": "gov-app",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "repo_url": "https://git.example.com/acme/gov-app.git",
                        "branch": "main",
                        "auto_deploy": true,
                        "require_approval": true,
                    })),
                )
                .await;
            assert_eq!(st_gc, StatusCode::CREATED, "create gov app: {gov_resp}");
            let gov_id = gov_resp["data"]["id"].as_str().unwrap().to_owned();
            let gov_wh_secret = gov_resp["data"]["webhook_secret"].as_str().unwrap().to_owned();

            // Operator attempting to downgrade require_approval: true -> false -> 403!
            let (st_op_down, _) = api
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/deploy/apps/{gov_id}"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "require_approval": false })),
                )
                .await;
            assert_eq!(
                st_op_down,
                StatusCode::FORBIDDEN,
                "Operator must be 403 downgrading require_approval=true app"
            );

            // Operator attempting PUT /env on require_approval=true app -> 403!
            let (st_op_env, _) = api
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/deploy/apps/{gov_id}/env"),
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "entries": [{ "key": "INJECT", "value": "evil", "is_secret": false, "is_build_arg": false }]
                    })),
                )
                .await;
            assert_eq!(
                st_op_env,
                StatusCode::FORBIDDEN,
                "Operator must be 403 mutating env vars on require_approval=true app"
            );

            // Default team_four_eyes Admin omitting X-Approval-Request-Id on gov_app deploy -> 403!
            let gov_stp_no4e =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_TRIGGER, &gov_id).await;
            let (st_gov_no4e, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{gov_id}/deploy"),
                    &jwt_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, gov_stp_no4e)],
                    Some(json!({})),
                )
                .await;
            assert_eq!(
                st_gov_no4e,
                StatusCode::FORBIDDEN,
                "default team_four_eyes must block require_approval deploy without ticket"
            );

            // Webhook on require_approval=true app -> 202 approval_pending (returns branch + commit_sha)
            // -> 2nd Admin approves -> POST /deploy consumes webhook-queued ticket -> 202 -> succeeded!
            let gov_wh_body =
                serde_json::to_vec(&json!({ "ref": "refs/heads/main", "after": SHA_V2 })).unwrap();
            let gov_wh_resp = api
                .http
                .post(format!("{}/api/v1/deploy/webhooks/{ws_a}/{gov_id}", api.base))
                .header(
                    "x-hub-signature-256",
                    github_sig_header(&gov_wh_secret, &gov_wh_body),
                )
                .header("x-github-delivery", "deliv-gov-001")
                .body(gov_wh_body)
                .send()
                .await
                .unwrap();
            assert_eq!(gov_wh_resp.status(), StatusCode::ACCEPTED);
            let gov_wh_json: Value = gov_wh_resp.json().await.unwrap();
            assert_eq!(gov_wh_json["data"]["status"], "approval_pending");
            assert_eq!(gov_wh_json["data"]["branch"], "main");
            assert_eq!(gov_wh_json["data"]["commit_sha"], SHA_V2);
            let wh_ap_id = gov_wh_json["data"]["approval_request_id"]
                .as_str()
                .unwrap()
                .to_owned();

            let (st_ap_ok, ap_ok) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/approvals/{wh_ap_id}/approve"),
                    &jwt_a2,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ap_ok, StatusCode::OK, "2nd Admin approve webhook ticket: {ap_ok}");

            let gov_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_TRIGGER, &gov_id).await;
            let (st_gov_dep, gov_dep_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{gov_id}/deploy"),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, gov_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, wh_ap_id),
                    ],
                    Some(json!({ "branch": "main", "commit_sha": SHA_V2 })),
                )
                .await;
            assert_eq!(
                st_gov_dep,
                StatusCode::ACCEPTED,
                "POST /deploy must consume webhook approval ticket: {gov_dep_resp}"
            );
            let gov_rel_id = gov_dep_resp["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(
                poll_release_terminal(&api, &jwt_vw, &gov_id, &gov_rel_id).await["status"],
                "succeeded"
            );

            // Switch ws_a temporarily to solo_devops: real API key (`token_kind = 'api_key'`, `session_id = None`)
            // MUST NOT bypass 4-Eyes on gov_app deploy, then restore team_four_eyes!
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&mig_pool)
                .await
                .unwrap();
            let api_key_a1 = create_api_key_token(&mig_pool, admin1, ws_a).await;
            let api_key_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_TRIGGER, &gov_id).await;
            let (st_apikey_forb, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/deploy/apps/{gov_id}/deploy"),
                    &api_key_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, api_key_stp)],
                    Some(json!({})),
                )
                .await;
            assert_eq!(
                st_apikey_forb,
                StatusCode::FORBIDDEN,
                "real API key must NOT bypass 4-Eyes in solo_devops"
            );
            sqlx::query("UPDATE workspaces SET governance_mode = 'team_four_eyes' WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&mig_pool)
                .await
                .unwrap();

            // Privileged app (`allow_bind_mounts: true`, `require_approval: false`):
            // PUT /env in `team_four_eyes` without 4-Eyes MUST return 403!
            let bm_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DEPLOY_APP_MUTATE,
                    "priv-bind-app",
                    json!({
                        "slug": "priv-bind-app",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "cluster_id": null,
                        "k8s_namespace": null,
                        "repo_url": "https://git.example.com/acme/priv-bind.git",
                        "branch": "main",
                        "dockerfile_path": "Dockerfile",
                        "compose_path": null,
                        "manifest_path": null,
                        "build_context_dir": ".",
                        "allow_bind_mounts": true,
                        "auto_deploy": false,
                        "require_approval": false,
                        "target_port": null,
                        "host_port": null,
                    }),
                )
                .await;
            let bm_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_MUTATE, "priv-bind-app")
                    .await;
            let (st_bm, bm_resp) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/deploy/apps",
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, bm_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, bm_ap),
                    ],
                    Some(json!({
                        "name": "Priv Bind App",
                        "slug": "priv-bind-app",
                        "build_kind": "dockerfile",
                        "node_id": node_id,
                        "repo_url": "https://git.example.com/acme/priv-bind.git",
                        "allow_bind_mounts": true,
                        "require_approval": false,
                    })),
                )
                .await;
            assert_eq!(st_bm, StatusCode::CREATED, "create priv bind app: {bm_resp}");
            let bm_id = bm_resp["data"]["id"].as_str().unwrap().to_owned();
            let bm_env_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_MUTATE, &bm_id).await;
            let (st_bm_env_no4e, _) = api
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/deploy/apps/{bm_id}/env"),
                    &jwt_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, bm_env_stp)],
                    Some(json!({
                        "entries": [{ "key": "BIND_OPT", "value": "1", "is_secret": false, "is_build_arg": false }]
                    })),
                )
                .await;
            assert_eq!(
                st_bm_env_no4e,
                StatusCode::FORBIDDEN,
                "PUT /env on allow_bind_mounts=true, require_approval=false app must require 4-Eyes in team_four_eyes"
            );

            // Disabled auto_deploy on kapp -> webhook returns uniform 401!
            let kwh_secret = kapp_resp["data"]["webhook_secret"].as_str().unwrap();
            let kwh_body = serde_json::to_vec(&json!({ "ref": "refs/heads/main", "after": SHA_V1 })).unwrap();
            let kwh_resp = api
                .http
                .post(format!("{}/api/v1/deploy/webhooks/{ws_a}/{kapp_id}", api.base))
                .header("x-hub-signature-256", github_sig_header(kwh_secret, &kwh_body))
                .body(kwh_body)
                .send()
                .await
                .unwrap();
            assert_eq!(kwh_resp.status(), StatusCode::UNAUTHORIZED, "disabled auto_deploy must return uniform 401");

            // =========================================================================
            // CLASS 2: Cross-Workspace FORCE-RLS Isolation (app_user SQL + HTTP 404) & Audit Secret Scan
            // =========================================================================
            let (st_xws, _) = api
                .call_ws(reqwest::Method::GET, &format!("/api/v1/deploy/apps/{app_id}"), &jwt_b, ws_b, vec![], None)
                .await;
            assert_eq!(st_xws, StatusCode::NOT_FOUND, "ws_b must not read ws_a deploy app");

            {
                let mut tx_b = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
                for tbl in ["deploy_apps", "deploy_env_vars", "deploy_releases"] {
                    let cnt: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {tbl}"))
                        .fetch_one(&mut *tx_b)
                        .await
                        .unwrap();
                    assert_eq!(cnt, 0, "ws_b RLS leak on {tbl}");
                }
                tx_b.commit().await.unwrap();
            }

            {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let audit_rows: Vec<String> = sqlx::query(
                    "SELECT metadata::text AS meta FROM audit_events WHERE workspace_id = $1",
                )
                .bind(ws_a.as_uuid())
                .fetch_all(&mut *tx_a)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.try_get::<String, _>("meta").unwrap())
                .collect();
                tx_a.commit().await.unwrap();
                let joined = audit_rows.join("\n");
                assert!(!joined.contains(&deploy_pat), "PAT leaked into audit_events");
                assert!(!joined.contains(&secret_env_val), "secret env leaked into audit_events");
                assert!(!joined.contains(&wh_secret), "webhook secret leaked into audit_events");
                assert!(!joined.contains(&new_wh_secret), "rotated webhook secret leaked into audit_events");
            }

            // =========================================================================
            // CLASS 3: Stale Reconciler Recovers Simulated Abandoned `building` Release
            // =========================================================================
            let stale_rel_id = Uuid::new_v4();
            {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO deploy_releases \
                     (id, workspace_id, app_id, release_number, trigger_kind, status, branch, started_at) \
                     VALUES ($1, $2, $3, 999, 'manual', 'building', 'main', now() - interval '2 hours')",
                )
                .bind(stale_rel_id)
                .bind(ws_a.as_uuid())
                .bind(Uuid::parse_str(&app_id).unwrap())
                .execute(&mut *tx_a)
                .await
                .unwrap();
                sqlx::query("UPDATE deploy_apps SET last_status = 'building' WHERE id = $1 AND workspace_id = $2")
                    .bind(Uuid::parse_str(&app_id).unwrap())
                    .bind(ws_a.as_uuid())
                    .execute(&mut *tx_a)
                    .await
                    .unwrap();
                tx_a.commit().await.unwrap();
            }
            let recovered = reconcile_stale_deploy_releases_in_workspace(&state, ws_a).await.unwrap();
            assert_eq!(recovered, 1, "reconciler must mark 1 stale release failed");
            let (st_after, app_after) = api
                .call(reqwest::Method::GET, &format!("/api/v1/deploy/apps/{app_id}"), &jwt_vw, vec![], None)
                .await;
            assert_eq!(st_after, StatusCode::OK);
            assert_eq!(app_after["data"]["last_status"], "failed");

            // Delete app with 4-Eyes + Step-Up
            let del_ap = api
                .approve_four_eyes(&jwt_a1, &jwt_a2, ACTION_DEPLOY_APP_DELETE, &app_id, json!({ "app_id": app_id }))
                .await;
            let del_stp = mint_bound_step_up(&state, admin1, ws_a, ACTION_DEPLOY_APP_DELETE, &app_id).await;
            let (st_del, _) = api
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/deploy/apps/{app_id}"),
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, del_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, del_ap),
                    ],
                    None,
                )
                .await;
            assert_eq!(st_del, StatusCode::OK);

            agent_stop.cancel();
            cp_stop.cancel();
            k8s_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), cp_handle).await;
            Ok(())
        },
        || teardown_lifo(mp_clean, ws_clean, usr_clean),
    )
    .await;
}
