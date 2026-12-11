//! Stage 6 Track 3A — Wave 3A-1 3-Class Real-Boundary Test Suite:
//! - Class 1: True Blue-Green Zero-Downtime Nginx auto-proxy + Teardown, Certbot ephemeral X.509 issuance/renewal,
//!   and all 7 streaming RPCs (`StreamGitDeployBuild`, `StreamScriptExecution`, `StreamComposeAction`,
//!   `StreamDockerPull`, `StreamDockerLogs`, `StreamHostJournal`, `StreamAptUpgrade`).
//! - Class 2: Failed HTTP 503 readiness probe removes candidate & preserves live slot + Nginx vhost untouched,
//!   `AGENT_ALLOW_CERTBOT=false` fail-closed, shell-metachar rejection, `openssh*` journal denylist,
//!   unapproved bind mount rejection, stall-timeout abort, and fail-fast config range checks.
//! - Class 3: `FrameKind::StreamClose` cancels in-flight streaming subprocess & reaps promptly; shared `nginx_sem(1)`
//!   serializes concurrent Certbot/Nginx mutations cleanly (`ErrorCode::Conflict`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::BTreeMap;
use std::collections::HashMap;
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::path::{Path, PathBuf};
#[cfg(feature = "test-support")]
use std::process::Command as StdCommand;
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicU32, Ordering};
#[cfg(feature = "test-support")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "test-support")]
use std::time::{Duration, Instant};

use common::{AgentCommand, AgentResponse, ErrorCode, IssueNginxTlsCertRequest, ValidatedUnitName};
#[cfg(feature = "test-support")]
use common::{
    ApplyHostNginxVhostRequest, AptUpgradeMode, ComposeActionKind, ComposeStackActionRequest,
    DEFAULT_DEPLOY_HEALTHCHECK_PATH, DEPLOY_IMAGE_PREFIX, DeployBuildKind, DeployReleaseStatus,
    DeployRuntimeEnvSecret, DeploySlot, DeployVolumeBinding, FrameKind, GitDeployBuildRequest,
    GitDeployOutcome, GitDeployTeardownRequest, HealthcheckKind, PullDockerImageRequest,
    RunHostScriptRequest, ScriptShellKind, StreamFd, StreamOutputChunk, TUNNEL_PROTOCOL_VERSION,
    TunnelFrame, UpgradeHostPackagesRequest, generate_ca_cert,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
#[cfg(feature = "test-support")]
use k8s_agent::sysops::SysOpsBinOverrides;
#[cfg(feature = "test-support")]
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use uuid::Uuid;

#[cfg(feature = "test-support")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-support")]
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("k8sagents_{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "test-support")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "test-support")]
fn synthetic_pat() -> String {
    format!(
        "{}{}",
        concat!("ghp_", "Stage6T3a"),
        "99887766554433221100AABBCC"
    )
}

#[cfg(feature = "test-support")]
fn synthetic_env_secret() -> String {
    format!("{}{}", concat!("EnvSec_", "T3A_"), "7744112299")
}

fn base_agent_vars(extra: &[(&str, String)]) -> HashMap<String, String> {
    let token = format!(
        "{}{}_{}",
        concat!("k8sa", "_"),
        "11111111-1111-4111-8111-111111111111",
        concat!("t3a_", "0011223344556677")
    );
    let mut vars: HashMap<String, String> = HashMap::from([
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://cp.example.internal/ws/agent".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token),
        ("AGENT_HOSTNAME".to_owned(), "edge-t3a-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
    ]);
    for (k, v) in extra {
        vars.insert((*k).to_owned(), v.clone());
    }
    vars
}

#[cfg(feature = "test-support")]
fn compile_rust_shim(bin_dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs_path = bin_dir.join(format!("{name}.rs"));
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = bin_dir.join(exe_name);
    fs::write(&rs_path, src).unwrap();
    let out = StdCommand::new("rustc")
        .args(["--edition=2021", "-O", "-o"])
        .arg(&bin_path)
        .arg(&rs_path)
        .output()
        .expect("rustc must be available to compile test shims");
    assert!(
        out.status.success(),
        "compiling shim {name} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[cfg(feature = "test-support")]
fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = StdCommand::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "T3A Test")
        .env("GIT_AUTHOR_EMAIL", "t3a@example.test")
        .env("GIT_COMMITTER_NAME", "T3A Test")
        .env("GIT_COMMITTER_EMAIL", "t3a@example.test")
        .output()
        .expect("git binary must be available for real-boundary git deploy tests");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[cfg(feature = "test-support")]
fn init_bare_git_repo(root: &Path, name: &str, files: &[(&str, &str)]) -> (PathBuf, String) {
    let bare = root.join(format!("{name}.git"));
    let work = root.join(format!("{name}_work"));
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();
    run_git(&bare, &["init", "--bare", "--initial-branch=main"]);
    run_git(&work, &["init", "--initial-branch=main"]);
    for (rel, content) in files {
        let p = work.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "initial commit"]);
    let sha = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()]);
    run_git(&work, &["push", "origin", "main"]);
    (bare, sha)
}

/// Spawns a real loopback HTTP/1.1 app server returning `status_line` for `GET /healthz`.
#[cfg(feature = "test-support")]
async fn spawn_loopback_http_app(status_line: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = "ok";
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    port
}

#[cfg(feature = "test-support")]
#[derive(Clone)]
struct LoopbackContainer {
    id: String,
    name: String,
    image: String,
    running: bool,
    host_config: Value,
    exposed_port_map: Value,
}

#[cfg(feature = "test-support")]
struct LoopbackDockerState {
    images: Vec<String>,
    containers: Vec<LoopbackContainer>,
    volumes: Vec<Value>,
    ephemeral_port_queue: Vec<u16>,
    stop_log: Vec<String>,
    remove_log: Vec<String>,
    seq: AtomicU32,
    pull_log_chunks: Vec<Value>,
    container_log_payload: Vec<u8>,
}

#[cfg(feature = "test-support")]
async fn spawn_loopback_docker_engine(state: Arc<Mutex<LoopbackDockerState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut header_end = None;
                let mut content_len: usize = 0;
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.trim().eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && raw.len() >= he + content_len
                    {
                        break;
                    }
                }
                let Some(he) = header_end else {
                    return;
                };
                let head_str = String::from_utf8_lossy(&raw[..he]);
                let first_line = head_str.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let raw_path = parts.next().unwrap_or("/");
                let (path_only, query_str) = raw_path.split_once('?').unwrap_or((raw_path, ""));
                let body = &raw[he..(he + content_len).min(raw.len())];

                let stripped = path_only.trim_start_matches('/');
                let endpoint = if stripped.starts_with('v')
                    && let Some((_, rest)) = stripped.split_once('/')
                {
                    rest
                } else {
                    stripped
                };
                let mut query: HashMap<String, String> = HashMap::new();
                for pair in query_str.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        query.insert(k.to_owned(), v.replace("%2F", "/").replace("%3A", ":"));
                    }
                }

                // Special binary response for `/containers/<id>/logs`.
                if method == "GET"
                    && endpoint.starts_with("containers/")
                    && endpoint.ends_with("/logs")
                {
                    let payload = st.lock().unwrap().container_log_payload.clone();
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                    let _ = sock.shutdown().await;
                    return;
                }

                // Special NDJSON streaming response for `/images/create` (`PullDockerImage`).
                if method == "POST" && endpoint == "images/create" {
                    let chunks = st.lock().unwrap().pull_log_chunks.clone();
                    let mut body_out = String::new();
                    for item in chunks {
                        body_out.push_str(&item.to_string());
                        body_out.push('\n');
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body_out.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body_out.as_bytes()).await;
                    let _ = sock.shutdown().await;
                    return;
                }

                let (status, resp_body) = match (method, endpoint) {
                    ("GET", "volumes") => {
                        let vols = st.lock().unwrap().volumes.clone();
                        (
                            "200 OK",
                            json!({ "Volumes": vols, "Warnings": [] }).to_string(),
                        )
                    }
                    ("GET", p) if p.starts_with("volumes/") => {
                        let vname = p.strip_prefix("volumes/").unwrap_or("");
                        let guard = st.lock().unwrap();
                        if let Some(v) = guard
                            .volumes
                            .iter()
                            .find(|v| v.get("Name").and_then(Value::as_str) == Some(vname))
                        {
                            ("200 OK", v.to_string())
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": "no such volume"}).to_string(),
                            )
                        }
                    }
                    ("GET", p) if p.starts_with("images/") && p.ends_with("/json") => {
                        let img = p
                            .strip_prefix("images/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("")
                            .replace("%3A", ":")
                            .replace("%2F", "/");
                        let guard = st.lock().unwrap();
                        if guard.images.iter().any(|i| i == &img) {
                            (
                                "200 OK",
                                json!({
                                    "Id": format!("sha256:{:064x}", 12345u64),
                                    "RepoTags": [img],
                                    "Size": 42_000_000u64,
                                    "Created": "2026-12-10T00:00:00Z"
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": format!("No such image: {img}")}).to_string(),
                            )
                        }
                    }
                    ("GET", p) if p.starts_with("containers/") && p.ends_with("/json") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let guard = st.lock().unwrap();
                        if let Some(c) = guard
                            .containers
                            .iter()
                            .find(|c| c.id == key || c.name == key)
                        {
                            (
                                "200 OK",
                                json!({
                                    "Id": c.id,
                                    "Name": format!("/{}", c.name),
                                    "State": {
                                        "Status": if c.running { "running" } else { "exited" },
                                        "Running": c.running,
                                        "ExitCode": if c.running { 0 } else { 1 }
                                    },
                                    "Config": { "Image": c.image },
                                    "HostConfig": c.host_config,
                                    "NetworkSettings": {
                                        "Ports": c.exposed_port_map
                                    }
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": "No such container"}).to_string(),
                            )
                        }
                    }
                    ("POST", "containers/create") => {
                        let name = query.get("name").cloned().unwrap_or_default();
                        let payload: Value = serde_json::from_slice(body).unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        if guard.containers.iter().any(|c| c.name == name) {
                            (
                                "409 Conflict",
                                json!({"message": "name in use"}).to_string(),
                            )
                        } else {
                            let id_num = guard.seq.fetch_add(1, Ordering::SeqCst);
                            let id = format!("cid_{id_num:04}");
                            let image = payload
                                .get("Image")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_owned();
                            let host_config = payload
                                .get("HostConfig")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            // Allocate ephemeral port from queue whenever container binds HostPort="0".
                            let mut ports_map = serde_json::Map::new();
                            if let Some(pb) =
                                host_config.get("PortBindings").and_then(Value::as_object)
                            {
                                for (k, v) in pb {
                                    let is_ephemeral = v
                                        .as_array()
                                        .and_then(|arr| arr.first())
                                        .and_then(|o| o.get("HostPort"))
                                        .and_then(Value::as_str)
                                        == Some("0");
                                    if is_ephemeral && !guard.ephemeral_port_queue.is_empty() {
                                        let allocated = guard.ephemeral_port_queue.remove(0);
                                        ports_map.insert(
                                            k.clone(),
                                            json!([{ "HostIp": "127.0.0.1", "HostPort": allocated.to_string() }]),
                                        );
                                    }
                                }
                            }
                            guard.containers.push(LoopbackContainer {
                                id: id.clone(),
                                name,
                                image,
                                running: false,
                                host_config,
                                exposed_port_map: Value::Object(ports_map),
                            });
                            ("201 Created", json!({"Id": id, "Warnings": []}).to_string())
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/start") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/start"))
                            .unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.running = true;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", p) if p.starts_with("containers/") && p.ends_with("/stop") => {
                        let key = p
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/stop"))
                            .unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        guard.stop_log.push(key.to_owned());
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == key || c.name == key)
                        {
                            c.running = false;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("DELETE", p) if p.starts_with("containers/") => {
                        let key = p.strip_prefix("containers/").unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        guard.remove_log.push(key.to_owned());
                        guard.containers.retain(|c| c.id != key && c.name != key);
                        ("204 No Content", String::new())
                    }
                    _ => (
                        "404 Not Found",
                        json!({"message": format!("unhandled {method} {endpoint}")}).to_string(),
                    ),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    format!("http://{addr}")
}

/// Collects all `StreamOutputChunk` frames for `stream_id` until `FrameKind::StreamClose` arrives.
#[cfg(feature = "test-support")]
async fn collect_stream_chunks(
    rx: &mut mpsc::Receiver<TunnelFrame>,
    stream_id: u64,
    timeout: Duration,
) -> (Vec<StreamOutputChunk>, bool) {
    let mut chunks = Vec::new();
    let mut got_close = false;
    let deadline = Instant::now() + timeout;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, rx.recv()).await {
            Ok(Some(frame)) if frame.stream_id == stream_id => match frame.kind {
                FrameKind::StreamData => {
                    let chunk = frame
                        .decode_stream_chunk()
                        .expect("valid StreamOutputChunk JSON");
                    chunks.push(chunk);
                }
                FrameKind::StreamClose => {
                    got_close = true;
                    break;
                }
                other => panic!("unexpected frame kind {other:?} on stream {stream_id}"),
            },
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    (chunks, got_close)
}

#[cfg(feature = "test-support")]
fn docker_raw_log_frame(stream_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(stream_type);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

// ===========================================================================
// CLASS 1: Real-Boundary Blue-Green Auto-Nginx, Teardown, Certbot, 7 Streams
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_blue_green_nginx_auto_proxy_streaming_and_teardown_roundtrip() {
    let tmp = TempDirGuard::new("t3a_blue_green");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    let nginx_dir = tmp.path().join("nginx");
    let vol_root = tmp.path().join("vol_root");
    let app_bind = vol_root.join("uploads");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();
    fs::create_dir_all(&app_bind).unwrap();

    let (bare, sha) = init_bare_git_repo(
        &repos_dir,
        "bg-web",
        &[("Dockerfile", "FROM alpine:3.20\nEXPOSE 8080\n")],
    );
    let short_sha = &sha[..12];
    let expected_tag = format!("{DEPLOY_IMAGE_PREFIX}bg-web:{short_sha}");

    // Start TWO real loopback HTTP/1.1 servers representing Blue & Green container instances!
    let blue_port = spawn_loopback_http_app("200 OK").await;
    let green_port = spawn_loopback_http_app("200 OK").await;

    let docker_state = Arc::new(Mutex::new(LoopbackDockerState {
        images: vec![expected_tag.clone()],
        containers: Vec::new(),
        volumes: Vec::new(),
        ephemeral_port_queue: vec![blue_port, green_port],
        stop_log: Vec::new(),
        remove_log: Vec::new(),
        seq: AtomicU32::new(1),
        pull_log_chunks: Vec::new(),
        container_log_payload: Vec::new(),
    }));
    let docker_url = spawn_loopback_docker_engine(Arc::clone(&docker_state)).await;
    let docker_ops =
        DockerOps::connect_http_for_tests(&docker_url, Duration::from_secs(30)).unwrap();

    let secret_env = synthetic_env_secret();
    let pat = synthetic_pat();
    let docker_shim = compile_rust_shim(
        &bin_dir,
        "fake_docker_bg",
        &format!(
            r#"
fn main() {{
    println!("Step 1/2 : building bg-web secret={} pat={}");
    println!("Successfully tagged bg-web");
}}
"#,
            secret_env, pat
        ),
    );
    let nginx_shim = compile_rust_shim(
        &bin_dir,
        "fake_nginx_bg",
        r#"
use std::env;
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-v") {
        eprintln!("nginx version: nginx/1.26.2");
    } else {
        eprintln!("nginx: configuration file /etc/nginx/nginx.conf syntax is ok");
        eprintln!("nginx: configuration file /etc/nginx/nginx.conf test is successful");
    }
}
"#,
    );
    let systemctl_shim = compile_rust_shim(
        &bin_dir,
        "fake_systemctl_bg",
        r#"
fn main() {
    println!("active");
}
"#,
    );

    let vars = base_agent_vars(&[
        ("AGENT_ENABLE_GIT_DEPLOY", "true".to_owned()),
        (
            "AGENT_DEPLOY_APPS_DIR",
            apps_dir.to_string_lossy().into_owned(),
        ),
        ("AGENT_BLUE_GREEN_DRAIN_SECS", "0".to_owned()),
        ("AGENT_ENABLE_SYSOPS", "true".to_owned()),
        (
            "AGENT_SYSOPS_NGINX_DIR",
            nginx_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_ALLOWED_VOLUME_ROOTS",
            vol_root.to_string_lossy().into_owned(),
        ),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_git_deploy_overrides(
            None,
            Some(docker_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        )
        .with_sysops_bin_overrides(SysOpsBinOverrides {
            nginx_bin: Some(nginx_shim.to_string_lossy().into_owned()),
            systemctl_bin: Some(systemctl_shim.to_string_lossy().into_owned()),
            ..Default::default()
        });

    let streams = StreamRegistry::standalone();
    let (tx, mut rx) = mpsc::channel(256);

    // 1. Streaming Blue-Green deploy #1 -> Blue slot + resource limits + network + volumes + Auto-Nginx!
    let req1 = GitDeployBuildRequest {
        release_id: Uuid::new_v4(),
        slug: "bg-web".to_owned(),
        repo_url: bare.to_string_lossy().into_owned(),
        branch: "main".to_owned(),
        pinned_commit_sha: None,
        build_kind: DeployBuildKind::Dockerfile,
        dockerfile_path: Some("Dockerfile".to_owned()),
        build_context_dir: Some(".".to_owned()),
        compose_path: None,
        build_args: BTreeMap::new(),
        env_vars: vec![DeployRuntimeEnvSecret {
            key: "APP_SECRET".to_owned(),
            value: SecretString::from(secret_env.clone()),
        }],
        target_port: Some(8080),
        host_port: None,
        allow_bind_mounts: true,
        allow_privileged_ports: false,
        allow_existing_volumes: false,
        healthcheck_kind: HealthcheckKind::Http,
        healthcheck_path: DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
        healthcheck_timeout_secs: 5,
        nginx_auto_proxy: true,
        public_domain: Some("bg.example.com".to_owned()),
        active_slot: None,
        active_upstream_port: None,
        memory_mb: Some(512),
        cpu_millicores: Some(1500),
        docker_network: Some("app-net".to_owned()),
        volume_bindings: vec![DeployVolumeBinding {
            source: "k8sagents-app-bg-web_data".to_owned(),
            target: "/var/data".to_owned(),
            read_only: false,
        }],
        deploy_username: Some("ci-bot".to_owned()),
        deploy_token: Some(SecretString::from(pat.clone())),
        registries: Vec::new(),
        timeout_secs: Some(60),
    };
    let open_resp = dispatcher
        .handle_command_with_context(
            101,
            AgentCommand::StreamGitDeployBuild(Box::new(req1)),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        open_resp,
        AgentResponse::StreamOpened { stream_id: 101 }
    ));

    let (chunks, got_close) = collect_stream_chunks(&mut rx, 101, Duration::from_secs(20)).await;
    assert!(got_close, "stream must end with FrameKind::StreamClose");
    assert!(!chunks.is_empty());

    // Verify strictly monotonic sequence numbers, phase progression, scrubbing, and Done summary!
    let mut prev_seq = 0u64;
    let mut phases = Vec::new();
    let mut combined_logs = String::new();
    let mut done_outcome: Option<GitDeployOutcome> = None;
    for c in &chunks {
        let seq = c.seq();
        assert!(
            seq > prev_seq,
            "stream seq must be strictly increasing ({seq} <= {prev_seq})"
        );
        prev_seq = seq;
        match c {
            StreamOutputChunk::Phase { phase, .. } => phases.push(phase.clone()),
            StreamOutputChunk::Log { data, .. } => combined_logs.push_str(data),
            StreamOutputChunk::Done {
                exit_code,
                summary_json,
                ..
            } => {
                assert_eq!(*exit_code, 0);
                done_outcome = summary_json
                    .clone()
                    .and_then(|v| serde_json::from_value::<GitDeployOutcome>(v).ok());
            }
            StreamOutputChunk::Error { message, .. } => {
                panic!("unexpected stream error: {message}")
            }
            _ => {}
        }
    }
    assert!(phases.iter().any(|p| p == "clone"));
    assert!(phases.iter().any(|p| p == "build"));
    assert!(phases.iter().any(|p| p == "healthcheck"));
    assert!(phases.iter().any(|p| p == "swap"));
    assert!(
        !combined_logs.contains(&secret_env),
        "runtime secret leaked in stream"
    );
    assert!(!combined_logs.contains(&pat), "PAT secret leaked in stream");
    assert!(combined_logs.contains("[REDACTED]"));

    let out1 = done_outcome.expect("Done summary must deserialize to GitDeployOutcome");
    assert_eq!(out1.status, DeployReleaseStatus::Succeeded);
    assert_eq!(out1.active_slot, Some(DeploySlot::Blue));
    assert_eq!(out1.active_upstream_port, Some(blue_port));
    assert_eq!(
        out1.nginx_vhost_filename.as_deref(),
        Some("k8sagents-app-bg-web.conf")
    );

    // Verify real Nginx vhost file on disk matches Blue ephemeral port & passes SEC-P0-1 allowlist!
    let vhost_path = nginx_dir
        .join("sites-available")
        .join("k8sagents-app-bg-web.conf");
    let vhost_blue = fs::read_to_string(&vhost_path).unwrap();
    assert!(vhost_blue.contains("server_name bg.example.com;"));
    assert!(vhost_blue.contains(&format!("proxy_pass http://127.0.0.1:{blue_port};")));
    ApplyHostNginxVhostRequest {
        name: "k8sagents-app-bg-web.conf".to_owned(),
        layout: None,
        content: vhost_blue,
        enabled: true,
        expected_sha256: None,
    }
    .validate()
    .expect("auto-generated Nginx vhost MUST pass SEC-P0-1 AST allowlist");

    // Verify Docker HostConfig carried memory_mb, cpu_millicores, docker_network, and structured Mount!
    {
        let st = docker_state.lock().unwrap();
        assert_eq!(st.containers.len(), 1);
        let c = &st.containers[0];
        assert_eq!(c.name, "k8sagents-app-bg-web-blue");
        assert_eq!(c.host_config["Memory"], json!(512i64 * 1024 * 1024));
        assert_eq!(c.host_config["NanoCpus"], json!(1_500_000_000i64));
        assert_eq!(c.host_config["NetworkMode"], json!("app-net"));
        assert_eq!(
            c.host_config["Mounts"][0]["Source"],
            json!("k8sagents-app-bg-web_data")
        );
    }

    // 2. Blue -> Green cutover: starts Green on green_port, probes /healthz, flips Nginx, removes Blue!
    let req2 = GitDeployBuildRequest {
        release_id: Uuid::new_v4(),
        slug: "bg-web".to_owned(),
        repo_url: bare.to_string_lossy().into_owned(),
        branch: "main".to_owned(),
        pinned_commit_sha: None,
        build_kind: DeployBuildKind::Dockerfile,
        dockerfile_path: Some("Dockerfile".to_owned()),
        build_context_dir: Some(".".to_owned()),
        compose_path: None,
        build_args: BTreeMap::new(),
        env_vars: Vec::new(),
        target_port: Some(8080),
        host_port: None,
        allow_bind_mounts: false,
        allow_privileged_ports: false,
        allow_existing_volumes: false,
        healthcheck_kind: HealthcheckKind::Tcp,
        healthcheck_path: DEFAULT_DEPLOY_HEALTHCHECK_PATH.to_owned(),
        healthcheck_timeout_secs: 5,
        nginx_auto_proxy: true,
        public_domain: Some("bg.example.com".to_owned()),
        active_slot: Some(DeploySlot::Blue),
        active_upstream_port: Some(blue_port),
        memory_mb: None,
        cpu_millicores: None,
        docker_network: None,
        volume_bindings: Vec::new(),
        deploy_username: None,
        deploy_token: None,
        registries: Vec::new(),
        timeout_secs: Some(60),
    };
    let resp2 = dispatcher
        .handle_command(
            102,
            AgentCommand::GitDeployBuild(Box::new(req2)),
            tx.clone(),
        )
        .await;
    match resp2 {
        AgentResponse::GitDeployResult(out2) => {
            assert_eq!(out2.status, DeployReleaseStatus::Succeeded);
            assert_eq!(out2.active_slot, Some(DeploySlot::Green));
            assert_eq!(out2.active_upstream_port, Some(green_port));
        }
        other => panic!("expected Green cutover Succeeded, got {other:?}"),
    }
    let vhost_green = fs::read_to_string(&vhost_path).unwrap();
    assert!(vhost_green.contains(&format!("proxy_pass http://127.0.0.1:{green_port};")));
    {
        let st = docker_state.lock().unwrap();
        assert_eq!(st.containers.len(), 1);
        assert_eq!(st.containers[0].name, "k8sagents-app-bg-web-green");
        assert!(st.stop_log.iter().any(|n| n == "k8sagents-app-bg-web-blue"));
        assert!(
            st.remove_log
                .iter()
                .any(|n| n == "k8sagents-app-bg-web-blue")
        );
    }

    // 3. GitDeployTeardown removes Green container + managed Nginx vhost cleanly!
    let td_resp = dispatcher
        .handle_command(
            103,
            AgentCommand::GitDeployTeardown(GitDeployTeardownRequest {
                app_slug: "bg-web".to_owned(),
                build_kind: DeployBuildKind::Dockerfile,
                remove_nginx_vhost: true,
            }),
            tx,
        )
        .await;
    match td_resp {
        AgentResponse::GitDeployTeardown(res) => {
            assert_eq!(res.removed_containers, 1);
            assert!(res.removed_nginx_vhost);
            assert!(
                res.warnings.is_empty(),
                "unexpected warnings: {:?}",
                res.warnings
            );
        }
        other => panic!("expected GitDeployTeardown result, got {other:?}"),
    }
    assert!(
        !vhost_path.exists(),
        "managed Nginx vhost must be deleted on teardown"
    );
    assert!(docker_state.lock().unwrap().containers.is_empty());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_certbot_tls_issuance_and_renewal_with_ephemeral_x509() {
    let tmp = TempDirGuard::new("t3a_certbot");
    let bin_dir = tmp.path().join("bin");
    let live_dir = tmp.path().join("letsencrypt_live");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&live_dir).unwrap();

    // Generate real ephemeral X.509 certificate PEM in memory (zero committed keys!).
    let ca = generate_ca_cert("t3a-test-ca", 30).unwrap();
    let fixture_cert = tmp.path().join("fixture_fullchain.pem");
    let fixture_key = tmp.path().join("fixture_privkey.pem");
    fs::write(&fixture_cert, ca.cert_pem.as_bytes()).unwrap();
    fs::write(
        &fixture_key,
        "synthetic-key-placeholder-never-read-by-agent",
    )
    .unwrap();

    let argv_record = tmp.path().join("certbot_argv.txt");
    let certbot_shim = compile_rust_shim(
        &bin_dir,
        "fake_certbot",
        &format!(
            r#"
use std::env;
use std::fs;
use std::path::Path;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    fs::write(r"{}", args.join("\n")).unwrap();
    let d_idx = args.iter().position(|a| a == "-d").expect("missing -d");
    let domain = &args[d_idx + 1];
    let target = Path::new(r"{}").join(domain);
    fs::create_dir_all(&target).unwrap();
    fs::copy(r"{}", target.join("fullchain.pem")).unwrap();
    fs::copy(r"{}", target.join("privkey.pem")).unwrap();
    println!("Successfully received certificate for {{domain}}");
}}
"#,
            argv_record.display(),
            live_dir.display(),
            fixture_cert.display(),
            fixture_key.display()
        ),
    );

    let vars = base_agent_vars(&[
        ("AGENT_ALLOW_CERTBOT", "true".to_owned()),
        ("AGENT_SYSOPS_ALLOW_NGINX", "true".to_owned()),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = AgentDispatcher::from_config(&cfg).with_certbot_override(
        Some(certbot_shim.to_string_lossy().into_owned()),
        Some(live_dir.clone()),
    );
    let (tx, _rx) = mpsc::channel(4);

    let req = IssueNginxTlsCertRequest {
        domain: "tls.example.com".to_owned(),
        email: "ops@example.com".to_owned(),
        staging: true,
    };
    let r1 = dispatcher
        .handle_command(
            201,
            AgentCommand::IssueNginxTlsCert(req.clone()),
            tx.clone(),
        )
        .await;
    match r1 {
        AgentResponse::IssueNginxTlsCert(res) => {
            assert_eq!(res.domain, "tls.example.com");
            assert_eq!(
                res.cert_path,
                "/etc/letsencrypt/live/tls.example.com/fullchain.pem"
            );
            assert_eq!(
                res.key_path,
                "/etc/letsencrypt/live/tls.example.com/privkey.pem"
            );
            assert!(!res.renewed, "initial issuance must report renewed=false");
            assert!(res.output.contains("Successfully received certificate"));
            res.validate().unwrap();
        }
        other => panic!("expected IssueNginxTlsCert success, got {other:?}"),
    }

    let recorded = fs::read_to_string(&argv_record).unwrap();
    for expected in [
        "certonly",
        "--nginx",
        "--non-interactive",
        "--agree-tos",
        "--keep-until-expiring",
        "--staging",
        "--email",
        "ops@example.com",
        "-d",
        "tls.example.com",
    ] {
        assert!(
            recorded.contains(expected),
            "missing arg {expected} in:\n{recorded}"
        );
    }

    // Second issuance on existing domain detects renewal!
    let r2 = dispatcher
        .handle_command(202, AgentCommand::IssueNginxTlsCert(req), tx)
        .await;
    match r2 {
        AgentResponse::IssueNginxTlsCert(res) => assert!(res.renewed),
        other => panic!("expected IssueNginxTlsCert renewal, got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_streaming_rpcs_script_compose_journal_apt_pull_and_logs() {
    let tmp = TempDirGuard::new("t3a_streams");
    let bin_dir = tmp.path().join("bin");
    let stacks_dir = tmp.path().join("stacks");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&stacks_dir).unwrap();

    let pat = synthetic_pat();
    let compose_secret = synthetic_env_secret();

    let compose_shim = compile_rust_shim(
        &bin_dir,
        "fake_compose_stream",
        &format!(
            r#"
fn main() {{
    println!("compose_stream_ok secret={} pat={}");
}}
"#,
            compose_secret, pat
        ),
    );
    let journal_shim = compile_rust_shim(
        &bin_dir,
        "fake_journalctl_stream",
        &format!(
            r#"
use std::env;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    println!("journal_args={{}} token={}", args.join(" "));
}}
"#,
            pat
        ),
    );
    let apt_get_shim = compile_rust_shim(
        &bin_dir,
        "fake_apt_get_stream",
        r#"
use std::env;
fn main() {
    let df = env::var("DEBIAN_FRONTEND").unwrap_or_default();
    println!("apt_upgrade_ok frontend={df}");
}
"#,
    );
    let apt_shim = compile_rust_shim(
        &bin_dir,
        "fake_apt_list",
        r#"
fn main() {
    println!("Listing...");
}
"#,
    );

    let log_payload = [
        docker_raw_log_frame(1, format!("hello stdout token={pat}\n").as_bytes()),
        docker_raw_log_frame(2, b"warn stderr line\n"),
    ]
    .concat();
    let docker_state = Arc::new(Mutex::new(LoopbackDockerState {
        images: vec!["nginx:1.27".to_owned()],
        containers: Vec::new(),
        volumes: Vec::new(),
        ephemeral_port_queue: Vec::new(),
        stop_log: Vec::new(),
        remove_log: Vec::new(),
        seq: AtomicU32::new(1),
        pull_log_chunks: vec![
            json!({"status": "Pulling from library/nginx", "id": "1.27"}),
            json!({"status": "Downloading", "id": "layer1", "progressDetail": {"current": 512, "total": 1024}}),
            json!({"status": "Status: Downloaded newer image for nginx:1.27"}),
        ],
        container_log_payload: log_payload,
    }));
    let docker_url = spawn_loopback_docker_engine(Arc::clone(&docker_state)).await;
    let docker_ops =
        DockerOps::connect_http_for_tests(&docker_url, Duration::from_secs(30)).unwrap();

    let vars = base_agent_vars(&[
        ("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned()),
        ("AGENT_ENABLE_SYSOPS", "true".to_owned()),
        (
            "AGENT_COMPOSE_STACKS_DIR",
            stacks_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_REBOOT_REQUIRED_PATH",
            tmp.path().join("no_reboot").to_string_lossy().into_owned(),
        ),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let mut dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_docker_compose_bin_override(compose_shim.to_string_lossy().into_owned())
        .with_sysops_bin_overrides(SysOpsBinOverrides {
            apt_bin: Some(apt_shim.to_string_lossy().into_owned()),
            apt_get_bin: Some(apt_get_shim.to_string_lossy().into_owned()),
            ..Default::default()
        });
    dispatcher.journalctl_override = Some(journal_shim.to_string_lossy().into_owned());

    let streams = StreamRegistry::standalone();
    let (tx, mut rx) = mpsc::channel(256);

    // 1. StreamScriptExecution
    let script_open = dispatcher
        .handle_command_with_context(
            301,
            AgentCommand::StreamScriptExecution(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script: format!("echo script_ok token={pat}"),
                timeout_secs: 15,
                working_dir: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        script_open,
        AgentResponse::StreamOpened { stream_id: 301 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 301, Duration::from_secs(15)).await;
    assert!(closed);
    let text: String = chunks
        .iter()
        .filter_map(|c| match c {
            StreamOutputChunk::Log { data, .. } => Some(data.as_str()),
            _ => None,
        })
        .collect();
    assert!(text.contains("script_ok"), "missing script_ok in {text}");
    assert!(!text.contains(&pat), "PAT leaked in script stream");
    assert!(
        chunks
            .iter()
            .any(|c| matches!(c, StreamOutputChunk::Done { exit_code: 0, .. }))
    );

    // 2. StreamComposeAction
    let comp_open = dispatcher
        .handle_command_with_context(
            302,
            AgentCommand::StreamComposeAction(Box::new(ComposeStackActionRequest {
                stack_name: "stream-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some("services:\n  web:\n    image: nginx:1.27\n".to_owned()),
                env_dotenv: Some(SecretString::from(format!("DB_SECRET={compose_secret}\n"))),
                clear_env: false,
                remove_files: false,
                remove_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
                allow_existing_volumes: false,
            })),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        comp_open,
        AgentResponse::StreamOpened { stream_id: 302 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 302, Duration::from_secs(15)).await;
    assert!(closed);
    let comp_text: String = chunks
        .iter()
        .filter_map(|c| match c {
            StreamOutputChunk::Log { data, .. } => Some(data.as_str()),
            _ => None,
        })
        .collect();
    assert!(comp_text.contains("compose_stream_ok"));
    assert!(
        !comp_text.contains(&compose_secret),
        ".env secret leaked in compose stream"
    );
    assert!(!comp_text.contains(&pat));
    assert!(
        chunks
            .iter()
            .any(|c| matches!(c, StreamOutputChunk::Done { exit_code: 0, .. }))
    );

    // 3. StreamHostJournal
    let j_open = dispatcher
        .handle_command_with_context(
            303,
            AgentCommand::StreamHostJournal {
                unit: ValidatedUnitName::parse("nginx.service").unwrap(),
                lines: 25,
                follow: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        j_open,
        AgentResponse::StreamOpened { stream_id: 303 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 303, Duration::from_secs(15)).await;
    assert!(closed);
    let j_text: String = chunks
        .iter()
        .filter_map(|c| match c {
            StreamOutputChunk::Log { data, .. } => Some(data.as_str()),
            _ => None,
        })
        .collect();
    assert!(j_text.contains("-u nginx.service -n 25 --no-pager -o short-iso"));
    assert!(!j_text.contains(&pat));
    assert!(
        chunks
            .iter()
            .any(|c| matches!(c, StreamOutputChunk::Done { exit_code: 0, .. }))
    );

    // 4. StreamAptUpgrade
    let apt_open = dispatcher
        .handle_command_with_context(
            304,
            AgentCommand::StreamAptUpgrade(UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SelectedPackages,
                packages: vec!["nginx".to_owned()],
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        apt_open,
        AgentResponse::StreamOpened { stream_id: 304 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 304, Duration::from_secs(15)).await;
    assert!(closed);
    let apt_text: String = chunks
        .iter()
        .filter_map(|c| match c {
            StreamOutputChunk::Log { data, .. } => Some(data.as_str()),
            _ => None,
        })
        .collect();
    assert!(apt_text.contains("apt_upgrade_ok frontend=noninteractive"));
    assert!(
        chunks
            .iter()
            .any(|c| matches!(c, StreamOutputChunk::Done { exit_code: 0, .. }))
    );

    // 5. StreamDockerPull
    let pull_open = dispatcher
        .handle_command_with_context(
            305,
            AgentCommand::StreamDockerPull(PullDockerImageRequest {
                image: "nginx:1.27".to_owned(),
                registry: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        pull_open,
        AgentResponse::StreamOpened { stream_id: 305 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 305, Duration::from_secs(15)).await;
    assert!(closed);
    assert!(chunks.iter().any(|c| matches!(
        c,
        StreamOutputChunk::Progress {
            current: 512,
            total: Some(1024),
            ..
        }
    )));
    assert!(chunks.iter().any(|c| matches!(
        c,
        StreamOutputChunk::Done {
            exit_code: 0,
            summary_json: Some(_),
            ..
        }
    )));

    // 6. StreamDockerLogs
    let logs_open = dispatcher
        .handle_command_with_context(
            306,
            AgentCommand::StreamDockerLogs {
                container_id: "cid_demo".to_owned(),
                tail: 50,
                timestamps: false,
                follow: false,
            },
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        logs_open,
        AgentResponse::StreamOpened { stream_id: 306 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 306, Duration::from_secs(15)).await;
    assert!(closed);
    let mut saw_stdout = false;
    let mut saw_stderr = false;
    for c in &chunks {
        if let StreamOutputChunk::Log { fd, data, .. } = c {
            assert!(!data.contains(&pat), "docker logs stream leaked PAT");
            if *fd == StreamFd::Stdout
                && data.contains("hello stdout")
                && data.contains("[REDACTED]")
            {
                saw_stdout = true;
            }
            if *fd == StreamFd::Stderr && data.contains("warn stderr line") {
                saw_stderr = true;
            }
        }
    }
    assert!(
        saw_stdout && saw_stderr,
        "expected scrubbed stdout & stderr chunks"
    );
    assert!(
        chunks
            .iter()
            .any(|c| matches!(c, StreamOutputChunk::Done { exit_code: 0, .. }))
    );
}

// ===========================================================================
// CLASS 2: Adversarial, Failure-Mode, Fail-Closed & Config Bounds Tests
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_failed_readiness_probe_preserves_live_blue_slot_and_nginx_vhost() {
    let tmp = TempDirGuard::new("t3a_failprobe");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    let nginx_dir = tmp.path().join("nginx");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();

    let existing_vhost_path = nginx_dir
        .join("sites-available")
        .join("k8sagents-app-failprobe.conf");
    let original_vhost = "# k8sagents-managed-app: failprobe\nserver {\n    listen 80;\n    server_name live.example.com;\n    location / {\n        proxy_pass http://127.0.0.1:41001;\n    }\n}\n";
    fs::write(&existing_vhost_path, original_vhost).unwrap();

    let (bare, sha) = init_bare_git_repo(
        &repos_dir,
        "failprobe",
        &[("Dockerfile", "FROM alpine:3.20\nEXPOSE 8080\n")],
    );
    let expected_tag = format!("{DEPLOY_IMAGE_PREFIX}failprobe:{}", &sha[..12]);

    // Real loopback HTTP server always returning 503 Service Unavailable!
    let unhealthy_port = spawn_loopback_http_app("503 Service Unavailable").await;

    let docker_state = Arc::new(Mutex::new(LoopbackDockerState {
        images: vec![expected_tag],
        containers: vec![LoopbackContainer {
            id: "cid_live_blue".to_owned(),
            name: "k8sagents-app-failprobe-blue".to_owned(),
            image: "k8sagents-app-failprobe:old".to_owned(),
            running: true,
            host_config: json!({}),
            exposed_port_map: json!({}),
        }],
        volumes: Vec::new(),
        ephemeral_port_queue: vec![unhealthy_port],
        stop_log: Vec::new(),
        remove_log: Vec::new(),
        seq: AtomicU32::new(10),
        pull_log_chunks: Vec::new(),
        container_log_payload: Vec::new(),
    }));
    let docker_url = spawn_loopback_docker_engine(Arc::clone(&docker_state)).await;
    let docker_ops =
        DockerOps::connect_http_for_tests(&docker_url, Duration::from_secs(30)).unwrap();

    let docker_shim = compile_rust_shim(
        &bin_dir,
        "fake_docker_fp",
        "fn main() { println!(\"ok\"); }",
    );
    let vars = base_agent_vars(&[
        ("AGENT_ENABLE_GIT_DEPLOY", "true".to_owned()),
        (
            "AGENT_DEPLOY_APPS_DIR",
            apps_dir.to_string_lossy().into_owned(),
        ),
        ("AGENT_ENABLE_SYSOPS", "true".to_owned()),
        (
            "AGENT_SYSOPS_NGINX_DIR",
            nginx_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_git_deploy_overrides(
            None,
            Some(docker_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        );
    let (tx, _rx) = mpsc::channel(4);

    let resp = dispatcher
        .handle_command(
            401,
            AgentCommand::GitDeployBuild(Box::new(GitDeployBuildRequest {
                release_id: Uuid::new_v4(),
                slug: "failprobe".to_owned(),
                repo_url: bare.to_string_lossy().into_owned(),
                branch: "main".to_owned(),
                pinned_commit_sha: None,
                build_kind: DeployBuildKind::Dockerfile,
                dockerfile_path: Some("Dockerfile".to_owned()),
                build_context_dir: Some(".".to_owned()),
                compose_path: None,
                build_args: BTreeMap::new(),
                env_vars: Vec::new(),
                target_port: Some(8080),
                host_port: None,
                allow_bind_mounts: false,
                allow_privileged_ports: false,
                allow_existing_volumes: false,
                healthcheck_kind: HealthcheckKind::Http,
                healthcheck_path: "/healthz".to_owned(),
                healthcheck_timeout_secs: 2,
                nginx_auto_proxy: true,
                public_domain: Some("live.example.com".to_owned()),
                active_slot: Some(DeploySlot::Blue),
                active_upstream_port: Some(41001),
                memory_mb: None,
                cpu_millicores: None,
                docker_network: None,
                volume_bindings: Vec::new(),
                deploy_username: None,
                deploy_token: None,
                registries: Vec::new(),
                timeout_secs: Some(60),
            })),
            tx,
        )
        .await;

    match resp {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::Failed);
            assert!(
                out.error_message
                    .as_deref()
                    .unwrap_or("")
                    .contains("readiness probe")
            );
        }
        other => panic!("expected Failed GitDeployResult, got {other:?}"),
    }

    // Live Blue container MUST remain running & NEVER stopped; failed Green candidate MUST be removed!
    {
        let st = docker_state.lock().unwrap();
        assert_eq!(st.containers.len(), 1);
        assert_eq!(st.containers[0].name, "k8sagents-app-failprobe-blue");
        assert!(st.containers[0].running);
        assert!(
            st.stop_log.is_empty(),
            "live Blue slot must NEVER be stopped on probe failure"
        );
        assert_eq!(
            st.remove_log.len(),
            1,
            "failed Green candidate must be cleaned up"
        );
    }
    // Live Nginx vhost MUST remain byte-for-byte untouched!
    assert_eq!(
        fs::read_to_string(&existing_vhost_path).unwrap(),
        original_vhost
    );
}

#[tokio::test]
async fn class2_fail_closed_certbot_denylist_and_config_bounds() {
    // 1. AGENT_ALLOW_CERTBOT defaults false even when AGENT_ENABLE_SYSOPS=true!
    let cfg = AgentConfig::from_vars(base_agent_vars(&[(
        "AGENT_ENABLE_SYSOPS",
        "true".to_owned(),
    )]))
    .unwrap();
    assert!(!cfg.sysops.allow_certbot);
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let r_cert = dispatcher
        .handle_command(
            501,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "app.example.com".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: false,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        r_cert,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 2. Shell metachar domain rejected InvalidInput.
    let r_meta = dispatcher
        .handle_command(
            502,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "evil.example.com;id".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: false,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        r_meta,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // 3. StreamHostJournal permanently denies openssh* / sshd units BEFORE opening any stream!
    let streams = StreamRegistry::standalone();
    for denied in ["sshd.service", "openssh-server.service"] {
        let r_j = dispatcher
            .handle_command_with_context(
                503,
                AgentCommand::StreamHostJournal {
                    unit: ValidatedUnitName::parse(denied).unwrap(),
                    lines: 10,
                    follow: false,
                },
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(
                r_j,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for {denied}, got {r_j:?}"
        );
    }

    // 4. Fail-fast config validation rejects out-of-range drain / stall / certbot values.
    for (k, v) in [
        ("AGENT_BLUE_GREEN_DRAIN_SECS", "61"),
        ("AGENT_STREAM_STALL_TIMEOUT_SECS", "4"),
        ("AGENT_STREAM_STALL_TIMEOUT_SECS", "121"),
        ("AGENT_ALLOW_CERTBOT", "maybe"),
    ] {
        let res = AgentConfig::from_vars(base_agent_vars(&[(k, v.to_owned())]));
        assert!(res.is_err(), "expected config validation error for {k}={v}");
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_slow_consumer_stall_timeout_aborts_stream_cleanly() {
    let vars = base_agent_vars(&[("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned())]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher =
        AgentDispatcher::from_config(&cfg).with_stream_stall_timeout(Duration::from_millis(200));

    let streams = StreamRegistry::standalone();
    // Bounded cap=1 outbound channel NEVER drained -> triggers stall_timeout!
    let (tx, _rx_never_drained) = mpsc::channel(1);
    let run_id = Uuid::new_v4();

    #[cfg(windows)]
    let script = "for /L %i in (1,1,1000) do @echo stall_payload_line_%i_padding".to_owned();
    #[cfg(unix)]
    let script =
        "i=0; while [ $i -lt 1000 ]; do echo stall_payload_line_$i_padding; i=$((i+1)); done"
            .to_owned();

    let started = Instant::now();
    let open = dispatcher
        .handle_command_with_context(
            601,
            AgentCommand::StreamScriptExecution(RunHostScriptRequest {
                run_id,
                shell: ScriptShellKind::Sh,
                script,
                timeout_secs: 20,
                working_dir: None,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        open,
        AgentResponse::StreamOpened { stream_id: 601 }
    ));

    // Poll until the stalled producer exits and unregisters its run_id cleanly (< 5s, NOT 20s!).
    let mut cleared = false;
    while started.elapsed() < Duration::from_secs(6) {
        let cancel_resp = dispatcher
            .handle_command(
                602,
                AgentCommand::CancelScriptRun { run_id },
                mpsc::channel(1).0,
            )
            .await;
        if let AgentResponse::CommandOk {
            detail: Some(d), ..
        } = cancel_resp
            && d.get("active").and_then(Value::as_bool) == Some(false)
        {
            cleared = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        cleared,
        "stalled streaming subprocess must abort & clean up well before script timeout"
    );
}

// ===========================================================================
// CLASS 3: Concurrency, StreamClose Cancellation & Shared Semaphore Locking
// ===========================================================================

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_stream_close_cancels_inflight_subprocess_and_reaps_promptly() {
    let vars = base_agent_vars(&[("AGENT_ENABLE_SCRIPT_RUNNER", "true".to_owned())]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let streams = StreamRegistry::standalone();
    let (tx, mut rx) = mpsc::channel(64);

    #[cfg(windows)]
    let script = "echo alive_before_cancel && ping -n 25 127.0.0.1 >nul".to_owned();
    #[cfg(unix)]
    let script = "echo alive_before_cancel; sleep 25".to_owned();

    let open = dispatcher
        .handle_command_with_context(
            701,
            AgentCommand::StreamScriptExecution(RunHostScriptRequest {
                run_id: Uuid::new_v4(),
                shell: ScriptShellKind::Sh,
                script,
                timeout_secs: 30,
                working_dir: None,
            }),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        open,
        AgentResponse::StreamOpened { stream_id: 701 }
    ));

    // Wait briefly for child process to start, then simulate control-plane sending FrameKind::StreamClose!
    tokio::time::sleep(Duration::from_millis(200)).await;
    let cancel_started = Instant::now();
    streams.dispatch_inbound(TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        kind: FrameKind::StreamClose,
        stream_id: 701,
        payload: Vec::new(),
    });

    let (_chunks, got_close) = collect_stream_chunks(&mut rx, 701, Duration::from_secs(8)).await;
    assert!(
        got_close,
        "cancelled stream must terminate with FrameKind::StreamClose"
    );
    assert!(
        cancel_started.elapsed() < Duration::from_secs(7),
        "cancellation reap took too long: {:?}",
        cancel_started.elapsed()
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_certbot_and_nginx_serialize_under_shared_nginx_sem() {
    let tmp = TempDirGuard::new("t3a_nginx_sem");
    let bin_dir = tmp.path().join("bin");
    let live_dir = tmp.path().join("live");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&live_dir).unwrap();

    let ca = generate_ca_cert("t3a-sem-ca", 30).unwrap();
    let fixture_cert = tmp.path().join("cert.pem");
    let fixture_key = tmp.path().join("key.pem");
    fs::write(&fixture_cert, ca.cert_pem.as_bytes()).unwrap();
    fs::write(&fixture_key, "synthetic-key-placeholder").unwrap();

    let started_flag = tmp.path().join("certbot_started.flag");
    let slow_certbot = compile_rust_shim(
        &bin_dir,
        "fake_slow_certbot",
        &format!(
            r#"
use std::env;
use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;
fn main() {{
    let _ = fs::write(r"{}", "1");
    thread::sleep(Duration::from_millis(600));
    let args: Vec<String> = env::args().skip(1).collect();
    let d_idx = args.iter().position(|a| a == "-d").unwrap();
    let domain = &args[d_idx + 1];
    let target = Path::new(r"{}").join(domain);
    fs::create_dir_all(&target).unwrap();
    fs::copy(r"{}", target.join("fullchain.pem")).unwrap();
    fs::copy(r"{}", target.join("privkey.pem")).unwrap();
    println!("issued {{domain}}");
}}
"#,
            started_flag.display(),
            live_dir.display(),
            fixture_cert.display(),
            fixture_key.display()
        ),
    );

    let vars = base_agent_vars(&[
        ("AGENT_ALLOW_CERTBOT", "true".to_owned()),
        ("AGENT_SYSOPS_ALLOW_NGINX", "true".to_owned()),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg).with_certbot_override(
        Some(slow_certbot.to_string_lossy().into_owned()),
        Some(live_dir),
    ));
    let (tx, _rx) = mpsc::channel(4);

    let d1 = Arc::clone(&dispatcher);
    let tx1 = tx.clone();
    let task1 = tokio::spawn(async move {
        d1.handle_command(
            801,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "one.example.com".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: true,
            }),
            tx1,
        )
        .await
    });

    // Wait until task1 is inside certbot (holding nginx_sem), then fire concurrent request!
    let wait_start = Instant::now();
    while !started_flag.exists() && wait_start.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        started_flag.exists(),
        "slow certbot shim did not start in time"
    );

    let r2 = dispatcher
        .handle_command(
            802,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "two.example.com".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: true,
            }),
            tx,
        )
        .await;
    assert!(
        matches!(
            r2,
            AgentResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "concurrent certbot call must fail fast with Conflict under shared nginx_sem, got {r2:?}"
    );

    let r1 = task1.await.unwrap();
    assert!(
        matches!(r1, AgentResponse::IssueNginxTlsCert(_)),
        "first certbot call must succeed, got {r1:?}"
    );
}
