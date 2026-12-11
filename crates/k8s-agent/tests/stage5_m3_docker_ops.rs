#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::net::SocketAddr;
#[cfg(feature = "test-support")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "test-support")]
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "test-support")]
use common::{
    AgentCommand, AgentResponse, ComposeActionKind, ComposeDeployStatus, ComposeServiceStatus,
    ComposeStackActionRequest, ComposeStackActionResult, ContainerEnvSecret, ContainerMountSpec,
    ContainerPortBinding, CreateContainerRequest, DOCKER_RECREATE_BACKUP_SUFFIX, DockerMountKind,
    DockerPortProtocol, DockerPullPolicy, DockerRestartPolicy, EphemeralRegistryAuth, ErrorCode,
    FrameKind, MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES,
    MAX_TUNNEL_FRAME_BYTES, RecreateContainerRequest, RpcResponse, TerminalStreamFrame,
    TunnelFrame,
};
use k8s_agent::config::{
    AgentConfig, DEFAULT_COMPOSE_MAX_CONCURRENCY, DEFAULT_COMPOSE_STACKS_DIR,
    DEFAULT_COMPOSE_TIMEOUT_SECS,
};
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_compose_cli::{
    collect_dotenv_secret_values, enforce_compose_response_frame_cap,
};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
#[cfg(feature = "test-support")]
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
#[cfg(feature = "test-support")]
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use uuid::Uuid;
#[cfg(feature = "test-support")]
use zeroize::Zeroizing;

#[cfg(feature = "test-support")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-support")]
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

#[cfg(feature = "test-support")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa_", "11111111-2222-4333-8444-555555555555_"),
        "stage5_m3_docker_ops_token_88"
    )
}

#[cfg(feature = "test-support")]
fn synthetic_reg_secret() -> String {
    format!("{}{}", concat!("reg_m3_", "cred_"), "9911223344")
}

#[cfg(feature = "test-support")]
fn synthetic_custom_dotenv_val() -> String {
    format!("{}{}", concat!("cust_lic_", "opaque_"), "5566778899")
}

#[cfg(feature = "test-support")]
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
        .arg("--edition=2021")
        .arg("-O")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile fake docker shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[cfg(feature = "test-support")]
fn agent_cfg_for_dir(stacks_dir: &Path, allowed_roots: &[PathBuf]) -> AgentConfig {
    let token = synthetic_agent_token();
    let mut vars = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://cp.internal:8080/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token),
        ("AGENT_HOSTNAME".to_owned(), "edge-m3-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
        (
            "AGENT_COMPOSE_STACKS_DIR".to_owned(),
            stacks_dir.to_string_lossy().into_owned(),
        ),
    ];
    if !allowed_roots.is_empty() {
        let joined = allowed_roots
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(",");
        vars.push(("AGENT_ALLOWED_VOLUME_ROOTS".to_owned(), joined));
    }
    AgentConfig::from_vars(vars).unwrap()
}

// ---------------------------------------------------------------------------
// Config Tests (always run, with or without test-support)
// ---------------------------------------------------------------------------

#[test]
fn docker_compose_config_parses_defaults_clamps_bounds_and_rejects_bad_paths() {
    let token = synthetic_agent_token();
    let base = vec![
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", "edge-cfg-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ];

    let def_cfg = AgentConfig::from_vars(base.clone()).unwrap();
    assert_eq!(
        def_cfg.docker_compose.stacks_dir,
        PathBuf::from(DEFAULT_COMPOSE_STACKS_DIR)
    );
    assert_eq!(
        def_cfg.docker_compose.timeout,
        Duration::from_secs(DEFAULT_COMPOSE_TIMEOUT_SECS)
    );
    assert_eq!(
        def_cfg.docker_compose.max_concurrency,
        DEFAULT_COMPOSE_MAX_CONCURRENCY
    );

    // Clamping checks: timeout clamped 15..=270, max_concurrency clamped 1..=4
    let mut low = base.clone();
    low.extend([
        ("AGENT_COMPOSE_TIMEOUT_SECS", "5"),
        ("AGENT_COMPOSE_MAX_CONCURRENCY", "0"),
    ]);
    let low_cfg = AgentConfig::from_vars(low).unwrap();
    assert_eq!(low_cfg.docker_compose.timeout, Duration::from_secs(15));
    assert_eq!(low_cfg.docker_compose.max_concurrency, 1);

    let mut high = base.clone();
    high.extend([
        ("AGENT_COMPOSE_TIMEOUT_SECS", "999"),
        ("AGENT_COMPOSE_MAX_CONCURRENCY", "16"),
    ]);
    let high_cfg = AgentConfig::from_vars(high).unwrap();
    assert_eq!(high_cfg.docker_compose.timeout, Duration::from_secs(270));
    assert_eq!(high_cfg.docker_compose.max_concurrency, 4);

    // Bad paths & non-integers fail fast
    for (k, v) in [
        ("AGENT_COMPOSE_STACKS_DIR", "/"),
        ("AGENT_COMPOSE_STACKS_DIR", "relative/stacks"),
        ("AGENT_COMPOSE_STACKS_DIR", "/var/lib/../etc/stacks"),
        ("AGENT_COMPOSE_STACKS_DIR", "/etc/stacks"),
        ("AGENT_COMPOSE_TIMEOUT_SECS", "not-a-number"),
        ("AGENT_COMPOSE_MAX_CONCURRENCY", "abc"),
    ] {
        let mut bad = base.clone();
        bad.push((k, v));
        assert!(
            AgentConfig::from_vars(bad).is_err(),
            "expected {k}='{v}' to fail config validation"
        );
    }
}

// ---------------------------------------------------------------------------
// Loopback HTTP Docker Engine for real bollard 0.18 tests (Class 1 & Class 2)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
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

#[cfg(feature = "test-support")]
struct LoopbackDockerState {
    containers: Vec<EngineContainer>,
    images: Vec<String>,
    next_seq: AtomicUsize,
    pull_calls: AtomicUsize,
    stop_calls: AtomicUsize,
    rename_calls: Vec<(String, String)>,
    remove_calls: Vec<(String, bool, bool)>,
    connect_calls: Vec<(String, String, Value)>,
    fail_pull: AtomicBool,
    fail_start_for_new: AtomicBool,
    crash_after_start_for_new: AtomicBool,
    exec_bash_available: AtomicBool,
    exec_cmds_seen: Vec<Vec<String>>,
    exec_seq: AtomicUsize,
    exec_results: HashMap<String, (Vec<String>, i64)>,
    volumes: HashMap<String, Value>,
    inspected_mounts: HashMap<String, Vec<Value>>,
}

#[cfg(feature = "test-support")]
impl LoopbackDockerState {
    fn new() -> Self {
        Self {
            containers: Vec::new(),
            images: vec!["nginx:1.27".to_owned(), "alpine:3.20".to_owned()],
            next_seq: AtomicUsize::new(1),
            pull_calls: AtomicUsize::new(0),
            stop_calls: AtomicUsize::new(0),
            rename_calls: Vec::new(),
            remove_calls: Vec::new(),
            connect_calls: Vec::new(),
            fail_pull: AtomicBool::new(false),
            fail_start_for_new: AtomicBool::new(false),
            crash_after_start_for_new: AtomicBool::new(false),
            exec_bash_available: AtomicBool::new(false),
            exec_cmds_seen: Vec::new(),
            exec_seq: AtomicUsize::new(1),
            exec_results: HashMap::new(),
            volumes: HashMap::new(),
            inspected_mounts: HashMap::new(),
        }
    }
}

#[cfg(feature = "test-support")]
fn strip_version_prefix(route: &str) -> &str {
    if let Some(rest) = route.strip_prefix("/v1.")
        && let Some((_, tail)) = rest.split_once('/')
    {
        return tail;
    }
    route.trim_start_matches('/')
}

#[cfg(feature = "test-support")]
fn parse_query(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

#[cfg(feature = "test-support")]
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
                let mut content_length: usize = 0;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = v.trim().parse().unwrap_or(0);
                    }
                }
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

                // Interactive or probe exec start upgrade
                if method == "POST" && endpoint.starts_with("exec/") && endpoint.ends_with("/start")
                {
                    let exec_id = endpoint
                        .strip_prefix("exec/")
                        .and_then(|s| s.strip_suffix("/start"))
                        .unwrap_or("");
                    let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                    let is_tty = payload.get("Tty").and_then(Value::as_bool).unwrap_or(false);
                    let exit_code = {
                        let guard = st.lock().unwrap();
                        guard.exec_results.get(exec_id).map_or(0, |(_, code)| *code)
                    };
                    if !is_tty {
                        // Probe exec: upgrade and close immediately with 0 bytes so bollard finishes stream.
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n",
                            )
                            .await;
                        let _ = sock.flush().await;
                        let _ = sock.shutdown().await;
                        return;
                    }
                    let msg = format!("shell_ready code={exit_code}\n");
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n{msg}"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    let _ = sock.shutdown().await;
                    return;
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
                        let mut guard = st.lock().unwrap();
                        guard.pull_calls.fetch_add(1, Ordering::SeqCst);
                        if guard.fail_pull.load(Ordering::SeqCst) {
                            (
                                "500 Internal Server Error",
                                json!({"message": "registry pull failed: manifest unknown"})
                                    .to_string(),
                            )
                        } else {
                            if !guard.images.contains(&full) {
                                guard.images.push(full);
                            }
                            (
                                "200 OK",
                                json!({"status": "Status: Downloaded"}).to_string(),
                            )
                        }
                    }
                    ("GET", path) if path.starts_with("images/") && path.ends_with("/json") => {
                        let raw_img = path
                            .strip_prefix("images/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let img = url::form_urlencoded::parse(format!("k={raw_img}").as_bytes())
                            .next()
                            .map(|(_, v)| v.into_owned())
                            .unwrap_or_else(|| raw_img.to_owned());
                        let guard = st.lock().unwrap();
                        if guard.images.iter().any(|i| i == &img) {
                            (
                                "200 OK",
                                json!({"Id": format!("sha256:{img}"), "RepoTags": [img], "Size": 1024}).to_string(),
                            )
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
                        let mut guard = st.lock().unwrap();
                        if guard.containers.iter().any(|c| c.name == name) {
                            (
                                "409 Conflict",
                                json!({"message": format!("name '{name}' already in use")})
                                    .to_string(),
                            )
                        } else {
                            let seq = guard.next_seq.fetch_add(1, Ordering::SeqCst);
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
                            let env: Vec<String> = payload
                                .get("Env")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let cmd: Vec<String> = payload
                                .get("Cmd")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let entrypoint: Vec<String> = payload
                                .get("Entrypoint")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let labels: HashMap<String, String> = payload
                                .get("Labels")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let host_config = payload
                                .get("HostConfig")
                                .cloned()
                                .unwrap_or_else(|| json!({}));
                            let mut networks = HashMap::new();
                            if let Some(ep_map) = payload
                                .get("NetworkingConfig")
                                .and_then(|nc| nc.get("EndpointsConfig"))
                                .and_then(Value::as_object)
                            {
                                for (k, v) in ep_map {
                                    networks.insert(k.clone(), v.clone());
                                }
                            } else if let Some(nm) = host_config
                                .get("NetworkMode")
                                .and_then(Value::as_str)
                                .filter(|s| !s.is_empty())
                            {
                                networks.insert(nm.to_owned(), json!({}));
                            }
                            guard.containers.push(EngineContainer {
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
                    ("GET", path) if path.starts_with("containers/") && path.ends_with("/json") => {
                        let id = path
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let guard = st.lock().unwrap();
                        if let Some(c) =
                            guard.containers.iter().find(|c| c.id == id || c.name == id)
                        {
                            let mut obj = json!({
                                "Id": c.id,
                                "Name": format!("/{}", c.name),
                                "State": {
                                    "Status": if c.running { "running" } else { "exited" },
                                    "Running": c.running,
                                    "ExitCode": c.exit_code,
                                },
                                "Config": {
                                    "Hostname": c.hostname,
                                    "Image": c.image,
                                    "Env": c.env,
                                    "Cmd": c.cmd,
                                    "Entrypoint": c.entrypoint,
                                    "Labels": c.labels,
                                },
                                "HostConfig": c.host_config,
                                "NetworkSettings": {
                                    "Networks": c.networks,
                                },
                            });
                            if let Some(mps) = guard.inspected_mounts.get(&c.id) {
                                obj["Mounts"] = Value::Array(mps.clone());
                            }
                            ("200 OK", obj.to_string())
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": "no such container"}).to_string(),
                            )
                        }
                    }
                    ("GET", path) if path.starts_with("volumes/") => {
                        let vol_name = path.strip_prefix("volumes/").unwrap_or("");
                        let guard = st.lock().unwrap();
                        if let Some(vol) = guard.volumes.get(vol_name) {
                            ("200 OK", vol.to_string())
                        } else {
                            (
                                "404 Not Found",
                                json!({"message": format!("no such volume: {vol_name}")})
                                    .to_string(),
                            )
                        }
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/start") =>
                    {
                        let id = path
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/start"))
                            .unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        let is_new = id != "orig-1122334455667788";
                        if is_new && guard.fail_start_for_new.load(Ordering::SeqCst) {
                            (
                                "500 Internal Server Error",
                                json!({"message": "OCI runtime create failed: port conflict"})
                                    .to_string(),
                            )
                        } else {
                            let crash_new =
                                is_new && guard.crash_after_start_for_new.load(Ordering::SeqCst);
                            if let Some(c) = guard
                                .containers
                                .iter_mut()
                                .find(|c| c.id == id || c.name == id)
                            {
                                if crash_new {
                                    c.running = false;
                                    c.exit_code = 137;
                                } else {
                                    c.running = true;
                                    c.exit_code = 0;
                                }
                                ("204 No Content", String::new())
                            } else {
                                (
                                    "404 Not Found",
                                    json!({"message": "no such container"}).to_string(),
                                )
                            }
                        }
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/stop") =>
                    {
                        let id = path
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/stop"))
                            .unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        guard.stop_calls.fetch_add(1, Ordering::SeqCst);
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == id || c.name == id)
                        {
                            c.running = false;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/rename") =>
                    {
                        let id = path
                            .strip_prefix("containers/")
                            .and_then(|s| s.strip_suffix("/rename"))
                            .unwrap_or("");
                        let new_name = query.get("name").cloned().unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        guard.rename_calls.push((id.to_owned(), new_name.clone()));
                        if guard.containers.iter().any(|c| c.name == new_name) {
                            (
                                "409 Conflict",
                                json!({"message": "rename target exists"}).to_string(),
                            )
                        } else if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == id || c.name == id)
                        {
                            c.name = new_name;
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("DELETE", path) if path.starts_with("containers/") => {
                        let id = path.strip_prefix("containers/").unwrap_or("");
                        let force = query.get("force").is_some_and(|v| v == "true" || v == "1");
                        let v_flag = query.get("v").is_some_and(|v| v == "true" || v == "1");
                        let mut guard = st.lock().unwrap();
                        guard.remove_calls.push((id.to_owned(), force, v_flag));
                        let before = guard.containers.len();
                        guard.containers.retain(|c| c.id != id && c.name != id);
                        if guard.containers.len() < before {
                            ("204 No Content", String::new())
                        } else {
                            ("404 Not Found", json!({"message": "not found"}).to_string())
                        }
                    }
                    ("POST", path)
                        if path.starts_with("networks/") && path.ends_with("/connect") =>
                    {
                        let net = path
                            .strip_prefix("networks/")
                            .and_then(|s| s.strip_suffix("/connect"))
                            .unwrap_or("");
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let cid = payload
                            .get("Container")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let ep = payload
                            .get("EndpointConfig")
                            .cloned()
                            .unwrap_or_else(|| json!({}));
                        let mut guard = st.lock().unwrap();
                        guard
                            .connect_calls
                            .push((net.to_owned(), cid.clone(), ep.clone()));
                        if let Some(c) = guard.containers.iter_mut().find(|c| c.id == cid) {
                            c.networks.insert(net.to_owned(), ep);
                        }
                        ("200 OK", String::new())
                    }
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/exec") =>
                    {
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let cmd: Vec<String> = payload
                            .get("Cmd")
                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                            .unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        let seq = guard.exec_seq.fetch_add(1, Ordering::SeqCst);
                        let eid = format!("exec-{seq}");
                        let bash_ok = guard.exec_bash_available.load(Ordering::SeqCst);
                        let code =
                            if cmd.first().map(String::as_str) == Some("/bin/bash") && !bash_ok {
                                127
                            } else {
                                0
                            };
                        guard.exec_cmds_seen.push(cmd.clone());
                        guard.exec_results.insert(eid.clone(), (cmd, code));
                        ("201 Created", json!({"Id": eid}).to_string())
                    }
                    ("POST", path) if path.starts_with("exec/") && path.ends_with("/resize") => {
                        ("200 OK", String::new())
                    }
                    ("GET", path) if path.starts_with("exec/") && path.ends_with("/json") => {
                        let eid = path
                            .strip_prefix("exec/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let guard = st.lock().unwrap();
                        let code = guard.exec_results.get(eid).map_or(0, |(_, c)| *c);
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

#[cfg(feature = "test-support")]
fn seed_running_container(state: &Arc<Mutex<LoopbackDockerState>>, host_config: Value) {
    let mut guard = state.lock().unwrap();
    let old_id = "orig-1122334455667788".to_owned();
    let short_id = old_id[..12].to_owned();
    let mut networks = HashMap::new();
    networks.insert(
        "frontend".to_owned(),
        json!({
            "Aliases": [short_id, "web-alias"],
            "EndpointID": "ep-stale-1",
            "IPAddress": "172.18.0.5",
        }),
    );
    networks.insert(
        "backend".to_owned(),
        json!({
            "Aliases": [old_id[..12].to_owned(), "api-backend"],
            "EndpointID": "ep-stale-2",
        }),
    );
    guard.containers.push(EngineContainer {
        id: old_id.clone(),
        name: "prod-web".to_owned(),
        image: "nginx:1.27".to_owned(),
        running: true,
        exit_code: 0,
        hostname: old_id[..12].to_owned(),
        env: vec!["APP_MODE=prod".to_owned()],
        labels: HashMap::from([("tier".to_owned(), "edge".to_owned())]),
        host_config,
        networks,
        cmd: vec![
            "nginx".to_owned(),
            "-g".to_owned(),
            "daemon off;".to_owned(),
        ],
        entrypoint: Vec::new(),
    });
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_create_container_pulls_configures_hardened_host_config_and_enforces_bind_jail() {
    let tmp = TempDirGuard::new("m3_create_ctr");
    let stacks_dir = tmp.path().join("stacks");
    let allowed_root = tmp.path().join("allowed_vol");
    let allowed_sub = allowed_root.join("app_data");
    let outside_dir = tmp.path().join("outside_secret");
    fs::create_dir_all(&allowed_sub).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let (addr, state) = spawn_loopback_docker().await;
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(&stacks_dir, std::slice::from_ref(&allowed_root));
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Class 1: valid create with Always pull, volume mount, env secret, ports, limits, extra_networks.
    let env_val = synthetic_custom_dotenv_val();
    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
                name: "web-01".to_owned(),
                image: "ghcr.io/acme/web:2.0".to_owned(),
                pull_policy: DockerPullPolicy::Always,
                restart_policy: DockerRestartPolicy::OnFailure,
                restart_max_retries: Some(5),
                env: vec![ContainerEnvSecret {
                    key: "APP_LICENSE".to_owned(),
                    value: SecretString::from(env_val.clone()),
                }],
                ports: vec![ContainerPortBinding {
                    host_ip: Some("127.0.0.1".to_owned()),
                    host_port: Some(8088),
                    container_port: 80,
                    protocol: DockerPortProtocol::Tcp,
                }],
                mounts: vec![ContainerMountSpec {
                    kind: DockerMountKind::Volume,
                    source: "web_vol".to_owned(),
                    target: "/data".to_owned(),
                    read_only: false,
                }],
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                network: Some("frontend".to_owned()),
                extra_networks: vec!["metrics".to_owned()],
                cmd: vec!["nginx".to_owned()],
                entrypoint: vec!["/entrypoint.sh".to_owned()],
                working_dir: Some("/app".to_owned()),
                hostname: Some("web-01-host".to_owned()),
                labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
                memory_limit_bytes: Some(256 * 1024 * 1024),
                nano_cpus: Some(500_000_000),
                start: true,
                registry: Some(EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("bot".to_owned()),
                    secret: Zeroizing::new(synthetic_reg_secret()),
                    tls_verify: true,
                }),
            })),
            tx.clone(),
            &streams,
        )
        .await;

    match resp {
        AgentResponse::ContainerCreated(res) => {
            assert_eq!(res.name, "web-01");
            assert_eq!(res.image, "ghcr.io/acme/web:2.0");
            assert!(res.started);
            assert_eq!(res.state, "running");
        }
        other => panic!("expected ContainerCreated, got {other:?}"),
    }

    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.pull_calls.load(Ordering::SeqCst), 1);
        let ctr = guard
            .containers
            .iter()
            .find(|c| c.name == "web-01")
            .unwrap();
        assert!(ctr.running);
        assert_eq!(ctr.host_config["Privileged"], json!(false));
        assert_eq!(ctr.host_config["NanoCpus"], json!(500_000_000));
        assert_eq!(ctr.host_config["Memory"], json!(268_435_456));
        assert!(ctr.env.contains(&format!("APP_LICENSE={env_val}")));
        assert!(ctr.networks.contains_key("metrics"));
    }

    // Class 2: bind mount outside AGENT_ALLOWED_VOLUME_ROOTS rejected (even with allow_bind_mounts=true).
    #[cfg(unix)]
    let outside_str = outside_dir.to_string_lossy().into_owned();
    #[cfg(not(unix))]
    let outside_str = "/srv/outside_forbidden_root".to_owned();

    let bad_bind = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::CreateContainer(Box::new(CreateContainerRequest {
                name: "bad-bind".to_owned(),
                image: "nginx:1.27".to_owned(),
                pull_policy: DockerPullPolicy::Never,
                restart_policy: DockerRestartPolicy::No,
                restart_max_retries: None,
                env: Vec::new(),
                ports: Vec::new(),
                mounts: vec![ContainerMountSpec {
                    kind: DockerMountKind::Bind,
                    source: outside_str,
                    target: "/mnt".to_owned(),
                    read_only: true,
                }],
                allow_bind_mounts: true,
                allow_existing_volumes: false,
                network: None,
                extra_networks: Vec::new(),
                cmd: Vec::new(),
                entrypoint: Vec::new(),
                working_dir: None,
                hostname: None,
                labels: BTreeMap::new(),
                memory_limit_bytes: None,
                nano_cpus: None,
                start: false,
                registry: None,
            })),
            tx,
            &streams,
        )
        .await;
    assert!(
        matches!(
            bad_bind,
            AgentResponse::Error {
                code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
                ..
            }
        ),
        "expected bind escape rejected, got {bad_bind:?}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_recreate_container_happy_path_preserves_multi_net_strips_self_id_and_removes_backup_without_volumes()
 {
    let tmp = TempDirGuard::new("m3_recreate_ok");
    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(
        &state,
        json!({
            "Privileged": false,
            "NetworkMode": "frontend",
            "RestartPolicy": { "Name": "unless-stopped" },
        }),
    );

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(&tmp.path().join("stacks"), &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                new_image: Some("nginx:1.28".to_owned()),
                pull_image: true,
                stop_timeout_secs: 10,
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                ..Default::default()
            }),
            tx,
            &streams,
        )
        .await;

    let new_id = match resp {
        AgentResponse::ContainerRecreated(res) => {
            assert!(res.recreated, "expected recreated=true: {res:?}");
            assert!(!res.rolled_back);
            assert!(res.was_running);
            assert_eq!(res.name, "prod-web");
            assert_eq!(res.image, "nginx:1.28");
            assert!(res.failure_reason.is_none());
            assert!(res.rollback_error.is_none());
            res.new_container_id.expect("new_container_id must be set")
        }
        other => panic!("expected ContainerRecreated, got {other:?}"),
    };

    let guard = state.lock().unwrap();
    assert_eq!(guard.pull_calls.load(Ordering::SeqCst), 1);
    assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(guard.rename_calls.len(), 1);
    let backup_name = &guard.rename_calls[0].1;
    assert!(backup_name.contains(DOCKER_RECREATE_BACKUP_SUFFIX));
    assert!(backup_name.len() <= 63);

    // Backup removed with force=false, v=false (NEVER v=true!).
    assert!(
        guard
            .remove_calls
            .iter()
            .any(|(id, force, v)| id == "orig-1122334455667788" && !*force && !*v),
        "expected backup removed with force=false, v=false: {:?}",
        guard.remove_calls
    );

    let new_ctr = guard
        .containers
        .iter()
        .find(|c| c.id == new_id)
        .expect("replacement container must exist");
    assert_eq!(new_ctr.name, "prod-web");
    assert!(new_ctr.running);
    assert_ne!(
        new_ctr.hostname, "orig-1122334",
        "old 12-char self-ID hostname must be stripped"
    );
    assert!(new_ctr.networks.contains_key("frontend"));
    assert!(new_ctr.networks.contains_key("backend"));
    let backend_aliases = new_ctr.networks["backend"]["Aliases"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(backend_aliases.contains(&json!("api-backend")));
    assert!(!backend_aliases.contains(&json!("orig-1122334")));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_recreate_container_auto_rolls_back_on_start_500_liveness_crash_and_aborts_before_stop_on_pull_error()
 {
    let tmp = TempDirGuard::new("m3_recreate_rollback");

    // 1) Pull failure -> 0s downtime (original NEVER stopped or renamed!)
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(
            &state,
            json!({ "Privileged": false, "NetworkMode": "frontend" }),
        );
        state
            .lock()
            .unwrap()
            .fail_pull
            .store(true, Ordering::SeqCst);

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks1"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                1,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: Some("nginx:nonexistent".to_owned()),
                    pull_image: true,
                    stop_timeout_secs: 10,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(matches!(resp, AgentResponse::Error { .. }));
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.rename_calls.is_empty());
        assert!(guard.containers[0].running);
    }

    // 2) Candidate start_container returns 500 -> automatic rollback!
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(
            &state,
            json!({ "Privileged": false, "NetworkMode": "frontend" }),
        );
        state
            .lock()
            .unwrap()
            .fail_start_for_new
            .store(true, Ordering::SeqCst);

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks2"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                2,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;

        match resp {
            AgentResponse::ContainerRecreated(res) => {
                assert!(!res.recreated);
                assert!(res.rolled_back, "must auto-rollback: {res:?}");
                assert!(res.new_container_id.is_none());
                assert!(res.failure_reason.is_some());
                assert!(res.rollback_error.is_none());
            }
            other => panic!("expected rolled-back ContainerRecreated, got {other:?}"),
        }

        let guard = state.lock().unwrap();
        // Only original container remains, restored to `prod-web` and running again!
        assert_eq!(guard.containers.len(), 1);
        assert_eq!(guard.containers[0].id, "orig-1122334455667788");
        assert_eq!(guard.containers[0].name, "prod-web");
        assert!(guard.containers[0].running);
        // Broken candidate was force-removed with v=false.
        assert!(
            guard
                .remove_calls
                .iter()
                .any(|(id, force, v)| id != "orig-1122334455667788" && *force && !*v)
        );
    }

    // 3) Candidate starts 204 then liveness probe sees running=false, exit_code=137 -> automatic rollback!
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(
            &state,
            json!({ "Privileged": false, "NetworkMode": "frontend" }),
        );
        state
            .lock()
            .unwrap()
            .crash_after_start_for_new
            .store(true, Ordering::SeqCst);

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks3"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                3,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;

        match resp {
            AgentResponse::ContainerRecreated(res) => {
                assert!(!res.recreated);
                assert!(res.rolled_back);
                assert!(
                    res.failure_reason
                        .as_deref()
                        .is_some_and(|m| m.contains("137"))
                );
            }
            other => panic!("expected liveness rollback, got {other:?}"),
        }
        let guard = state.lock().unwrap();
        assert_eq!(guard.containers.len(), 1);
        assert_eq!(guard.containers[0].name, "prod-web");
        assert!(guard.containers[0].running);
    }

    // 4) Privileged container AND legacy HostConfig.Binds escaping AGENT_ALLOWED_VOLUME_ROOTS rejected BEFORE touching running container!
    for (idx, bad_hc) in [
        json!({ "Privileged": true, "NetworkMode": "frontend" }),
        json!({ "Privileged": false, "NetworkMode": "frontend", "Binds": ["/srv/outside_data:/mnt:ro"] }),
    ]
    .into_iter()
    .enumerate()
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(&state, bad_hc);
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join(format!("stacks_bad_{idx}")), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                4 + idx as u64,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                ..
            }
        ));
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.containers[0].running);
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_exec_container_auto_fallbacks_from_bash_to_sh_on_alpine_containers() {
    let tmp = TempDirGuard::new("m3_exec_fallback");
    let (addr, state) = spawn_loopback_docker().await;
    state
        .lock()
        .unwrap()
        .exec_bash_available
        .store(false, Ordering::SeqCst);

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_millis(250))
            .unwrap();
    let cfg = agent_cfg_for_dir(&tmp.path().join("stacks"), &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let streams = StreamRegistry::standalone();

    let resp = dispatcher
        .handle_command_with_context(
            42,
            AgentCommand::ExecContainer {
                container_id: "alpine-1".to_owned(),
                cmd: vec!["/bin/bash".to_owned(), "-i".to_owned()],
                cols: 100,
                rows: 30,
                fallback_to_sh: true,
                user: None,
            },
            out_tx,
            &streams,
        )
        .await;
    assert_eq!(resp, AgentResponse::StreamOpened { stream_id: 42 });

    // Wait for stream close via idle timeout and confirm stdout arrived cleanly.
    let mut saw_output = false;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = out_rx.recv().await {
            if frame.kind == FrameKind::StreamData
                && matches!(
                    serde_json::from_slice::<TerminalStreamFrame>(&frame.payload),
                    Ok(TerminalStreamFrame::Stdout { .. })
                )
            {
                saw_output = true;
            }
            if frame.kind == FrameKind::StreamClose {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(saw_output);

    let cmds = state.lock().unwrap().exec_cmds_seen.clone();
    assert_eq!(cmds.len(), 2, "expected bash probe + sh fallback: {cmds:?}");
    assert_eq!(cmds[0], vec!["/bin/bash", "-c", "true"]);
    assert_eq!(cmds[1], vec!["/bin/sh", "-i"]);

    // When /bin/bash IS available, probe passes and interactive exec stays on /bin/bash.
    {
        let mut guard = state.lock().unwrap();
        guard.exec_cmds_seen.clear();
        guard.exec_bash_available.store(true, Ordering::SeqCst);
    }
    let (out_tx2, mut out_rx2) = mpsc::channel(32);
    let resp2 = dispatcher
        .handle_command_with_context(
            43,
            AgentCommand::ExecContainer {
                container_id: "debian-1".to_owned(),
                cmd: vec!["/bin/bash".to_owned(), "-i".to_owned()],
                cols: 100,
                rows: 30,
                fallback_to_sh: true,
                user: None,
            },
            out_tx2,
            &streams,
        )
        .await;
    assert_eq!(resp2, AgentResponse::StreamOpened { stream_id: 43 });
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = out_rx2.recv().await {
            if frame.kind == FrameKind::StreamClose {
                break;
            }
        }
    })
    .await
    .unwrap();
    let cmds2 = state.lock().unwrap().exec_cmds_seen.clone();
    assert_eq!(cmds2.len(), 2);
    assert_eq!(cmds2[0], vec!["/bin/bash", "-c", "true"]);
    assert_eq!(cmds2[1], vec!["/bin/bash", "-i"]);
}

// ---------------------------------------------------------------------------
// Shell-Free docker compose v2 CLI Runner Tests (Class 1, Class 2, Class 3)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_2_3_docker_compose_cli_atomic_files_raii_auth_redaction_concurrency_and_frame_cap()
{
    let tmp = TempDirGuard::new("m3_compose_cli");
    let stacks_dir = tmp.path().join("stacks");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let marker_file = tmp.path().join("docker_config_seen.txt");
    let lock_overlap_file = tmp.path().join("overlap.lock");

    let custom_secret = synthetic_custom_dotenv_val();
    let reg_secret = synthetic_reg_secret();

    // Native compiled Rust fake `docker` binary — works identically on Windows & Linux under `.env_clear()`!
    let shim_src = format!(
        r##"
use std::env;
use std::fs;
use std::io::{{self, Write}};
use std::path::Path;
use std::thread;
use std::time::Duration;

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let marker = Path::new({marker:?});
    let overlap = Path::new({overlap:?});
    let mut subcmd = String::new();
    let mut proj_dir = String::new();
    let mut i = 0;
    while i < args.len() {{
        if args[i] == "--project-directory" && i + 1 < args.len() {{
            proj_dir = args[i + 1].clone();
            i += 2;
            continue;
        }}
        if matches!(args[i].as_str(), "up" | "pull" | "down" | "logs" | "ps") {{
            subcmd = args[i].clone();
        }}
        i += 1;
    }}

    if let Ok(dc) = env::var("DOCKER_CONFIG") {{
        let cfg_path = Path::new(&dc).join("config.json");
        if let Ok(body) = fs::read_to_string(&cfg_path) {{
            let _ = fs::write(marker, format!("{{dc}}\n{{body}}"));
        }}
    }}

    match subcmd.as_str() {{
        "up" => {{
            // Concurrency test: fail loudly if two `up` runs overlap on the same stack!
            if fs::OpenOptions::new().write(true).create_new(true).open(overlap).is_err() {{
                eprintln!("CONCURRENT_OVERLAP_DETECTED");
                std::process::exit(99);
            }}
            thread::sleep(Duration::from_millis(120));
            let _ = fs::remove_file(overlap);

            // Echo `.env` contents to prove literal-value redaction scrubs arbitrary secrets!
            let env_path = Path::new(&proj_dir).join(".env");
            if let Ok(env_body) = fs::read_to_string(&env_path) {{
                println!("started stack with env: {{env_body}}");
            }} else {{
                println!("started stack without env");
            }}
        }}
        "ps" => {{
            println!("{{}}", r#"{{"Service":"web","Name":"demo-web-1","ID":"cid-abc123","Image":"nginx:1.27","State":"running","Status":"Up 2m","Health":"healthy","Publishers":[{{"PublishedPort":8080,"TargetPort":80,"Protocol":"tcp"}}]}}"#);
        }}
        "logs" => {{
            // Emit >300 KiB + embedded NUL bytes to verify bounded pipe + NUL strip + frame cap!
            let mut out = io::stdout().lock();
            let chunk = "log-line-payload-0123456789abcdef\0\n";
            for _ in 0..10_000 {{
                let _ = out.write_all(chunk.as_bytes());
            }}
        }}
        "down" => {{
            println!("down ok args={{}}", args.join(" "));
        }}
        _ => {{
            eprintln!("unexpected subcmd: {{args:?}}");
            std::process::exit(2);
        }}
    }}
}}
"##,
        marker = marker_file.to_string_lossy(),
        overlap = lock_overlap_file.to_string_lossy(),
    );
    let fake_docker = compile_rust_shim(&bin_dir, "fake_docker", &shim_src);

    let cfg = agent_cfg_for_dir(&stacks_dir, &[]);
    let dispatcher = Arc::new(
        AgentDispatcher::from_config(&cfg)
            .with_docker_compose_bin_override(fake_docker.to_string_lossy().into_owned()),
    );
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    let valid_yaml = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n";

    // Class 1 + Class 2: `Up` with `.env` + `registries` -> atomic files, RAII DOCKER_CONFIG cleanup, literal redaction!
    let dotenv = format!("APP_ENV=prod\nCUSTOM_LICENSE={custom_secret}\n");
    let up_resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(valid_yaml.to_owned()),
                env_dotenv: Some(SecretString::from(dotenv)),
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: vec![EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("ci".to_owned()),
                    secret: Zeroizing::new(reg_secret.clone()),
                    tls_verify: true,
                }],
            })),
            tx.clone(),
            &streams,
        )
        .await;

    match up_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.status, ComposeDeployStatus::Succeeded);
            assert_eq!(res.exit_code, 0);
            assert!(
                res.output.contains("[REDACTED]"),
                "expected redacted marker in output: {}",
                res.output
            );
            assert!(
                !res.output.contains(&custom_secret),
                "custom .env secret value leaked in output: {}",
                res.output
            );
            assert!(res.compose_sha256.is_some());
        }
        other => panic!("expected ComposeStackResult, got {other:?}"),
    }

    // Verify `compose.yml` & `.env` were written and `DOCKER_CONFIG` temp dir was cleaned up on Drop!
    let stack_dir = stacks_dir.join("demo-stack");
    assert!(stack_dir.join("compose.yml").is_file());
    assert!(stack_dir.join(".env").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&stack_dir).unwrap().permissions().mode() & 0o777;
        let env_mode = fs::metadata(stack_dir.join(".env"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(env_mode, 0o600);
    }
    let marker_contents = fs::read_to_string(&marker_file).unwrap();
    let seen_docker_cfg_dir = marker_contents.lines().next().unwrap();
    assert!(
        !Path::new(seen_docker_cfg_dir).exists(),
        "RAII DOCKER_CONFIG dir '{seen_docker_cfg_dir}' must be deleted on Drop!"
    );

    // Class 1: `Ps` parses NDJSON service list.
    let ps_resp = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Ps,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    match ps_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.status, ComposeDeployStatus::Succeeded);
            assert_eq!(res.services.len(), 1);
            assert_eq!(res.services[0].service, "web");
            assert_eq!(res.services[0].state, "running");
            assert_eq!(res.services[0].health.as_deref(), Some("healthy"));
        }
        other => panic!("expected Ps result, got {other:?}"),
    }

    // Class 3: `Logs` oversize >300 KiB + NUL bytes -> bounded, NUL-stripped, fits MAX_TUNNEL_FRAME_BYTES - 2048!
    let logs_resp = dispatcher
        .handle_command_with_context(
            3,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Logs,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: Some(500),
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    match &logs_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert!(res.truncated);
            assert!(res.output.len() <= MAX_COMPOSE_DEPLOY_LOG_BYTES);
            assert!(!res.output.contains('\0'));
        }
        other => panic!("expected Logs result, got {other:?}"),
    }
    let rpc_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: logs_resp,
    })
    .unwrap();
    assert!(rpc_frame.payload.len() <= MAX_TUNNEL_FRAME_BYTES - 2048);
    assert!(rpc_frame.decode_rpc_response().is_ok());

    // Class 3: Concurrent `Up` calls on the SAME stack must serialize via per-stack mutex (no overlap!).
    let d1 = Arc::clone(&dispatcher);
    let d2 = Arc::clone(&dispatcher);
    let tx1 = tx.clone();
    let tx2 = tx.clone();
    let s1 = streams.clone();
    let s2 = streams.clone();
    let make_up = || {
        AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
            stack_name: "demo-stack".to_owned(),
            action: ComposeActionKind::Up,
            compose_yaml: Some(valid_yaml.to_owned()),
            env_dotenv: None,
            clear_env: false,
            remove_volumes: false,
            remove_files: false,
            allow_existing_volumes: false,
            service: None,
            tail_lines: None,
            registries: Vec::new(),
        }))
    };
    let (r1, r2) = tokio::join!(
        d1.handle_command_with_context(10, make_up(), tx1, &s1),
        d2.handle_command_with_context(11, make_up(), tx2, &s2),
    );
    for r in [r1, r2] {
        match r {
            AgentResponse::ComposeStackResult(res) => {
                assert_eq!(
                    res.exit_code, 0,
                    "concurrent stack overlap detected: {res:?}"
                );
            }
            other => panic!("expected serialized Up success, got {other:?}"),
        }
    }

    // Class 1: `Down` with `clear_env: true` unlinks stale `.env` and passes `--volumes`.
    let down_resp = dispatcher
        .handle_command_with_context(
            4,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Down,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: true,
                remove_volumes: true,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    match down_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.status, ComposeDeployStatus::Succeeded);
            assert!(res.output.contains("--volumes"));
        }
        other => panic!("expected Down result, got {other:?}"),
    }
    assert!(
        !stack_dir.join(".env").exists(),
        "stale .env must be unlinked"
    );

    // Class 2: Compose bind mount outside empty AGENT_ALLOWED_VOLUME_ROOTS rejected fail-closed!
    let bad_bind_yaml =
        "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /srv/apps/data:/data\n";
    let rejected = dispatcher
        .handle_command_with_context(
            5,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "blocked-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(bad_bind_yaml.to_owned()),
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        rejected,
        AgentResponse::Error {
            code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
            ..
        }
    ));
    assert!(!stacks_dir.join("blocked-stack").exists());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn review_regressions_compose_ssrf_dotenv_comments_symlink_and_6x_escaped_frame_cap() {
    use std::collections::BTreeSet;

    let tmp = TempDirGuard::new("m3_review_compose_reg");
    let stacks_dir = tmp.path().join("stacks");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // P2 #2: `.env` inline `# comment` stripping for both unquoted and quoted lines.
    let unquoted_sec = format!("{}{}", concat!("unq_", "sec_"), "11223344");
    let quoted_sec = format!("{}{}", concat!("qtd_", "sec_"), "55667788");
    let single_sec = format!("{}{}", concat!("sng_", "sec_"), "99001122");
    let dotenv_with_comments = format!(
        "PLAIN_KEY={unquoted_sec} # prod comment\nQUOTED_KEY=\"{quoted_sec}\" # trailing\nSINGLE_KEY='{single_sec}' # single\n"
    );
    let mut extracted = BTreeSet::new();
    collect_dotenv_secret_values(&dotenv_with_comments, &mut extracted);
    assert!(extracted.contains(&unquoted_sec), "got {extracted:?}");
    assert!(extracted.contains(&quoted_sec), "got {extracted:?}");
    assert!(extracted.contains(&single_sec), "got {extracted:?}");

    // P1 #7: 6x JSON-escaped output + large services list must iteratively fit MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES!
    let mut escaped_res = ComposeStackActionResult {
        stack_name: "demo-stack".to_owned(),
        action: ComposeActionKind::Logs,
        status: ComposeDeployStatus::Succeeded,
        exit_code: 0,
        output: "\x01".repeat(MAX_COMPOSE_DEPLOY_LOG_BYTES),
        truncated: false,
        services: (0..40)
            .map(|i| ComposeServiceStatus {
                service: format!("svc-{i}"),
                container_name: format!("demo-svc-{i}-1"),
                container_id: Some(format!("cid-{i:04}")),
                image: "nginx:1.27".to_owned(),
                state: "running".to_owned(),
                status: "Up 10m".to_owned(),
                ports: vec!["8080:80/tcp".to_owned()],
                health: None,
            })
            .collect(),
        compose_sha256: None,
        duration_ms: 10,
    };
    enforce_compose_response_frame_cap(&mut escaped_res);
    assert!(escaped_res.truncated);
    let encoded_len = serde_json::to_vec(&escaped_res).unwrap().len();
    assert!(
        encoded_len <= MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES,
        "encoded {encoded_len} exceeded {MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES}"
    );
    let frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::ComposeStackResult(escaped_res),
    })
    .unwrap();
    assert!(frame.decode_rpc_response().is_ok());

    // P1 #7b: Oversized services/ports list even with empty output must also iteratively fit frame cap.
    let mut huge_svcs_res = ComposeStackActionResult {
        stack_name: "demo-stack".to_owned(),
        action: ComposeActionKind::Ps,
        status: ComposeDeployStatus::Succeeded,
        exit_code: 0,
        output: String::new(),
        truncated: false,
        services: (0..64)
            .map(|i| ComposeServiceStatus {
                service: format!("svc-{i}"),
                container_name: format!("demo-svc-{i}-1"),
                container_id: Some(format!("cid-{i:04}")),
                image: "nginx:1.27".to_owned(),
                state: "running".to_owned(),
                status: "Up 10m".to_owned(),
                ports: vec!["\x01".repeat(120); 64],
                health: None,
            })
            .collect(),
        compose_sha256: None,
        duration_ms: 10,
    };
    enforce_compose_response_frame_cap(&mut huge_svcs_res);
    assert!(huge_svcs_res.truncated);
    assert!(
        serde_json::to_vec(&huge_svcs_res).unwrap().len() <= MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES
    );

    // P1 #4: Compose image SSRF (IMDS IP 169.254.169.254) rejected BEFORE writing stack dir or invoking docker!
    let cfg = agent_cfg_for_dir(&stacks_dir, &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    let ssrf_yaml = "services:\n  web:\n    image: 169.254.169.254/latest/meta-data:latest\n";
    let ssrf_resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "ssrf-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(ssrf_yaml.to_owned()),
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            ssrf_resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                ..
            }
        ),
        "expected SSRF image rejected, got {ssrf_resp:?}"
    );
    assert!(!stacks_dir.join("ssrf-stack").exists());

    // P1 #5: Non-regular `.env` (directory or symlink) on `Logs` must FAIL CLOSED (Forbidden), never silently ignored!
    let logs_stack_dir = stacks_dir.join("logs-bad-env");
    fs::create_dir_all(&logs_stack_dir).unwrap();
    fs::write(
        logs_stack_dir.join("compose.yml"),
        "services:\n  web:\n    image: nginx:1.27\n",
    )
    .unwrap();
    // On Unix create an actual symlink `.env -> /etc/hosts`; on Windows create a directory `.env` (both fail `is_file() && !is_symlink()`!).
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hosts", logs_stack_dir.join(".env")).unwrap();
    #[cfg(not(unix))]
    fs::create_dir(logs_stack_dir.join(".env")).unwrap();

    let bad_env_logs = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "logs-bad-env".to_owned(),
                action: ComposeActionKind::Logs,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: Some(50),
                registries: Vec::new(),
            })),
            tx,
            &streams,
        )
        .await;
    assert!(
        matches!(
            bad_env_logs,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "expected Forbidden on non-regular/symlink .env during Logs, got {bad_env_logs:?}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn review_regressions_recreate_default_bridge_multi_net_and_host_escape_blocks() {
    let tmp = TempDirGuard::new("m3_review_recreate_reg");

    // P1 #6c: Container with NetworkMode="default" + networks={"bridge": ..., "app-net": ...}
    // must NOT place "bridge" into secondary_networks!
    {
        let (addr, state) = spawn_loopback_docker().await;
        {
            let mut guard = state.lock().unwrap();
            let old_id = "orig-1122334455667788".to_owned();
            let mut networks = HashMap::new();
            networks.insert("bridge".to_owned(), json!({ "IPAddress": "172.17.0.2" }));
            networks.insert(
                "app-net".to_owned(),
                json!({ "Aliases": ["app-alias", &old_id[..12]] }),
            );
            guard.containers.push(EngineContainer {
                id: old_id.clone(),
                name: "bridge-multi".to_owned(),
                image: "nginx:1.27".to_owned(),
                running: true,
                exit_code: 0,
                hostname: old_id[..12].to_owned(),
                env: Vec::new(),
                labels: HashMap::new(),
                host_config: json!({
                    "Privileged": false,
                    "NetworkMode": "default",
                }),
                networks,
                cmd: Vec::new(),
                entrypoint: Vec::new(),
            });
        }

        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks_bridge"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                1,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        match resp {
            AgentResponse::ContainerRecreated(res) => {
                assert!(res.recreated, "expected recreated=true: {res:?}");
            }
            other => panic!("expected ContainerRecreated, got {other:?}"),
        }
        let guard = state.lock().unwrap();
        assert!(
            !guard
                .connect_calls
                .iter()
                .any(|(net, _, _)| net == "bridge"),
            "bridge must NOT be connected as a secondary network: {:?}",
            guard.connect_calls
        );
        assert!(
            guard
                .connect_calls
                .iter()
                .any(|(net, _, _)| net == "app-net"),
            "app-net must be connected as secondary network: {:?}",
            guard.connect_calls
        );
    }

    // P1 #6a & P0 #2: Recreate rejects pid_mode: "container:...", volumes_from, cgroupns_mode: "host",
    // device_cgroup_rules, device_requests, and seccomp=/host/path BEFORE touching running container!
    for (idx, bad_hc) in [
        json!({ "Privileged": false, "PidMode": "container:other" }),
        json!({ "Privileged": false, "IpcMode": "container:other" }),
        json!({ "Privileged": false, "VolumesFrom": ["other:rw"] }),
        json!({ "Privileged": false, "CgroupnsMode": "host" }),
        json!({ "Privileged": false, "DeviceCgroupRules": ["c 1:3 rwm"] }),
        json!({ "Privileged": false, "DeviceRequests": [{ "Driver": "nvidia", "Count": -1 }] }),
        json!({ "Privileged": false, "SecurityOpt": ["seccomp=/etc/seccomp.json"] }),
    ]
    .into_iter()
    .enumerate()
    {
        let (addr, state) = spawn_loopback_docker().await;
        seed_running_container(&state, bad_hc);
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join(format!("stacks_esc_{idx}")), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                10 + idx as u64,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                    ..
                }
            ),
            "case {idx} must be rejected before stop, got {resp:?}"
        );
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.containers[0].running);
    }

    // P1 #6b: Non-ASCII inspect container ID must be rejected cleanly without UTF-8 slicing panic.
    {
        let (addr, state) = spawn_loopback_docker().await;
        {
            let mut guard = state.lock().unwrap();
            guard.containers.push(EngineContainer {
                id: "ééééééééééééé".to_owned(),
                name: "unicode-id-ctr".to_owned(),
                image: "nginx:1.27".to_owned(),
                running: true,
                exit_code: 0,
                hostname: "unicode-host".to_owned(),
                env: Vec::new(),
                labels: HashMap::new(),
                host_config: json!({ "Privileged": false }),
                networks: HashMap::new(),
                cmd: Vec::new(),
                entrypoint: Vec::new(),
            });
        }
        let docker =
            DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
                .unwrap();
        let cfg = agent_cfg_for_dir(&tmp.path().join("stacks_non_ascii_id"), &[]);
        let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
        let (tx, _rx) = mpsc::channel(8);
        let streams = StreamRegistry::standalone();

        let resp = dispatcher
            .handle_command_with_context(
                99,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "unicode-id-ctr".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: false,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    ..
                }
            ),
            "expected InvalidInput for non-ASCII inspect id, got {resp:?}"
        );
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_recreate_bind_mount_fails_closed_without_allow_bind_mounts() {
    let tmp = TempDirGuard::new("m3_recreate_bind_gate");
    let allowed_root = tmp.path().join("allowed_data");
    let bind_dir = allowed_root.join("web");
    fs::create_dir_all(&bind_dir).unwrap();
    let bind_src = bind_dir.to_string_lossy().into_owned();

    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(
        &state,
        json!({
            "Privileged": false,
            "NetworkMode": "frontend",
            "Mounts": [{
                "Type": "bind",
                "Source": bind_src,
                "Target": "/data",
                "ReadOnly": true,
            }],
        }),
    );

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(
        &tmp.path().join("stacks"),
        std::slice::from_ref(&allowed_root),
    );
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // P0: Even when bind source IS inside AGENT_ALLOWED_VOLUME_ROOTS, `allow_bind_mounts: false` MUST fail closed with 403 Forbidden BEFORE stopping container!
    let denied = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                new_image: None,
                pull_image: false,
                stop_timeout_secs: 5,
                allow_bind_mounts: false,
                allow_existing_volumes: false,
                ..Default::default()
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            denied,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "bind-mounted container recreate MUST fail closed with Forbidden when allow_bind_mounts=false, got {denied:?}"
    );
    {
        let guard = state.lock().unwrap();
        assert_eq!(guard.stop_calls.load(Ordering::SeqCst), 0);
        assert!(guard.containers[0].running);
    }

    // With `allow_bind_mounts: true`, valid jailed bind mount recreates cleanly (on Unix where absolute `/` paths satisfy `validate_safe_bind_source`).
    #[cfg(unix)]
    {
        let allowed = dispatcher
            .handle_command_with_context(
                2,
                AgentCommand::RecreateContainer(RecreateContainerRequest {
                    container_id: "orig-1122334455667788".to_owned(),
                    new_image: None,
                    pull_image: false,
                    stop_timeout_secs: 5,
                    allow_bind_mounts: true,
                    allow_existing_volumes: false,
                    ..Default::default()
                }),
                tx,
                &streams,
            )
            .await;
        assert!(
            matches!(allowed, AgentResponse::ContainerRecreated(ref r) if r.recreated),
            "allow_bind_mounts=true with jailed bind mount must succeed: {allowed:?}"
        );
    }
    #[cfg(not(unix))]
    let _ = tx;
}

#[cfg(feature = "test-support")]
async fn run_recreate_case(
    stacks_dir: &Path,
    hc: Value,
    inspected_mp: Option<Value>,
    vol_entry: Option<(&str, Value)>,
    allow_bind_mounts: bool,
    allow_existing_volumes: bool,
) -> (AgentResponse, usize, bool) {
    let (addr, state) = spawn_loopback_docker().await;
    seed_running_container(&state, hc);
    if let Some(mp) = inspected_mp {
        state
            .lock()
            .unwrap()
            .inspected_mounts
            .insert("orig-1122334455667788".to_owned(), vec![mp]);
    }
    if let Some((vname, vobj)) = vol_entry {
        state.lock().unwrap().volumes.insert(vname.to_owned(), vobj);
    }
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(2))
            .unwrap();
    let cfg = agent_cfg_for_dir(stacks_dir, &[]);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();
    let resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::RecreateContainer(RecreateContainerRequest {
                container_id: "orig-1122334455667788".to_owned(),
                new_image: None,
                pull_image: false,
                stop_timeout_secs: 5,
                allow_bind_mounts,
                allow_existing_volumes,
                ..Default::default()
            }),
            tx,
            &streams,
        )
        .await;
    let guard = state.lock().unwrap();
    (
        resp,
        guard.stop_calls.load(Ordering::SeqCst),
        guard.containers[0].running,
    )
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_recreate_mount_and_volume_driver_hardening() {
    let tmp = TempDirGuard::new("m3_recreate_vol_hardening");
    let vol_json = |name: &str, driver: &str, opts: Value| {
        json!({
            "Name": name,
            "Driver": driver,
            "Mountpoint": format!("/var/lib/docker/volumes/{name}/_data"),
            "Labels": {},
            "Scope": "local",
            "Options": opts,
        })
    };
    let evil_vol_hc = json!({
        "Privileged": false,
        "Mounts": [{
            "Type": "volume",
            "Source": "evilvol",
            "Target": "/data",
            "VolumeOptions": {
                "DriverConfig": { "Name": "local", "Options": { "type": "none", "o": "bind", "device": "/etc" } }
            }
        }]
    });

    // 1) Volume with driver_config.options (o=bind, device=/etc) & non-local driver_config.name fail closed for BOTH allow_bind_mounts=false and true.
    // 2) Unsupported / unspecified mount types (NPIPE, None) & inspected MountPoint npipe/non-local driver fail closed.
    // 3a) Pre-existing named Docker volume backed by `o=bind, device=/etc`, non-local `nfs`, or missing `404` -> Forbidden before stop!
    let denied_cases = [
        (
            evil_vol_hc.clone(),
            None,
            None,
            false,
            "driver_config.options",
        ),
        (evil_vol_hc, None, None, true, "driver_config.options"),
        (
            json!({ "Privileged": false, "Mounts": [{ "Type": "volume", "Source": "remvol", "Target": "/data", "VolumeOptions": { "DriverConfig": { "Name": "nfs" } } }] }),
            None,
            None,
            true,
            "driver_config.name",
        ),
        (
            json!({ "Privileged": false, "Mounts": [{ "Type": "npipe", "Source": "\\\\.\\pipe\\docker_engine", "Target": "\\\\.\\pipe\\docker_engine" }] }),
            None,
            None,
            true,
            "unsupported or unspecified mount type",
        ),
        (
            json!({ "Privileged": false, "Mounts": [{ "Source": "/etc", "Target": "/data" }] }),
            None,
            None,
            true,
            "unsupported or unspecified mount type",
        ),
        (
            json!({ "Privileged": false }),
            Some(json!({ "Type": "npipe", "Source": "\\\\.\\pipe\\x", "Destination": "/x" })),
            None,
            true,
            "unsupported inspected mount type",
        ),
        (
            json!({ "Privileged": false }),
            Some(
                json!({ "Type": "volume", "Name": "extvol", "Driver": "nfs", "Destination": "/x" }),
            ),
            None,
            true,
            "non-local driver",
        ),
        (
            json!({ "Privileged": false, "Binds": ["bindvol:/data:rw"] }),
            None,
            Some((
                "bindvol",
                vol_json(
                    "bindvol",
                    "local",
                    json!({ "type": "none", "o": "bind", "device": "/etc" }),
                ),
            )),
            false,
            "custom driver options",
        ),
        (
            json!({ "Privileged": false, "Mounts": [{ "Type": "volume", "Source": "nfsvol", "Target": "/data" }] }),
            None,
            Some(("nfsvol", vol_json("nfsvol", "nfs", json!({})))),
            false,
            "non-local driver",
        ),
        (
            json!({ "Privileged": false, "Binds": ["missingvol:/data"] }),
            None,
            None,
            false,
            "could not be inspected",
        ),
        (
            json!({
                "Privileged": false,
                "Binds": ["safevol:/data"],
                "Mounts": [{ "Type": "volume", "Source": "safevol", "Target": "/data2" }]
            }),
            None,
            Some(("safevol", vol_json("safevol", "local", json!({})))),
            false,
            "allow_existing_volumes",
        ),
    ];
    for (idx, (hc, mp, vol, allow_binds, expected_substr)) in denied_cases.into_iter().enumerate() {
        let (resp, stops, running) = run_recreate_case(
            &tmp.path().join(format!("d_{idx}")),
            hc,
            mp,
            vol,
            allow_binds,
            false,
        )
        .await;
        match resp {
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                message,
            } => assert!(
                message.contains(expected_substr),
                "case {idx}: expected '{expected_substr}' in Forbidden message, got '{message}'"
            ),
            other => {
                panic!("denied mount/volume case {idx} must fail closed Forbidden, got {other:?}")
            }
        }
        assert_eq!(stops, 0, "case {idx} must not stop original container");
        assert!(running, "case {idx} must keep original container running");
    }

    // 3b) Clean `local` volume succeeds with `allow_existing_volumes=true`; 64-char hex anonymous volume succeeds with `false`.
    let safe_hc = json!({
        "Privileged": false,
        "Binds": ["safevol:/data"],
        "Mounts": [{ "Type": "volume", "Source": "safevol", "Target": "/data2" }]
    });
    let (ok_resp, _, _) = run_recreate_case(
        &tmp.path().join("safe_vol_allowed"),
        safe_hc,
        None,
        Some(("safevol", vol_json("safevol", "local", json!({})))),
        false,
        true,
    )
    .await;
    assert!(matches!(ok_resp, AgentResponse::ContainerRecreated(ref r) if r.recreated));

    let anon_vol = "a".repeat(64);
    let anon_mp = json!({ "Type": "volume", "Name": &anon_vol, "Source": format!("/var/lib/docker/volumes/{anon_vol}/_data"), "Destination": "/var/lib/postgresql/data", "Driver": "local" });
    let (anon_resp, _, _) = run_recreate_case(
        &tmp.path().join("anon_vol"),
        json!({ "Privileged": false }),
        Some(anon_mp),
        Some((anon_vol.as_str(), vol_json(&anon_vol, "local", json!({})))),
        false,
        false,
    )
    .await;
    assert!(matches!(anon_resp, AgentResponse::ContainerRecreated(ref r) if r.recreated));
}
