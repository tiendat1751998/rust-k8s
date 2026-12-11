#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::HashMap;
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::net::SocketAddr;
#[cfg(feature = "test-support")]
use std::path::{Path, PathBuf};
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(feature = "test-support")]
use std::sync::{Arc, Mutex};
#[cfg(feature = "test-support")]
use std::time::Duration;

#[cfg(feature = "test-support")]
use k8s_agent::config::AgentConfig;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
#[cfg(feature = "test-support")]
use uuid::Uuid;

#[cfg(feature = "test-support")]
pub struct TempDirGuard(PathBuf);

#[cfg(feature = "test-support")]
impl TempDirGuard {
    pub fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "test-support")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa_", "11111111-2222-4333-8444-555555555555_"),
        "stage5_m3_docker_ops_token_88"
    )
}

#[cfg(feature = "test-support")]
pub fn synthetic_reg_secret() -> String {
    format!("{}{}", concat!("reg_m3_", "cred_"), "9911223344")
}

#[cfg(feature = "test-support")]
pub fn synthetic_custom_dotenv_val() -> String {
    format!("{}{}", concat!("cust_lic_", "opaque_"), "5566778899")
}

#[cfg(feature = "test-support")]
pub fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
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
pub fn agent_cfg_for_dir(stacks_dir: &Path, allowed_roots: &[PathBuf]) -> AgentConfig {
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
// Loopback HTTP Docker Engine for real bollard 0.18 tests (Class 1 & Class 2)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[derive(Debug, Clone)]
pub struct EngineContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub running: bool,
    pub exit_code: i64,
    pub hostname: String,
    pub env: Vec<String>,
    pub labels: HashMap<String, String>,
    pub host_config: Value,
    pub networks: HashMap<String, Value>,
    pub cmd: Vec<String>,
    pub entrypoint: Vec<String>,
}

#[cfg(feature = "test-support")]
pub struct LoopbackDockerState {
    pub containers: Vec<EngineContainer>,
    pub images: Vec<String>,
    pub next_seq: AtomicUsize,
    pub pull_calls: AtomicUsize,
    pub stop_calls: AtomicUsize,
    pub rename_calls: Vec<(String, String)>,
    pub remove_calls: Vec<(String, bool, bool)>,
    pub connect_calls: Vec<(String, String, Value)>,
    pub fail_pull: AtomicBool,
    pub fail_start_for_new: AtomicBool,
    pub crash_after_start_for_new: AtomicBool,
    pub exec_bash_available: AtomicBool,
    pub exec_cmds_seen: Vec<Vec<String>>,
    pub exec_seq: AtomicUsize,
    pub exec_results: HashMap<String, (Vec<String>, i64)>,
    pub volumes: HashMap<String, Value>,
    pub inspected_mounts: HashMap<String, Vec<Value>>,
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
pub async fn spawn_loopback_docker() -> (SocketAddr, Arc<Mutex<LoopbackDockerState>>) {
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
pub fn seed_running_container(state: &Arc<Mutex<LoopbackDockerState>>, host_config: Value) {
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
