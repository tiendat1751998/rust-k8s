#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bollard::auth::DockerCredentials;
use common::{
    AgentCommand, AgentResponse, DockerMountKind, DockerMountSpec, DockerPortPublishSpec,
    DockerStackNetworkSpec, DockerStackServiceSpec, DockerStackSpec, DockerStackVolumeSpec,
    EphemeralRegistryAuth, ErrorCode, sha256_hex,
};
use k8s_agent::backup::path_jail::validate_contained_path;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::docker_ops::{DockerOps, check_resolved_registry_ips};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use uuid::Uuid;
use zeroize::Zeroizing;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &PathBuf {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone)]
struct StoredContainer {
    id: String,
    name: String,
    image: String,
    state: String,
    status: String,
    labels: HashMap<String, String>,
    host_config: Value,
    ports: Vec<Value>,
}

#[derive(Debug, Clone)]
struct StoredVolume {
    name: String,
    driver: String,
    labels: HashMap<String, String>,
    in_use: bool,
}

#[derive(Debug, Clone)]
struct StoredNetwork {
    id: String,
    name: String,
    driver: String,
    internal: bool,
    attachable: bool,
    labels: HashMap<String, String>,
    containers: HashMap<String, Value>,
}

#[derive(Debug, Clone)]
struct StoredImage {
    id: String,
    repo_tags: Vec<String>,
    size: i64,
    created: i64,
    in_use: bool,
}

struct MockEngineState {
    containers: Vec<StoredContainer>,
    volumes: Vec<StoredVolume>,
    networks: Vec<StoredNetwork>,
    images: Vec<StoredImage>,
    create_container_calls: AtomicUsize,
    start_container_calls: AtomicUsize,
    stop_container_calls: AtomicUsize,
    remove_container_calls: AtomicUsize,
    create_image_calls: AtomicUsize,
    pull_delay: Option<Duration>,
    pull_in_flight: AtomicUsize,
    max_pull_in_flight: AtomicUsize,
    captured_registry_auth: Vec<String>,
    http_hits: AtomicUsize,
    next_id: AtomicUsize,
}

impl MockEngineState {
    fn new() -> Self {
        Self {
            containers: Vec::new(),
            volumes: Vec::new(),
            networks: vec![
                StoredNetwork {
                    id: "net-bridge".to_owned(),
                    name: "bridge".to_owned(),
                    driver: "bridge".to_owned(),
                    internal: false,
                    attachable: false,
                    labels: HashMap::new(),
                    containers: HashMap::new(),
                },
                StoredNetwork {
                    id: "net-host".to_owned(),
                    name: "host".to_owned(),
                    driver: "host".to_owned(),
                    internal: false,
                    attachable: false,
                    labels: HashMap::new(),
                    containers: HashMap::new(),
                },
                StoredNetwork {
                    id: "net-none".to_owned(),
                    name: "none".to_owned(),
                    driver: "null".to_owned(),
                    internal: false,
                    attachable: false,
                    labels: HashMap::new(),
                    containers: HashMap::new(),
                },
            ],
            images: Vec::new(),
            create_container_calls: AtomicUsize::new(0),
            start_container_calls: AtomicUsize::new(0),
            stop_container_calls: AtomicUsize::new(0),
            remove_container_calls: AtomicUsize::new(0),
            create_image_calls: AtomicUsize::new(0),
            pull_delay: None,
            pull_in_flight: AtomicUsize::new(0),
            max_pull_in_flight: AtomicUsize::new(0),
            captured_registry_auth: Vec::new(),
            http_hits: AtomicUsize::new(0),
            next_id: AtomicUsize::new(1),
        }
    }

    fn next_seq(&self) -> usize {
        self.next_id.fetch_add(1, Ordering::SeqCst)
    }

    fn reset_counters(&self) {
        self.create_container_calls.store(0, Ordering::SeqCst);
        self.start_container_calls.store(0, Ordering::SeqCst);
        self.stop_container_calls.store(0, Ordering::SeqCst);
        self.remove_container_calls.store(0, Ordering::SeqCst);
        self.create_image_calls.store(0, Ordering::SeqCst);
    }
}

fn pct_decode(raw: &str) -> String {
    url::form_urlencoded::parse(raw.as_bytes())
        .map(|(k, v)| {
            if v.is_empty() {
                k.into_owned()
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn decode_path_segment(raw: &str) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(val) = u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn strip_version_prefix(route: &str) -> &str {
    if let Some(rest) = route.strip_prefix("/v1.")
        && let Some((_, tail)) = rest.split_once('/')
    {
        return tail;
    }
    route.trim_start_matches('/')
}

fn parse_query_map(query: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn parse_label_filters(query_map: &HashMap<String, String>) -> Vec<(String, Option<String>)> {
    let Some(raw) = query_map.get("filters") else {
        return Vec::new();
    };
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.get("label").and_then(Value::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(Value::as_str)
        .map(|entry| match entry.split_once('=') {
            Some((k, v)) => (k.to_owned(), Some(v.to_owned())),
            None => (entry.to_owned(), None),
        })
        .collect()
}

fn matches_labels(labels: &HashMap<String, String>, filters: &[(String, Option<String>)]) -> bool {
    filters.iter().all(|(k, expected)| match expected {
        Some(v) => labels.get(k).is_some_and(|actual| actual == v),
        None => labels.contains_key(k),
    })
}

async fn spawn_mock_docker_engine() -> (SocketAddr, Arc<Mutex<MockEngineState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(MockEngineState::new()));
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
                let mut registry_auth_hdr: Option<String> = None;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("x-registry-auth") {
                            let val = v.trim();
                            if !val.is_empty() {
                                registry_auth_hdr = Some(val.to_owned());
                            }
                        }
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
                let query_map = parse_query_map(query_raw);
                let label_filters = parse_label_filters(&query_map);

                let (status_line, content_type, resp_body) = match (method, endpoint) {
                    ("GET", "containers/json") => {
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let show_all = query_map
                            .get("all")
                            .is_some_and(|v| v == "true" || v == "1");
                        let list: Vec<Value> = guard
                            .containers
                            .iter()
                            .filter(|c| show_all || c.state == "running")
                            .filter(|c| matches_labels(&c.labels, &label_filters))
                            .map(|c| {
                                json!({
                                    "Id": c.id,
                                    "Names": [format!("/{}", c.name)],
                                    "Image": c.image,
                                    "ImageID": format!("sha256:{}", c.image),
                                    "Created": 1733000000i64,
                                    "Ports": c.ports,
                                    "Labels": c.labels,
                                    "State": c.state,
                                    "Status": c.status,
                                })
                            })
                            .collect();
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_string(&list).unwrap(),
                        )
                    }
                    ("POST", "containers/create") => {
                        let name = query_map.get("name").cloned().unwrap_or_default();
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        guard.create_container_calls.fetch_add(1, Ordering::SeqCst);
                        if guard.containers.iter().any(|c| c.name == name) {
                            (
                                "409 Conflict",
                                "application/json",
                                json!({"message": format!("container name '{name}' already in use")}).to_string(),
                            )
                        } else {
                            let seq = guard.next_seq();
                            let cid = format!("cid-{seq:04}");
                            let image = payload
                                .get("Image")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned();
                            let labels: HashMap<String, String> = payload
                                .get("Labels")
                                .and_then(|v| serde_json::from_value(v.clone()).ok())
                                .unwrap_or_default();
                            let host_config =
                                payload.get("HostConfig").cloned().unwrap_or(Value::Null);
                            let mut ports = Vec::new();
                            if let Some(pb) =
                                host_config.get("PortBindings").and_then(Value::as_object)
                            {
                                for (k, bindings) in pb {
                                    if let Some((cp, proto)) = k.split_once('/')
                                        && let Ok(private_port) = cp.parse::<u16>()
                                    {
                                        let public_port = bindings
                                            .as_array()
                                            .and_then(|arr| arr.first())
                                            .and_then(|b| b.get("HostPort"))
                                            .and_then(Value::as_str)
                                            .and_then(|p| p.parse::<u16>().ok());
                                        ports.push(json!({
                                            "PrivatePort": private_port,
                                            "PublicPort": public_port,
                                            "Type": proto,
                                        }));
                                    }
                                }
                            }
                            guard.containers.push(StoredContainer {
                                id: cid.clone(),
                                name,
                                image,
                                state: "created".to_owned(),
                                status: "Created".to_owned(),
                                labels,
                                host_config,
                                ports,
                            });
                            (
                                "201 Created",
                                "application/json",
                                json!({"Id": cid, "Warnings": []}).to_string(),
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
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        guard.start_container_calls.fetch_add(1, Ordering::SeqCst);
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == id || c.name == id)
                        {
                            c.state = "running".to_owned();
                            c.status = "Up 1s".to_owned();
                            ("204 No Content", "application/json", String::new())
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "not found"}).to_string(),
                            )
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
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        guard.stop_container_calls.fetch_add(1, Ordering::SeqCst);
                        if let Some(c) = guard
                            .containers
                            .iter_mut()
                            .find(|c| c.id == id || c.name == id)
                        {
                            if c.state == "exited" {
                                ("304 Not Modified", "application/json", String::new())
                            } else {
                                c.state = "exited".to_owned();
                                c.status = "Exited (0)".to_owned();
                                ("204 No Content", "application/json", String::new())
                            }
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "not found"}).to_string(),
                            )
                        }
                    }
                    ("DELETE", path) if path.starts_with("containers/") => {
                        let id = path.strip_prefix("containers/").unwrap_or("");
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        guard.remove_container_calls.fetch_add(1, Ordering::SeqCst);
                        let before = guard.containers.len();
                        guard.containers.retain(|c| c.id != id && c.name != id);
                        if guard.containers.len() < before {
                            ("204 No Content", "application/json", String::new())
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "not found"}).to_string(),
                            )
                        }
                    }
                    ("GET", "volumes") => {
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let vols: Vec<Value> = guard
                            .volumes
                            .iter()
                            .filter(|v| matches_labels(&v.labels, &label_filters))
                            .map(|v| {
                                json!({
                                    "Name": v.name,
                                    "Driver": v.driver,
                                    "Mountpoint": format!("/var/lib/docker/volumes/{}/_data", v.name),
                                    "CreatedAt": "2026-12-01T00:00:00Z",
                                    "Labels": v.labels,
                                    "Scope": "local",
                                    "Options": {},
                                })
                            })
                            .collect();
                        (
                            "200 OK",
                            "application/json",
                            json!({"Volumes": vols, "Warnings": []}).to_string(),
                        )
                    }
                    ("GET", path) if path.starts_with("volumes/") => {
                        let name = decode_path_segment(path.strip_prefix("volumes/").unwrap_or(""));
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(v) = guard.volumes.iter().find(|v| v.name == name) {
                            (
                                "200 OK",
                                "application/json",
                                json!({
                                    "Name": v.name,
                                    "Driver": v.driver,
                                    "Mountpoint": format!("/var/lib/docker/volumes/{}/_data", v.name),
                                    "CreatedAt": "2026-12-01T00:00:00Z",
                                    "Labels": v.labels,
                                    "Scope": "local",
                                    "Options": {},
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": format!("no such volume: {name}")}).to_string(),
                            )
                        }
                    }
                    ("POST", "volumes/create") => {
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let name = payload
                            .get("Name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let driver = payload
                            .get("Driver")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("local")
                            .to_owned();
                        let labels: HashMap<String, String> = payload
                            .get("Labels")
                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                            .unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if !guard.volumes.iter().any(|v| v.name == name) {
                            guard.volumes.push(StoredVolume {
                                name: name.clone(),
                                driver: driver.clone(),
                                labels: labels.clone(),
                                in_use: false,
                            });
                        }
                        (
                            "201 Created",
                            "application/json",
                            json!({
                                "Name": name,
                                "Driver": driver,
                                "Mountpoint": format!("/var/lib/docker/volumes/{name}/_data"),
                                "CreatedAt": "2026-12-01T00:00:00Z",
                                "Labels": labels,
                                "Scope": "local",
                                "Options": {},
                            })
                            .to_string(),
                        )
                    }
                    ("DELETE", path) if path.starts_with("volumes/") => {
                        let name = decode_path_segment(path.strip_prefix("volumes/").unwrap_or(""));
                        let force = query_map
                            .get("force")
                            .is_some_and(|v| v == "true" || v == "1");
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(pos) = guard.volumes.iter().position(|v| v.name == name) {
                            if guard.volumes[pos].in_use && !force {
                                (
                                    "409 Conflict",
                                    "application/json",
                                    json!({"message": "volume is in use"}).to_string(),
                                )
                            } else {
                                guard.volumes.remove(pos);
                                ("204 No Content", "application/json", String::new())
                            }
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "volume not found"}).to_string(),
                            )
                        }
                    }
                    ("POST", "volumes/prune") => {
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let mut deleted = Vec::new();
                        guard.volumes.retain(|v| {
                            if !v.in_use {
                                deleted.push(v.name.clone());
                                false
                            } else {
                                true
                            }
                        });
                        let reclaimed = (deleted.len() as i64) * 4096;
                        (
                            "200 OK",
                            "application/json",
                            json!({"VolumesDeleted": deleted, "SpaceReclaimed": reclaimed})
                                .to_string(),
                        )
                    }
                    ("GET", "networks") => {
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let nets: Vec<Value> = guard
                            .networks
                            .iter()
                            .filter(|n| matches_labels(&n.labels, &label_filters))
                            .map(|n| {
                                json!({
                                    "Id": n.id,
                                    "Name": n.name,
                                    "Created": "2026-12-01T00:00:00Z",
                                    "Scope": "local",
                                    "Driver": n.driver,
                                    "Internal": n.internal,
                                    "Attachable": n.attachable,
                                    "Containers": n.containers,
                                    "Labels": n.labels,
                                })
                            })
                            .collect();
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_string(&nets).unwrap(),
                        )
                    }
                    ("POST", "networks/create") => {
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let name = payload
                            .get("Name")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let driver = payload
                            .get("Driver")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .unwrap_or("bridge")
                            .to_owned();
                        let internal = payload
                            .get("Internal")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let attachable = payload
                            .get("Attachable")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let labels: HashMap<String, String> = payload
                            .get("Labels")
                            .and_then(|v| serde_json::from_value(v.clone()).ok())
                            .unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if guard.networks.iter().any(|n| n.name == name) {
                            (
                                "409 Conflict",
                                "application/json",
                                json!({"message": format!("network with name {name} already exists")}).to_string(),
                            )
                        } else {
                            let seq = guard.next_seq();
                            let nid = format!("net-{seq:04}");
                            guard.networks.push(StoredNetwork {
                                id: nid.clone(),
                                name,
                                driver,
                                internal,
                                attachable,
                                labels,
                                containers: HashMap::new(),
                            });
                            (
                                "201 Created",
                                "application/json",
                                json!({"Id": nid, "Warning": ""}).to_string(),
                            )
                        }
                    }
                    ("GET", path) if path.starts_with("networks/") => {
                        let id_or_name =
                            decode_path_segment(path.strip_prefix("networks/").unwrap_or(""));
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(n) = guard
                            .networks
                            .iter()
                            .find(|n| n.id == id_or_name || n.name == id_or_name)
                        {
                            (
                                "200 OK",
                                "application/json",
                                json!({
                                    "Id": n.id,
                                    "Name": n.name,
                                    "Created": "2026-12-01T00:00:00Z",
                                    "Scope": "local",
                                    "Driver": n.driver,
                                    "Internal": n.internal,
                                    "Attachable": n.attachable,
                                    "Containers": n.containers,
                                    "Labels": n.labels,
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "network not found"}).to_string(),
                            )
                        }
                    }
                    ("POST", path)
                        if path.starts_with("networks/") && path.ends_with("/connect") =>
                    {
                        let id_or_name = decode_path_segment(
                            path.strip_prefix("networks/")
                                .and_then(|s| s.strip_suffix("/connect"))
                                .unwrap_or(""),
                        );
                        let payload: Value = serde_json::from_slice(body_bytes).unwrap_or_default();
                        let cid = payload
                            .get("Container")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(n) = guard
                            .networks
                            .iter_mut()
                            .find(|n| n.id == id_or_name || n.name == id_or_name)
                        {
                            n.containers.insert(cid.clone(), json!({"Name": cid}));
                            ("200 OK", "application/json", String::new())
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "network not found"}).to_string(),
                            )
                        }
                    }
                    ("DELETE", path) if path.starts_with("networks/") => {
                        let id_or_name =
                            decode_path_segment(path.strip_prefix("networks/").unwrap_or(""));
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if matches!(
                            id_or_name.as_str(),
                            "bridge" | "host" | "none" | "net-bridge" | "net-host" | "net-none"
                        ) {
                            (
                                "403 Forbidden",
                                "application/json",
                                json!({"message": "pre-defined network cannot be deleted"})
                                    .to_string(),
                            )
                        } else {
                            let before = guard.networks.len();
                            guard
                                .networks
                                .retain(|n| n.id != id_or_name && n.name != id_or_name);
                            if guard.networks.len() < before {
                                ("204 No Content", "application/json", String::new())
                            } else {
                                (
                                    "404 Not Found",
                                    "application/json",
                                    json!({"message": "network not found"}).to_string(),
                                )
                            }
                        }
                    }
                    ("POST", "networks/prune") => {
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let mut deleted = Vec::new();
                        guard.networks.retain(|n| {
                            let builtin = matches!(n.name.as_str(), "bridge" | "host" | "none");
                            if !builtin && n.containers.is_empty() {
                                deleted.push(n.name.clone());
                                false
                            } else {
                                true
                            }
                        });
                        (
                            "200 OK",
                            "application/json",
                            json!({"NetworksDeleted": deleted}).to_string(),
                        )
                    }
                    ("GET", "images/json") => {
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let imgs: Vec<Value> = guard
                            .images
                            .iter()
                            .map(|img| {
                                json!({
                                    "Id": img.id,
                                    "ParentId": "",
                                    "RepoTags": img.repo_tags,
                                    "RepoDigests": [],
                                    "Created": img.created,
                                    "Size": img.size,
                                    "SharedSize": 0,
                                    "Labels": {},
                                    "Containers": if img.in_use { 1 } else { 0 },
                                })
                            })
                            .collect();
                        (
                            "200 OK",
                            "application/json",
                            serde_json::to_string(&imgs).unwrap(),
                        )
                    }
                    ("GET", path) if path.starts_with("images/") && path.ends_with("/json") => {
                        let raw_name = path
                            .strip_prefix("images/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        let img_name = decode_path_segment(raw_name);
                        let guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(img) = guard.images.iter().find(|i| {
                            i.id == img_name || i.repo_tags.iter().any(|t| t == &img_name)
                        }) {
                            (
                                "200 OK",
                                "application/json",
                                json!({
                                    "Id": img.id,
                                    "RepoTags": img.repo_tags,
                                    "RepoDigests": [],
                                    "Created": "2026-12-01T00:00:00Z",
                                    "Size": img.size,
                                })
                                .to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "No such image"}).to_string(),
                            )
                        }
                    }
                    ("POST", "images/create") => {
                        let from_image = query_map.get("fromImage").cloned().unwrap_or_default();
                        let tag = query_map.get("tag").cloned().unwrap_or_default();
                        let full_tag = if tag.is_empty() || from_image.contains('@') {
                            from_image.clone()
                        } else {
                            format!("{from_image}:{tag}")
                        };
                        let delay = {
                            let mut guard = st.lock().unwrap();
                            guard.http_hits.fetch_add(1, Ordering::SeqCst);
                            guard.create_image_calls.fetch_add(1, Ordering::SeqCst);
                            let cur = guard.pull_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                            guard.max_pull_in_flight.fetch_max(cur, Ordering::SeqCst);
                            if let Some(hdr) = registry_auth_hdr.take() {
                                guard.captured_registry_auth.push(hdr);
                            }
                            guard.pull_delay
                        };
                        if let Some(d) = delay {
                            tokio::time::sleep(d).await;
                        }
                        let mut guard = st.lock().unwrap();
                        guard.pull_in_flight.fetch_sub(1, Ordering::SeqCst);
                        if full_tag.contains("error-secret") {
                            let err_json = json!({
                                "error": "Get \"https://robot:supersecret_pull_pw@registry.example.com/v2/\": unauthorized token=ghp_leak123456"
                            })
                            .to_string();
                            ("200 OK", "application/json", format!("{err_json}\n"))
                        } else {
                            let digest = sha256_hex(full_tag.as_bytes());
                            let img_id = format!("sha256:{}", &digest[..16]);
                            if !guard.images.iter().any(|i| i.repo_tags.contains(&full_tag)) {
                                guard.images.push(StoredImage {
                                    id: img_id,
                                    repo_tags: vec![full_tag.clone()],
                                    size: 12_345_678,
                                    created: 1_733_000_000,
                                    in_use: false,
                                });
                            }
                            let c1 =
                                json!({"status": format!("Pulling from {full_tag}")}).to_string();
                            let c2 =
                                json!({"status": "Status: Downloaded newer image"}).to_string();
                            ("200 OK", "application/json", format!("{c1}\n{c2}\n"))
                        }
                    }
                    ("DELETE", path) if path.starts_with("images/") => {
                        let raw_id = path.strip_prefix("images/").unwrap_or("");
                        let img_id = decode_path_segment(raw_id);
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(pos) = guard.images.iter().position(|i| {
                            i.id == img_id || i.repo_tags.iter().any(|t| t == &img_id)
                        }) {
                            let removed = guard.images.remove(pos);
                            (
                                "200 OK",
                                "application/json",
                                json!([{"Deleted": removed.id}]).to_string(),
                            )
                        } else {
                            (
                                "404 Not Found",
                                "application/json",
                                json!({"message": "No such image"}).to_string(),
                            )
                        }
                    }
                    ("POST", "images/prune") => {
                        let dangling_only = query_map
                            .get("filters")
                            .and_then(|f| serde_json::from_str::<Value>(f).ok())
                            .and_then(|v| {
                                v.get("dangling")
                                    .and_then(Value::as_array)
                                    .and_then(|a| a.first())
                                    .and_then(Value::as_str)
                                    .map(|s| s == "true" || s == "1")
                            })
                            .unwrap_or(true);
                        let mut guard = st.lock().unwrap();
                        guard.http_hits.fetch_add(1, Ordering::SeqCst);
                        let mut deleted = Vec::new();
                        let mut reclaimed: i64 = 0;
                        guard.images.retain(|img| {
                            let is_dangling = img.repo_tags.is_empty();
                            let should_prune = !img.in_use && (!dangling_only || is_dangling);
                            if should_prune {
                                reclaimed += img.size;
                                deleted.push(json!({"Deleted": img.id}));
                                false
                            } else {
                                true
                            }
                        });
                        (
                            "200 OK",
                            "application/json",
                            json!({"ImagesDeleted": deleted, "SpaceReclaimed": reclaimed})
                                .to_string(),
                        )
                    }
                    _ => {
                        let _ = pct_decode(query_raw);
                        (
                            "404 Not Found",
                            "application/json",
                            json!({"message": "route not found"}).to_string(),
                        )
                    }
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    (addr, state)
}

fn build_dispatcher(
    addr: SocketAddr,
    allowed_volume_roots: Vec<PathBuf>,
) -> (
    AgentDispatcher,
    mpsc::Sender<common::TunnelFrame>,
    StreamRegistry,
) {
    let mut cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            "k8sa_00000000-0000-0000-0000-000000000001_testsecret",
        ),
        ("AGENT_HOSTNAME", "edge-docker-stacks-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    cfg.allowed_volume_roots = allowed_volume_roots;
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(30))
            .unwrap();
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();
    (dispatcher, tx, streams)
}

fn sample_service(image: &str, replicas: u16) -> DockerStackServiceSpec {
    DockerStackServiceSpec {
        image: image.to_owned(),
        command: vec![
            "nginx".to_owned(),
            "-g".to_owned(),
            "daemon off;".to_owned(),
        ],
        environment: BTreeMap::from([("APP_ENV".to_owned(), "production".to_owned())]),
        ports: vec![DockerPortPublishSpec {
            host_ip: None,
            host_port: Some(8080),
            container_port: 80,
            protocol: "tcp".to_owned(),
        }],
        volumes: vec![DockerMountSpec {
            kind: DockerMountKind::Volume,
            source: "web_data".to_owned(),
            target: "/usr/share/nginx/html".to_owned(),
            read_only: true,
        }],
        networks: vec!["frontend".to_owned()],
        restart_policy: Some("unless-stopped".to_owned()),
        replicas,
        labels: BTreeMap::from([("tier".to_owned(), "web".to_owned())]),
        memory_limit_bytes: Some(256 * 1024 * 1024),
        nano_cpus: Some(500_000_000),
    }
}

#[tokio::test]
async fn class1_bind_mount_fail_closed_empty_roots_outside_root_and_symlink_escape() {
    let (addr, engine) = spawn_mock_docker_engine().await;
    let (dispatcher_empty, tx, streams) = build_dispatcher(addr, Vec::new());

    let mut bind_spec = DockerStackSpec::default();
    let mut svc = sample_service("nginx:1.27", 1);
    svc.volumes = vec![DockerMountSpec {
        kind: DockerMountKind::Bind,
        source: "/opt/acme/html".to_owned(),
        target: "/usr/share/nginx/html".to_owned(),
        read_only: true,
    }];
    svc.networks.clear();
    bind_spec.services.insert("web".to_owned(), svc);
    let spec_sha = sha256_hex(&serde_json::to_vec(&bind_spec).unwrap());

    // 1. Empty AGENT_ALLOWED_VOLUME_ROOTS must reject with InvalidInput and make 0 Docker HTTP calls.
    let resp = dispatcher_empty
        .handle_command_with_context(
            1,
            AgentCommand::DeployDockerStack {
                stack_name: "bind-app".to_owned(),
                spec_sha256: spec_sha.clone(),
                spec: bind_spec.clone(),
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    match resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InvalidInput);
            assert!(
                message.contains("AGENT_ALLOWED_VOLUME_ROOTS"),
                "expected AGENT_ALLOWED_VOLUME_ROOTS message, got: {message}"
            );
        }
        other => panic!("expected InvalidInput for empty allowed_volume_roots, got {other:?}"),
    }
    assert_eq!(engine.lock().unwrap().http_hits.load(Ordering::SeqCst), 0);

    // 2. Non-empty allowed_volume_roots still rejects paths outside root or system paths with 0 Docker HTTP calls.
    let (dispatcher_scoped, tx2, streams2) =
        build_dispatcher(addr, vec![PathBuf::from("/opt/acme")]);
    let mut escape_spec = bind_spec.clone();
    escape_spec.services.get_mut("web").unwrap().volumes[0].source =
        "/opt/other/secrets".to_owned();
    let escape_sha = sha256_hex(&serde_json::to_vec(&escape_spec).unwrap());
    let resp_outside = dispatcher_scoped
        .handle_command_with_context(
            2,
            AgentCommand::DeployDockerStack {
                stack_name: "bind-app".to_owned(),
                spec_sha256: escape_sha,
                spec: escape_spec,
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx2,
            &streams2,
        )
        .await;
    assert!(matches!(
        resp_outside,
        AgentResponse::Error {
            code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
            ..
        }
    ));
    assert_eq!(engine.lock().unwrap().http_hits.load(Ordering::SeqCst), 0);

    // 3. Direct path_jail::validate_contained_path real filesystem + symlink escape check.
    let tmp = TempDirGuard::new("m2b_bind_jail");
    let allowed = tmp.path().join("allowed");
    let inside = allowed.join("site");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&inside).unwrap();
    fs::create_dir_all(&outside).unwrap();

    let ok_path = validate_contained_path(
        &inside,
        std::slice::from_ref(&allowed),
        "AGENT_ALLOWED_VOLUME_ROOTS",
    );
    assert!(ok_path.is_ok(), "expected contained path ok: {ok_path:?}");
    let out_err = validate_contained_path(
        &outside,
        std::slice::from_ref(&allowed),
        "AGENT_ALLOWED_VOLUME_ROOTS",
    )
    .unwrap_err();
    assert_eq!(out_err.error_code(), ErrorCode::Forbidden);

    #[cfg(unix)]
    {
        let sym = allowed.join("escape_link");
        std::os::unix::fs::symlink(&outside, &sym).unwrap();
        let sym_err = validate_contained_path(
            &sym,
            std::slice::from_ref(&allowed),
            "AGENT_ALLOWED_VOLUME_ROOTS",
        )
        .unwrap_err();
        assert_eq!(sym_err.error_code(), ErrorCode::Forbidden);
    }
}

#[tokio::test]
async fn class2_ephemeral_credentials_sent_in_header_scrubbed_on_error_and_never_written() {
    let (addr, engine) = spawn_mock_docker_engine().await;
    let (dispatcher, tx, streams) = build_dispatcher(addr, Vec::new());

    let auth = EphemeralRegistryAuth {
        server_address: "registry.example.com".to_owned(),
        username: Some("ci-bot".to_owned()),
        secret: Zeroizing::new("ephemeral_secret_xyz_99".to_owned()),
        tls_verify: true,
    };

    let pulled = dispatcher
        .handle_command_with_context(
            10,
            AgentCommand::PullDockerImage {
                image: "registry.example.com/team/api:1.0".to_owned(),
                registry: Some(auth.clone()),
            },
            tx.clone(),
            &streams,
        )
        .await;
    match pulled {
        AgentResponse::DockerImagePulled(dto) => {
            assert!(
                dto.repo_tags
                    .contains(&"registry.example.com/team/api:1.0".to_owned())
            );
        }
        other => panic!("expected DockerImagePulled, got {other:?}"),
    }

    // Verify X-Registry-Auth header decoded to DockerCredentials with exact in-memory secret.
    {
        let guard = engine.lock().unwrap();
        assert_eq!(guard.captured_registry_auth.len(), 1);
        let decoded_bytes = B64.decode(&guard.captured_registry_auth[0]).unwrap();
        let creds: DockerCredentials = serde_json::from_slice(&decoded_bytes).unwrap();
        assert_eq!(creds.username.as_deref(), Some("ci-bot"));
        assert_eq!(creds.password.as_deref(), Some("ephemeral_secret_xyz_99"));
        assert_eq!(creds.serveraddress.as_deref(), Some("registry.example.com"));
    }

    // Verify stream error containing credential/token is scrubbed by InStreamRedactor.
    let err_pull = dispatcher
        .handle_command_with_context(
            11,
            AgentCommand::PullDockerImage {
                image: "registry.example.com/team/error-secret:1.0".to_owned(),
                registry: Some(auth),
            },
            tx.clone(),
            &streams,
        )
        .await;
    match err_pull {
        AgentResponse::Error { message, .. } => {
            assert!(
                !message.contains("supersecret_pull_pw") && !message.contains("ghp_leak123456"),
                "secret leaked in error message: {message}"
            );
            assert!(
                message.contains("[REDACTED]"),
                "expected redaction: {message}"
            );
        }
        other => panic!("expected redacted Error, got {other:?}"),
    }

    // Verify SSRF blocks IMDS IP even in test-support mode.
    let ssrf_pull = dispatcher
        .handle_command_with_context(
            12,
            AgentCommand::PullDockerImage {
                image: "169.254.169.254/team/api:1.0".to_owned(),
                registry: Some(EphemeralRegistryAuth {
                    server_address: "169.254.169.254".to_owned(),
                    username: Some("u".to_owned()),
                    secret: Zeroizing::new("s".to_owned()),
                    tls_verify: false,
                }),
            },
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        ssrf_pull,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // Verify DNS rebinding IP guard rejects IMDS, loopback, RFC1918, ULA, and empty results.
    assert!(check_resolved_registry_ips("evil.registry.test", &[]).is_err());
    for blocked_ip in [
        "169.254.169.254",
        "127.0.0.1",
        "10.0.0.5",
        "172.16.1.2",
        "192.168.1.10",
        "fd00:ec2::254",
    ] {
        let addr: SocketAddr = format!(
            "{}:443",
            if blocked_ip.contains(':') {
                format!("[{blocked_ip}]")
            } else {
                blocked_ip.to_owned()
            }
        )
        .parse()
        .unwrap();
        assert!(
            check_resolved_registry_ips("evil.registry.test", &[addr]).is_err(),
            "expected SSRF rejection for {blocked_ip}"
        );
    }
    let ok_public: SocketAddr = "151.101.1.1:443".parse::<SocketAddr>().unwrap();
    let _: IpAddr = ok_public.ip();
    assert!(check_resolved_registry_ips("ghcr.io", &[ok_public]).is_ok());
}

#[tokio::test]
async fn class3_stack_deploy_idempotent_scale_inspect_remove_and_resources_e2e() {
    let (addr, engine) = spawn_mock_docker_engine().await;
    let (dispatcher, tx, streams) = build_dispatcher(addr, Vec::new());

    // 1. Deploy stack with 2 services (web replicas=2, worker replicas=1), network + volume + registry auth.
    let mut spec = DockerStackSpec::default();
    spec.services.insert(
        "web".to_owned(),
        sample_service("registry.example.com/app/web:1.0", 2),
    );
    let mut worker = sample_service("alpine:3.20", 1);
    worker.ports.clear();
    worker.volumes.clear();
    spec.services.insert("worker".to_owned(), worker);
    spec.volumes
        .insert("web_data".to_owned(), DockerStackVolumeSpec::default());
    spec.networks
        .insert("frontend".to_owned(), DockerStackNetworkSpec::default());
    let spec_sha = sha256_hex(&serde_json::to_vec(&spec).unwrap());

    let deployed = dispatcher
        .handle_command_with_context(
            20,
            AgentCommand::DeployDockerStack {
                stack_name: "prod-web".to_owned(),
                spec_sha256: spec_sha.clone(),
                spec: spec.clone(),
                registries: vec![EphemeralRegistryAuth {
                    server_address: "registry.example.com".to_owned(),
                    username: Some("deploy".to_owned()),
                    secret: Zeroizing::new("stack_reg_secret".to_owned()),
                    tls_verify: true,
                }],
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    match deployed {
        AgentResponse::DockerStackDeployed(rep) => {
            assert_eq!(rep.stack_name, "prod-web");
            assert_eq!(rep.spec_sha256, spec_sha);
            assert_eq!(rep.status, "running");
            assert_eq!(rep.services.len(), 2);
            let web_st = rep.services.iter().find(|s| s.name == "web").unwrap();
            assert_eq!(web_st.desired_replicas, 2);
            assert_eq!(web_st.running_replicas, 2);
            assert_eq!(web_st.container_ids.len(), 2);
        }
        other => panic!("expected DockerStackDeployed, got {other:?}"),
    }

    // Verify labels, HostConfig security invariants, stack-scoped volume & network on engine.
    {
        let guard = engine.lock().unwrap();
        assert_eq!(guard.containers.len(), 3);
        assert!(guard.volumes.iter().any(|v| {
            v.name == "prod-web_web_data"
                && v.labels.get("com.k8sagents.stack").map(String::as_str) == Some("prod-web")
        }));
        assert!(guard.networks.iter().any(|n| {
            n.name == "prod-web_frontend"
                && n.labels.get("com.k8sagents.stack").map(String::as_str) == Some("prod-web")
        }));
        for c in &guard.containers {
            assert_eq!(
                c.labels.get("com.k8sagents.managed").map(String::as_str),
                Some("true")
            );
            assert_eq!(
                c.labels.get("com.k8sagents.stack").map(String::as_str),
                Some("prod-web")
            );
            assert_eq!(
                c.labels.get("com.k8sagents.stack_hash").map(String::as_str),
                Some(spec_sha.as_str())
            );
            assert!(c.labels.contains_key("com.k8sagents.service"));
            assert!(c.labels.contains_key("com.k8sagents.spec_hash"));
            assert_eq!(c.host_config["Privileged"], json!(false));
            assert_ne!(c.host_config["NetworkMode"], json!("host"));
            assert!(c.host_config.get("PidMode").is_none() || c.host_config["PidMode"].is_null());
            assert!(c.host_config.get("IpcMode").is_none() || c.host_config["IpcMode"].is_null());
            assert!(c.host_config.get("CapAdd").is_none() || c.host_config["CapAdd"].is_null());
        }
        guard.reset_counters();
    }

    // 2. Idempotent re-deploy skips unchanged containers & images.
    let redeploy = dispatcher
        .handle_command_with_context(
            21,
            AgentCommand::DeployDockerStack {
                stack_name: "prod-web".to_owned(),
                spec_sha256: spec_sha.clone(),
                spec: spec.clone(),
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(redeploy, AgentResponse::DockerStackDeployed(r) if r.status == "running"));
    {
        let guard = engine.lock().unwrap();
        assert_eq!(guard.create_container_calls.load(Ordering::SeqCst), 0);
        assert_eq!(guard.stop_container_calls.load(Ordering::SeqCst), 0);
        assert_eq!(guard.create_image_calls.load(Ordering::SeqCst), 0);
    }

    // 3. Scale down web 2 -> 1 and remove orphan service worker -> keeps web-1 untouched!
    let web1_id_before = engine
        .lock()
        .unwrap()
        .containers
        .iter()
        .find(|c| c.name == "prod-web-web-1")
        .unwrap()
        .id
        .clone();
    let mut scaled_spec = spec.clone();
    scaled_spec.services.remove("worker");
    scaled_spec.services.get_mut("web").unwrap().replicas = 1;
    let scaled_sha = sha256_hex(&serde_json::to_vec(&scaled_spec).unwrap());
    let scaled_resp = dispatcher
        .handle_command_with_context(
            22,
            AgentCommand::DeployDockerStack {
                stack_name: "prod-web".to_owned(),
                spec_sha256: scaled_sha.clone(),
                spec: scaled_spec,
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    match scaled_resp {
        AgentResponse::DockerStackDeployed(rep) => {
            assert_eq!(rep.status, "running");
            assert_eq!(rep.services.len(), 1);
            assert_eq!(rep.services[0].desired_replicas, 1);
            assert_eq!(rep.services[0].running_replicas, 1);
            assert_eq!(rep.services[0].container_ids, vec![web1_id_before.clone()]);
        }
        other => panic!("expected scaled DockerStackDeployed, got {other:?}"),
    }
    assert_eq!(engine.lock().unwrap().containers.len(), 1);

    // 4. InspectDockerStack returns live status and detects degraded state when container stops.
    let inspected_ok = dispatcher
        .handle_command_with_context(
            23,
            AgentCommand::InspectDockerStack {
                stack_name: "prod-web".to_owned(),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(inspected_ok, AgentResponse::DockerStackInspected(r) if r.status == "running")
    );

    engine.lock().unwrap().containers[0].state = "exited".to_owned();
    let inspected_deg = dispatcher
        .handle_command_with_context(
            24,
            AgentCommand::InspectDockerStack {
                stack_name: "prod-web".to_owned(),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(inspected_deg, AgentResponse::DockerStackInspected(r) if r.status == "stopped" || r.status == "degraded")
    );

    // 5. RemoveDockerStack { remove_volumes: false } keeps volume; re-deploy + remove_volumes: true deletes it.
    let removed_keep = dispatcher
        .handle_command_with_context(
            25,
            AgentCommand::RemoveDockerStack {
                stack_name: "prod-web".to_owned(),
                remove_volumes: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert_eq!(
        removed_keep,
        AgentResponse::DockerStackRemoved {
            stack_name: "prod-web".to_owned(),
            removed_containers: 1,
            removed_networks: 1,
            removed_volumes: 0,
        }
    );
    assert_eq!(engine.lock().unwrap().volumes.len(), 1);

    // Re-deploy and remove with remove_volumes = true.
    let _ = dispatcher
        .handle_command_with_context(
            26,
            AgentCommand::DeployDockerStack {
                stack_name: "prod-web".to_owned(),
                spec_sha256: spec_sha.clone(),
                spec,
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    let removed_all = dispatcher
        .handle_command_with_context(
            27,
            AgentCommand::RemoveDockerStack {
                stack_name: "prod-web".to_owned(),
                remove_volumes: true,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert_eq!(
        removed_all,
        AgentResponse::DockerStackRemoved {
            stack_name: "prod-web".to_owned(),
            removed_containers: 3,
            removed_networks: 1,
            removed_volumes: 1,
        }
    );
    assert!(engine.lock().unwrap().volumes.is_empty());

    // 6. Volumes CRUD + Prune.
    assert!(matches!(
        dispatcher
            .handle_command_with_context(
                30,
                AgentCommand::CreateDockerVolume {
                    name: "app-vol".to_owned(),
                    driver: Some("local".to_owned()),
                    labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
                },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::DockerVolumeCreated(v) if v.name == "app-vol"
    ));
    assert!(matches!(
        dispatcher
            .handle_command_with_context(31, AgentCommand::ListDockerVolumes, tx.clone(), &streams)
            .await,
        AgentResponse::DockerVolumes { volumes: vs, .. } if vs.len() == 1
    ));
    assert!(matches!(
        dispatcher
            .handle_command_with_context(32, AgentCommand::PruneDockerVolumes, tx.clone(), &streams)
            .await,
        AgentResponse::DockerPruned(r) if r.removed_count == 1
    ));
    let _ = dispatcher
        .handle_command_with_context(
            33,
            AgentCommand::CreateDockerVolume {
                name: "del-vol".to_owned(),
                driver: None,
                labels: BTreeMap::new(),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert_eq!(
        dispatcher
            .handle_command_with_context(
                34,
                AgentCommand::RemoveDockerVolume {
                    name: "del-vol".to_owned(),
                    force: false
                },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::DockerVolumeRemoved {
            name: "del-vol".to_owned()
        }
    );

    // 7. Networks CRUD + Prune.
    assert!(matches!(
        dispatcher
            .handle_command_with_context(
                40,
                AgentCommand::CreateDockerNetwork {
                    name: "app-net".to_owned(),
                    driver: Some("bridge".to_owned()),
                    internal: true,
                    attachable: false,
                    labels: BTreeMap::new(),
                },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::DockerNetworkCreated(n) if n.name == "app-net" && n.internal
    ));
    assert!(matches!(
        dispatcher
            .handle_command_with_context(41, AgentCommand::ListDockerNetworks, tx.clone(), &streams)
            .await,
        AgentResponse::DockerNetworks { networks: ns, .. } if ns.iter().any(|n| n.name == "app-net")
    ));
    assert_eq!(
        dispatcher
            .handle_command_with_context(
                42,
                AgentCommand::RemoveDockerNetwork {
                    id_or_name: "app-net".to_owned()
                },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::DockerNetworkRemoved {
            id_or_name: "app-net".to_owned()
        }
    );
    let _ = dispatcher
        .handle_command_with_context(
            43,
            AgentCommand::CreateDockerNetwork {
                name: "prune-net".to_owned(),
                driver: None,
                internal: false,
                attachable: true,
                labels: BTreeMap::new(),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        dispatcher
            .handle_command_with_context(44, AgentCommand::PruneDockerNetworks, tx.clone(), &streams)
            .await,
        AgentResponse::DockerPruned(r) if r.removed_count == 1
    ));

    // 8. Images List + Pull + Remove + Prune.
    assert!(matches!(
        dispatcher
            .handle_command_with_context(50, AgentCommand::ListDockerImages, tx.clone(), &streams)
            .await,
        AgentResponse::DockerImages { images: imgs, .. } if imgs.len() == 2
    ));
    assert!(matches!(
        dispatcher
            .handle_command_with_context(
                51,
                AgentCommand::RemoveDockerImage {
                    image_id: "alpine:3.20".to_owned(),
                    force: false
                },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::DockerImageRemoved { .. }
    ));
    assert!(matches!(
        dispatcher
            .handle_command_with_context(
                52,
                AgentCommand::PruneDockerImages {
                    dangling_only: false
                },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::DockerPruned(r) if r.removed_count >= 1
    ));
}

#[tokio::test]
async fn class3_semaphore_bounds_concurrent_pulls_to_two_and_unavailable_fails_closed() {
    let (addr, engine) = spawn_mock_docker_engine().await;
    engine.lock().unwrap().pull_delay = Some(Duration::from_millis(120));
    let (dispatcher, tx, streams) = build_dispatcher(addr, Vec::new());
    let dispatcher = Arc::new(dispatcher);

    let mut set = JoinSet::new();
    for i in 0..4 {
        let disp = Arc::clone(&dispatcher);
        let tx_c = tx.clone();
        let st_c = streams.clone();
        set.spawn(async move {
            disp.handle_command_with_context(
                100 + i,
                AgentCommand::PullDockerImage {
                    image: format!("ghcr.io/acme/svc-{i}:1.0"),
                    registry: None,
                },
                tx_c,
                &st_c,
            )
            .await
        });
    }
    while let Some(res) = set.join_next().await {
        let resp = res.unwrap();
        assert!(
            matches!(resp, AgentResponse::DockerImagePulled(_)),
            "got {resp:?}"
        );
    }
    let max_in_flight = engine
        .lock()
        .unwrap()
        .max_pull_in_flight
        .load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&max_in_flight),
        "expected Semaphore(2) max_in_flight in 1..=2, got {max_in_flight}"
    );

    // Unavailable DockerOps fails closed cleanly across all commands.
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            "k8sa_00000000-0000-0000-0000-000000000001_testsecret",
        ),
        ("AGENT_HOSTNAME", "bare-metal"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    let unavail = AgentDispatcher::from_config_with_docker(&cfg, DockerOps::unavailable());
    for cmd in [
        AgentCommand::InspectDockerStack {
            stack_name: "s".to_owned(),
        },
        AgentCommand::RemoveDockerStack {
            stack_name: "s".to_owned(),
            remove_volumes: false,
        },
        AgentCommand::ListDockerVolumes,
        AgentCommand::ListDockerNetworks,
        AgentCommand::ListDockerImages,
    ] {
        let resp = unavail
            .handle_command_with_context(200, cmd, tx.clone(), &streams)
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::AgentUnreachable,
                ..
            }
        ));
    }
}

#[tokio::test]
async fn class2_ssrf_unauth_mismatched_auth_and_label_poisoning_regressions() {
    let (addr, engine) = spawn_mock_docker_engine().await;
    let (dispatcher, tx, streams) = build_dispatcher(addr, Vec::new());

    // (a) Unauthenticated PullDockerImage against SSRF targets fails closed with 0 HTTP hits.
    for blocked_img in [
        "169.254.169.254/latest/meta-data:1",
        "10.0.0.5:5000/team/api:1.0",
        "[fd00:ec2::254]/x:1",
        "[fd00:ec2::254]:5000/app:1",
        "metadata.google.internal/x:1",
        "localhost/x:1",
    ] {
        let resp = dispatcher
            .handle_command_with_context(
                301,
                AgentCommand::PullDockerImage {
                    image: blocked_img.to_owned(),
                    registry: None,
                },
                tx.clone(),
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
            "expected InvalidInput for unauth blocked image '{blocked_img}', got {resp:?}"
        );
    }

    // (a2) DeployDockerStack with registries=[] referencing SSRF image hosts fails closed with 0 HTTP hits.
    for blocked_img in [
        "169.254.169.254/latest/meta-data:1",
        "[fd00:ec2::254]/x:1",
        "metadata.google.internal/x:1",
    ] {
        let mut bad_spec = DockerStackSpec::default();
        let mut svc = sample_service(blocked_img, 1);
        svc.ports.clear();
        svc.volumes.clear();
        svc.networks.clear();
        bad_spec.services.insert("web".to_owned(), svc);
        let sha = sha256_hex(&serde_json::to_vec(&bad_spec).unwrap());
        let resp = dispatcher
            .handle_command_with_context(
                302,
                AgentCommand::DeployDockerStack {
                    stack_name: "ssrf-stack".to_owned(),
                    spec_sha256: sha,
                    spec: bad_spec,
                    registries: Vec::new(),
                    allow_existing_volumes: false,
                    allow_privileged_ports: false,
                },
                tx.clone(),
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
            "expected InvalidInput for unauth stack image '{blocked_img}', got {resp:?}"
        );
    }

    // (b) Mismatched image host/port vs registry auth, and http:// with tls_verify=true, fail closed with 0 HTTP hits.
    let mismatch_cases = [
        (
            "ghcr.io/acme/app:1.0",
            EphemeralRegistryAuth {
                server_address: "https://registry.example.com".to_owned(),
                username: Some("bot".to_owned()),
                secret: Zeroizing::new("never_send_secret_1".to_owned()),
                tls_verify: true,
            },
        ),
        (
            "registry.example.com:5000/acme/app:1.0",
            EphemeralRegistryAuth {
                server_address: "https://registry.example.com".to_owned(),
                username: Some("bot".to_owned()),
                secret: Zeroizing::new("never_send_secret_2".to_owned()),
                tls_verify: true,
            },
        ),
        (
            "registry.example.com/acme/app:1.0",
            EphemeralRegistryAuth {
                server_address: "http://registry.example.com".to_owned(),
                username: Some("bot".to_owned()),
                secret: Zeroizing::new("never_send_secret_3".to_owned()),
                tls_verify: true,
            },
        ),
    ];
    for (img, auth) in mismatch_cases {
        let resp = dispatcher
            .handle_command_with_context(
                303,
                AgentCommand::PullDockerImage {
                    image: img.to_owned(),
                    registry: Some(auth),
                },
                tx.clone(),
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
            "expected InvalidInput for '{img}', got {resp:?}"
        );
    }

    // (c1) Standalone CreateDockerVolume / CreateDockerNetwork / DeployDockerStack reject com.k8sagents.* labels.
    for bad_key in ["com.k8sagents.stack", "COM.K8SAGENTS.MANAGED"] {
        let vol_resp = dispatcher
            .handle_command_with_context(
                304,
                AgentCommand::CreateDockerVolume {
                    name: "poison-vol".to_owned(),
                    driver: Some("local".to_owned()),
                    labels: BTreeMap::from([(bad_key.to_owned(), "prod-sec".to_owned())]),
                },
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(
            vol_resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));

        let net_resp = dispatcher
            .handle_command_with_context(
                305,
                AgentCommand::CreateDockerNetwork {
                    name: "poison-net".to_owned(),
                    driver: Some("bridge".to_owned()),
                    internal: false,
                    attachable: false,
                    labels: BTreeMap::from([(bad_key.to_owned(), "prod-sec".to_owned())]),
                },
                tx.clone(),
                &streams,
            )
            .await;
        assert!(matches!(
            net_resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    let mut poison_stack = DockerStackSpec::default();
    let mut poison_svc = sample_service("alpine:3.20", 1);
    poison_svc.ports.clear();
    poison_svc.volumes.clear();
    poison_svc.networks.clear();
    poison_svc
        .labels
        .insert("com.k8sagents.managed".to_owned(), "false".to_owned());
    poison_stack.services.insert("web".to_owned(), poison_svc);
    let poison_sha = sha256_hex(&serde_json::to_vec(&poison_stack).unwrap());
    let poison_deploy = dispatcher
        .handle_command_with_context(
            306,
            AgentCommand::DeployDockerStack {
                stack_name: "poison-stack".to_owned(),
                spec_sha256: poison_sha,
                spec: poison_stack,
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        poison_deploy,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // All rejections above must happen before ANY call reaches the Docker Engine.
    {
        let guard = engine.lock().unwrap();
        assert_eq!(guard.http_hits.load(Ordering::SeqCst), 0);
        assert!(guard.captured_registry_auth.is_empty());
    }

    // (c2) RemoveDockerStack requires BOTH com.k8sagents.managed=true AND com.k8sagents.stack=<stack>.
    let mut sec_spec = DockerStackSpec::default();
    let mut sec_svc = sample_service("alpine:3.20", 1);
    sec_svc.ports.clear();
    sec_svc.volumes.clear();
    sec_spec.services.insert("app".to_owned(), sec_svc);
    sec_spec
        .volumes
        .insert("managed_vol".to_owned(), DockerStackVolumeSpec::default());
    sec_spec
        .networks
        .insert("frontend".to_owned(), DockerStackNetworkSpec::default());
    let sec_sha = sha256_hex(&serde_json::to_vec(&sec_spec).unwrap());
    let dep = dispatcher
        .handle_command_with_context(
            307,
            AgentCommand::DeployDockerStack {
                stack_name: "prod-sec".to_owned(),
                spec_sha256: sec_sha,
                spec: sec_spec,
                registries: Vec::new(),
                allow_existing_volumes: false,
                allow_privileged_ports: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(dep, AgentResponse::DockerStackDeployed(_)));

    // Inject unmanaged volume & network carrying com.k8sagents.stack=prod-sec WITHOUT com.k8sagents.managed=true.
    {
        let mut guard = engine.lock().unwrap();
        guard.volumes.push(StoredVolume {
            name: "unmanaged-user-vol".to_owned(),
            driver: "local".to_owned(),
            labels: HashMap::from([("com.k8sagents.stack".to_owned(), "prod-sec".to_owned())]),
            in_use: false,
        });
        guard.networks.push(StoredNetwork {
            id: "net-unmanaged".to_owned(),
            name: "unmanaged-user-net".to_owned(),
            driver: "bridge".to_owned(),
            internal: false,
            attachable: false,
            labels: HashMap::from([("com.k8sagents.stack".to_owned(), "prod-sec".to_owned())]),
            containers: HashMap::new(),
        });
    }

    let removed = dispatcher
        .handle_command_with_context(
            308,
            AgentCommand::RemoveDockerStack {
                stack_name: "prod-sec".to_owned(),
                remove_volumes: true,
            },
            tx,
            &streams,
        )
        .await;
    assert_eq!(
        removed,
        AgentResponse::DockerStackRemoved {
            stack_name: "prod-sec".to_owned(),
            removed_containers: 1,
            removed_networks: 1,
            removed_volumes: 1,
        }
    );

    let guard = engine.lock().unwrap();
    assert!(
        guard.volumes.iter().any(|v| v.name == "unmanaged-user-vol"),
        "unmanaged volume without com.k8sagents.managed=true must NOT be deleted"
    );
    assert!(
        guard
            .networks
            .iter()
            .any(|n| n.name == "unmanaged-user-net"),
        "unmanaged network without com.k8sagents.managed=true must NOT be deleted"
    );
}
