#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Stage 6 Track 3A — Wave 3A-1 security & code-review regression tests (P1-2, P1-3, P1-5, P1-6, P2).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    AgentCommand, AgentResponse, ApplyHostNginxVhostRequest, DEPLOY_IMAGE_PREFIX, DeployBuildKind,
    DeployReleaseStatus, DeploySlot, DeployVolumeBinding, ErrorCode, FrameKind,
    GitDeployBuildRequest, GitDeployRollbackRequest, GitDeployTeardownRequest, HealthcheckKind,
    IssueNginxTlsCertRequest, NginxReverseProxySpec, STREAM_OUTPUT_CHANNEL_CAP, StreamOutputChunk,
    TUNNEL_PROTOCOL_VERSION, TunnelFrame, ValidatedUnitName, generate_ca_cert,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::config::child_env::MAX_TAIL_STREAMS;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::git_deploy::nginx_proxy::{has_managed_vhost_marker, render_managed_app_vhost};
use k8s_agent::sysops::nginx_dns::{
    extract_nginx_upstream_targets, validate_resolved_upstream_addrs,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("k8sagent-{prefix}-{}", Uuid::new_v4().simple()));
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

fn base_agent_vars(extra: &[(&str, String)]) -> HashMap<String, String> {
    let ws_id = Uuid::new_v4();
    let tok = format!("{}_{}_{}", concat!("k8s", "a"), ws_id, "reviewregtok99");
    let mut vars = HashMap::from([
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://control.example.invalid/ws".to_owned(),
        ),
        ("AGENT_WORKSPACE_ID".to_owned(), ws_id.to_string()),
        ("AGENT_AUTH_TOKEN".to_owned(), tok),
        ("AGENT_HOSTNAME".to_owned(), "review-node-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
    ]);
    for (k, v) in extra {
        vars.insert((*k).to_owned(), v.clone());
    }
    vars
}

#[cfg(feature = "test-support")]
fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs_path = dir.join(format!("{name}.rs"));
    let exe_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = dir.join(exe_name);
    fs::write(&rs_path, src).unwrap();
    let status = Command::new("rustc")
        .args([
            "--edition=2024",
            "-C",
            "opt-level=0",
            "-C",
            "debuginfo=0",
            "-o",
            bin_path.to_string_lossy().as_ref(),
            rs_path.to_string_lossy().as_ref(),
        ])
        .status()
        .expect("invoke rustc for shim");
    assert!(status.success(), "rustc shim '{name}' failed");
    bin_path
}

async fn collect_stream_chunks(
    rx: &mut mpsc::Receiver<TunnelFrame>,
    stream_id: u64,
    timeout: Duration,
) -> (Vec<StreamOutputChunk>, bool) {
    let mut chunks = Vec::new();
    let mut closed = false;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, rx.recv()).await {
            Ok(Some(frame)) if frame.stream_id == stream_id => match frame.kind {
                FrameKind::StreamData => {
                    let chunk = frame.decode_stream_chunk().unwrap();
                    chunks.push(chunk);
                }
                FrameKind::StreamClose => {
                    closed = true;
                    break;
                }
                _ => {}
            },
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    (chunks, closed)
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p1_2_active_stream_cap_duplicate_stream_id_conflict_and_tail_zero_follow() {
    let tmp = TempDirGuard::new("t3a_p1_2");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // Shim that prints its args and sleeps when `-f` is passed so we can hold concurrent tail streams.
    let journal_shim = compile_rust_shim(
        &bin_dir,
        "fake_journal_tail",
        r#"
use std::env;
use std::io::{self, Write};
use std::thread;
use std::time::Duration;
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    println!("ARGS={}", args.join(" "));
    let _ = io::stdout().flush();
    if args.iter().any(|a| a == "-f") {
        thread::sleep(Duration::from_secs(20));
    }
}
"#,
    );

    let cfg = AgentConfig::from_vars(base_agent_vars(&[])).unwrap();
    let mut dispatcher = AgentDispatcher::from_config(&cfg);
    dispatcher.journalctl_override = Some(journal_shim.to_string_lossy().into_owned());

    let streams = StreamRegistry::standalone();
    let (tx, mut rx) = mpsc::channel(STREAM_OUTPUT_CHANNEL_CAP * 4);

    // 1. Open MAX_TAIL_STREAMS (8) concurrent live follow streams with lines=0!
    for idx in 1..=(MAX_TAIL_STREAMS as u64) {
        let resp = dispatcher
            .handle_command_with_context(
                idx,
                AgentCommand::StreamHostJournal {
                    unit: ValidatedUnitName::parse("nginx.service").unwrap(),
                    lines: 0,
                    follow: true,
                },
                tx.clone(),
                &streams,
            )
            .await;
        assert!(
            matches!(resp, AgentResponse::StreamOpened { stream_id } if stream_id == idx),
            "stream {idx} should open, got {resp:?}"
        );
    }

    // 2. Duplicate active stream_id MUST fail with Conflict (or RateLimited if tail cap checked first;
    // test Conflict directly on a non-tail stream_id=1 while stream 1 is active!).
    let dup = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::StreamAptUpgrade(common::UpgradeHostPackagesRequest {
                mode: common::AptUpgradeMode::SelectedPackages,
                packages: vec!["nginx".to_owned()],
            }),
            tx.clone(),
            &streams,
        )
        .await;
    // Apt is disabled -> wait, test Conflict via StreamRegistry directly AND via StreamDockerPull!
    let _ = dup;
    let dup_pull = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::StreamDockerPull(common::PullDockerImageRequest {
                image: "alpine:3.20".to_owned(),
                registry: None,
            }),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            dup_pull,
            AgentResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "duplicate active stream_id=1 must return Conflict, got {dup_pull:?}"
    );

    // 3. Opening a 9th concurrent tail stream MUST fail with RateLimited!
    let excess = dispatcher
        .handle_command_with_context(
            (MAX_TAIL_STREAMS as u64) + 1,
            AgentCommand::StreamHostJournal {
                unit: ValidatedUnitName::parse("nginx.service").unwrap(),
                lines: 0,
                follow: true,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            excess,
            AgentResponse::Error {
                code: ErrorCode::RateLimited,
                ..
            }
        ),
        "exceeding MAX_TAIL_STREAMS must return RateLimited, got {excess:?}"
    );

    // 4. Verify `-n 0` was preserved (NOT coerced to `-n 1`) on stream 1!
    tokio::time::sleep(Duration::from_millis(250)).await;
    // Close all 8 streams cleanly via StreamClose so permits release immediately.
    for idx in 1..=(MAX_TAIL_STREAMS as u64) {
        streams.dispatch_inbound(TunnelFrame {
            version: TUNNEL_PROTOCOL_VERSION,
            kind: FrameKind::StreamClose,
            stream_id: idx,
            payload: Vec::new(),
        });
    }

    let mut saw_n_zero = false;
    let mut closed_count = 0usize;
    let deadline = Instant::now() + Duration::from_secs(10);
    while closed_count < MAX_TAIL_STREAMS && Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        if let Ok(Some(frame)) = tokio::time::timeout(rem, rx.recv()).await {
            match frame.kind {
                FrameKind::StreamData => {
                    if let Ok(StreamOutputChunk::Log { data, .. }) = frame.decode_stream_chunk()
                        && data.contains("-n 0")
                    {
                        saw_n_zero = true;
                    }
                }
                FrameKind::StreamClose => closed_count += 1,
                _ => {}
            }
        }
    }
    assert_eq!(closed_count, MAX_TAIL_STREAMS);
    assert!(
        saw_n_zero,
        "follow=true with lines=0 must pass `-n 0` to journalctl"
    );

    // 5. After teardown, permits are released -> stream 100 opens & completes cleanly!
    let reopened = dispatcher
        .handle_command_with_context(
            100,
            AgentCommand::StreamHostJournal {
                unit: ValidatedUnitName::parse("nginx.service").unwrap(),
                lines: 5,
                follow: false,
            },
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        reopened,
        AgentResponse::StreamOpened { stream_id: 100 }
    ));
    let (chunks, closed) = collect_stream_chunks(&mut rx, 100, Duration::from_secs(10)).await;
    assert!(closed);
    assert!(
        chunks
            .iter()
            .any(|c| matches!(c, StreamOutputChunk::Done { exit_code: 0, .. }))
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p1_3_certbot_requires_allow_nginx_verifies_archive_links_and_rejects_escape() {
    let tmp = TempDirGuard::new("t3a_p1_3");
    let bin_dir = tmp.path().join("bin");
    let le_root = tmp.path().join("letsencrypt");
    let live_dir = le_root.join("live");
    let archive_dir = le_root.join("archive");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&live_dir).unwrap();
    fs::create_dir_all(&archive_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();

    let ca = generate_ca_cert("p1-3-archive-ca", 60).unwrap();
    let arch_domain = archive_dir.join("sym.example.com");
    fs::create_dir_all(&arch_domain).unwrap();
    fs::write(arch_domain.join("fullchain1.pem"), ca.cert_pem.as_bytes()).unwrap();
    fs::write(arch_domain.join("privkey1.pem"), "synthetic-archive-key").unwrap();
    // On Windows directory junction, files in target must be named fullchain.pem & privkey.pem:
    #[cfg(windows)]
    {
        fs::write(arch_domain.join("fullchain.pem"), ca.cert_pem.as_bytes()).unwrap();
        fs::write(arch_domain.join("privkey.pem"), "synthetic-archive-key").unwrap();
    }

    fs::write(outside_dir.join("fullchain.pem"), ca.cert_pem.as_bytes()).unwrap();
    fs::write(outside_dir.join("privkey.pem"), "outside-escaped-key").unwrap();

    // 1. AGENT_ALLOW_CERTBOT=true WITHOUT allow_nginx MUST fail closed with Forbidden!
    let no_nginx_cfg = AgentConfig::from_vars(base_agent_vars(&[
        ("AGENT_ALLOW_CERTBOT", "true".to_owned()),
        ("AGENT_ENABLE_SYSOPS", "false".to_owned()),
    ]))
    .unwrap();
    let no_nginx_disp = AgentDispatcher::from_config(&no_nginx_cfg);
    let (tx, _rx) = mpsc::channel(4);
    let denied = no_nginx_disp
        .handle_command(
            1,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "sym.example.com".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: true,
            }),
            tx.clone(),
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
        "certbot without allow_nginx must return Forbidden, got {denied:?}"
    );

    // 2. Real Certbot symlink layout: live/<domain> -> ../../archive/<domain> MUST PASS!
    let ok_certbot = compile_rust_shim(
        &bin_dir,
        "fake_certbot_noop",
        r#"fn main() { println!("Successfully received certificate."); }"#,
    );
    #[cfg(unix)]
    {
        let live_sym = live_dir.join("sym.example.com");
        fs::create_dir_all(&live_sym).unwrap();
        std::os::unix::fs::symlink(
            "../../archive/sym.example.com/fullchain1.pem",
            live_sym.join("fullchain.pem"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            "../../archive/sym.example.com/privkey1.pem",
            live_sym.join("privkey.pem"),
        )
        .unwrap();
    }
    #[cfg(windows)]
    {
        let live_sym = live_dir.join("sym.example.com");
        let st = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                live_sym.to_string_lossy().as_ref(),
                arch_domain.to_string_lossy().as_ref(),
            ])
            .status()
            .unwrap();
        assert!(st.success(), "mklink /J to archive dir must succeed");
    }

    let ok_cfg = AgentConfig::from_vars(base_agent_vars(&[
        ("AGENT_ALLOW_CERTBOT", "true".to_owned()),
        ("AGENT_SYSOPS_ALLOW_NGINX", "true".to_owned()),
    ]))
    .unwrap();
    let ok_disp = AgentDispatcher::from_config(&ok_cfg).with_certbot_override(
        Some(ok_certbot.to_string_lossy().into_owned()),
        Some(live_dir.clone()),
    );
    let ok_resp = ok_disp
        .handle_command(
            2,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "sym.example.com".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: true,
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(ok_resp, AgentResponse::IssueNginxTlsCert(ref r) if r.domain == "sym.example.com"),
        "valid archive/ symlink layout must pass, got {ok_resp:?}"
    );

    // 3. Escaping symlink outside live/ and archive/ MUST BE REJECTED!
    #[cfg(unix)]
    {
        let live_esc = live_dir.join("escape.example.com");
        fs::create_dir_all(&live_esc).unwrap();
        fs::write(live_esc.join("fullchain.pem"), ca.cert_pem.as_bytes()).unwrap();
        std::os::unix::fs::symlink(
            outside_dir.join("privkey.pem"),
            live_esc.join("privkey.pem"),
        )
        .unwrap();
    }
    #[cfg(windows)]
    {
        let live_esc = live_dir.join("escape.example.com");
        let st = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                live_esc.to_string_lossy().as_ref(),
                outside_dir.to_string_lossy().as_ref(),
            ])
            .status()
            .unwrap();
        assert!(st.success(), "mklink /J escape test junction must succeed");
    }

    let esc_resp = ok_disp
        .handle_command(
            3,
            AgentCommand::IssueNginxTlsCert(IssueNginxTlsCertRequest {
                domain: "escape.example.com".to_owned(),
                email: "ops@example.com".to_owned(),
                staging: true,
            }),
            tx,
        )
        .await;
    assert!(
        matches!(
            esc_resp,
            AgentResponse::Error {
                code: ErrorCode::Forbidden | ErrorCode::InternalError,
                ..
            }
        ),
        "escaped key/cert symlink outside live/archive must be rejected, got {esc_resp:?}"
    );

    // Clean up Windows junctions before TempDirGuard removes directories.
    #[cfg(windows)]
    {
        let _ = fs::remove_dir(live_dir.join("sym.example.com"));
        let _ = fs::remove_dir(live_dir.join("escape.example.com"));
    }
}

#[cfg(feature = "test-support")]
struct RegDockerState {
    images: Vec<String>,
    containers: Vec<RegContainer>,
    ephemeral_ports: Vec<u16>,
    created_probe_mounts_ro: Vec<bool>,
    stop_log: Vec<String>,
    seq: AtomicU32,
}

#[cfg(feature = "test-support")]
#[derive(Clone)]
struct RegContainer {
    id: String,
    name: String,
    image: String,
    running: bool,
    labels: HashMap<String, String>,
    exposed_port_map: Value,
}

#[cfg(feature = "test-support")]
async fn spawn_reg_docker(state: Arc<Mutex<RegDockerState>>) -> String {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let mut hdr_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if hdr_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        hdr_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for l in hdr.lines() {
                            if let Some((k, v)) = l.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = hdr_end
                        && raw.len() >= he + content_len
                    {
                        break;
                    }
                }
                let Some(he) = hdr_end else {
                    return;
                };
                let hdr = String::from_utf8_lossy(&raw[..he]);
                let req_line = hdr.lines().next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let full_path = parts.next().unwrap_or("/");
                let (path_only, query) = full_path.split_once('?').unwrap_or((full_path, ""));
                let path = path_only
                    .strip_prefix("/v1.")
                    .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
                    .unwrap_or(path_only);
                let body = &raw[he..(he + content_len).min(raw.len())];

                let (status, resp_body) = handle_reg_docker_req(&st, method, path, query, body);
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    format!("http://{addr}")
}

#[cfg(feature = "test-support")]
fn handle_reg_docker_req(
    st: &Arc<Mutex<RegDockerState>>,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> (&'static str, String) {
    let mut g = st.lock().unwrap();
    if method == "GET" && path == "/images/json" {
        return ("200 OK", "[]".to_owned());
    }
    if method == "GET" && path.starts_with("/images/") && path.ends_with("/json") {
        let raw_name = path
            .trim_start_matches("/images/")
            .trim_end_matches("/json")
            .replace("%3A", ":")
            .replace("%3a", ":");
        if g.images.iter().any(|i| i == &raw_name) {
            return ("200 OK", json!({"Id": "sha256:1111"}).to_string());
        }
        return (
            "404 Not Found",
            json!({"message": "no such image"}).to_string(),
        );
    }
    if method == "GET" && path.starts_with("/volumes/") {
        return (
            "404 Not Found",
            json!({"message": "no such volume"}).to_string(),
        );
    }
    if method == "GET" && path == "/containers/json" {
        let items: Vec<Value> = g
            .containers
            .iter()
            .map(|c| {
                json!({
                    "Id": c.id,
                    "Names": [format!("/{}", c.name)],
                    "Image": c.image,
                    "Labels": c.labels,
                    "State": if c.running { "running" } else { "exited" },
                })
            })
            .collect();
        return ("200 OK", Value::Array(items).to_string());
    }
    if method == "POST" && path == "/containers/create" {
        let name = query
            .split('&')
            .find_map(|kv| kv.strip_prefix("name="))
            .unwrap_or("anon")
            .to_owned();
        let parsed: Value = serde_json::from_slice(body).unwrap_or_else(|_| json!({}));
        let image = parsed["Image"].as_str().unwrap_or("").to_owned();
        let labels: HashMap<String, String> = parsed["Labels"]
            .as_object()
            .map(|o| {
                o.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        if labels
            .get("com.k8sagents.git_deploy.probe")
            .map(String::as_str)
            == Some("true")
            && let Some(mounts) = parsed["HostConfig"]["Mounts"].as_array()
        {
            for m in mounts {
                g.created_probe_mounts_ro
                    .push(m["ReadOnly"].as_bool().unwrap_or(false));
            }
        }
        let mut exposed_port_map = json!({});
        if let Some(pb) = parsed["HostConfig"]["PortBindings"].as_object() {
            for (k, v) in pb {
                if v.as_array()
                    .and_then(|a| a.first())
                    .and_then(|o| o["HostPort"].as_str())
                    == Some("0")
                    && !g.ephemeral_ports.is_empty()
                {
                    let allocated = g.ephemeral_ports.remove(0);
                    exposed_port_map[k] =
                        json!([{"HostIp": "127.0.0.1", "HostPort": allocated.to_string()}]);
                }
            }
        }
        let id = format!("cid_{}", g.seq.fetch_add(1, Ordering::Relaxed));
        g.containers.push(RegContainer {
            id: id.clone(),
            name,
            image,
            running: false,
            labels,
            exposed_port_map,
        });
        return ("201 Created", json!({"Id": id, "Warnings": []}).to_string());
    }
    if method == "POST" && path.starts_with("/containers/") && path.ends_with("/start") {
        let id = path
            .trim_start_matches("/containers/")
            .trim_end_matches("/start");
        if let Some(c) = g.containers.iter_mut().find(|c| c.id == id || c.name == id) {
            c.running = true;
            return ("204 No Content", String::new());
        }
        return ("404 Not Found", json!({"message": "not found"}).to_string());
    }
    if method == "POST" && path.starts_with("/containers/") && path.ends_with("/stop") {
        let id = path
            .trim_start_matches("/containers/")
            .trim_end_matches("/stop");
        if let Some(c) = g.containers.iter_mut().find(|c| c.id == id || c.name == id) {
            c.running = false;
            let stopped_name = c.name.clone();
            g.stop_log.push(stopped_name);
            return ("204 No Content", String::new());
        }
        return ("404 Not Found", json!({"message": "not found"}).to_string());
    }
    if method == "DELETE" && path.starts_with("/containers/") {
        let id = path.trim_start_matches("/containers/");
        let before = g.containers.len();
        g.containers.retain(|c| c.id != id && c.name != id);
        if g.containers.len() < before {
            return ("204 No Content", String::new());
        }
        return ("404 Not Found", json!({"message": "not found"}).to_string());
    }
    if method == "GET" && path.starts_with("/containers/") && path.ends_with("/json") {
        let id = path
            .trim_start_matches("/containers/")
            .trim_end_matches("/json");
        if let Some(c) = g.containers.iter().find(|c| c.id == id || c.name == id) {
            return (
                "200 OK",
                json!({
                    "Id": c.id,
                    "Name": format!("/{}", c.name),
                    "Config": {"Image": c.image, "Env": [], "Labels": c.labels},
                    "State": {
                        "Status": if c.running { "running" } else { "exited" },
                        "Running": c.running,
                        "Dead": false,
                        "OOMKilled": false,
                        "Restarting": false,
                        "ExitCode": 0
                    },
                    "HostConfig": {},
                    "NetworkSettings": {"Ports": c.exposed_port_map}
                })
                .to_string(),
            );
        }
        return ("404 Not Found", json!({"message": "not found"}).to_string());
    }
    ("404 Not Found", json!({"message": "unhandled"}).to_string())
}

#[cfg(feature = "test-support")]
async fn spawn_tcp_ready_server() -> u16 {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 256];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });
    port
}

#[cfg(feature = "test-support")]
fn init_bare_repo(root: &Path, name: &str) -> (PathBuf, String) {
    let work = root.join(format!("{name}-work"));
    let bare = root.join(format!("{name}.git"));
    fs::create_dir_all(&work).unwrap();
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    run_git(&work, &["init", "-b", "main"]);
    run_git(&work, &["config", "user.email", "ci@example.com"]);
    run_git(&work, &["config", "user.name", "CI"]);
    fs::write(work.join("Dockerfile"), "FROM alpine:3.20\nEXPOSE 8080\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "init"]);
    let sha = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(
        root,
        &[
            "clone",
            "--bare",
            work.to_string_lossy().as_ref(),
            bare.to_string_lossy().as_ref(),
        ],
    );
    (bare, sha)
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p1_5_blue_green_ownership_domain_conflict_tls_preservation_stale_hint_ro_probe_and_rollback()
 {
    let tmp = TempDirGuard::new("t3a_p1_5");
    let apps_dir = tmp.path().join("apps");
    let repos_dir = tmp.path().join("repos");
    let bin_dir = tmp.path().join("bin");
    let nginx_dir = tmp.path().join("nginx");
    fs::create_dir_all(&apps_dir).unwrap();
    fs::create_dir_all(&repos_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();

    let (bare, sha) = init_bare_repo(&repos_dir, "ownapp");
    let expected_tag = format!("{DEPLOY_IMAGE_PREFIX}ownapp:{}", &sha[..12]);
    let old_tag = format!("{DEPLOY_IMAGE_PREFIX}ownapp:111111111111");

    let ok_shim = compile_rust_shim(&bin_dir, "ok_shim", "fn main() {}");
    let port1 = spawn_tcp_ready_server().await;
    let port2 = spawn_tcp_ready_server().await;
    let port3 = spawn_tcp_ready_server().await;

    let docker_state = Arc::new(Mutex::new(RegDockerState {
        images: vec![expected_tag.clone(), old_tag.clone()],
        containers: vec![
            // Actually running container is BLUE!
            RegContainer {
                id: "cid_blue_live".to_owned(),
                name: "k8sagents-app-ownapp-blue".to_owned(),
                image: old_tag.clone(),
                running: true,
                labels: HashMap::from([(
                    "com.k8sagents.git_deploy.slug".to_owned(),
                    "ownapp".to_owned(),
                )]),
                exposed_port_map: json!({}),
            },
            // Orphaned probe container to verify label-based teardown!
            RegContainer {
                id: "cid_orphan_probe".to_owned(),
                name: "k8sagents-app-ownapp-probe-deadbeef".to_owned(),
                image: old_tag.clone(),
                running: false,
                labels: HashMap::from([(
                    "com.k8sagents.git_deploy.slug".to_owned(),
                    "ownapp".to_owned(),
                )]),
                exposed_port_map: json!({}),
            },
        ],
        ephemeral_ports: vec![port1, port2, port3],
        created_probe_mounts_ro: Vec::new(),
        stop_log: Vec::new(),
        seq: AtomicU32::new(10),
    }));
    let docker_url = spawn_reg_docker(Arc::clone(&docker_state)).await;
    let docker_ops =
        DockerOps::connect_http_for_tests(&docker_url, Duration::from_secs(30)).unwrap();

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
            "AGENT_SYSOPS_NGINX_BIN",
            ok_shim.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_SYSTEMCTL_BIN",
            ok_shim.to_string_lossy().into_owned(),
        ),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_git_deploy_overrides(
            None,
            Some(ok_shim.to_string_lossy().into_owned()),
            Some(repos_dir.clone()),
            None,
        );
    let (tx, _rx) = mpsc::channel(8);

    // 1. Pre-existing UNMANAGED vhost (missing `# k8sagents-managed-app: ownapp`) MUST block BOTH deploy (Conflict) AND teardown (Forbidden)!
    let vhost_path = nginx_dir
        .join("sites-available")
        .join("k8sagents-app-ownapp.conf");
    fs::write(
        &vhost_path,
        "server {\n    listen 80;\n    server_name custom.example.com;\n}\n",
    )
    .unwrap();

    let make_bg_req = |domain: &str, active_slot: Option<DeploySlot>| GitDeployBuildRequest {
        release_id: Uuid::new_v4(),
        slug: "ownapp".to_owned(),
        repo_url: bare.to_string_lossy().into_owned(),
        branch: "main".to_owned(),
        pinned_commit_sha: Some(sha.clone()),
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
        healthcheck_timeout_secs: 5,
        nginx_auto_proxy: true,
        public_domain: Some(domain.to_owned()),
        active_slot,
        active_upstream_port: None,
        memory_mb: None,
        cpu_millicores: None,
        docker_network: None,
        volume_bindings: Vec::new(),
        deploy_username: None,
        deploy_token: None,
        registries: Vec::new(),
        timeout_secs: Some(30),
    };

    let unmanaged_deploy = dispatcher
        .handle_command(
            1,
            AgentCommand::GitDeployBuild(Box::new(make_bg_req("own.example.com", None))),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            unmanaged_deploy,
            AgentResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "deploy must refuse overwriting unmanaged vhost with Conflict, got {unmanaged_deploy:?}"
    );

    let unmanaged_td = dispatcher
        .handle_command(
            2,
            AgentCommand::GitDeployTeardown(GitDeployTeardownRequest {
                app_slug: "ownapp".to_owned(),
                build_kind: DeployBuildKind::Dockerfile,
                remove_nginx_vhost: true,
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            unmanaged_td,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "teardown must refuse deleting unmanaged vhost with Forbidden, got {unmanaged_td:?}"
    );
    assert!(vhost_path.exists(), "unmanaged vhost must remain untouched");
    assert_eq!(
        docker_state.lock().unwrap().containers.len(),
        2,
        "Forbidden teardown must fail-fast before destroying live containers"
    );

    // 2. Restore a MANAGED HTTPS vhost AND write another vhost claiming `taken.example.com`:
    let managed_tls_vhost = render_managed_app_vhost(
        "ownapp",
        &NginxReverseProxySpec {
            vhost_filename: "k8sagents-app-ownapp.conf".to_owned(),
            server_names: vec!["own.example.com".to_owned()],
            upstream_url: "http://127.0.0.1:41001".to_owned(),
            enable_websocket: true,
            client_max_body_size_mb: 64,
            force_https_redirect: true,
            enable_tls: true,
            ssl_cert_path: Some("/etc/letsencrypt/live/own.example.com/fullchain.pem".to_owned()),
            ssl_key_path: Some("/etc/letsencrypt/live/own.example.com/privkey.pem".to_owned()),
            extra_security_headers: true,
            rate_limit_rps: None,
        },
    )
    .unwrap();
    fs::write(&vhost_path, &managed_tls_vhost).unwrap();
    fs::write(
        nginx_dir.join("sites-available").join("other.conf"),
        "server {\n    listen 80;\n    server_name taken.example.com;\n}\n",
    )
    .unwrap();

    // Claiming `taken.example.com` declared in `other.conf` MUST fail with Conflict!
    let conflict_domain = dispatcher
        .handle_command(
            3,
            AgentCommand::GitDeployBuild(Box::new(make_bg_req("taken.example.com", None))),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            conflict_domain,
            AgentResponse::Error {
                code: ErrorCode::Conflict,
                ..
            }
        ),
        "duplicate public_domain in another vhost must return Conflict, got {conflict_domain:?}"
    );

    // 3. Stale DB hint `Some(DeploySlot::Green)` MUST reconcile against actual running BLUE container -> deploys GREEN,
    //    AND preserves existing HTTPS TLS directives (never downgrades HTTPS -> HTTP)!
    let bg_res = dispatcher
        .handle_command(
            4,
            AgentCommand::GitDeployBuild(Box::new(make_bg_req(
                "own.example.com",
                Some(DeploySlot::Green),
            ))),
            tx.clone(),
        )
        .await;
    match bg_res {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::Succeeded);
            assert_eq!(
                out.active_slot,
                Some(DeploySlot::Green),
                "stale Green hint must reconcile against running Blue container and deploy into Green"
            );
            assert_eq!(out.active_upstream_port, Some(port1));
        }
        other => panic!("expected blue-green Succeeded, got {other:?}"),
    }
    let updated_vhost = fs::read_to_string(&vhost_path).unwrap();
    assert!(has_managed_vhost_marker(&updated_vhost, "ownapp"));
    assert!(
        updated_vhost
            .contains("ssl_certificate /etc/letsencrypt/live/own.example.com/fullchain.pem;")
            && updated_vhost
                .contains("ssl_certificate_key /etc/letsencrypt/live/own.example.com/privkey.pem;")
            && updated_vhost.contains("return 301 https://"),
        "redeploy MUST preserve existing HTTPS TLS & redirect directives:\n{updated_vhost}"
    );
    assert!(updated_vhost.contains(&format!("proxy_pass http://127.0.0.1:{port1};")));

    // 4. Blue-Green Rollback carries nginx_auto_proxy/public_domain -> switches from Green back to Blue!
    let rb_res = dispatcher
        .handle_command(
            5,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "ownapp".to_owned(),
                image_tag: old_tag.clone(),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: Some(8080),
                host_port: None,
                allow_privileged_ports: false,
                nginx_auto_proxy: true,
                public_domain: Some("own.example.com".to_owned()),
                active_slot: Some(DeploySlot::Green),
            })),
            tx.clone(),
        )
        .await;
    match rb_res {
        AgentResponse::GitDeployResult(out) => {
            assert_eq!(out.status, DeployReleaseStatus::RolledBack);
            assert_eq!(out.active_slot, Some(DeploySlot::Blue));
            assert_eq!(out.active_upstream_port, Some(port2));
        }
        other => panic!("expected blue-green RolledBack, got {other:?}"),
    }

    // 5. Direct-port pre-stop probe mounts user volumes strictly READ-ONLY!
    let mut direct_req = make_bg_req("own.example.com", None);
    direct_req.nginx_auto_proxy = false;
    direct_req.public_domain = None;
    direct_req.host_port = Some(19080);
    direct_req.volume_bindings = vec![DeployVolumeBinding {
        source: "k8sagents-app-ownapp_data".to_owned(),
        target: "/data".to_owned(),
        read_only: false,
    }];
    let direct_res = dispatcher
        .handle_command(
            6,
            AgentCommand::GitDeployBuild(Box::new(direct_req)),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            direct_res,
            AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::Succeeded
        ),
        "direct deploy with volume should succeed, got {direct_res:?}"
    );
    assert_eq!(
        docker_state.lock().unwrap().created_probe_mounts_ro,
        vec![true],
        "pre-stop probe container MUST mount writable user volumes read-only"
    );

    // 6. Valid managed teardown cleans ALL app containers (including orphaned `-probe-deadbeef` by slug label) + managed vhost!
    let valid_td = dispatcher
        .handle_command(
            7,
            AgentCommand::GitDeployTeardown(GitDeployTeardownRequest {
                app_slug: "ownapp".to_owned(),
                build_kind: DeployBuildKind::Dockerfile,
                remove_nginx_vhost: true,
            }),
            tx,
        )
        .await;
    match valid_td {
        AgentResponse::GitDeployTeardown(res) => {
            assert!(
                res.removed_containers >= 3,
                "expected active + blue + orphaned probe containers removed, got {}",
                res.removed_containers
            );
            assert!(res.removed_nginx_vhost);
        }
        other => panic!("expected GitDeployTeardown success, got {other:?}"),
    }
    assert!(docker_state.lock().unwrap().containers.is_empty());
    assert!(!vhost_path.exists());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn p1_6_nginx_apply_blocks_dns_resolved_ssrf_and_sensitive_loopback_ports() {
    let tmp = TempDirGuard::new("t3a_p1_6");
    let bin_dir = tmp.path().join("bin");
    let nginx_dir = tmp.path().join("nginx");
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();

    let ok_shim = compile_rust_shim(&bin_dir, "nginx_ok", "fn main() {}");
    let vars = base_agent_vars(&[
        ("AGENT_ENABLE_SYSOPS", "true".to_owned()),
        (
            "AGENT_SYSOPS_NGINX_DIR",
            nginx_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_NGINX_BIN",
            ok_shim.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_SYSTEMCTL_BIN",
            ok_shim.to_string_lossy().into_owned(),
        ),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    // 1. Live DNS lookup of `localhost:9100` (agent health port) MUST be blocked!
    let bad_vhost = "server {\n    listen 80;\n    server_name bad.example.com;\n    location / {\n        proxy_pass http://localhost:9100;\n    }\n}\n";
    let resp_bad = dispatcher
        .handle_command(
            1,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "bad.conf".to_owned(),
                layout: None,
                content: bad_vhost.to_owned(),
                enabled: true,
                expected_sha256: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            resp_bad,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ),
        "proxy_pass http://localhost:9100 must be blocked via DNS SSRF guard, got {resp_bad:?}"
    );

    // 2. Safe loopback app port `127.0.0.1:41234` MUST succeed!
    let ok_vhost = "server {\n    listen 80;\n    server_name ok.example.com;\n    location / {\n        proxy_pass http://127.0.0.1:41234;\n    }\n}\n";
    let resp_ok = dispatcher
        .handle_command(
            2,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "ok.conf".to_owned(),
                layout: None,
                content: ok_vhost.to_owned(),
                enabled: true,
                expected_sha256: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(resp_ok, AgentResponse::HostNginxVhostApplied(_)),
        "safe 127.0.0.1:41234 upstream must pass, got {resp_ok:?}"
    );

    // 3. Mixed-case proxy_pass HTTP://localhost:9100 MUST ALSO be blocked via live DNS SSRF guard!
    let bad_mixed_vhost = "server {\n    listen 80;\n    server_name badmixed.example.com;\n    location / {\n        proxy_pass HTTP://localhost:9100/metrics;\n    }\n}\n";
    let resp_mixed = dispatcher
        .handle_command(
            3,
            AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
                name: "badmixed.conf".to_owned(),
                layout: None,
                content: bad_mixed_vhost.to_owned(),
                enabled: true,
                expected_sha256: None,
            }),
            tx,
        )
        .await;
    assert!(
        matches!(
            resp_mixed,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ),
        "mixed-case proxy_pass HTTP://localhost:9100 must be blocked via DNS SSRF guard, got {resp_mixed:?}"
    );

    // 4. Deterministic DNS-rebinding IMDS + declared upstream skipping verification:
    let targets = extract_nginx_upstream_targets(
        "upstream app_pool { server rebind.example.com:80; }\nserver { location / { proxy_pass http://app_pool; } }\n",
    )
    .unwrap();
    assert_eq!(targets, vec![("rebind.example.com".to_owned(), 80)]);
    assert!(
        validate_resolved_upstream_addrs(
            "rebind.example.com",
            80,
            &[IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]
        )
        .is_err()
    );
}
