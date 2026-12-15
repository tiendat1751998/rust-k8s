#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::BTreeMap;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, HostListeningPortDto, ListeningProto,
    MAX_TUNNEL_FRAME_BYTES, RpcRequest, RpcResponse, TunnelFrame,
};
use futures_util::{SinkExt, StreamExt};
use k8s_agent::config::AgentConfig;
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::StreamRegistry;
use k8s_agent::dispatcher::{CommandHandler, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::host_telemetry::{
    MountStatUsage, NetMountProbeLimiter, PrevProcSample, collect_proc_telemetry_snapshot,
    compute_process_cpu_pct, is_network_fs_type, parse_proc_mounts, parse_socket_inode_link,
    probe_mount_with_timeout, resolve_socket_inodes, resolve_socket_inodes_with,
};
use k8s_agent::sysops::packages::{
    list_host_packages, parse_apt_upgradable, parse_reboot_required_pkgs,
};
use k8s_agent::tunnel_client::connect_once;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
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

fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa_", "11111111-2222-4333-8444-555555555555_"),
        "stage6_t2_agent_rel_token_99"
    )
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
        .expect("rustc must compile test shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

// ---------------------------------------------------------------------------
// A1 — Class 2: Zero-Silent-Drop Fallback Error Frame over Real Loopback WS
// ---------------------------------------------------------------------------

struct OversizeResponseHandler;

impl CommandHandler for OversizeResponseHandler {
    async fn handle_command(
        &self,
        _stream_id: u64,
        _cmd: AgentCommand,
        _outbound: mpsc::Sender<TunnelFrame>,
    ) -> AgentResponse {
        // 2 MiB message guaranteed to fail `TunnelFrame::encode_rpc_response` (> 1 MiB).
        AgentResponse::CommandOk {
            message: Some("X".repeat(MAX_TUNNEL_FRAME_BYTES * 2)),
            detail: None,
        }
    }
}

#[tokio::test]
async fn a1_zero_silent_drop_sends_bounded_fallback_error_frame_over_real_ws_under_200ms() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let req_id = Uuid::new_v4();
    let target_stream_id: u64 = 77;
    let (result_tx, result_rx) = tokio::sync::oneshot::channel::<(u64, RpcResponse, Duration)>();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();

        // Wait for initial agent Heartbeat.
        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Binary(raw) = msg {
                let frame = TunnelFrame::decode(&raw).unwrap();
                if frame.kind == FrameKind::Heartbeat {
                    break;
                }
            }
        }

        let mut req_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: req_id,
            cmd: AgentCommand::InspectHost {},
            auth: None,
        })
        .unwrap();
        req_frame.stream_id = target_stream_id;
        let sent_at = Instant::now();
        ws.send(Message::Binary(req_frame.encode().unwrap().into()))
            .await
            .unwrap();

        while let Some(Ok(msg)) = ws.next().await {
            if let Message::Binary(raw) = msg {
                let frame = TunnelFrame::decode(&raw).unwrap();
                if frame.kind == FrameKind::RpcResponse {
                    let elapsed = sent_at.elapsed();
                    let decoded = frame.decode_rpc_response().unwrap();
                    let _ = result_tx.send((frame.stream_id, decoded, elapsed));
                    break;
                }
            }
        }
        let _ = ws.close(None).await;
    });

    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", format!("ws://{addr}/ws")),
        ("AGENT_AUTH_TOKEN", synthetic_agent_token()),
        ("AGENT_HOSTNAME", "edge-a1-zsd".to_owned()),
        ("AGENT_OS_PAGE_SIZE", "4096".to_owned()),
    ])
    .unwrap();
    let telemetry = Arc::new(AgentTelemetryState::new());
    let shutdown = CancellationToken::new();
    let shutdown_clone = shutdown.clone();
    let client_task = tokio::spawn(async move {
        let _ = connect_once(
            &cfg,
            telemetry,
            Arc::new(OversizeResponseHandler),
            TunnelClientConfig::default(),
            shutdown_clone,
        )
        .await;
    });

    let (got_stream_id, rpc_resp, elapsed) =
        tokio::time::timeout(Duration::from_secs(3), result_rx)
            .await
            .expect("Zero-Silent-Drop must return fallback error frame instead of hanging")
            .unwrap();

    shutdown.cancel();
    let _ = server_task.await;
    let _ = client_task.await;

    assert_eq!(got_stream_id, target_stream_id);
    assert_eq!(rpc_resp.id, req_id);
    assert!(
        elapsed < Duration::from_millis(200),
        "fallback error must arrive under 200ms without timeout hang, took {elapsed:?}"
    );
    match rpc_resp.resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InternalError);
            assert!(!message.is_empty());
            assert!(
                message.len() <= 256,
                "fallback error message must be <= 256 bytes, got {}",
                message.len()
            );
        }
        other => panic!("expected AgentResponse::Error fallback, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// A1 — Class 1 + Class 2: Bollard Frame-Safe Compaction on Volumes/Networks/Images
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn a1_bollard_docker_lists_compact_within_tunnel_frame_and_preserve_total_count() {
    use k8s_agent::dispatcher::AgentDispatcher;
    use k8s_agent::docker_ops::DockerOps;
    use k8s_agent::docker_resources::{
        MAX_DOCKER_LABEL_KEY_BYTES, MAX_DOCKER_LABEL_VAL_BYTES, MAX_DOCKER_LABELS_PER_ITEM,
        MAX_DOCKER_LIST_FRAME_BYTES, MAX_DOCKER_REPO_TAG_BYTES, MAX_DOCKER_REPO_TAGS,
    };
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let big_labels: BTreeMap<String, String> = (0..64)
        .map(|i| {
            (
                format!("lbl-{i:03}-{}", "k".repeat(200)),
                format!("val-{i:03}-{}", "v".repeat(1200)),
            )
        })
        .collect();
    let big_tags: Vec<String> = (0..64)
        .map(|i| {
            format!(
                "registry.example.com/team/repo-{i:03}-{}:v1",
                "t".repeat(320)
            )
        })
        .collect();

    let vol_list_body = serde_json::to_string(&json!({
        "Volumes": (0..300).map(|i| json!({
            "Name": format!("vol-{i:04}"),
            "Driver": "local",
            "Mountpoint": format!("/var/lib/docker/volumes/vol-{i:04}/_data"),
            "Scope": "local",
            "Labels": big_labels,
            "Options": {},
        })).collect::<Vec<_>>(),
        "Warnings": [],
    }))
    .unwrap();

    let net_list_body = serde_json::to_string(
        &(0..300)
            .map(|i| {
                json!({
                    "Id": format!("netid-{i:04}"),
                    "Name": format!("net-{i:04}"),
                    "Driver": "bridge",
                    "Scope": "local",
                    "Internal": false,
                    "Attachable": true,
                    "Containers": {},
                    "Labels": big_labels,
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let img_list_body = serde_json::to_string(
        &(0..400)
            .map(|i| {
                json!({
                    "Id": format!("sha256:{i:064x}"),
                    "ParentId": "",
                    "RepoTags": big_tags,
                    "RepoDigests": [],
                    "Created": 1_700_000_000_i64 + i as i64,
                    "Size": 64_000_000_i64,
                    "SharedSize": -1,
                    "VirtualSize": 64_000_000_i64,
                    "Labels": {},
                    "Containers": -1
                })
            })
            .collect::<Vec<_>>(),
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vols_arc = Arc::new(vol_list_body);
    let nets_arc = Arc::new(net_list_body);
    let imgs_arc = Arc::new(img_list_body);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let vols = Arc::clone(&vols_arc);
            let nets = Arc::clone(&nets_arc);
            let imgs = Arc::clone(&imgs_arc);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let head = String::from_utf8_lossy(&buf[..n]);
                let first = head.lines().next().unwrap_or("");
                let target = first.split_whitespace().nth(1).unwrap_or("");
                let route = target.split('?').next().unwrap_or(target);
                let body = if route.ends_with("/volumes") {
                    vols.as_str()
                } else if route.ends_with("/networks") {
                    nets.as_str()
                } else if route.ends_with("/images/json") {
                    imgs.as_str()
                } else {
                    "{}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", "ws://127.0.0.1:8080/ws".to_owned()),
        ("AGENT_AUTH_TOKEN", synthetic_agent_token()),
        ("AGENT_HOSTNAME", "edge-a1-compact".to_owned()),
        ("AGENT_OS_PAGE_SIZE", "4096".to_owned()),
    ])
    .unwrap();
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Volumes
    let v_resp = disp
        .handle_command_with_context(1, AgentCommand::ListDockerVolumes, tx.clone(), &streams)
        .await;
    let v_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: v_resp.clone(),
    })
    .expect("compacted DockerVolumes must encode within TunnelFrame");
    assert!(v_frame.payload.len() <= MAX_TUNNEL_FRAME_BYTES);
    assert!(serde_json::to_vec(&v_resp).unwrap().len() <= MAX_DOCKER_LIST_FRAME_BYTES);
    match v_resp {
        AgentResponse::DockerVolumes {
            volumes,
            truncated,
            total_count,
        } => {
            assert_eq!(total_count, 300);
            assert!(truncated, "300 oversized volumes must set truncated=true");
            assert!(!volumes.is_empty() && volumes.len() < 300);
            for v in &volumes {
                assert!(v.labels.len() <= MAX_DOCKER_LABELS_PER_ITEM);
                for (k, val) in &v.labels {
                    assert!(k.len() <= MAX_DOCKER_LABEL_KEY_BYTES);
                    assert!(val.len() <= MAX_DOCKER_LABEL_VAL_BYTES);
                }
            }
        }
        other => panic!("expected DockerVolumes, got {other:?}"),
    }

    // Networks
    let n_resp = disp
        .handle_command_with_context(2, AgentCommand::ListDockerNetworks, tx.clone(), &streams)
        .await;
    let n_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: n_resp.clone(),
    })
    .expect("compacted DockerNetworks must encode within TunnelFrame");
    assert!(n_frame.payload.len() <= MAX_TUNNEL_FRAME_BYTES);
    assert!(serde_json::to_vec(&n_resp).unwrap().len() <= MAX_DOCKER_LIST_FRAME_BYTES);
    match n_resp {
        AgentResponse::DockerNetworks {
            networks,
            truncated,
            total_count,
        } => {
            assert_eq!(total_count, 300);
            assert!(truncated, "300 oversized networks must set truncated=true");
            assert!(!networks.is_empty() && networks.len() < 300);
            for n in &networks {
                assert!(n.labels.len() <= MAX_DOCKER_LABELS_PER_ITEM);
                for (k, val) in &n.labels {
                    assert!(k.len() <= MAX_DOCKER_LABEL_KEY_BYTES);
                    assert!(val.len() <= MAX_DOCKER_LABEL_VAL_BYTES);
                }
            }
        }
        other => panic!("expected DockerNetworks, got {other:?}"),
    }

    // Images
    let i_resp = disp
        .handle_command_with_context(3, AgentCommand::ListDockerImages, tx, &streams)
        .await;
    let i_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: i_resp.clone(),
    })
    .expect("compacted DockerImages must encode within TunnelFrame");
    assert!(i_frame.payload.len() <= MAX_TUNNEL_FRAME_BYTES);
    assert!(serde_json::to_vec(&i_resp).unwrap().len() <= MAX_DOCKER_LIST_FRAME_BYTES);
    match i_resp {
        AgentResponse::DockerImages {
            images,
            truncated,
            total_count,
        } => {
            assert_eq!(total_count, 400);
            assert!(truncated, "400 oversized images must set truncated=true");
            assert!(!images.is_empty() && images.len() < 400);
            for img in &images {
                assert!(img.repo_tags.len() <= MAX_DOCKER_REPO_TAGS);
                for tag in &img.repo_tags {
                    assert!(tag.len() <= MAX_DOCKER_REPO_TAG_BYTES);
                }
            }
        }
        other => panic!("expected DockerImages, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// A2 — Class 1 + Class 2 + Class 3: docker_compose_cli ProtectHome=yes Parity
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn a2_compose_cli_unconditionally_sets_home_xdg_docker_config_and_leaves_zero_residue() {
    use common::{
        ComposeActionKind, ComposeDeployStatus, ComposeStackActionRequest, EphemeralRegistryAuth,
    };
    use k8s_agent::dispatcher::AgentDispatcher;
    use zeroize::Zeroizing;

    let tmp = TempDirGuard::new("s6t2_a2_compose");
    let stacks_dir = tmp.path().join("stacks");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let record_file = tmp.path().join("env_record.txt");

    let shim_src = format!(
        r##"
use std::env;
use std::fs;
use std::path::Path;

fn main() {{
    let record = Path::new({record:?});
    let mut lines = Vec::new();
    for key in ["DOCKER_CONFIG", "HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"] {{
        match env::var(key) {{
            Ok(val) => {{
                let exists = Path::new(&val).is_dir();
                lines.push(format!("{{key}}={{val}}|dir={{exists}}"));
            }}
            Err(_) => lines.push(format!("{{key}}=MISSING")),
        }}
    }}
    let has_cfg = env::var("DOCKER_CONFIG")
        .map(|dc| Path::new(&dc).join("config.json").is_file())
        .unwrap_or(false);
    lines.push(format!("CONFIG_JSON={{has_cfg}}"));
    let _ = fs::write(record, lines.join("\n"));
    println!("compose ok");
}}
"##,
        record = record_file.to_string_lossy()
    );
    let shim = compile_rust_shim(&bin_dir, "fake_docker_a2", &shim_src);

    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", "wss://cp.internal:8080/ws".to_owned()),
        ("AGENT_AUTH_TOKEN", synthetic_agent_token()),
        ("AGENT_HOSTNAME", "edge-a2".to_owned()),
        ("AGENT_OS_PAGE_SIZE", "4096".to_owned()),
        (
            "AGENT_COMPOSE_STACKS_DIR",
            stacks_dir.to_string_lossy().into_owned(),
        ),
    ])
    .unwrap();
    let disp = Arc::new(
        AgentDispatcher::from_config(&cfg)
            .with_docker_compose_bin_override(shim.to_string_lossy().into_owned()),
    );
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();
    let yaml = "services:\n  web:\n    image: nginx:1.27\n";

    // 1. Class 1: Empty registries STILL gets unconditional 0700 DOCKER_CONFIG/HOME/XDG_* subdirs without config.json.
    let resp_no_reg = disp
        .handle_command_with_context(
            1,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "no-reg-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(yaml.to_owned()),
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
    assert!(matches!(
        resp_no_reg,
        AgentResponse::ComposeStackResult(ref r) if r.status == ComposeDeployStatus::Succeeded
    ));
    let rec1 = fs::read_to_string(&record_file).unwrap();
    for key in [
        "DOCKER_CONFIG=",
        "HOME=",
        "XDG_CONFIG_HOME=",
        "XDG_CACHE_HOME=",
    ] {
        assert!(
            rec1.contains(key) && !rec1.contains(&format!("{key}MISSING")),
            "missing {key} in env record:\n{rec1}"
        );
    }
    assert!(rec1.contains("|dir=true"), "subdirs must exist:\n{rec1}");
    assert!(
        rec1.contains("CONFIG_JSON=false"),
        "config.json must not be written when registries is empty:\n{rec1}"
    );
    assert_no_temp_docker_cfg_residue(&stacks_dir);

    // 2. Class 1: With registries, docker/config.json IS written and wiped cleanly afterwards.
    let reg_secret = format!("{}{}", concat!("reg_a2_", "tok_"), "887766");
    let resp_reg = disp
        .handle_command_with_context(
            2,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "reg-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(yaml.to_owned()),
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: vec![EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("bot".to_owned()),
                    secret: Zeroizing::new(reg_secret),
                    tls_verify: true,
                }],
            })),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(
        resp_reg,
        AgentResponse::ComposeStackResult(ref r) if r.status == ComposeDeployStatus::Succeeded
    ));
    let rec2 = fs::read_to_string(&record_file).unwrap();
    assert!(
        rec2.contains("CONFIG_JSON=true"),
        "config.json must exist when registries non-empty:\n{rec2}"
    );
    assert_no_temp_docker_cfg_residue(&stacks_dir);

    // 3. Class 2: Early SSRF failure on disk compose.yml still cleans up TempDockerConfigDir cleanly!
    let ssrf_stack = stacks_dir.join("ssrf-stack");
    fs::create_dir_all(&ssrf_stack).unwrap();
    fs::write(
        ssrf_stack.join("compose.yml"),
        "services:\n  evil:\n    image: 169.254.169.254/latest/meta:1\n",
    )
    .unwrap();
    let resp_err = disp
        .handle_command_with_context(
            3,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "ssrf-stack".to_owned(),
                action: ComposeActionKind::Pull,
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
    assert!(matches!(resp_err, AgentResponse::Error { .. }));
    assert_no_temp_docker_cfg_residue(&stacks_dir);

    // 4. Class 3: Concurrent compose executions across distinct stacks leave zero TempDockerConfigDir residue!
    let mk_up = |name: &str| {
        AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
            stack_name: name.to_owned(),
            action: ComposeActionKind::Up,
            compose_yaml: Some(yaml.to_owned()),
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
    let (r1, r2, r3, r4) = tokio::join!(
        disp.handle_command_with_context(10, mk_up("conc-a"), tx.clone(), &streams),
        disp.handle_command_with_context(11, mk_up("conc-b"), tx.clone(), &streams),
        disp.handle_command_with_context(12, mk_up("conc-a"), tx.clone(), &streams),
        disp.handle_command_with_context(13, mk_up("conc-b"), tx.clone(), &streams),
    );
    for (idx, r) in [r1, r2, r3, r4].into_iter().enumerate() {
        assert!(
            matches!(
                r,
                AgentResponse::ComposeStackResult(ref res) if res.status == ComposeDeployStatus::Succeeded
            ),
            "concurrent run {idx} failed: {r:?}"
        );
    }
    assert_no_temp_docker_cfg_residue(&stacks_dir);
}

#[cfg(feature = "test-support")]
fn assert_no_temp_docker_cfg_residue(stacks_dir: &Path) {
    let entries: Vec<String> = fs::read_dir(stacks_dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".docker-cfg-"))
        .collect();
    assert!(
        entries.is_empty(),
        "expected zero .docker-cfg-* residue in {}, found: {entries:?}",
        stacks_dir.display()
    );
}

// ---------------------------------------------------------------------------
// A3 — Class 1 + Class 2: GitDeployRollback Privileged Port Threading
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn a3_git_deploy_rollback_allows_privileged_port_only_when_flag_true() {
    use common::{DEPLOY_IMAGE_PREFIX, DeployReleaseStatus, GitDeployRollbackRequest};
    use k8s_agent::dispatcher::AgentDispatcher;
    use k8s_agent::docker_ops::DockerOps;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct RbDockerState {
        created_port_bindings: Vec<Value>,
        rename_count: usize,
    }

    let state = Arc::new(Mutex::new(RbDockerState::default()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = Arc::clone(&state);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&st_srv);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut chunk = [0u8; 4096];
                let mut content_len = 0usize;
                let mut header_end = None;
                loop {
                    let Ok(n) = sock.read(&mut chunk).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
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
                    if let Some(hend) = header_end
                        && raw.len() >= hend + content_len
                    {
                        break;
                    }
                }
                let hend = header_end.unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..hend]);
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let route = target.split('?').next().unwrap_or(target);
                let body_bytes = &raw[hend..raw.len().min(hend + content_len)];

                let (status, body) = if method == "GET"
                    && route.contains("/images/")
                    && route.ends_with("/json")
                {
                    ("200 OK", json!({"Id": "sha256:img1"}).to_string())
                } else if method == "GET"
                    && route.contains("/containers/")
                    && route.ends_with("/json")
                {
                    (
                        "200 OK",
                        json!({
                            "Id": "cid-existing",
                            "Name": format!("/{DEPLOY_IMAGE_PREFIX}edgeweb"),
                            "State": {"Running": true, "ExitCode": 0, "Dead": false, "OOMKilled": false, "Restarting": false},
                            "Config": {"Image": format!("{DEPLOY_IMAGE_PREFIX}edgeweb:old"), "Env": []},
                            "HostConfig": {
                                "PortBindings": { "8080/tcp": [{ "HostPort": "80" }] }
                            }
                        })
                        .to_string(),
                    )
                } else if method == "POST" && route.ends_with("/stop") {
                    ("204 No Content", String::new())
                } else if method == "POST" && route.ends_with("/rename") {
                    st.lock().unwrap().rename_count += 1;
                    ("204 No Content", String::new())
                } else if method == "POST" && route.ends_with("/containers/create") {
                    let parsed: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);
                    st.lock()
                        .unwrap()
                        .created_port_bindings
                        .push(parsed["HostConfig"]["PortBindings"].clone());
                    (
                        "201 Created",
                        json!({"Id": "cid-new", "Warnings": []}).to_string(),
                    )
                } else if (method == "POST" && route.ends_with("/start"))
                    || (method == "DELETE" && route.contains("/containers/"))
                {
                    ("204 No Content", String::new())
                } else {
                    ("404 Not Found", "{}".to_owned())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let tmp = TempDirGuard::new("s6t2_a3_rb");
    let cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", "wss://cp.internal:8080/ws".to_owned()),
        ("AGENT_AUTH_TOKEN", synthetic_agent_token()),
        ("AGENT_HOSTNAME", "edge-a3".to_owned()),
        ("AGENT_OS_PAGE_SIZE", "4096".to_owned()),
        ("AGENT_ENABLE_GIT_DEPLOY", "true".to_owned()),
        (
            "AGENT_DEPLOY_APPS_DIR",
            tmp.path().join("apps").to_string_lossy().into_owned(),
        ),
    ])
    .unwrap();
    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(8);

    // 1. Adversarial: explicit host_port=80 without flag -> InvalidInput before touching Docker.
    let denied = disp
        .handle_command(
            1,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "edgeweb".to_owned(),
                image_tag: format!("{DEPLOY_IMAGE_PREFIX}edgeweb:0123456789ab"),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: Some(8080),
                host_port: Some(80),
                allow_privileged_ports: false,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        denied,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ref message
        } if message.contains("allow_privileged_ports")
    ));
    assert_eq!(state.lock().unwrap().rename_count, 0);

    // 2. Authorized: explicit host_port=80 WITH allow_privileged_ports=true -> succeeds!
    let ok_explicit = disp
        .handle_command(
            2,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "edgeweb".to_owned(),
                image_tag: format!("{DEPLOY_IMAGE_PREFIX}edgeweb:0123456789ab"),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: Some(8080),
                host_port: Some(80),
                allow_privileged_ports: true,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            ok_explicit,
            AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::RolledBack
        ),
        "expected RolledBack, got {ok_explicit:?}"
    );
    assert_eq!(
        state.lock().unwrap().created_port_bindings[0]["8080/tcp"][0]["HostPort"],
        "80"
    );

    // 3. Authorized preserved port: host_port=None WITH allow_privileged_ports=true -> preserves port 80!
    let ok_preserved = disp
        .handle_command(
            3,
            AgentCommand::GitDeployRollback(Box::new(GitDeployRollbackRequest {
                release_id: Uuid::new_v4(),
                slug: "edgeweb".to_owned(),
                image_tag: format!("{DEPLOY_IMAGE_PREFIX}edgeweb:0123456789ab"),
                env_vars: Vec::new(),
                replace_env: false,
                target_port: None,
                host_port: None,
                allow_privileged_ports: true,
                nginx_auto_proxy: false,
                public_domain: None,
                active_slot: None,
            })),
            tx,
        )
        .await;
    assert!(
        matches!(
            ok_preserved,
            AgentResponse::GitDeployResult(ref o) if o.status == DeployReleaseStatus::RolledBack
        ),
        "expected RolledBack preserving port 80, got {ok_preserved:?}"
    );
}

// ---------------------------------------------------------------------------
// A4 — Class 1 + Class 2 + Class 3: Real CPU %, PID Reuse, Socket Inodes, NFS/SMB Mounts
// ---------------------------------------------------------------------------

fn write_fake_proc_tree(
    proc_root: &Path,
    cpu_total_t: u64,
    proc1001_ticks: u64,
    proc1002_ticks: u64,
    proc1002_start: u64,
) {
    fs::create_dir_all(proc_root.join("net")).unwrap();
    fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
    fs::create_dir_all(proc_root.join("1001/fd")).unwrap();
    fs::create_dir_all(proc_root.join("1002/fd")).unwrap();

    // 4 logical cores, split aggregate evenly across cores
    let per_core = cpu_total_t / 4;
    let stat_content = format!(
        "cpu  {cpu_total_t} 0 0 0 0 0 0 0\n\
         cpu0 {per_core} 0 0 0 0 0 0 0\n\
         cpu1 {per_core} 0 0 0 0 0 0 0\n\
         cpu2 {per_core} 0 0 0 0 0 0 0\n\
         cpu3 {per_core} 0 0 0 0 0 0 0\n"
    );
    fs::write(proc_root.join("stat"), stat_content).unwrap();
    fs::write(proc_root.join("loadavg"), "0.80 0.50 0.25 1/100 1002\n").unwrap();
    fs::write(proc_root.join("uptime"), "3600.00 7200.00\n").unwrap();
    fs::write(proc_root.join("sys/kernel/osrelease"), "6.8.0-test\n").unwrap();
    fs::write(
        proc_root.join("meminfo"),
        "MemTotal: 8388608 kB\nMemAvailable: 4194304 kB\n",
    )
    .unwrap();
    fs::write(proc_root.join("cpuinfo"), "model name\t: Test EPYC\n").unwrap();
    fs::write(proc_root.join("diskstats"), "").unwrap();
    fs::write(proc_root.join("net/dev"), "Inter-|\n face |\n").unwrap();
    fs::write(
        proc_root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20001 1\n\
           1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20002 1\n",
    )
    .unwrap();
    fs::write(
        proc_root.join("mounts"),
        "/dev/nvme0n1p1 / ext4 rw 0 0\n\
         10.0.0.5:/export /nonexistent-s6t2-nfs nfs4 rw 0 0\n\
         //nas.local/data /nonexistent-s6t2-smb cifs rw 0 0\n\
         tmpfs /run tmpfs rw 0 0\n",
    )
    .unwrap();

    // /proc/1001/stat: start_time_ticks = 500, rss = 100 pages
    fs::write(
        proc_root.join("1001/stat"),
        format!("1001 (nginx) S 1 1001 1001 0 -1 0 0 0 0 0 {proc1001_ticks} 0 0 0 20 0 4 0 500 1048576 100 0"),
    )
    .unwrap();
    fs::write(proc_root.join("1001/comm"), "nginx\n").unwrap();
    fs::write(proc_root.join("1001/status"), "Uid:\t33\t33\t33\t33\n").unwrap();
    fs::write(proc_root.join("1001/cmdline"), b"nginx\0-g\0daemon off;").unwrap();

    // /proc/1002/stat: start_time_ticks = proc1002_start
    fs::write(
        proc_root.join("1002/stat"),
        format!("1002 (worker) S 1 1002 1002 0 -1 0 0 0 0 0 {proc1002_ticks} 0 0 0 20 0 2 0 {proc1002_start} 1048576 50 0"),
    )
    .unwrap();
    fs::write(
        proc_root.join("1002/status"),
        "Uid:\t1000\t1000\t1000\t1000\n",
    )
    .unwrap();
    fs::write(proc_root.join("1002/cmdline"), b"/usr/bin/worker").unwrap();
}

#[tokio::test]
async fn a4_cold_and_warm_irix_cpu_delta_pid_reuse_and_concurrent_snapshots() {
    assert_eq!(compute_process_cpu_pct(100, 250, 400, 4), 150.0);
    assert_eq!(compute_process_cpu_pct(100, 110, 300, 4), 13.3);
    assert_eq!(compute_process_cpu_pct(200, 100, 400, 4), 0.0);
    assert_eq!(compute_process_cpu_pct(100, 200, 0, 4), 0.0);

    let tmp = TempDirGuard::new("s6t2_a4_proc");
    let proc_root = tmp.path().join("proc");
    let os_release = tmp.path().join("os-release");
    fs::write(&os_release, "PRETTY_NAME=\"Test Linux\"\n").unwrap();
    write_fake_proc_tree(&proc_root, 1000, 200, 50, 600);

    let cache: Arc<Mutex<Option<PrevProcSample>>> = Arc::new(Mutex::new(None));
    let net_limiter = NetMountProbeLimiter::new();

    // 1. Cold two-sample delta (250ms window): advance /proc counters mid-window.
    let proc_updater = proc_root.clone();
    let updater = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        // total +400, pid 1001 +150 (-> 150.0% Irix on 4 cores), pid 1002 +10 (-> 10.0%)
        write_fake_proc_tree(&proc_updater, 1400, 350, 60, 600);
    });
    let cold_start = Instant::now();
    let cold_snap =
        collect_proc_telemetry_snapshot(&proc_root, &os_release, 4096, 10, &cache, &net_limiter)
            .await
            .unwrap();
    let cold_elapsed = cold_start.elapsed();
    updater.await.unwrap();

    assert!(
        cold_elapsed >= Duration::from_millis(200),
        "cold sample must wait ~250ms window, took {cold_elapsed:?}"
    );
    assert_eq!(cold_snap.logical_cores, 4);
    assert_eq!(cold_snap.top_processes[0].pid, 1001);
    assert!(
        (cold_snap.top_processes[0].cpu_pct - 150.0).abs() < 0.05,
        "expected 150.0% Irix CPU, got {}",
        cold_snap.top_processes[0].cpu_pct
    );
    assert_eq!(cold_snap.top_processes[1].pid, 1002);
    assert!(
        (cold_snap.top_processes[1].cpu_pct - 10.0).abs() < 0.05,
        "expected 10.0% Irix CPU, got {}",
        cold_snap.top_processes[1].cpu_pct
    );
    assert!(cache.lock().unwrap().is_some());

    // 2. Warm cached delta (0ms sleep!) + PID reuse safety:
    //    Backdate cache timestamp by 2s (inside 500ms..=30s window).
    {
        let mut guard = cache.lock().unwrap();
        let prev = guard.as_mut().unwrap();
        prev.captured_at = Instant::now() - Duration::from_secs(2);
    }
    // total +300 (1400 -> 1700), pid 1001 +10 (-> 13.3% rounded 1dp),
    // pid 1002 REUSED with new start_time_ticks=9999 and ticks=500 -> MUST report 0.0%!
    write_fake_proc_tree(&proc_root, 1700, 360, 500, 9999);

    let warm_start = Instant::now();
    let warm_snap =
        collect_proc_telemetry_snapshot(&proc_root, &os_release, 4096, 10, &cache, &net_limiter)
            .await
            .unwrap();
    let warm_elapsed = warm_start.elapsed();

    assert!(
        warm_elapsed < Duration::from_millis(150),
        "warm cached delta must NOT sleep 250ms, took {warm_elapsed:?}"
    );
    let p1001 = warm_snap
        .top_processes
        .iter()
        .find(|p| p.pid == 1001)
        .unwrap();
    let p1002 = warm_snap
        .top_processes
        .iter()
        .find(|p| p.pid == 1002)
        .unwrap();
    assert!(
        (p1001.cpu_pct - 13.3).abs() < 0.05,
        "expected 13.3% Irix CPU rounded 1dp, got {}",
        p1001.cpu_pct
    );
    assert_eq!(
        p1002.cpu_pct, 0.0,
        "reused PID with changed start_time_ticks must report 0.0%"
    );

    // 3. Class 3 concurrency: 4 simultaneous telemetry calls sharing the same PrevProcSample mutex.
    let (c1, c2, c3, c4) = tokio::join!(
        collect_proc_telemetry_snapshot(&proc_root, &os_release, 4096, 10, &cache, &net_limiter),
        collect_proc_telemetry_snapshot(&proc_root, &os_release, 4096, 10, &cache, &net_limiter),
        collect_proc_telemetry_snapshot(&proc_root, &os_release, 4096, 10, &cache, &net_limiter),
        collect_proc_telemetry_snapshot(&proc_root, &os_release, 4096, 10, &cache, &net_limiter),
    );
    for (i, res) in [c1, c2, c3, c4].into_iter().enumerate() {
        let s = res.unwrap_or_else(|e| panic!("concurrent telemetry call {i} failed: {e}"));
        s.validate().unwrap();
    }
}

#[tokio::test]
async fn a4_socket_inode_resolution_and_nfs_smb_mounts_with_1s_timeout() {
    assert_eq!(parse_socket_inode_link("socket:[20001]"), Some(20001));
    assert_eq!(parse_socket_inode_link("socket:[0]"), None);
    assert_eq!(parse_socket_inode_link("pipe:[20001]"), None);
    assert_eq!(parse_socket_inode_link("/dev/null"), None);

    let tmp = TempDirGuard::new("s6t2_a4_fd");
    let proc_root = tmp.path().join("proc");
    fs::create_dir_all(proc_root.join("1001/fd")).unwrap();
    fs::create_dir_all(proc_root.join("1002/fd")).unwrap();
    fs::write(proc_root.join("1001/comm"), "nginx\n").unwrap();
    // 1002 intentionally has no `comm` file to verify fallback to `/proc/1002/stat`!
    fs::write(
        proc_root.join("1002/stat"),
        "1002 (api-worker) S 1 1002 1002 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 100 1024 10 0",
    )
    .unwrap();

    // Write real files in tempdir /proc/<pid>/fd/* so cross-platform reader exercises real directory walks on Windows & Linux.
    fs::write(proc_root.join("1001/fd/3"), "socket:[20001]").unwrap();
    fs::write(proc_root.join("1001/fd/4"), "pipe:[99999]").unwrap();
    fs::write(proc_root.join("1002/fd/5"), "socket:[20002]").unwrap();

    let targets = HashSet::from([20001_u64, 20002_u64]);
    let resolved = resolve_socket_inodes_with(&proc_root, &targets, |p| {
        fs::read_link(p)
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
            .or_else(|| fs::read_to_string(p).ok())
    });
    assert_eq!(resolved.get(&20001), Some(&(1001, "nginx".to_owned())));
    assert_eq!(resolved.get(&20002), Some(&(1002, "api-worker".to_owned())));

    // Also test real OS symlink `resolve_socket_inodes` on Unix (and on Windows when symlink privilege exists).
    let sym_root = tmp.path().join("proc_sym");
    fs::create_dir_all(sym_root.join("2001/fd")).unwrap();
    fs::write(sym_root.join("2001/comm"), "postgres\n").unwrap();
    #[cfg(unix)]
    let sym_created = {
        std::os::unix::fs::symlink("socket:[55555]", sym_root.join("2001/fd/7")).unwrap();
        true
    };
    #[cfg(windows)]
    let sym_created =
        std::os::windows::fs::symlink_file("socket:[55555]", sym_root.join("2001/fd/7")).is_ok();
    if sym_created {
        let sym_res = resolve_socket_inodes(&sym_root, &HashSet::from([55555_u64]));
        assert_eq!(sym_res.get(&55555), Some(&(2001, "postgres".to_owned())));
    }

    // Verify HostListeningPortDto enrichment shape
    let mut ports = [HostListeningPortDto {
        protocol: ListeningProto::Tcp,
        bind_addr: "0.0.0.0".to_owned(),
        port: 80,
        inode: 20001,
        pid: None,
        process_name: None,
    }];
    if let Some((pid, name)) = resolved.get(&ports[0].inode) {
        ports[0].pid = Some(*pid);
        ports[0].process_name = Some(name.clone());
    }
    assert_eq!(ports[0].pid, Some(1001));
    assert_eq!(ports[0].process_name.as_deref(), Some("nginx"));

    // Verify NFS/SMB mounts are INCLUDED by parse_proc_mounts while pseudo filesystems remain skipped.
    let raw_mounts = "\
tmpfs /run tmpfs rw 0 0
proc /proc proc rw 0 0
overlay /var/lib/docker/overlay2/x overlay rw 0 0
sshfs#u@h:/ /mnt/ssh fuse.sshfs rw 0 0
/dev/nvme0n1p1 / ext4 rw 0 0
10.0.0.5:/export /mnt/nfs nfs4 rw 0 0
10.0.0.6:/legacy /mnt/nfs3 nfs ro 0 0
//nas.local/media /mnt/cifs cifs rw 0 0
//nas.local/fast /mnt/smb3 smb3 rw 0 0
";
    let parsed = parse_proc_mounts(raw_mounts);
    let fs_types: Vec<&str> = parsed.iter().map(|(_, _, fs, _)| fs.as_str()).collect();
    assert!(fs_types.contains(&"ext4"));
    assert!(fs_types.contains(&"nfs4"));
    assert!(fs_types.contains(&"nfs"));
    assert!(fs_types.contains(&"cifs"));
    assert!(fs_types.contains(&"smb3"));
    assert!(!fs_types.contains(&"tmpfs"));
    assert!(!fs_types.contains(&"proc"));
    assert!(!fs_types.contains(&"overlay"));
    assert!(!fs_types.contains(&"fuse.sshfs"));
    assert!(is_network_fs_type("nfs4"));
    assert!(is_network_fs_type("nfs"));
    assert!(is_network_fs_type("cifs"));
    assert!(is_network_fs_type("smb3"));
    assert!(!is_network_fs_type("ext4"));

    // Class 2/3: Verify per-mount timeout + NetMountProbeLimiter prevents blocking-thread leaks
    // on hung NFS/SMB shares (`TASK_UNINTERRUPTIBLE` / D-state), enforces slot bounds, and recovers
    // cleanly once the hung thread unblocks.
    let limiter = NetMountProbeLimiter::with_limits(2, 64);
    let invocations = Arc::new(AtomicUsize::new(0));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (exited_tx, exited_rx) = std::sync::mpsc::sync_channel::<()>(1);

    let inv_first = Arc::clone(&invocations);
    let gate_first = Arc::clone(&gate);
    let hung_start = Instant::now();
    let hung = probe_mount_with_timeout(
        "10.0.0.5:/export".to_owned(),
        "/nonexistent-s6t2-hung-nfs".to_owned(),
        "nfs4".to_owned(),
        false,
        Duration::from_millis(100),
        &limiter,
        move |_mp| {
            inv_first.fetch_add(1, Ordering::SeqCst);
            let _ = entered_tx.send(());
            let (lock, cvar) = &*gate_first;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
            let _ = exited_tx.send(());
            Some(MountStatUsage {
                total_bytes: 999,
                used_bytes: 100,
                available_bytes: 899,
                inodes_total: 10,
                inodes_used: 1,
            })
        },
    )
    .await;
    let hung_elapsed = hung_start.elapsed();
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("initial hung stat_fn must have entered");
    assert!(
        hung_elapsed < Duration::from_millis(600),
        "hung NFS probe must time out promptly, took {hung_elapsed:?}"
    );
    assert_eq!(hung.mount_point, "/nonexistent-s6t2-hung-nfs");
    assert_eq!(hung.fs_type, "nfs4");
    assert_eq!(hung.total_bytes, 0);
    assert_eq!(invocations.load(Ordering::SeqCst), 1);

    // Repeated sequential + concurrent probes against the same hung mount MUST return in ~0ms
    // WITHOUT invoking `stat_fn` again (`0` leaked blocking threads).
    let repeat_start = Instant::now();
    for _ in 0..4 {
        let inv_dup = Arc::clone(&invocations);
        let dup = probe_mount_with_timeout(
            "10.0.0.5:/export".to_owned(),
            "/nonexistent-s6t2-hung-nfs".to_owned(),
            "nfs4".to_owned(),
            false,
            Duration::from_secs(1),
            &limiter,
            move |_mp| {
                inv_dup.fetch_add(1, Ordering::SeqCst);
                Some(MountStatUsage::default())
            },
        )
        .await;
        assert_eq!(dup.total_bytes, 0);
    }
    let (p1, p2, p3, p4) = tokio::join!(
        probe_mount_with_timeout(
            "10.0.0.5:/export".to_owned(),
            "/nonexistent-s6t2-hung-nfs".to_owned(),
            "nfs4".to_owned(),
            false,
            Duration::from_secs(1),
            &limiter,
            {
                let inv = Arc::clone(&invocations);
                move |_mp| {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Some(MountStatUsage::default())
                }
            },
        ),
        probe_mount_with_timeout(
            "10.0.0.5:/export".to_owned(),
            "/nonexistent-s6t2-hung-nfs".to_owned(),
            "nfs4".to_owned(),
            false,
            Duration::from_secs(1),
            &limiter,
            {
                let inv = Arc::clone(&invocations);
                move |_mp| {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Some(MountStatUsage::default())
                }
            },
        ),
        probe_mount_with_timeout(
            "10.0.0.5:/export".to_owned(),
            "/nonexistent-s6t2-hung-nfs".to_owned(),
            "nfs4".to_owned(),
            false,
            Duration::from_secs(1),
            &limiter,
            {
                let inv = Arc::clone(&invocations);
                move |_mp| {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Some(MountStatUsage::default())
                }
            },
        ),
        probe_mount_with_timeout(
            "10.0.0.5:/export".to_owned(),
            "/nonexistent-s6t2-hung-nfs".to_owned(),
            "nfs4".to_owned(),
            false,
            Duration::from_secs(1),
            &limiter,
            {
                let inv = Arc::clone(&invocations);
                move |_mp| {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Some(MountStatUsage::default())
                }
            },
        ),
    );
    let repeat_elapsed = repeat_start.elapsed();
    assert!(
        repeat_elapsed < Duration::from_millis(100),
        "deduped hung-mount probes must short-circuit immediately, took {repeat_elapsed:?}"
    );
    for dto in [p1, p2, p3, p4] {
        assert_eq!(dto.total_bytes, 0);
    }
    assert_eq!(
        invocations.load(Ordering::SeqCst),
        1,
        "hung mount must invoke stat_fn exactly once while inflight"
    );

    // Slot-cap enforcement (limiter has 2 slots: 1 occupied by hung-nfs, 1 occupied by hung-smb2 ->
    // a 3rd distinct mount must short-circuit without spawning a blocking thread).
    let (e2_tx, e2_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (x2_tx, x2_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let gate_second = Arc::clone(&gate);
    let _hung2 = probe_mount_with_timeout(
        "//nas.local/hung2".to_owned(),
        "/nonexistent-s6t2-hung-smb2".to_owned(),
        "cifs".to_owned(),
        false,
        Duration::from_millis(80),
        &limiter,
        move |_mp| {
            let _ = e2_tx.send(());
            let (lock, cvar) = &*gate_second;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
            let _ = x2_tx.send(());
            Some(MountStatUsage::default())
        },
    )
    .await;
    e2_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("second hung mount must enter");

    let third_invocations = Arc::new(AtomicUsize::new(0));
    let third_start = Instant::now();
    let third = probe_mount_with_timeout(
        "//nas.local/third".to_owned(),
        "/nonexistent-s6t2-third-smb".to_owned(),
        "cifs".to_owned(),
        false,
        Duration::from_secs(1),
        &limiter,
        {
            let inv = Arc::clone(&third_invocations);
            move |_mp| {
                inv.fetch_add(1, Ordering::SeqCst);
                Some(MountStatUsage::default())
            }
        },
    )
    .await;
    assert!(third_start.elapsed() < Duration::from_millis(100));
    assert_eq!(third.total_bytes, 0);
    assert_eq!(
        third_invocations.load(Ordering::SeqCst),
        0,
        "saturated slot limiter must not spawn blocking thread for 3rd mount"
    );

    // Unblock both hung threads and verify limiter releases slots + inflight entry so probing resumes cleanly.
    {
        let (lock, cvar) = &*gate;
        let mut released = lock.lock().unwrap();
        *released = true;
        cvar.notify_all();
    }
    exited_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("first hung thread must finish");
    x2_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("second hung thread must finish");
    // Yield briefly for RAII Drop guard inside spawn_blocking closure to finish removing inflight entry.
    let mut recovered = None;
    for _ in 0..20 {
        let inv_rec = Arc::clone(&invocations);
        let dto = probe_mount_with_timeout(
            "10.0.0.5:/export".to_owned(),
            "/nonexistent-s6t2-hung-nfs".to_owned(),
            "nfs4".to_owned(),
            false,
            Duration::from_secs(1),
            &limiter,
            move |_mp| {
                inv_rec.fetch_add(1, Ordering::SeqCst);
                Some(MountStatUsage {
                    total_bytes: 10_000,
                    used_bytes: 4_000,
                    available_bytes: 6_000,
                    inodes_total: 100,
                    inodes_used: 25,
                })
            },
        )
        .await;
        if dto.total_bytes == 10_000 {
            recovered = Some(dto);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let healthy = recovered.expect("mount probe must resume and return real usage after unblock");
    assert_eq!(invocations.load(Ordering::SeqCst), 2);
    assert_eq!(healthy.total_bytes, 10_000);
    assert_eq!(healthy.used_bytes, 4_000);
    assert_eq!(healthy.available_bytes, 6_000);
}

// ---------------------------------------------------------------------------
// A6 — Class 1: OS Packages `dbus, dbus` Deduplication
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a6_packages_deduplicates_reboot_required_pkgs_and_apt_upgradable() {
    let raw_reboot = "dbus\nlinux-image-6.8.0-49-generic\ndbus\n  dbus  \nopenssl\nlinux-image-6.8.0-49-generic\n";
    let deduped = parse_reboot_required_pkgs(raw_reboot);
    assert_eq!(
        deduped,
        vec![
            "dbus".to_owned(),
            "linux-image-6.8.0-49-generic".to_owned(),
            "openssl".to_owned(),
        ]
    );

    let raw_apt = "\
Listing...
dbus/noble-updates 1.14.10-4ubuntu4.1 amd64 [upgradable from: 1.14.10-4ubuntu4]
dbus/noble-security 1.14.10-4ubuntu4.1 amd64 [upgradable from: 1.14.10-4ubuntu4]
libc6/noble-security 2.39-0ubuntu8.4 amd64 [upgradable from: 2.39-0ubuntu8.3]
libc6/noble-security 2.39-0ubuntu8.4 i386 [upgradable from: 2.39-0ubuntu8.3]
openssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
openssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]
";
    let (pkgs, total, security, truncated) = parse_apt_upgradable(raw_apt);
    assert!(!truncated);
    assert_eq!(
        total, 4,
        "expected 4 unique (name, arch) entries, got {pkgs:?}"
    );
    assert_eq!(
        security, 4,
        "dbus/noble-security appearing after dbus/noble-updates must upgrade is_security without double-counting"
    );
    assert_eq!(pkgs[0].name, "dbus");
    assert!(pkgs[0].is_security);
    assert_eq!(pkgs[0].suite, "noble-security");
    let keys: Vec<(&str, &str)> = pkgs
        .iter()
        .map(|p| (p.name.as_str(), p.arch.as_str()))
        .collect();
    assert_eq!(
        keys,
        vec![
            ("dbus", "amd64"),
            ("libc6", "amd64"),
            ("libc6", "i386"),
            ("openssl", "amd64"),
        ]
    );

    // Real filesystem `reboot-required` + `reboot-required.pkgs` read via `list_host_packages`.
    let tmp = TempDirGuard::new("s6t2_a6_pkgs");
    let reboot_flag = tmp.path().join("reboot-required");
    let reboot_pkgs = tmp.path().join("reboot-required.pkgs");
    fs::write(&reboot_flag, "*** System restart required ***\n").unwrap();
    fs::write(&reboot_pkgs, "dbus\ndbus\nlibc6\ndbus\n").unwrap();

    let mut cfg = AgentConfig::from_vars([
        ("CONTROL_PLANE_URL", "wss://cp.internal:8080/ws".to_owned()),
        ("AGENT_AUTH_TOKEN", synthetic_agent_token()),
        ("AGENT_HOSTNAME", "edge-a6".to_owned()),
        ("AGENT_OS_PAGE_SIZE", "4096".to_owned()),
    ])
    .unwrap();
    cfg.sysops.reboot_required_path = reboot_flag;
    #[cfg(feature = "test-support")]
    {
        cfg.sysops.bin_overrides.apt_bin = Some(
            tmp.path()
                .join("nonexistent-apt-binary")
                .to_string_lossy()
                .into_owned(),
        );
    }
    let resp = list_host_packages(&cfg.sysops).await;
    match resp {
        AgentResponse::HostPackagesSnapshot(snap) => {
            assert!(snap.reboot_required);
            assert_eq!(
                snap.reboot_required_pkgs,
                vec!["dbus".to_owned(), "libc6".to_owned()]
            );
        }
        other => panic!("expected HostPackagesSnapshot, got {other:?}"),
    }
}
