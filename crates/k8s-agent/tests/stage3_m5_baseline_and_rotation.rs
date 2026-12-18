#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{
    AgentCommand, AgentResponse, CaptureHostBaselineRequest, ErrorCode, FrameKind, NodeId,
    RotateAgentTokenRequest, RpcRequest, TunnelFrame, WorkspaceId,
};
use futures_util::{SinkExt, StreamExt};
#[cfg(feature = "test-support")]
use k8s_agent::baseline::capture_host_baseline_with_systemctl_override;
use k8s_agent::baseline::{BASELINE_SYSCTL_ALLOWLIST, capture_host_baseline};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::token_rotation::{LiveAgentToken, validate_agent_bearer_token};
use k8s_agent::tunnel_client::{TunnelClientConfig, run_tunnel_client};
use secrecy::{ExposeSecret, SecretString};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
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

fn write_fake_proc_root(proc_root: &Path) {
    fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
    fs::create_dir_all(proc_root.join("sys/net/ipv4/conf/all")).unwrap();
    fs::create_dir_all(proc_root.join("sys/vm")).unwrap();
    fs::create_dir_all(proc_root.join("sys/fs")).unwrap();

    fs::write(proc_root.join("sys/kernel/osrelease"), "6.8.12-m5b-test\n").unwrap();
    fs::write(proc_root.join("sys/kernel/randomize_va_space"), "2\n").unwrap();
    fs::write(proc_root.join("sys/kernel/kptr_restrict"), "1\n").unwrap();
    fs::write(proc_root.join("sys/net/ipv4/ip_forward"), "0\n").unwrap();
    fs::write(proc_root.join("sys/net/ipv4/conf/all/rp_filter"), "1\n").unwrap();
    fs::write(proc_root.join("sys/vm/swappiness"), "10\n").unwrap();
    fs::write(proc_root.join("sys/fs/suid_dumpable"), "0\n").unwrap();
    // Leave remaining allowlist keys absent to verify graceful skip on minimal kernels.
}

async fn send_rpc_and_await_reply<S, R>(
    ws_write: &mut S,
    ws_read: &mut R,
    stream_id: u64,
    cmd: AgentCommand,
) -> AgentResponse
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
    R: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let rpc_id = Uuid::new_v4();
    let mut req_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: rpc_id,
        cmd,
        auth: None,
    })
    .unwrap();
    req_frame.stream_id = stream_id;
    let raw = req_frame.encode().unwrap();
    ws_write.send(Message::Binary(raw.into())).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(item) = ws_read.next().await {
            let msg = item.unwrap();
            let Message::Binary(bytes) = msg else {
                continue;
            };
            let frame = TunnelFrame::decode(&bytes).unwrap();
            if frame.kind == FrameKind::RpcResponse {
                let decoded = frame.decode_rpc_response().unwrap();
                if decoded.id == rpc_id {
                    return decoded.resp;
                }
            }
        }
        panic!("WebSocket closed before RpcResponse arrived for {rpc_id}");
    })
    .await
    .expect("timed out waiting for RpcResponse")
}

#[allow(clippy::result_large_err)]
async fn accept_ws_capturing_auth(
    stream: tokio::net::TcpStream,
    ws_id: WorkspaceId,
    node_id: NodeId,
    captured_auth: &Arc<Mutex<Vec<String>>>,
) -> tokio_tungstenite::WebSocketStream<tokio::net::TcpStream> {
    let headers_ref = Arc::clone(captured_auth);
    let nid_hdr = node_id.to_string();
    let wid_hdr = ws_id.to_string();
    tokio_tungstenite::accept_hdr_async(stream, move |req: &Request, mut resp: Response| {
        let auth = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        headers_ref.lock().unwrap().push(auth);
        resp.headers_mut()
            .insert("x-node-id", nid_hdr.parse().unwrap());
        resp.headers_mut()
            .insert("x-workspace-id", wid_hdr.parse().unwrap());
        Ok(resp)
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn class1_ws_baseline_determinism_and_atomic_0600_token_rotation_reconnect() {
    let tmp = TempDirGuard::new("m5b_class1");
    let proc_root = tmp.path().join("proc");
    write_fake_proc_root(&proc_root);
    let token_dir = tmp.path().join("state");
    fs::create_dir_all(&token_dir).unwrap();
    let token_file = token_dir.join("agent-token");

    let ws_id = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let t1 = format!("k8sa_{ws_id}_initial_token_111111");
    let t2 = format!("k8sa_{ws_id}_rotated_token_222222");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let seen_auth_headers: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_headers_srv = Arc::clone(&seen_auth_headers);
    let t1_srv = t1.clone();
    let t2_srv = t2.clone();
    let token_file_expected = token_file.display().to_string();
    let (done_tx, done_rx) = oneshot::channel::<()>();

    let server_handle = tokio::spawn(async move {
        // Connection 1: expects T1, executes 2x CaptureHostBaseline (determinism), then RotateAgentToken -> T2
        let (stream1, _) = listener.accept().await.unwrap();
        let ws1 = accept_ws_capturing_auth(stream1, ws_id, node_id, &seen_headers_srv).await;

        let (mut write1, mut read1) = ws1.split();
        let resp1 = send_rpc_and_await_reply(
            &mut write1,
            &mut read1,
            1,
            AgentCommand::CaptureHostBaseline(CaptureHostBaselineRequest {
                include_docker: false,
            }),
        )
        .await;
        let snap1 = match resp1 {
            AgentResponse::HostBaseline(s) => s,
            other => panic!("expected HostBaseline, got {other:?}"),
        };
        snap1.validate().unwrap();
        assert_eq!(snap1.kernel_release, "6.8.12-m5b-test");
        assert_eq!(snap1.os_arch, std::env::consts::ARCH);
        assert_eq!(
            snap1
                .sysctl
                .get("kernel.randomize_va_space")
                .map(String::as_str),
            Some("2")
        );
        assert_eq!(
            snap1.sysctl.get("net.ipv4.ip_forward").map(String::as_str),
            Some("0")
        );
        assert!(snap1.systemd_units.is_empty());
        assert_eq!(snap1.docker_server_version, None);

        tokio::time::sleep(Duration::from_millis(20)).await;
        let resp2 = send_rpc_and_await_reply(
            &mut write1,
            &mut read1,
            2,
            AgentCommand::CaptureHostBaseline(CaptureHostBaselineRequest {
                include_docker: true,
            }),
        )
        .await;
        let snap2 = match resp2 {
            AgentResponse::HostBaseline(s) => s,
            other => panic!("expected second HostBaseline, got {other:?}"),
        };
        assert_eq!(
            snap1.canonical_sha256_hex().unwrap(),
            snap2.canonical_sha256_hex().unwrap(),
            "consecutive identical baseline captures must hash identically"
        );

        let rot_resp = send_rpc_and_await_reply(
            &mut write1,
            &mut read1,
            3,
            AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
                new_token: SecretString::from(t2_srv.clone()),
                grace_secs: 300,
            }),
        )
        .await;
        match rot_resp {
            AgentResponse::AgentTokenRotated(ack) => {
                assert!(ack.applied, "ack must report applied=true");
                assert_eq!(
                    ack.persisted_path.as_deref(),
                    Some(token_file_expected.as_str())
                );
            }
            other => panic!("expected AgentTokenRotated, got {other:?}"),
        }

        // Wait for clean close on WS1 triggered by agent post-flush reconnect.
        let mut saw_close = false;
        let _ = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(Ok(msg)) = read1.next().await {
                if matches!(msg, Message::Close(_)) {
                    saw_close = true;
                    break;
                }
            }
        })
        .await;
        assert!(
            saw_close,
            "agent must send WS Close frame after flushing AgentTokenRotatedAck"
        );
        drop(write1);
        drop(read1);

        // Connection 2: agent MUST reconnect automatically presenting Authorization: Bearer <T2>.
        let (stream2, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("agent must reconnect promptly after token rotation")
            .unwrap();
        let ws2 = accept_ws_capturing_auth(stream2, ws_id, node_id, &seen_headers_srv).await;

        let (mut write2, mut read2) = ws2.split();
        let resp3 = send_rpc_and_await_reply(
            &mut write2,
            &mut read2,
            4,
            AgentCommand::CaptureHostBaseline(CaptureHostBaselineRequest {
                include_docker: false,
            }),
        )
        .await;
        assert!(matches!(resp3, AgentResponse::HostBaseline(_)));

        let headers = seen_headers_srv.lock().unwrap().clone();
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0], format!("Bearer {t1_srv}"));
        assert_eq!(headers[1], format!("Bearer {t2_srv}"));

        let _ = done_tx.send(());
    });

    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let cfg = Arc::new(
        AgentConfig::from_vars([
            ("CONTROL_PLANE_URL", ws_url.as_str()),
            ("AGENT_AUTH_TOKEN", t1.as_str()),
            ("AGENT_TOKEN_FILE", &token_file.to_string_lossy()),
            ("AGENT_PROC_ROOT", &proc_root.to_string_lossy()),
            ("AGENT_HOSTNAME", "edge-m5b-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap(),
    );
    let telemetry = Arc::new(AgentTelemetryState::new());
    let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg));
    let shutdown = CancellationToken::new();
    let client_handle = tokio::spawn(run_tunnel_client(
        Arc::clone(&cfg),
        telemetry,
        Arc::clone(&dispatcher),
        TunnelClientConfig::default(),
        shutdown.child_token(),
    ));

    tokio::time::timeout(Duration::from_secs(10), done_rx)
        .await
        .expect("end-to-end rotation + reconnect timed out")
        .unwrap();

    shutdown.cancel();
    let _ = client_handle.await;
    server_handle.await.unwrap();

    // Verify disk persistence & Unix 0600 permissions + zero leftover .tmp files.
    assert_eq!(fs::read_to_string(&token_file).unwrap(), t2);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&token_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "rotated token file must have 0600 permissions");
    }
    let leftovers: Vec<_> = fs::read_dir(&token_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "leftover temp files found: {leftovers:?}"
    );

    // Also verify non-UUID k8sa_... token accepted in RotateAgentToken (16..=256 printable ASCII)
    let (tx, _rx) = mpsc::channel(2);
    let short_prefix_ack = dispatcher
        .handle_command(
            88,
            AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
                new_token: SecretString::from("k8sa_rotated_token_222222".to_owned()),
                grace_secs: 120,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        short_prefix_ack,
        AgentResponse::AgentTokenRotated(ref ack) if ack.applied
    ));
    assert_eq!(
        fs::read_to_string(&token_file).unwrap(),
        "k8sa_rotated_token_222222"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_docker_metadata_populated_when_available_and_degrades_gracefully_on_timeout() {
    let tmp = TempDirGuard::new("m5b_docker_meta");
    let proc_root = tmp.path().join("proc");
    write_fake_proc_root(&proc_root);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_stop = CancellationToken::new();
    let srv_cancel = srv_stop.child_token();

    let srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = srv_cancel.cancelled() => break,
                res = listener.accept() => {
                    let Ok((mut sock, _)) = res else { break; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let body = if req.contains("/info") {
                            serde_json::json!({
                                "ServerVersion": "27.3.1",
                                "Driver": "overlay2",
                                "CgroupDriver": "systemd"
                            })
                            .to_string()
                        } else if req.contains("/version") {
                            serde_json::json!({
                                "Version": "27.3.1",
                                "ApiVersion": "1.47"
                            })
                            .to_string()
                        } else {
                            "{}".to_owned()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
    });

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(5))
            .unwrap();
    let resp = capture_host_baseline(
        CaptureHostBaselineRequest {
            include_docker: true,
        },
        proc_root.clone(),
        tmp.path().to_path_buf(),
        &[],
        &docker,
    )
    .await;
    match resp {
        AgentResponse::HostBaseline(snap) => {
            assert_eq!(snap.docker_server_version.as_deref(), Some("27.3.1"));
            assert_eq!(snap.docker_storage_driver.as_deref(), Some("overlay2"));
            assert_eq!(snap.docker_cgroup_driver.as_deref(), Some("systemd"));
        }
        other => panic!("expected HostBaseline with Docker metadata, got {other:?}"),
    }

    // Stop Docker endpoint -> must gracefully degrade to None rather than failing the scan!
    srv_stop.cancel();
    let _ = srv_task.await;
    let degraded = capture_host_baseline(
        CaptureHostBaselineRequest {
            include_docker: true,
        },
        proc_root,
        tmp.path().to_path_buf(),
        &[],
        &docker,
    )
    .await;
    match degraded {
        AgentResponse::HostBaseline(snap) => {
            assert_eq!(snap.docker_server_version, None);
            assert_eq!(snap.docker_storage_driver, None);
            assert_eq!(snap.docker_cgroup_driver, None);
        }
        other => panic!("expected graceful bare-metal HostBaseline fallback, got {other:?}"),
    }
}

#[tokio::test]
async fn class2_adversarial_symlink_system_path_injection_redaction_and_zero_systemctl_guard() {
    let tmp = TempDirGuard::new("m5b_class2");
    let ws = WorkspaceId::new_v4();
    let auth = format!("k8sa_{ws}_initial_secret_123456");

    // 1. Reject invalid AGENT_TOKEN_FILE paths in AgentConfig
    for bad_path in [
        "",
        "   ",
        "relative/token",
        "/",
        "/bin",
        "/bin/agent-token",
        "/sbin/init",
        "/usr/local/token",
        "/proc/self/environ",
        "/sys/kernel/token",
        "/dev/null",
        "/etc/passwd",
        "/etc/shadow",
        "/var/lib/../etc/passwd",
    ] {
        let err = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_TOKEN_FILE", bad_path),
            ("AGENT_HOSTNAME", "edge-m5b-02"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap_err();
        assert!(
            !err.to_string().is_empty(),
            "bad AGENT_TOKEN_FILE `{bad_path}` must fail config validation"
        );
    }

    // Allowed safe non-existent path (OS-native absolute path, plus /var/lib/k8s-agent/token on Unix)
    let ok_path = tmp.path().join("nonexistent_subdir").join("token");
    let ok_cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_TOKEN_FILE", &ok_path.to_string_lossy()),
        ("AGENT_HOSTNAME", "edge-m5b-02"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ]);
    assert!(
        ok_cfg.is_ok(),
        "non-existent safe absolute token path should validate: {:?}",
        ok_cfg.err()
    );
    #[cfg(unix)]
    {
        let unix_ok = AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_TOKEN_FILE", "/var/lib/k8s-agent/token"),
            ("AGENT_HOSTNAME", "edge-m5b-02"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ]);
        assert!(
            unix_ok.is_ok(),
            "/var/lib/k8s-agent/token should validate on Unix"
        );
    }

    // Reject corrupt or oversized (>4096 bytes) persisted token files on startup
    let corrupt_file = tmp.path().join("corrupt-token");
    fs::write(&corrupt_file, "not_a_valid_k8sa_token").unwrap();
    assert!(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel"
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_TOKEN_FILE", &corrupt_file.to_string_lossy()),
            ("AGENT_HOSTNAME", "edge-m5b-02"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .is_err()
    );
    let oversized_file = tmp.path().join("oversized-token");
    fs::write(&oversized_file, format!("k8sa_{}", "a".repeat(4100))).unwrap();
    assert!(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel"
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_TOKEN_FILE", &oversized_file.to_string_lossy()),
            ("AGENT_HOSTNAME", "edge-m5b-02"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .is_err()
    );

    // 2. Symlink / NTFS junction rejection on AGENT_TOKEN_FILE at startup AND rotation time
    let outside_dir = tmp.path().join("outside");
    let safe_dir = tmp.path().join("safe");
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&safe_dir).unwrap();
    let outside_secret = outside_dir.join("target_file");
    fs::write(&outside_secret, &auth).unwrap();

    // Test NTFS junction parent on Windows / dir symlink on Unix (always works unprivileged).
    let link_parent = safe_dir.join("linked_dir");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, &link_parent).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_parent.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success(), "mklink /J must succeed");
    }
    let linked_token_path = link_parent.join("target_file");
    assert!(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal/api/v1/agents/tunnel",
            ),
            ("AGENT_AUTH_TOKEN", auth.as_str()),
            ("AGENT_TOKEN_FILE", &linked_token_path.to_string_lossy()),
            ("AGENT_HOSTNAME", "edge-m5b-02"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .is_err(),
        "symlink/junction parent dir on AGENT_TOKEN_FILE must be rejected"
    );

    // File symlink rejection when OS permits creating file symlinks.
    let file_sym = safe_dir.join("token_sym");
    let sym_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside_secret, &file_sym).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&outside_secret, &file_sym).is_ok()
        }
    };
    if sym_created {
        assert!(
            AgentConfig::from_vars([
                (
                    "CONTROL_PLANE_URL",
                    "wss://cp.internal/api/v1/agents/tunnel",
                ),
                ("AGENT_AUTH_TOKEN", auth.as_str()),
                ("AGENT_TOKEN_FILE", &file_sym.to_string_lossy()),
                ("AGENT_HOSTNAME", "edge-m5b-02"),
                ("AGENT_OS_PAGE_SIZE", "4096"),
            ])
            .is_err(),
            "file symlink AGENT_TOKEN_FILE must be rejected on startup"
        );
    }

    // Post-startup symlink swap before RotateAgentToken MUST fail and NOT mutate in-memory token!
    let late_parent = tmp.path().join("late_state");
    fs::create_dir_all(&late_parent).unwrap();
    let late_link_dir = late_parent.join("swap");
    let late_token_path = late_link_dir.join("agent-token");
    let cfg_late = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_TOKEN_FILE", &late_token_path.to_string_lossy()),
        ("AGENT_HOSTNAME", "edge-m5b-02"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside_dir, &late_link_dir).unwrap();
    #[cfg(windows)]
    {
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &late_link_dir.to_string_lossy(),
                &outside_dir.to_string_lossy(),
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
    let disp_late = AgentDispatcher::from_config(&cfg_late);
    let (tx, _rx) = mpsc::channel(4);
    let bad_new_tok = format!("k8sa_{ws}_should_not_apply_999999");
    let swap_resp = disp_late
        .handle_command(
            1,
            AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
                new_token: SecretString::from(bad_new_tok.clone()),
                grace_secs: 300,
            }),
            tx.clone(),
        )
        .await;
    match swap_resp {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::Forbidden, "got message={message}");
            assert!(!message.contains(&bad_new_tok), "secret leaked in error!");
        }
        other => panic!("expected Forbidden on symlink swap, got {other:?}"),
    }
    assert_eq!(
        disp_late
            .live_token()
            .expose_current_token()
            .as_deref()
            .map(|s| s.as_str()),
        Some(auth.as_str()),
        "failed disk write must NOT mutate live in-memory token"
    );

    // 3. Reject missing k8sa_ prefix, short/oversize tokens, and HTTP header / newline injection!
    let clean_token_file = safe_dir.join("clean-token");
    fs::write(&clean_token_file, &auth).unwrap();
    let clean_cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", auth.as_str()),
        ("AGENT_TOKEN_FILE", &clean_token_file.to_string_lossy()),
        ("AGENT_HOSTNAME", "edge-m5b-02"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    let clean_disp = AgentDispatcher::from_config(&clean_cfg);
    let oversized = format!("k8sa_{}", "x".repeat(260));
    for invalid_tok in [
        "bearer_missing_prefix_12345",
        "k8sa_short",
        oversized.as_str(),
        "k8sa_inject_crlf_1234\r\nX-Evil: 1",
        "k8sa_inject_lf_123456\nFOO=bar",
        "k8sa_inject_nul_12345\0extra",
        "k8sa_inject space 1234567890",
    ] {
        assert!(validate_agent_bearer_token(invalid_tok).is_err());
        let resp = clean_disp
            .handle_command(
                2,
                AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
                    new_token: SecretString::from(invalid_tok.to_owned()),
                    grace_secs: 120,
                }),
                tx.clone(),
            )
            .await;
        match resp {
            AgentResponse::Error { code, message } => {
                assert_eq!(
                    code,
                    ErrorCode::InvalidInput,
                    "token={invalid_tok:?} msg={message}"
                );
                assert!(
                    !message.contains(invalid_tok),
                    "token leaked in error: {message}"
                );
                assert!(
                    !message.contains("X-Evil"),
                    "CRLF suffix leaked in error: {message}"
                );
                assert!(
                    !message.contains("inject"),
                    "token body leaked in error: {message}"
                );
            }
            other => panic!("expected InvalidInput for bad token {invalid_tok:?}, got {other:?}"),
        }
    }
    assert_eq!(fs::read_to_string(&clean_token_file).unwrap(), auth);
    assert_eq!(
        clean_disp
            .live_token()
            .expose_current_token()
            .as_deref()
            .map(|s| s.as_str()),
        Some(auth.as_str())
    );

    // Zero secret leaks in Debug output
    let dbg_cfg = format!("{clean_cfg:?}");
    let dbg_live = format!("{:?}", clean_disp.live_token());
    let dbg_req = format!(
        "{:?}",
        RotateAgentTokenRequest {
            new_token: SecretString::from(auth.clone()),
            grace_secs: 60,
        }
    );
    assert!(!dbg_cfg.contains(&auth));
    assert!(!dbg_live.contains(&auth));
    assert!(!dbg_req.contains(&auth));

    // 4. Sysctl symlink skip + InStreamRedactor scrubbing on CaptureHostBaseline
    let proc_root = tmp.path().join("proc_adv");
    write_fake_proc_root(&proc_root);
    fs::write(
        proc_root.join("sys/vm/swappiness"),
        "60 password=super_secret_pw_999\n",
    )
    .unwrap();
    if sym_created {
        let sym_sysctl = proc_root.join("sys/fs/file-max");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&outside_secret, &sym_sysctl);
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_file(&outside_secret, &sym_sysctl);
    }
    let snap_resp = capture_host_baseline(
        CaptureHostBaselineRequest {
            include_docker: false,
        },
        proc_root,
        tmp.path().to_path_buf(),
        &[],
        &DockerOps::unavailable(),
    )
    .await;
    let snap = match snap_resp {
        AgentResponse::HostBaseline(s) => s,
        other => panic!("expected HostBaseline, got {other:?}"),
    };
    assert!(BASELINE_SYSCTL_ALLOWLIST.len() <= 64);
    assert!(snap.systemd_units.is_empty());
    let swappiness = snap.sysctl.get("vm.swappiness").unwrap();
    assert!(!swappiness.contains("super_secret_pw_999"));
    assert!(swappiness.contains("[REDACTED]"));
    if sym_created {
        assert!(
            !snap.sysctl.contains_key("fs.file-max"),
            "symlinked /proc/sys entry must be skipped"
        );
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_empty_systemd_allowlist_spawns_zero_subprocesses_and_allowlisted_bounds_units() {
    let tmp = TempDirGuard::new("m5b_systemd_canary");
    let proc_root = tmp.path().join("proc");
    write_fake_proc_root(&proc_root);
    let marker = tmp.path().join("systemctl_invoked.marker");

    // Create a real executable script/batch file that writes `marker` if spawned!
    #[cfg(unix)]
    let script_path = {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp.path().join("fake-systemctl.sh");
        fs::write(
            &p,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\necho active\n",
                marker.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    #[cfg(windows)]
    let script_path = {
        let p = tmp.path().join("fake-systemctl.cmd");
        fs::write(
            &p,
            format!(
                "@echo off\r\necho %*>>\"{}\"\r\necho active\r\n",
                marker.display()
            ),
        )
        .unwrap();
        p
    };

    // Empty allowlist -> MUST spawn ZERO subprocesses!
    let empty_resp = capture_host_baseline_with_systemctl_override(
        CaptureHostBaselineRequest {
            include_docker: false,
        },
        proc_root.clone(),
        tmp.path().to_path_buf(),
        &[],
        &DockerOps::unavailable(),
        Some(&script_path.to_string_lossy()),
    )
    .await;
    match empty_resp {
        AgentResponse::HostBaseline(snap) => assert!(snap.systemd_units.is_empty()),
        other => panic!("expected HostBaseline, got {other:?}"),
    }
    assert!(
        !marker.exists(),
        "empty AGENT_ALLOWED_SYSTEMD_UNITS must spawn ZERO systemctl subprocesses"
    );

    // Non-empty allowlist -> invokes script with `is-active -- <unit>` for allowlisted units only
    let units = vec!["nginx.service".to_owned(), "postgresql.service".to_owned()];
    let active_resp = capture_host_baseline_with_systemctl_override(
        CaptureHostBaselineRequest {
            include_docker: false,
        },
        proc_root.clone(),
        tmp.path().to_path_buf(),
        &units,
        &DockerOps::unavailable(),
        Some(&script_path.to_string_lossy()),
    )
    .await;
    match active_resp {
        AgentResponse::HostBaseline(snap) => {
            assert_eq!(
                snap.systemd_units.get("nginx.service").map(String::as_str),
                Some("active")
            );
            assert_eq!(
                snap.systemd_units
                    .get("postgresql.service")
                    .map(String::as_str),
                Some("active")
            );
        }
        other => panic!("expected HostBaseline with units, got {other:?}"),
    }
    let log = fs::read_to_string(&marker).unwrap();
    assert!(log.contains("is-active -- nginx.service"));
    assert!(log.contains("is-active -- postgresql.service"));

    // Verify inactive / failed / missing systemctl binary map cleanly to inactive / failed / unknown
    #[cfg(unix)]
    let multi_script = {
        use std::os::unix::fs::PermissionsExt;
        let p = tmp.path().join("multi-systemctl.sh");
        fs::write(
            &p,
            "#!/bin/sh\ncase \"$3\" in\n  a.service) echo inactive; exit 3;;\n  b.service) echo failed; exit 1;;\n  *) echo activating;;\nesac\n",
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    #[cfg(windows)]
    let multi_script = {
        let p = tmp.path().join("multi-systemctl.cmd");
        fs::write(
            &p,
            "@echo off\r\nif \"%~3\"==\"a.service\" (echo inactive & exit /b 3)\r\nif \"%~3\"==\"b.service\" (echo failed & exit /b 1)\r\necho activating\r\n",
        )
        .unwrap();
        p
    };
    let multi_units = vec![
        "a.service".to_owned(),
        "b.service".to_owned(),
        "c.service".to_owned(),
    ];
    let multi_resp = capture_host_baseline_with_systemctl_override(
        CaptureHostBaselineRequest {
            include_docker: false,
        },
        proc_root.clone(),
        tmp.path().to_path_buf(),
        &multi_units,
        &DockerOps::unavailable(),
        Some(&multi_script.to_string_lossy()),
    )
    .await;
    match multi_resp {
        AgentResponse::HostBaseline(snap) => {
            assert_eq!(
                snap.systemd_units.get("a.service").map(String::as_str),
                Some("inactive")
            );
            assert_eq!(
                snap.systemd_units.get("b.service").map(String::as_str),
                Some("failed")
            );
            assert_eq!(
                snap.systemd_units.get("c.service").map(String::as_str),
                Some("unknown")
            );
        }
        other => panic!("expected HostBaseline, got {other:?}"),
    }

    let missing_resp = capture_host_baseline_with_systemctl_override(
        CaptureHostBaselineRequest {
            include_docker: false,
        },
        proc_root,
        tmp.path().to_path_buf(),
        &["a.service".to_owned()],
        &DockerOps::unavailable(),
        Some(
            &tmp.path()
                .join("does-not-exist-systemctl")
                .to_string_lossy(),
        ),
    )
    .await;
    match missing_resp {
        AgentResponse::HostBaseline(snap) => {
            assert_eq!(
                snap.systemd_units.get("a.service").map(String::as_str),
                Some("unknown")
            );
        }
        other => panic!("expected HostBaseline on missing binary, got {other:?}"),
    }
}

#[tokio::test]
async fn class3_concurrent_rotations_serialize_and_restart_picks_up_persisted_token_over_env() {
    let tmp = TempDirGuard::new("m5b_class3");
    let token_dir = tmp.path().join("state");
    fs::create_dir_all(&token_dir).unwrap();
    let token_file = token_dir.join("token");

    let ws = WorkspaceId::new_v4();
    let t1 = format!("k8sa_{ws}_t1_initial_000000");
    let t2 = format!("k8sa_{ws}_t2_rotated_111111");
    let t3 = format!("k8sa_{ws}_t3_final___222222");

    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", t1.as_str()),
        ("AGENT_TOKEN_FILE", &token_file.to_string_lossy()),
        ("AGENT_HOSTNAME", "edge-m5b-03"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg));

    // Fire 8 concurrent rotations (ending sequentially on T3 last, and parallel T2/T3 pairs).
    let mut set = JoinSet::new();
    for idx in 0..6_u32 {
        let disp = Arc::clone(&dispatcher);
        let tok = if idx % 2 == 0 {
            t2.clone()
        } else {
            format!("k8sa_{ws}_race_{idx}_9999999")
        };
        set.spawn(async move {
            let (tx, _rx) = mpsc::channel(2);
            disp.handle_command(
                u64::from(idx),
                AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
                    new_token: SecretString::from(tok),
                    grace_secs: 300,
                }),
                tx,
            )
            .await
        });
    }
    while let Some(res) = set.join_next().await {
        match res.unwrap() {
            AgentResponse::AgentTokenRotated(ack) => assert!(ack.applied),
            other => panic!("expected AgentTokenRotated under contention, got {other:?}"),
        }
    }

    // Deterministic final rotation T2 -> T3
    let (tx, _rx) = mpsc::channel(2);
    let final_ack = dispatcher
        .handle_command(
            99,
            AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
                new_token: SecretString::from(t3.clone()),
                grace_secs: 300,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        final_ack,
        AgentResponse::AgentTokenRotated(ref ack) if ack.applied
    ));

    // Zero leftover .tmp files and disk == live memory == T3
    let leftovers: Vec<_> = fs::read_dir(&token_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");
    assert_eq!(fs::read_to_string(&token_file).unwrap(), t3);
    assert_eq!(
        dispatcher
            .live_token()
            .expose_current_token()
            .as_deref()
            .map(|s| s.as_str()),
        Some(t3.as_str())
    );

    // Simulate systemd restart with stale AGENT_AUTH_TOKEN=T1 in env and AGENT_TOKEN_FILE containing T3!
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
    let restarted_cfg = Arc::new(
        AgentConfig::from_vars([
            ("CONTROL_PLANE_URL", ws_url.as_str()),
            ("AGENT_AUTH_TOKEN", t1.as_str()),
            ("AGENT_TOKEN_FILE", &token_file.to_string_lossy()),
            ("AGENT_HOSTNAME", "edge-m5b-03"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ])
        .unwrap(),
    );
    assert_eq!(restarted_cfg.auth_token(), Some(t3.as_str()));
    let reloaded_live = LiveAgentToken::from_config(&restarted_cfg);
    assert_eq!(
        reloaded_live
            .expose_current_token()
            .as_deref()
            .map(|s| s.as_str()),
        Some(t3.as_str())
    );
    assert_eq!(
        reloaded_live
            .current_secret()
            .as_ref()
            .map(ExposeSecret::expose_secret),
        Some(t3.as_str())
    );

    // Verify simulated restarted agent connects presenting T3 (not stale env T1)!
    let seen_hdrs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_hdr_srv = Arc::clone(&seen_hdrs);
    let (connected_tx, connected_rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ws = accept_ws_capturing_auth(stream, ws, NodeId::new_v4(), &seen_hdr_srv).await;
        let _ = connected_tx.send(());
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let telemetry = Arc::new(AgentTelemetryState::new());
    let restarted_disp = Arc::new(AgentDispatcher::from_config(&restarted_cfg));
    let shutdown = CancellationToken::new();
    let client = tokio::spawn(run_tunnel_client(
        restarted_cfg,
        telemetry,
        restarted_disp,
        TunnelClientConfig::default(),
        shutdown.child_token(),
    ));

    tokio::time::timeout(Duration::from_secs(5), connected_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        seen_hdrs.lock().unwrap().as_slice(),
        &[format!("Bearer {t3}")]
    );

    shutdown.cancel();
    let _ = client.await;
    srv.await.unwrap();
}
