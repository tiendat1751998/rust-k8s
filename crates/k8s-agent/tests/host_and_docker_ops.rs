#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::time::Duration;

#[cfg(feature = "test-support")]
use base64::Engine as _;
#[cfg(feature = "test-support")]
use base64::engine::general_purpose::STANDARD as B64;
use common::{AgentCommand, AgentResponse, ErrorCode, SystemdAction, ValidatedUnitName};
#[cfg(feature = "test-support")]
use common::{FrameKind, TerminalStreamFrame, TunnelFrame};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::docker_ops::{DockerOps, scrub_docker_env};
use k8s_agent::host_ops::{
    build_journalctl_args, build_systemctl_args, parse_df_output, parse_os_release,
    parse_proc_stat_line, parse_proc_uptime, validate_systemd_unit_policy,
};
#[cfg(feature = "test-support")]
use k8s_agent::pty_session::PtyCommandSpec;
use tokio::sync::mpsc;

#[test]
fn journalctl_and_systemctl_argv_clamp_and_never_use_shell() {
    let unit = ValidatedUnitName::parse("nginx.service").unwrap();
    let j_args = build_journalctl_args(&unit, 999);
    assert_eq!(
        j_args,
        vec!["-u", "nginx.service", "-n", "200", "--no-pager"]
    );
    assert!(!j_args.iter().any(|a| a.contains("sh") || a == "-c"));

    let j_min = build_journalctl_args(&unit, 0);
    assert_eq!(j_min, vec!["-u", "nginx.service", "-n", "1", "--no-pager"]);

    assert_eq!(
        build_systemctl_args(&unit, SystemdAction::Restart),
        ["restart", "nginx.service"]
    );
    assert_eq!(
        build_systemctl_args(&unit, SystemdAction::Status),
        ["status", "nginx.service"]
    );
}

#[test]
fn proc_os_release_and_df_parsers_handle_edge_cases() {
    let os = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\n";
    assert_eq!(parse_os_release(os), Some("Ubuntu 24.04.1 LTS".to_owned()));
    assert_eq!(parse_proc_uptime("12345.67 89012.34\n"), 12345);
    assert_eq!(parse_proc_uptime("bad"), 0);

    // Comm name containing spaces & nested parens per Linux /proc/[pid]/stat spec.
    let stat = "421 (Web Content (1)) S 1 421 421 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 4 0 100 1048576 256 18446744";
    let proc_info = parse_proc_stat_line(stat, 4096).unwrap();
    assert_eq!(proc_info.pid, 421);
    assert_eq!(proc_info.name, "Web Content (1)");
    assert_eq!(proc_info.state, "S");
    assert_eq!(proc_info.rss_bytes, 256 * 4096);

    let df_raw = "\
Filesystem     1B-blocks        Used   Available Use% Mounted on
/dev/nvme0n1p1 100000000000 40000000000 55000000000  43% /
tmpfs            8000000000           0  8000000000   0% /run
";
    let disks = parse_df_output(df_raw, &std::collections::HashMap::new());
    assert_eq!(disks.len(), 2);
    assert_eq!(disks[0].mount_point, "/");
    assert_eq!(disks[0].total_bytes, 100_000_000_000);
    assert_eq!(disks[0].used_bytes, 40_000_000_000);
    assert_eq!(disks[0].available_bytes, 55_000_000_000);
}

fn test_agent_cfg(hostname: &str, host_shell: bool) -> AgentConfig {
    AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            "k8sa_00000000-0000-0000-0000-000000000001_testsecret",
        ),
        ("AGENT_HOSTNAME", hostname),
        (
            "AGENT_ENABLE_HOST_SHELL",
            if host_shell { "true" } else { "false" },
        ),
    ])
    .unwrap()
}

#[tokio::test]
async fn open_host_pty_rejects_when_disabled() {
    let cfg_off = test_agent_cfg("bare-metal-01", false);
    let dispatcher_off =
        AgentDispatcher::from_config_with_docker(&cfg_off, DockerOps::unavailable());
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();
    let resp = dispatcher_off
        .handle_command_with_context(
            10,
            AgentCommand::OpenHostPty { cols: 80, rows: 24 },
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        resp,
        AgentResponse::Error {
            code: ErrorCode::HostShellDisabled,
            ..
        }
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn open_host_pty_streams_and_times_out_when_enabled() {
    // Enabled PTY with cross-platform child echo process (<15ms cmd.exe / /bin/cat) + redaction.
    #[cfg(windows)]
    let (spec, stdin_line) = (
        PtyCommandSpec {
            program: "cmd.exe".into(),
            args: vec!["/Q".into(), "/K".into()],
        },
        b"echo hello password=topsecretvalue\r\n".as_slice(),
    );
    #[cfg(unix)]
    let (spec, stdin_line) = (
        PtyCommandSpec {
            program: "/bin/cat".into(),
            args: Vec::new(),
        },
        b"hello password=topsecretvalue\n".as_slice(),
    );

    let cfg_on = test_agent_cfg("bare-metal-01", true);
    let mut dispatcher_on =
        AgentDispatcher::from_config_with_docker(&cfg_on, DockerOps::unavailable());
    dispatcher_on.pty_command_override = Some(spec.clone());
    dispatcher_on.pty_max_duration = Duration::from_secs(10);

    let (out_tx, mut out_rx) = mpsc::channel(32);
    let reg = StreamRegistry::standalone();
    let resp = dispatcher_on
        .handle_command_with_context(
            77,
            AgentCommand::OpenHostPty {
                cols: 100,
                rows: 30,
            },
            out_tx,
            &reg,
        )
        .await;
    assert_eq!(resp, AgentResponse::StreamOpened { stream_id: 77 });

    // Oversize base64 (> 87_384 chars) is dropped pre-decode without killing valid stream.
    let huge_b64 = "A".repeat(common::MAX_TERMINAL_STDIN_B64_LEN + 4);
    let huge_payload =
        serde_json::to_vec(&TerminalStreamFrame::Stdin { data_b64: huge_b64 }).unwrap();
    reg.dispatch_inbound(TunnelFrame {
        version: 1,
        stream_id: 77,
        kind: FrameKind::StreamData,
        payload: huge_payload,
    });

    let stdin_payload = serde_json::to_vec(&TerminalStreamFrame::Stdin {
        data_b64: B64.encode(stdin_line),
    })
    .unwrap();
    reg.dispatch_inbound(TunnelFrame {
        version: 1,
        stream_id: 77,
        kind: FrameKind::StreamData,
        payload: stdin_payload,
    });

    let mut collected_stdout = String::new();
    let deadline = tokio::time::sleep(Duration::from_secs(5));
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            _ = &mut deadline => panic!("timed out waiting for PTY stdout"),
            frame = out_rx.recv() => {
                let Some(frame) = frame else { break; };
                assert_eq!(frame.stream_id, 77);
                if frame.kind == FrameKind::StreamData {
                    let parsed: TerminalStreamFrame = serde_json::from_slice(&frame.payload).unwrap();
                    if let TerminalStreamFrame::Stdout { data_b64 } = parsed {
                        let bytes = B64.decode(&data_b64).unwrap();
                        collected_stdout.push_str(&String::from_utf8_lossy(&bytes));
                        if collected_stdout.contains("hello") {
                            break;
                        }
                    }
                }
            }
        }
    }

    assert!(
        collected_stdout.contains("hello")
            && collected_stdout.contains("[REDACTED]")
            && !collected_stdout.contains("topsecretvalue"),
        "expected stdout echoed and secret redacted, got: {collected_stdout:?}"
    );

    // Explicit StreamClose immediately reaps the idle interactive child.
    reg.dispatch_inbound(TunnelFrame {
        version: 1,
        stream_id: 77,
        kind: FrameKind::StreamClose,
        payload: Vec::new(),
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(frame) = out_rx.recv().await {
            if frame.kind == FrameKind::StreamClose {
                return;
            }
        }
        panic!("expected StreamClose after client close");
    })
    .await
    .unwrap();

    // Separate deterministic hard-timeout reap verification (`pty_max_duration = 200ms`).
    dispatcher_on.pty_max_duration = Duration::from_millis(200);
    let (out_tx2, mut out_rx2) = mpsc::channel(16);
    let reg2 = StreamRegistry::standalone();
    assert_eq!(
        dispatcher_on
            .handle_command_with_context(
                78,
                AgentCommand::OpenHostPty { cols: 80, rows: 24 },
                out_tx2,
                &reg2,
            )
            .await,
        AgentResponse::StreamOpened { stream_id: 78 }
    );
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = out_rx2.recv().await {
            if frame.kind == FrameKind::StreamClose {
                return;
            }
        }
        panic!("expected PTY hard timeout StreamClose");
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn docker_ops_degrades_gracefully_when_socket_absent_and_masks_secret_env() {
    let masked = scrub_docker_env(&[
        "PORT=8080".into(),
        "RUST_LOG=info".into(),
        "DB_PASSWORD=super_secret_pw".into(),
        "JWT_SECRET=abc".into(),
        "API_TOKEN=xyz".into(),
        "PRIVATE_KEY=deadbeef".into(),
        "DATABASE_URL=postgres://app:secretpass@10.0.0.5:5432/db".into(),
    ]);
    assert!(masked.contains(&"PORT=8080".to_owned()));
    assert!(masked.contains(&"RUST_LOG=info".to_owned()));
    assert!(masked.contains(&"DB_PASSWORD=[REDACTED]".to_owned()));
    assert!(masked.contains(&"JWT_SECRET=[REDACTED]".to_owned()));
    assert!(masked.contains(&"API_TOKEN=[REDACTED]".to_owned()));
    assert!(masked.contains(&"PRIVATE_KEY=[REDACTED]".to_owned()));
    assert!(
        !masked.iter().any(|v| v.contains("secretpass")),
        "expected DSN password redacted: {masked:?}"
    );

    let cfg = test_agent_cfg("bare-metal-01", false);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, DockerOps::unavailable());
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    assert_eq!(
        dispatcher
            .handle_command_with_context(
                1,
                AgentCommand::ListContainers { all: true },
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::ContainersList {
            docker_available: false,
            swarm_active: false,
            containers: Vec::new(),
        }
    );
    assert_eq!(
        dispatcher
            .handle_command_with_context(
                2,
                AgentCommand::ListSwarmServices {},
                tx.clone(),
                &streams
            )
            .await,
        AgentResponse::SwarmServicesList {
            docker_available: false,
            swarm_active: false,
            services: Vec::new(),
        }
    );
    assert_eq!(
        dispatcher
            .handle_command_with_context(3, AgentCommand::ListSwarmNodes {}, tx.clone(), &streams)
            .await,
        AgentResponse::SwarmNodesList {
            docker_available: false,
            swarm_active: false,
            nodes: Vec::new(),
        }
    );

    for cmd in [
        AgentCommand::RestartContainer {
            container_id: "web".into(),
        },
        AgentCommand::InspectContainer {
            container_id: "web".into(),
        },
        AgentCommand::ScaleSwarmService {
            service_id: "web".into(),
            replicas: 3,
        },
        AgentCommand::DrainNode {
            target_node: "worker-1".into(),
        },
    ] {
        let resp = dispatcher
            .handle_command_with_context(4, cmd, tx.clone(), &streams)
            .await;
        match resp {
            AgentResponse::Error { code, message } => {
                assert_eq!(code, ErrorCode::AgentUnreachable);
                assert!(message.contains("RUNTIME_UNAVAILABLE"), "got: {message}");
            }
            other => panic!("expected AgentUnreachable runtime unavailable, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn systemd_denylist_and_allowlist_enforce_forbidden_and_docker_env_scrubs_expanded_patterns()
{
    for denied in [
        "k8s-agent.service",
        "K8S-AGENT.TIMER",
        "k8s-agent@1.service",
        "sshd.service",
        "SSHD.SERVICE",
        "sshd.socket",
        "sshd@0.service",
        "ssh.service",
        "ssh.socket",
        "openssh.service",
        "openssh-server.socket",
        "dbus.service",
        "dbus.socket",
        "reboot.target",
        "poweroff.target",
        "shutdown.service",
        "halt.target",
        "systemd-journald.service",
        "systemd-resolved.socket",
        "systemd-logind",
        "k8s-agent.mount",
        "k8s-agent.automount",
        "k8s-agent.path",
        "k8s-agent.slice",
        "k8s-agent.scope",
        "k8s-agent.swap",
        "k8s-agent.device",
    ] {
        let unit = ValidatedUnitName::parse(denied).unwrap();
        let err = validate_systemd_unit_policy(&unit, &[denied.to_owned()])
            .expect_err("permanent denylist must override even explicit allowlist");
        assert_eq!(
            err.0,
            ErrorCode::Forbidden,
            "expected Forbidden for {denied}"
        );
    }

    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        (
            "AGENT_AUTH_TOKEN",
            &format!("k8sa_{}_secretvalue", common::WorkspaceId::new_v4()),
        ),
        ("AGENT_HOSTNAME", "edge-systemd-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
        ("AGENT_ALLOWED_SYSTEMD_UNITS", "nginx.service"),
    ])
    .unwrap();
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, DockerOps::unavailable());
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Mutations outside AGENT_ALLOWED_SYSTEMD_UNITS and ANY op (including read-only) on
    // permanently denied units must be Forbidden.
    for cmd in [
        AgentCommand::ReadJournal {
            unit: ValidatedUnitName::parse("sshd.service").unwrap(),
            lines: 20,
        },
        AgentCommand::SystemdOp {
            unit: ValidatedUnitName::parse("openssh-server.service").unwrap(),
            action: SystemdAction::Status,
        },
        AgentCommand::SystemdOp {
            unit: ValidatedUnitName::parse("redis.service").unwrap(),
            action: SystemdAction::Start,
        },
        AgentCommand::SystemdOp {
            unit: ValidatedUnitName::parse("redis.service").unwrap(),
            action: SystemdAction::Stop,
        },
        AgentCommand::SystemdOp {
            unit: ValidatedUnitName::parse("redis.service").unwrap(),
            action: SystemdAction::Restart,
        },
        AgentCommand::SystemdOp {
            unit: ValidatedUnitName::parse("k8s-agent.service").unwrap(),
            action: SystemdAction::Stop,
        },
    ] {
        match dispatcher
            .handle_command_with_context(9, cmd, tx.clone(), &streams)
            .await
        {
            AgentResponse::Error { code, .. } => assert_eq!(code, ErrorCode::Forbidden),
            other => panic!("expected Forbidden from systemd guard, got {other:?}"),
        }
    }

    // Read-only journal & status for valid non-denylisted units bypass mutation allowlist.
    for cmd in [
        AgentCommand::ReadJournal {
            unit: ValidatedUnitName::parse("redis.service").unwrap(),
            lines: 20,
        },
        AgentCommand::SystemdOp {
            unit: ValidatedUnitName::parse("redis.service").unwrap(),
            action: SystemdAction::Status,
        },
    ] {
        let resp = dispatcher
            .handle_command_with_context(10, cmd, tx.clone(), &streams)
            .await;
        assert!(
            !matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "read-only inspection of non-denied unit must not be Forbidden: {resp:?}"
        );
    }

    let scrubbed = scrub_docker_env(&[
        "DATABASE_URL=https://custom-endpoint".to_owned(),
        "REDIS_URL=internal-cache".to_owned(),
        "PGPASS=my-pg-pass".to_owned(),
        "AUTHORIZATION=custom-header".to_owned(),
        "BASIC_AUTH=user:pass".to_owned(),
        "APIKEY=xyz123".to_owned(),
        "SESSION_COOKIE=abc".to_owned(),
        "HASH_SALT=pepper".to_owned(),
        "SERVICE_PASS=super-secret".to_owned(),
        "BEARER_AUTH=raw-value".to_owned(),
        "DATABASE_URI=custom-endpoint".to_owned(),
        "REDIS_URI=custom-redis".to_owned(),
        "POSTGRES_URL=pg-internal".to_owned(),
        "MONGO_URL=mongo-internal".to_owned(),
        "AMQP_URL=rabbit-internal".to_owned(),
        "CUSTOM_1=postgres://user:pass@db:5432/app".to_owned(),
        "CUSTOM_2=postgresql://user:pass@db:5432/app".to_owned(),
        "CUSTOM_3=redis://:pass@cache:6379".to_owned(),
        "CUSTOM_4=rediss://:pass@cache:6379".to_owned(),
        "CUSTOM_5=mysql://root:pw@sql:3306/db".to_owned(),
        "CUSTOM_6=mongodb://root:pw@mongo:27017/db".to_owned(),
        "CUSTOM_7=Bearer eyJhbGciOiJIUzI1NiJ9.a.b".to_owned(),
        "CUSTOM_8=Basic dXNlcjpwYXNz".to_owned(),
        "CUSTOM_9=ghp_1234567890abcdef".to_owned(),
        "CUSTOM_10=github_pat_1234567890".to_owned(),
        "CUSTOM_11=AKIAIOSFODNN7EXAMPLE".to_owned(),
        "CUSTOM_12=ASIAIOSFODNN7EXAMPLE".to_owned(),
        "CUSTOM_13=mongodb+srv://root:pw@cluster.local/db".to_owned(),
        "CUSTOM_14=amqp://guest:guest@mq:5672/%2f".to_owned(),
        "CUSTOM_15=amqps://guest:guest@mq:5671/%2f".to_owned(),
        "CUSTOM_16=prefix:ghp_midvalue12345".to_owned(),
        "CUSTOM_17=val redis://onlypw@cache:6379".to_owned(),
        "APP_ENV=production".to_owned(),
    ]);
    assert!(
        scrubbed[..30].iter().all(|s| s.ends_with("=[REDACTED]")),
        "expected full redaction in first 30 entries: {scrubbed:?}"
    );
    assert_eq!(scrubbed[30], "CUSTOM_16=prefix:[REDACTED]");
    assert_eq!(scrubbed[31], "CUSTOM_17=val redis://[REDACTED]@cache:6379");
    assert_eq!(scrubbed[32], "APP_ENV=production");
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn loopback_http_docker_ops_exercises_bollard_list_inspect_restart_and_exec_idle_timeout() {
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let restart_hits = Arc::new(AtomicUsize::new(0));
    let resize_hits = Arc::new(AtomicUsize::new(0));
    let restart_srv = Arc::clone(&restart_hits);
    let resize_srv = Arc::clone(&resize_hits);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let restart_srv = Arc::clone(&restart_srv);
            let resize_srv = Arc::clone(&resize_srv);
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
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let route = path.split('?').next().unwrap_or(path);
                if method == "GET" && route.ends_with("/containers/json") {
                    let body = json!([{
                        "Id": "cid-1",
                        "Names": ["/api-1"],
                        "Image": "nginx:1.27",
                        "State": "running",
                        "Status": "Up 5m",
                        "Created": 1732680000,
                        "Ports": [{"PrivatePort": 80, "PublicPort": 8080, "Type": "tcp"}],
                        "Labels": {"app": "api"}
                    }])
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "GET" && route.ends_with("/containers/cid-1/json") {
                    let body = json!({
                        "Id": "cid-1",
                        "Name": "/api-1",
                        "State": {"Status": "running"},
                        "RestartCount": 2,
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
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/containers/cid-1/restart") {
                    restart_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                        .await;
                } else if method == "POST" && route.ends_with("/containers/cid-1/exec") {
                    let body = json!({"Id": "exec-1"}).to_string();
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "POST" && route.ends_with("/exec/exec-1/start") {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\nhello password=execsecret\n",
                        )
                        .await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else if method == "POST" && route.ends_with("/exec/exec-1/resize") {
                    resize_srv.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "GET" && route.ends_with("/exec/exec-1/json") {
                    let body = json!({"Running": false, "ExitCode": 0}).to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_millis(250))
            .expect("loopback HTTP DockerOps connect must succeed");
    assert_eq!(docker.status(), (true, false));

    let cfg = test_agent_cfg("docker-loopback-01", false);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    let listed = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::ListContainers { all: true },
            tx.clone(),
            &streams,
        )
        .await;
    match listed {
        AgentResponse::ContainersList {
            docker_available,
            swarm_active,
            containers,
        } => {
            assert!(docker_available);
            assert!(!swarm_active);
            assert_eq!(containers.len(), 1);
            assert_eq!(containers[0].id, "cid-1");
        }
        other => panic!("unexpected ListContainers response: {other:?}"),
    }

    let inspected = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::InspectContainer {
                container_id: "cid-1".into(),
            },
            tx.clone(),
            &streams,
        )
        .await;
    match inspected {
        AgentResponse::ContainerInspect(info) => {
            assert_eq!(info.id, "cid-1");
            assert!(info.env.contains(&"DB_PASSWORD=[REDACTED]".to_owned()));
            assert!(!info.env.iter().any(|v| v.contains("topsecret")));
        }
        other => panic!("unexpected InspectContainer response: {other:?}"),
    }

    let restarted = dispatcher
        .handle_command_with_context(
            3,
            AgentCommand::RestartContainer {
                container_id: "cid-1".into(),
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(restarted, AgentResponse::CommandOk { .. }));
    assert_eq!(restart_hits.load(Ordering::SeqCst), 1);

    let (out_tx, mut out_rx) = mpsc::channel(32);
    let exec_resp = dispatcher
        .handle_command_with_context(
            88,
            AgentCommand::ExecContainer {
                container_id: "cid-1".into(),
                cmd: vec!["/bin/sh".into()],
                cols: 120,
                rows: 40,
                fallback_to_sh: false,
                user: None,
            },
            out_tx,
            &streams,
        )
        .await;
    assert_eq!(exec_resp, AgentResponse::StreamOpened { stream_id: 88 });
    assert_eq!(resize_hits.load(Ordering::SeqCst), 1);

    let mut saw_stdout = String::new();
    let mut saw_close = false;
    tokio::time::timeout(Duration::from_secs(3), async {
        while let Some(frame) = out_rx.recv().await {
            if frame.kind == FrameKind::StreamData
                && let Ok(TerminalStreamFrame::Stdout { data_b64 }) =
                    serde_json::from_slice(&frame.payload)
            {
                let bytes = B64.decode(&data_b64).unwrap();
                saw_stdout.push_str(&String::from_utf8_lossy(&bytes));
            } else if frame.kind == FrameKind::StreamClose {
                saw_close = true;
                break;
            }
        }
    })
    .await
    .expect("exec_idle_timeout (250ms) must close idle exec stream");

    assert!(saw_close);
    assert!(
        saw_stdout.contains("hello")
            && saw_stdout.contains("[REDACTED]")
            && !saw_stdout.contains("execsecret"),
        "expected exec stdout redacted, got {saw_stdout:?}"
    );
}
