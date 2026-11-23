#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{
    AgentCommand, AgentResponse, ErrorCode, FrameKind, SystemdAction, TerminalStreamFrame,
    TunnelFrame, ValidatedUnitName,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::docker_ops::{DockerOps, scrub_docker_env};
use k8s_agent::host_ops::{
    build_journalctl_args, build_systemctl_args, parse_df_output, parse_os_release,
    parse_proc_stat_line, parse_proc_uptime,
};
use k8s_agent::pty_session::PtyCommandSpec;
use secrecy::SecretString;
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

#[tokio::test]
async fn open_host_pty_rejects_when_disabled_and_streams_and_times_out_when_enabled() {
    let cfg_off = AgentConfig {
        control_plane_url: "ws://127.0.0.1:8080/api/v1/agents/tunnel".into(),
        auth_token: SecretString::from("tok"),
        workspace_id: common::WorkspaceId::default(),
        health_bind: "127.0.0.1:9100".parse().unwrap(),
        enable_host_shell: false,
        hostname: "bare-metal-01".into(),
        secrets_env_path: None,
        s3_writer: None,
    };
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

    let cfg_on = AgentConfig {
        enable_host_shell: true,
        ..cfg_off
    };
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

    let cfg = AgentConfig {
        control_plane_url: "ws://127.0.0.1:8080/api/v1/agents/tunnel".into(),
        auth_token: SecretString::from("tok"),
        workspace_id: common::WorkspaceId::default(),
        health_bind: "127.0.0.1:9100".parse().unwrap(),
        enable_host_shell: false,
        hostname: "bare-metal-01".into(),
        secrets_env_path: None,
        s3_writer: None,
    };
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
