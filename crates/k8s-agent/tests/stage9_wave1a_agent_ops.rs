//! Stage 9 Wave 9.1A 3-Class Real-Boundary Integration Suite for `crates/k8s-agent`:
//! - M9.3 Zero-SSH Host Diagnostics (`net_probe`, `proc_sockets`, `journal_ext`, `sysctl`, `ssh_posture`, `disk_usage`)
//! - M9.4 Docker Swarm Lifecycle & Named Volume Mount Resolution
//! - M9.5 Fail-Closed `etcd` `K8SBK1` Snapshot Backup, Quarantined Restore & Named Volume Backup

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use common::{
    AgentCommand, AgentResponse, ApplySysctlDropInRequest, BackupDestKind, BackupDriver,
    BackupDriverOptions, BackupRunId, ContainerEnvSecret, DiskUsageRequest, EphemeralRegistryAuth,
    ErrorCode, FrameKind, InspectSysctlRequest, KernelPriorityJournalRequest,
    MANAGED_SYSCTL_FILENAME, MAX_DU_VISITED_ENTRIES, NetProbeHttpMethod, NetProbeKind,
    NetProbeRequest, PolicyId, SecretRefName, StreamFd, StreamOutputChunk, SwarmNodeAvailability,
    SysctlKeyValue, TunnelFrame, UpdateSwarmServiceRequest, ValidatedUnitName, WorkspaceId,
};
use k8s_agent::backup::sweep_orphan_etcd_snapshots;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::host_files::HostFileJail;
use k8s_agent::host_files::disk_usage::analyze_disk_usage_with_budget_for_test;
use rand::rngs::OsRng;
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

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
    let ws = WorkspaceId::new_v4();
    format!("{}_{ws}_{}", concat!("k8s", "a"), "a1b2c3d4e5f6".repeat(4))
}

fn synthetic_gh_token() -> String {
    format!(
        "{}{}",
        concat!("gh", "p_"),
        "0123456789abcdef0123456789abcdef0123"
    )
}

fn build_config(extra: &[(&str, String)]) -> AgentConfig {
    let token = synthetic_agent_token();
    let mut vars: Vec<(String, String)> = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "ws://127.0.0.1:8080/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token),
        ("AGENT_HOSTNAME".to_owned(), "edge-stage9-wave1a".to_owned()),
    ];
    for (k, v) in extra {
        vars.push(((*k).to_owned(), v.clone()));
    }
    AgentConfig::from_vars(vars).unwrap()
}

/// Writes a cross-platform executable script (`*.cmd` on Windows, `#!/bin/sh` + `0o755` on Unix).
fn write_temp_script(dir: &Path, stem: &str, unix_body: &str, win_body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = win_body;
        let path = dir.join(stem);
        fs::write(&path, format!("#!/bin/sh\n{unix_body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        let path = dir.join(format!("{stem}.cmd"));
        fs::write(&path, format!("@echo off\r\n{win_body}\r\n")).unwrap();
        path
    }
}

// ---------------------------------------------------------------------------
// Test 1: M9.3 NetProbe (C1 loopback HTTP/TCP/DNS + C2 SSRF/9100 + C3 Semaphore(2))
// ---------------------------------------------------------------------------
#[tokio::test]
async fn net_probe_loopback_redaction_ssrf_blocks_and_semaphore_backpressure() {
    let secret = synthetic_gh_token();
    let secret_for_http = secret.clone();
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();

    let http_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = http_listener.accept().await else {
                break;
            };
            let secret_clone = secret_for_http.clone();
            tokio::spawn(async move {
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                if req_str.starts_with("GET /slow") {
                    tokio::time::sleep(Duration::from_millis(450)).await;
                }
                let body = format!("ok token={secret_clone}");
                let resp = if req_str.starts_with("HEAD ") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let secret_for_tcp = secret.clone();
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_listener.local_addr().unwrap();
    let tcp_srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = tcp_listener.accept().await {
            let banner = format!("220 ready token={secret_for_tcp}\r\n");
            let _ = sock.write_all(banner.as_bytes()).await;
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
    });

    // C2: Production default (allow_loopback_net_probe = false) MUST block IMDS, link-local, loopback, domain, :9100.
    let prod_cfg = build_config(&[("AGENT_HEALTH_BIND", "127.0.0.1:19100".to_owned())]);
    let prod_disp = AgentDispatcher::from_config(&prod_cfg);
    let (tx, _rx) = mpsc::channel(4);

    for (kind, target, port, allow_private) in [
        (NetProbeKind::Tcp, "169.254.169.254", Some(80), true),
        (NetProbeKind::Tcp, "100.100.100.200", Some(80), true),
        (NetProbeKind::Tcp, "fd00:ec2::254", Some(80), true),
        (NetProbeKind::Tcp, "fe80::1", Some(80), true),
        (NetProbeKind::Tcp, "0.0.0.0", Some(80), true),
        (NetProbeKind::Tcp, "127.0.0.1", Some(http_addr.port()), true),
        (NetProbeKind::Dns, "metadata.google.internal", None, true),
        (NetProbeKind::Tcp, "10.0.0.1", Some(9100), true),
        (NetProbeKind::Tcp, "10.0.0.1", Some(19100), true),
    ] {
        let resp = prod_disp
            .handle_command(
                0,
                AgentCommand::RunNodeNetProbe(NetProbeRequest {
                    probe_kind: kind,
                    target: target.to_owned(),
                    port,
                    http_method: None,
                    timeout_ms: 1_000,
                    allow_private_targets: allow_private,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected SSRF/9100 Forbidden for {target}:{port:?}, got {resp:?}"
        );
    }

    // C1: Loopback-enabled test dispatcher executes real HTTP GET/HEAD, TCP banner, DNS, and redacts secrets.
    let test_disp = AgentDispatcher::from_config(&prod_cfg)
        .with_diagnostics_overrides(None, true, None, None, None);

    // Even in loopback test mode, port 9100 and agent_metrics_port MUST remain blocked!
    for blocked_port in [9100u16, 19100u16] {
        let resp = test_disp
            .handle_command(
                0,
                AgentCommand::RunNodeNetProbe(NetProbeRequest {
                    probe_kind: NetProbeKind::Tcp,
                    target: "127.0.0.1".to_owned(),
                    port: Some(blocked_port),
                    http_method: None,
                    timeout_ms: 1_000,
                    allow_private_targets: true,
                }),
                tx.clone(),
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
    }

    // URL port 0 must be rejected with InvalidInput even before SSRF/connection attempts.
    for zero_port_url in ["http://127.0.0.1:0/health", "https://127.0.0.1:0/"] {
        let zero_port_resp = test_disp
            .handle_command(
                0,
                AgentCommand::RunNodeNetProbe(NetProbeRequest {
                    probe_kind: NetProbeKind::Http,
                    target: zero_port_url.to_owned(),
                    port: None,
                    http_method: Some(NetProbeHttpMethod::Get),
                    timeout_ms: 1_000,
                    allow_private_targets: true,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                zero_port_resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    ..
                }
            ),
            "expected InvalidInput for zero-port URL {zero_port_url}, got {zero_port_resp:?}"
        );
    }

    let http_get = test_disp
        .handle_command(
            0,
            AgentCommand::RunNodeNetProbe(NetProbeRequest {
                probe_kind: NetProbeKind::Http,
                target: format!("http://127.0.0.1:{}/health", http_addr.port()),
                port: None,
                http_method: Some(NetProbeHttpMethod::Get),
                timeout_ms: 2_000,
                allow_private_targets: false,
            }),
            tx.clone(),
        )
        .await;
    match http_get {
        AgentResponse::NodeNetProbeResult(res) => {
            assert!(res.ok);
            assert_eq!(res.http_status, Some(200));
            let snippet = res.body_snippet.unwrap_or_default();
            assert!(snippet.contains("ok token="));
            assert!(!snippet.contains(&secret), "secret leaked in HTTP snippet");
        }
        other => panic!("expected HTTP probe result, got {other:?}"),
    }

    let tcp_res = test_disp
        .handle_command(
            0,
            AgentCommand::RunNodeNetProbe(NetProbeRequest {
                probe_kind: NetProbeKind::Tcp,
                target: "127.0.0.1".to_owned(),
                port: Some(tcp_addr.port()),
                http_method: None,
                timeout_ms: 2_000,
                allow_private_targets: false,
            }),
            tx.clone(),
        )
        .await;
    match tcp_res {
        AgentResponse::NodeNetProbeResult(res) => {
            assert!(res.ok);
            let banner = res.body_snippet.unwrap_or_default();
            assert!(banner.contains("220 ready"));
            assert!(!banner.contains(&secret), "secret leaked in TCP banner");
        }
        other => panic!("expected TCP probe result, got {other:?}"),
    }

    // C3: Semaphore(2) backpressure — 3 concurrent slow probes yield 2 ok + 1 RateLimited.
    let slow_req = NetProbeRequest {
        probe_kind: NetProbeKind::Http,
        target: format!("http://127.0.0.1:{}/slow", http_addr.port()),
        port: None,
        http_method: Some(NetProbeHttpMethod::Get),
        timeout_ms: 3_000,
        allow_private_targets: false,
    };
    let (r1, r2, r3) = tokio::join!(
        test_disp.handle_command(
            0,
            AgentCommand::RunNodeNetProbe(slow_req.clone()),
            tx.clone()
        ),
        test_disp.handle_command(
            0,
            AgentCommand::RunNodeNetProbe(slow_req.clone()),
            tx.clone()
        ),
        test_disp.handle_command(0, AgentCommand::RunNodeNetProbe(slow_req), tx.clone()),
    );
    let results = [r1, r2, r3];
    let ok_count = results
        .iter()
        .filter(|r| matches!(r, AgentResponse::NodeNetProbeResult(res) if res.ok))
        .count();
    let limited_count = results
        .iter()
        .filter(|r| {
            matches!(
                r,
                AgentResponse::Error {
                    code: ErrorCode::RateLimited,
                    ..
                }
            )
        })
        .count();
    assert_eq!(ok_count, 2, "expected 2 probes admitted: {results:?}");
    assert_eq!(
        limited_count, 1,
        "expected 3rd probe rate-limited: {results:?}"
    );

    http_srv.abort();
    tcp_srv.abort();
}

// ---------------------------------------------------------------------------
// Test 2: M9.3 /proc/net/tcp* Socket Summary (C1 top-25 cap & loopback filter)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn proc_sockets_parses_tcp_and_tcp6_top_25_peers() {
    let dir = TempDirGuard::new("stage9_proc_sock");
    fs::create_dir_all(dir.path().join("net")).unwrap();

    let mut tcp = String::from(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    // 1 LISTEN + 1 loopback (both excluded from top_remote_peers)
    tcp.push_str(
        "   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 100\n",
    );
    tcp.push_str(
        "   1: 0100007F:1000 0100007F:2000 01 00000000:00000000 00:00000000 00000000 0 0 101\n",
    );
    // 30 distinct non-loopback remote peers (10.0.0.1..=10.0.0.30); peer 30 gets 4 conns.
    for i in 1u32..=30 {
        let hex_ip = format!("{:02X}00000A", i);
        let repeat = if i == 30 { 4 } else { 1 };
        for r in 0..repeat {
            let st = if r == 3 { "06" } else { "01" };
            tcp.push_str(&format!(
                "  {i}: 0100000A:01BB {hex_ip}:900{r} {st} 00000000:00000000 00:00000000 00000000 0 0 200\n"
            ));
        }
    }
    fs::write(dir.path().join("net/tcp"), tcp).unwrap();

    let cfg = build_config(&[("AGENT_PROC_ROOT", dir.path().to_string_lossy().into_owned())]);
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);

    let resp = disp
        .handle_command(0, AgentCommand::InspectTcpSocketSummary, tx)
        .await;
    match resp {
        AgentResponse::TcpSocketSummary(sum) => {
            assert_eq!(sum.total_sockets, 35);
            assert_eq!(sum.top_remote_peers.len(), 25);
            assert_eq!(sum.top_remote_peers[0].remote_ip, "10.0.0.30");
            assert_eq!(sum.top_remote_peers[0].connection_count, 4);
            assert_eq!(sum.top_remote_peers[0].established_count, 3);
            assert_eq!(sum.top_remote_peers[0].time_wait_count, 1);
            assert!(sum.validate().is_ok());
        }
        other => panic!("expected TcpSocketSummary, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Test 3: M9.3 Kernel & Priority Journal (C1 real script + redaction + C2 openssh* denylist)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn kernel_priority_journal_executes_and_denies_openssh_units() {
    let dir = TempDirGuard::new("stage9_journal");
    let secret = synthetic_gh_token();
    let json_lines = [
        format!(
            "{{\"__REALTIME_TIMESTAMP\":\"1734000000000000\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"kernel\",\"MESSAGE\":\"kernel err token={secret}\"}}"
        ),
        "{\"__REALTIME_TIMESTAMP\":\"1734000000000001\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"sshd.service\",\"MESSAGE\":\"DENIED_SSHD_LINE\"}"
            .to_owned(),
        "{\"__REALTIME_TIMESTAMP\":\"1734000000000002\",\"PRIORITY\":\"3\",\"UNIT\":\"openssh-server.service\",\"MESSAGE\":\"DENIED_OPENSSH_LINE\"}"
            .to_owned(),
        "{\"__REALTIME_TIMESTAMP\":\"1734000000000003\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"k8s-agent.service\",\"MESSAGE\":\"DENIED_AGENT_LINE\"}"
            .to_owned(),
        "{\"__REALTIME_TIMESTAMP\":\"1734000000000004\",\"PRIORITY\":\"3\",\"_SYSTEMD_UNIT\":\"k8s-control-plane.service\",\"MESSAGE\":\"DENIED_CP_LINE\"}"
            .to_owned(),
        "{\"__REALTIME_TIMESTAMP\":\"1734000000000005\",\"PRIORITY\":\"3\",\"SYSLOG_IDENTIFIER\":\"auditd\",\"MESSAGE\":\"DENIED_AUDITD_LINE\"}"
            .to_owned(),
    ];
    let json_file = dir.path().join("journal.jsonl");
    fs::write(&json_file, format!("{}\n", json_lines.join("\n"))).unwrap();

    let script = write_temp_script(
        dir.path(),
        "fake-journalctl",
        &format!("cat '{}'", json_file.display()),
        &format!("type \"{}\"", json_file.display()),
    );

    let cfg = build_config(&[]);
    let disp = AgentDispatcher::from_config(&cfg).with_diagnostics_overrides(
        None,
        false,
        Some(script.to_string_lossy().into_owned()),
        None,
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    // C1 + C2: `unit: None` executes real script, redacts token, and drops ALL permanently denied units/identifiers.
    let ok = disp
        .handle_command(
            0,
            AgentCommand::ReadKernelAndPriorityJournal(KernelPriorityJournalRequest {
                kernel_only: false,
                max_priority: Some(3),
                unit: None,
                lines: 50,
                since_secs: Some(300),
            }),
            tx.clone(),
        )
        .await;
    match ok {
        AgentResponse::CommandOk { message, detail } => {
            let msg = message.unwrap_or_default();
            assert!(msg.contains("kernel err"));
            assert!(!msg.contains(&secret), "secret leaked in journal output");
            for leaked in [
                "DENIED_SSHD_LINE",
                "DENIED_OPENSSH_LINE",
                "DENIED_AGENT_LINE",
                "DENIED_CP_LINE",
                "DENIED_AUDITD_LINE",
            ] {
                assert!(
                    !msg.contains(leaked),
                    "denied unit record `{leaked}` leaked when unit=None: {msg}"
                );
            }
            assert_eq!(detail.unwrap()["entry_count"], 1);
        }
        other => panic!("expected CommandOk, got {other:?}"),
    }

    // C2: openssh* / sshd* / ssh units are permanently denied.
    for denied in ["sshd.service", "openssh-server.service", "ssh.service"] {
        let resp = disp
            .handle_command(
                0,
                AgentCommand::ReadKernelAndPriorityJournal(KernelPriorityJournalRequest {
                    kernel_only: false,
                    max_priority: None,
                    unit: Some(ValidatedUnitName::parse(denied).unwrap()),
                    lines: 20,
                    since_secs: None,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for denied unit {denied}, got {resp:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Test 4: M9.3 Sysctl Inspect, Fail-Closed, Denylist, Apply & Atomic Rollback
// ---------------------------------------------------------------------------
#[tokio::test]
async fn sysctl_inspect_fail_closed_denylist_apply_and_atomic_rollback() {
    let dir = TempDirGuard::new("stage9_sysctl");
    let proc_root = dir.path().join("proc");
    let dropin_dir = dir.path().join("sysctl.d");
    fs::create_dir_all(proc_root.join("sys/net/core")).unwrap();
    fs::create_dir_all(proc_root.join("sys/vm")).unwrap();
    fs::create_dir_all(proc_root.join("sys/fs")).unwrap();
    fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
    fs::create_dir_all(&dropin_dir).unwrap();

    fs::write(proc_root.join("sys/net/core/somaxconn"), "1024\n").unwrap();
    fs::write(proc_root.join("sys/vm/swappiness"), "60\n").unwrap();
    fs::write(proc_root.join("sys/fs/suid_dumpable"), "0\n").unwrap();
    fs::write(proc_root.join("sys/kernel/pid_max"), "4194304\n").unwrap();
    fs::write(
        proc_root.join("sys/kernel/random/boot_id"),
        "sensitive-boot-id\n",
    )
    .unwrap();

    // C2: Default fail-closed (AGENT_ALLOW_SYSCTL_WRITE unset -> false).
    let ro_cfg = build_config(&[
        ("AGENT_PROC_ROOT", proc_root.to_string_lossy().into_owned()),
        (
            "AGENT_SYSCTL_DROPIN_DIR",
            dropin_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let ro_disp = AgentDispatcher::from_config(&ro_cfg);
    let (tx, _rx) = mpsc::channel(4);

    let inspect_ro = ro_disp
        .handle_command(
            0,
            AgentCommand::InspectSysctl(InspectSysctlRequest::default()),
            tx.clone(),
        )
        .await;
    match inspect_ro {
        AgentResponse::SysctlInspection(res) => {
            assert!(res.entries.iter().any(|e| e.key == "net.core.somaxconn"));
            assert!(
                !res.entries
                    .iter()
                    .any(|e| e.key.starts_with("kernel.random."))
            );
            assert!(res.entries.iter().all(|e| !e.writable));
        }
        other => panic!("expected SysctlInspection, got {other:?}"),
    }

    let denied_write = ro_disp
        .handle_command(
            0,
            AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
                entries: vec![SysctlKeyValue {
                    key: "net.core.somaxconn".to_owned(),
                    value: "4096".to_owned(),
                }],
                persist: true,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        denied_write,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
    assert!(!dropin_dir.join(MANAGED_SYSCTL_FILENAME).exists());

    // Script that logs invocations and exits 1 when the drop-in file contains `99999`.
    let log_file = dir.path().join("sysctl.log");
    let sysctl_script = write_temp_script(
        dir.path(),
        "fake-sysctl",
        &format!(
            "echo \"$@\" >> '{}'\nif grep -q '99999' \"$2\" 2>/dev/null; then echo 'invalid param' >&2; exit 1; fi\nexit 0",
            log_file.display()
        ),
        &format!(
            "echo %* >> \"{}\"\r\n%SYSTEMROOT%\\System32\\findstr.exe /C:\"99999\" \"%~2\" >nul 2>&1\r\nif %ERRORLEVEL%==0 (echo invalid param 1>&2 & exit /b 1)\r\nexit /b 0",
            log_file.display()
        ),
    );

    let rw_cfg = build_config(&[
        ("AGENT_PROC_ROOT", proc_root.to_string_lossy().into_owned()),
        ("AGENT_ALLOW_SYSCTL_WRITE", "true".to_owned()),
        (
            "AGENT_SYSCTL_DROPIN_DIR",
            dropin_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let rw_disp = AgentDispatcher::from_config(&rw_cfg).with_diagnostics_overrides(
        None,
        false,
        None,
        None,
        Some(sysctl_script.to_string_lossy().into_owned()),
    );

    // C2: kernel.* and all security-denylisted sysctl keys MUST be rejected with Forbidden.
    for forbidden_key in [
        "kernel.pid_max",
        "fs.suid_dumpable",
        "fs.protected_hardlinks",
        "fs.protected_symlinks",
        "fs.protected_fifos",
        "fs.protected_regular",
        "vm.mmap_min_addr",
        "vm.unprivileged_userfaultfd",
        "net.core.bpf_jit_harden",
        "net.core.bpf_jit_enable",
        "net.core.bpf_jit_kallsyms",
    ] {
        let resp = rw_disp
            .handle_command(
                0,
                AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
                    entries: vec![SysctlKeyValue {
                        key: forbidden_key.to_owned(),
                        value: "1".to_owned(),
                    }],
                    persist: true,
                }),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for sysctl key `{forbidden_key}`, got {resp:?}"
        );
    }

    // C1: Rollback when NO prior file existed unlinks newly created drop-in on failure.
    let fail_no_prior = rw_disp
        .handle_command(
            0,
            AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
                entries: vec![SysctlKeyValue {
                    key: "net.core.somaxconn".to_owned(),
                    value: "99999".to_owned(),
                }],
                persist: true,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(fail_no_prior, AgentResponse::Error { .. }));
    assert!(
        !dropin_dir.join(MANAGED_SYSCTL_FILENAME).exists(),
        "failed first write must unlink new drop-in"
    );

    // C1: Valid apply writes 99-k8sagents-managed.conf cleanly.
    let ok_apply = rw_disp
        .handle_command(
            0,
            AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
                entries: vec![SysctlKeyValue {
                    key: "net.core.somaxconn".to_owned(),
                    value: "4096".to_owned(),
                }],
                persist: true,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        ok_apply,
        AgentResponse::SysctlDropInApplied(ref r) if r.persisted && r.applied.len() == 1
    ));
    let managed_path = dropin_dir.join(MANAGED_SYSCTL_FILENAME);
    let snapshot_good = fs::read_to_string(&managed_path).unwrap();
    assert!(snapshot_good.contains("net.core.somaxconn = 4096"));

    // C1: Subsequent failing multi-key apply atomically restores prior file, re-invokes `sysctl -p`,
    // AND restores pre-apply live `/proc/sys` values via `sysctl -w`.
    let fail_rollback = rw_disp
        .handle_command(
            0,
            AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
                entries: vec![
                    SysctlKeyValue {
                        key: "vm.swappiness".to_owned(),
                        value: "10".to_owned(),
                    },
                    SysctlKeyValue {
                        key: "net.core.somaxconn".to_owned(),
                        value: "99999".to_owned(),
                    },
                ],
                persist: true,
            }),
            tx,
        )
        .await;
    match fail_rollback {
        AgentResponse::Error { message, .. } => {
            assert!(
                message.contains("rolled back")
                    && message.contains("re-applied")
                    && message.contains("live kernel values restored"),
                "expected drop-in + live kernel rollback confirmation, got: {message}"
            );
        }
        other => panic!("expected Error on failing sysctl -p, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&managed_path).unwrap(), snapshot_good);
    let sysctl_invocations = fs::read_to_string(&log_file).unwrap();
    assert!(
        sysctl_invocations.contains("-w")
            && sysctl_invocations.contains("vm.swappiness=60")
            && sysctl_invocations.contains("net.core.somaxconn=1024"),
        "expected `sysctl -w` live kernel rollback invocations, got:\n{sysctl_invocations}"
    );
}

// ---------------------------------------------------------------------------
// Test 5: M9.3 SSH & Local Users Posture Audit (C1 + C2 zero shadow/private key reads)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn ssh_posture_audits_first_match_wins_fingerprints_and_never_reads_secrets() {
    let dir = TempDirGuard::new("stage9_ssh_posture");
    let etc_root = dir.path().join("etc");
    let ops_home = dir.path().join("home_ops");
    fs::create_dir_all(etc_root.join("ssh/sshd_config.d")).unwrap();
    fs::create_dir_all(etc_root.join("sudoers.d")).unwrap();
    fs::create_dir_all(ops_home.join(".ssh")).unwrap();

    // First-match-wins: drop-in included before main config overrides later directives.
    fs::write(
        etc_root.join("ssh/sshd_config"),
        "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\nPort 2222\nMatch User admin\nPermitRootLogin yes\n",
    )
    .unwrap();
    fs::write(
        etc_root.join("ssh/sshd_config.d/10-hardening.conf"),
        "PermitRootLogin no\nPasswordAuthentication no\nPubkeyAuthentication yes\nPort 2200\n",
    )
    .unwrap();

    let shadow_sentinel = "SHADOW_NEVER_READ_9911";
    let privkey_sentinel = "PRIVKEY_NEVER_READ_8822";
    fs::write(
        etc_root.join("shadow"),
        format!("root:{shadow_sentinel}:19000:0:99999:7:::\n"),
    )
    .unwrap();
    fs::write(ops_home.join(".ssh/id_ed25519"), privkey_sentinel).unwrap();

    let key_blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00 fedcba9876543210fedcba9876543210";
    let expected_fp = format!(
        "SHA256:{}",
        STANDARD_NO_PAD.encode(Sha256::digest(key_blob))
    );
    fs::write(
        ops_home.join(".ssh/authorized_keys"),
        format!(
            "restrict,command=\"/usr/bin/true\" ssh-ed25519 {} ops@edge\n",
            STANDARD.encode(key_blob)
        ),
    )
    .unwrap();

    #[cfg(unix)]
    let ops_uid: u32 = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&ops_home).unwrap().uid()
    };
    #[cfg(not(unix))]
    let ops_uid: u32 = 1000;

    #[cfg(unix)]
    let extra_symlink_passwd_line = {
        let evil_home = dir.path().join("home_evil");
        let stolen_ssh = dir.path().join("stolen_ssh");
        fs::create_dir_all(&evil_home).unwrap();
        fs::create_dir_all(&stolen_ssh).unwrap();
        fs::write(
            stolen_ssh.join("authorized_keys"),
            format!("ssh-ed25519 {} evil@edge\n", STANDARD.encode(key_blob)),
        )
        .unwrap();
        let _ = std::os::unix::fs::symlink(&stolen_ssh, evil_home.join(".ssh"));
        format!(
            "evil:x:{ops_uid}:{ops_uid}:Evil:{}:/bin/bash\n",
            evil_home.display()
        )
    };
    #[cfg(not(unix))]
    let extra_symlink_passwd_line = String::new();

    fs::write(
        etc_root.join("passwd"),
        format!(
            "root:x:0:0:root:/root:/bin/bash\nops:x:{ops_uid}:{ops_uid}:Ops:{}:/bin/bash\n{extra_symlink_passwd_line}svc:x:999:999:Svc:/nonexistent:/usr/sbin/nologin\n",
            ops_home.display()
        ),
    )
    .unwrap();
    fs::write(etc_root.join("group"), "sudo:x:27:ops\n").unwrap();
    fs::write(
        etc_root.join("sudoers.d/ops"),
        "ops ALL=(ALL) NOPASSWD: /usr/bin/systemctl reload nginx\n",
    )
    .unwrap();

    let systemctl_script =
        write_temp_script(dir.path(), "fake-systemctl", "echo active", "echo active");
    let cfg = build_config(&[]);
    let disp = AgentDispatcher::from_config(&cfg).with_diagnostics_overrides(
        Some(etc_root),
        false,
        None,
        Some(systemctl_script.to_string_lossy().into_owned()),
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let resp = disp
        .handle_command(0, AgentCommand::AuditHostSshAndUsers, tx)
        .await;
    match resp {
        AgentResponse::HostSshPosture(rep) => {
            assert!(rep.sshd_installed);
            assert!(rep.sshd_active);
            assert_eq!(rep.permit_root_login.as_deref(), Some("no"));
            assert_eq!(rep.password_authentication, Some(false));
            assert_eq!(rep.pubkey_authentication, Some(true));
            assert_eq!(rep.ssh_port, Some(2200));
            #[cfg(unix)]
            assert_eq!(rep.login_users.len(), 3);
            #[cfg(not(unix))]
            assert_eq!(rep.login_users.len(), 2);
            let ops = rep
                .login_users
                .iter()
                .find(|u| u.username == "ops")
                .unwrap();
            assert!(ops.has_sudo_group);
            assert_eq!(ops.authorized_keys_count, 1);
            #[cfg(unix)]
            {
                let evil = rep
                    .login_users
                    .iter()
                    .find(|u| u.username == "evil")
                    .unwrap();
                assert_eq!(
                    evil.authorized_keys_count, 0,
                    "intermediate .ssh symlink MUST NOT be followed"
                );
            }
            assert_eq!(rep.authorized_keys.len(), 1);
            assert_eq!(rep.authorized_keys[0].fingerprint_sha256, expected_fp);
            assert!(rep.authorized_keys[0].has_options);
            assert_eq!(rep.sudo_nopasswd.len(), 1);
            assert_eq!(rep.sudo_nopasswd[0].principal, "ops");
            assert_eq!(rep.sudo_nopasswd[0].source_file, "/etc/sudoers.d/ops");

            let serialized = serde_json::to_string(&rep).unwrap();
            assert!(!serialized.contains(shadow_sentinel));
            assert!(!serialized.contains(privkey_sentinel));
        }
        other => panic!("expected HostSshPosture, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Test 6: M9.3 Disk Usage (C1 iterative du + C2 jail/symlink block + C3 entry/time budget)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn disk_usage_enforces_jail_depth_and_entry_budget() {
    assert_eq!(MAX_DU_VISITED_ENTRIES, 25_000);
    let root_dir = TempDirGuard::new("stage9_du_root");
    let outside_dir = TempDirGuard::new("stage9_du_outside");
    fs::write(outside_dir.path().join("huge.bin"), vec![b'X'; 8192]).unwrap();

    fs::create_dir_all(root_dir.path().join("alpha/sub/deep")).unwrap();
    fs::create_dir_all(root_dir.path().join("beta")).unwrap();
    fs::write(
        root_dir.path().join("alpha/sub/deep/payload.bin"),
        vec![b'A'; 4096],
    )
    .unwrap();
    fs::write(root_dir.path().join("beta/small.bin"), vec![b'B'; 512]).unwrap();

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink(outside_dir.path(), root_dir.path().join("escape_link"));
    }

    let cfg = build_config(&[(
        "AGENT_ALLOWED_FILE_ROOTS",
        root_dir.path().to_string_lossy().into_owned(),
    )]);
    let jail = HostFileJail::from_agent_config(&cfg);

    // C1: Sums deep files iteratively, excludes symlink target outside jail, respects requested max_depth (2 vs 3).
    let du = analyze_disk_usage_with_budget_for_test(
        jail.clone(),
        root_dir.path().to_string_lossy().into_owned(),
        2,
        10,
        true,
        MAX_DU_VISITED_ENTRIES,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(!du.truncated);
    assert_eq!(du.total_bytes, 4096 + 512);
    assert_eq!(du.root.children[0].size_bytes, 4096);
    assert!(
        du.root.children[0].children[0].children.is_empty(),
        "max_depth=2 must collapse depth-3 `deep` dir into `sub`"
    );
    assert!(du.validate().is_ok());

    let du3 = analyze_disk_usage_with_budget_for_test(
        jail.clone(),
        root_dir.path().to_string_lossy().into_owned(),
        3,
        10,
        true,
        MAX_DU_VISITED_ENTRIES,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(!du3.truncated);
    assert_eq!(du3.total_bytes, 4096 + 512);
    assert_eq!(du3.root.children[0].children[0].children.len(), 1);
    assert!(
        du3.root.children[0].children[0].children[0]
            .path
            .ends_with("/deep"),
        "max_depth=3 must preserve depth-3 child node, got {:?}",
        du3.root.children[0].children[0].children[0].path
    );
    assert_eq!(
        du3.root.children[0].children[0].children[0].size_bytes,
        4096
    );
    assert!(du3.validate().is_ok());

    // C2: Dispatcher rejects path escaping AGENT_ALLOWED_FILE_ROOTS with Forbidden.
    let disp = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(4);
    let escaped = disp
        .handle_command(
            0,
            AgentCommand::AnalyzeDiskUsage(DiskUsageRequest {
                root_path: "/etc/shadow".to_owned(),
                max_depth: 2,
                top_n: 10,
                one_file_system: true,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        escaped,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // C3: Entry budget cap triggers `truncated = true` + `truncated_reason = Some(...)`.
    for i in 0..30 {
        fs::write(root_dir.path().join(format!("f_{i:02}.dat")), b"1234").unwrap();
    }
    let capped = analyze_disk_usage_with_budget_for_test(
        jail,
        root_dir.path().to_string_lossy().into_owned(),
        2,
        10,
        true,
        8,
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    assert!(capped.truncated);
    assert!(
        capped
            .truncated_reason
            .as_deref()
            .is_some_and(|r| r.contains("entry_budget_exceeded"))
    );
}

// ---------------------------------------------------------------------------
// Test 7: M9.4 Docker Swarm Lifecycle, Log Stream & Volume Mount Resolution
// ---------------------------------------------------------------------------
#[tokio::test]
async fn docker_swarm_lifecycle_logs_stream_and_volume_resolution() {
    let allowed_vol_root = TempDirGuard::new("stage9_vol_allowed");
    let escaped_vol_root = TempDirGuard::new("stage9_vol_escaped");
    let ok_vol_path = allowed_vol_root.path().join("pg_data_vol/_data");
    let bad_vol_path = escaped_vol_root.path().join("evil_vol/_data");
    fs::create_dir_all(&ok_vol_path).unwrap();
    fs::create_dir_all(&bad_vol_path).unwrap();
    fs::write(ok_vol_path.join("hello.txt"), b"volume-backup-payload").unwrap();

    let secret = synthetic_gh_token();
    let seen_updates: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let ok_vol_str = ok_vol_path.to_string_lossy().into_owned();
    let bad_vol_str = bad_vol_path.to_string_lossy().into_owned();
    let seen_srv = Arc::clone(&seen_updates);
    let secret_srv = secret.clone();

    let docker_srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let ok_vol = ok_vol_str.clone();
            let bad_vol = bad_vol_str.clone();
            let seen = Arc::clone(&seen_srv);
            let sec = secret_srv.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut content_len = 0usize;
                let mut header_end = None;
                while let Ok(n) = sock.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                let header_end = header_end.unwrap_or(raw.len());
                let req_head = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let req_body = String::from_utf8_lossy(&raw[header_end..]).into_owned();
                let first_line = req_head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                if method == "GET" && path.contains("/services/svc_web/logs") {
                    let is_follow = path.contains("follow=1");
                    let out_msg = format!("service started token={sec}\n");
                    let err_msg = "warn: slow upstream\n";
                    let mut mux = Vec::new();
                    mux.push(1);
                    mux.extend_from_slice(&[0, 0, 0]);
                    mux.extend_from_slice(&(out_msg.len() as u32).to_be_bytes());
                    mux.extend_from_slice(out_msg.as_bytes());
                    mux.push(2);
                    mux.extend_from_slice(&[0, 0, 0]);
                    mux.extend_from_slice(&(err_msg.len() as u32).to_be_bytes());
                    mux.extend_from_slice(err_msg.as_bytes());

                    if is_follow {
                        let resp_hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
                        let _ = sock.write_all(resp_hdr.as_bytes()).await;
                        let chunk_hdr = format!("{:x}\r\n", mux.len());
                        let _ = sock.write_all(chunk_hdr.as_bytes()).await;
                        let _ = sock.write_all(&mux).await;
                        let _ = sock.write_all(b"\r\n").await;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    } else {
                        let resp_hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            mux.len()
                        );
                        let _ = sock.write_all(resp_hdr.as_bytes()).await;
                        let _ = sock.write_all(&mux).await;
                    }
                    return;
                }

                let (status, json_body) = if method == "GET" && path.ends_with("/nodes/node_01") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "ID": "node_01",
                            "Version": { "Index": 11 },
                            "Spec": { "Role": "worker", "Availability": "active" },
                            "Description": { "Hostname": "worker-1" }
                        })
                        .to_string(),
                    )
                } else if method == "POST" && path.contains("/nodes/node_01/update") {
                    seen.lock()
                        .unwrap()
                        .push(format!("NODE_UPDATE:{path}:{req_body}"));
                    ("200 OK", "{}".to_owned())
                } else if method == "GET" && path.ends_with("/nodes") {
                    (
                        "200 OK",
                        serde_json::json!([{
                            "ID": "node_01",
                            "Description": { "Hostname": "worker-1" }
                        }])
                        .to_string(),
                    )
                } else if method == "GET" && path.contains("/tasks") {
                    (
                        "200 OK",
                        serde_json::json!([{
                            "ID": "task_01",
                            "ServiceID": "svc_web",
                            "NodeID": "node_01",
                            "Slot": 1,
                            "DesiredState": "running",
                            "UpdatedAt": "2026-12-13T08:00:00Z",
                            "Spec": { "ContainerSpec": { "Image": "nginx:1.27-alpine" } },
                            "Status": {
                                "State": "running",
                                "Message": "started",
                                "ContainerStatus": { "ContainerID": "cid_999" }
                            }
                        }])
                        .to_string(),
                    )
                } else if method == "GET" && path.contains("/services/svc_web") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "ID": "svc_web",
                            "Version": { "Index": 7 },
                            "Spec": {
                                "Name": "web",
                                "Mode": { "Replicated": { "Replicas": 1 } },
                                "TaskTemplate": {
                                    "ForceUpdate": 2,
                                    "ContainerSpec": { "Image": "nginx:1.26-alpine", "Env": ["KEEP=1", "APP_ENV=old"] }
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if method == "POST" && path.contains("/services/svc_web/update") {
                    seen.lock()
                        .unwrap()
                        .push(format!("SVC_UPDATE:{path}:{req_body}"));
                    (
                        "200 OK",
                        serde_json::json!({
                            "Warnings": [format!("deprecated flag token={sec}")]
                        })
                        .to_string(),
                    )
                } else if method == "GET" && path.ends_with("/volumes/pg_data_vol") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "Name": "pg_data_vol",
                            "Driver": "local",
                            "Mountpoint": ok_vol,
                            "Labels": {},
                            "Scope": "local",
                            "Options": {}
                        })
                        .to_string(),
                    )
                } else if method == "GET" && path.ends_with("/volumes/evil_vol") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "Name": "evil_vol",
                            "Driver": "local",
                            "Mountpoint": bad_vol,
                            "Labels": {},
                            "Scope": "local",
                            "Options": {}
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{\"message\":\"not found\"}".to_owned())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json_body}",
                    json_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(30))
            .unwrap();
    docker.set_swarm_active_for_tests(true);

    let nfs_dir = TempDirGuard::new("stage9_vol_backup_nfs");
    let cfg = build_config(&[
        (
            "AGENT_ALLOWED_VOLUME_ROOTS",
            allowed_vol_root.path().to_string_lossy().into_owned(),
        ),
        (
            "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
            nfs_dir.path().to_string_lossy().into_owned(),
        ),
    ]);
    let disp = AgentDispatcher::from_config_with_docker(&cfg, docker);
    let (tx, mut rx) = mpsc::channel(32);

    // C1: SetSwarmNodeAvailability
    let avail = disp
        .handle_command(
            0,
            AgentCommand::SetSwarmNodeAvailability {
                target_node: "node_01".to_owned(),
                availability: SwarmNodeAvailability::Drain,
            },
            tx.clone(),
        )
        .await;
    assert_eq!(
        avail,
        AgentResponse::SwarmNodeAvailabilityUpdated {
            target_node: "node_01".to_owned(),
            availability: SwarmNodeAvailability::Drain,
        }
    );

    // C1: ListSwarmTasks (with node hostname enrichment)
    let tasks = disp
        .handle_command(
            0,
            AgentCommand::ListSwarmTasks {
                service_id: "svc_web".to_owned(),
            },
            tx.clone(),
        )
        .await;
    match tasks {
        AgentResponse::SwarmTasks { tasks } => {
            assert_eq!(tasks.len(), 1);
            assert_eq!(tasks[0].node_hostname.as_deref(), Some("worker-1"));
            assert_eq!(tasks[0].container_id.as_deref(), Some("cid_999"));
        }
        other => panic!("expected SwarmTasks, got {other:?}"),
    }

    // C1: UpdateSwarmService (rolling update + warning redaction) & rollback
    let updated = disp
        .handle_command(
            0,
            AgentCommand::UpdateSwarmService(UpdateSwarmServiceRequest {
                service_id: "svc_web".to_owned(),
                image: Some("nginx:1.27-alpine".to_owned()),
                replicas: Some(3),
                force_update: true,
                rollback: false,
                env: Some(vec![ContainerEnvSecret {
                    key: "APP_ENV".to_owned(),
                    value: SecretString::from("prod".to_owned()),
                }]),
                labels: Some(BTreeMap::from([("tier".to_owned(), "web".to_owned())])),
                registry: None,
            }),
            tx.clone(),
        )
        .await;
    match updated {
        AgentResponse::SwarmServiceUpdated {
            service_id,
            warnings,
        } => {
            assert_eq!(service_id, "svc_web");
            assert_eq!(warnings.len(), 1);
            assert!(
                !warnings[0].contains(&secret),
                "secret leaked in swarm warning"
            );
        }
        other => panic!("expected SwarmServiceUpdated, got {other:?}"),
    }

    let rolled_back = disp
        .handle_command(
            0,
            AgentCommand::UpdateSwarmService(UpdateSwarmServiceRequest {
                service_id: "svc_web".to_owned(),
                image: None,
                replicas: None,
                force_update: false,
                rollback: true,
                env: None,
                labels: None,
                registry: None,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        rolled_back,
        AgentResponse::SwarmServiceUpdated { .. }
    ));

    // C2: Attaching registry credentials when `image: None` must still match the inspected service's existing image host.
    let mismatched_reg = disp
        .handle_command(
            0,
            AgentCommand::UpdateSwarmService(UpdateSwarmServiceRequest {
                service_id: "svc_web".to_owned(),
                image: None,
                replicas: None,
                force_update: true,
                rollback: false,
                env: None,
                labels: None,
                registry: Some(EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("ci-bot".to_owned()),
                    secret: Zeroizing::new("synthetic-test-val".to_owned()),
                    tls_verify: true,
                }),
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            mismatched_reg,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ref message,
            } if message.contains("does not match existing service image registry")
        ),
        "expected mismatched registry InvalidInput when image=None, got {mismatched_reg:?}"
    );
    {
        let log = seen_updates.lock().unwrap();
        assert!(
            log.iter()
                .any(|s| s.contains("NODE_UPDATE") && s.contains("drain"))
        );
        assert!(
            log.iter()
                .any(|s| s.contains("SVC_UPDATE") && s.contains("rollback=previous"))
        );
    }

    // C1 + C2: ResolveDockerVolumeMount (allowed vs escaped root)
    let resolved = disp
        .handle_command(
            0,
            AgentCommand::ResolveDockerVolumeMount {
                volume_name: "pg_data_vol".to_owned(),
            },
            tx.clone(),
        )
        .await;
    assert!(matches!(
        resolved,
        AgentResponse::DockerVolumeMountResolved(ref v) if v.volume_name == "pg_data_vol" && v.driver == "local"
    ));

    let rejected_vol = disp
        .handle_command(
            0,
            AgentCommand::ResolveDockerVolumeMount {
                volume_name: "evil_vol".to_owned(),
            },
            tx.clone(),
        )
        .await;
    assert!(matches!(
        rejected_vol,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // C1 (M9.5 Named Docker Volume Backup): BackupDriver::VolumeDir with `docker_volume_name`
    let priv_key = StaticSecret::random_from_rng(OsRng);
    let pub_hex = hex::encode(PublicKey::from(&priv_key).as_bytes());
    let vol_backup = disp
        .handle_command(
            0,
            AgentCommand::RunBackup {
                run_id: BackupRunId::new_v4(),
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::VolumeDir,
                target_path_or_db: "/ignored-when-docker-volume-name-set".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_VOL_KEY").unwrap(),
                x25519_public_key: pub_hex.clone(),
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_dir.path().to_string_lossy().into_owned(),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: BackupDriverOptions {
                    docker_volume_name: Some("pg_data_vol".to_owned()),
                    ..Default::default()
                },
            },
            tx.clone(),
        )
        .await;
    assert!(
        matches!(vol_backup, AgentResponse::BackupManifest(ref m) if m.bytes_uncompressed > 0),
        "expected named docker volume backup manifest, got {vol_backup:?}"
    );
    let evil_vol_backup = disp
        .handle_command(
            0,
            AgentCommand::RunBackup {
                run_id: BackupRunId::new_v4(),
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::VolumeDir,
                target_path_or_db: "/ignored".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_VOL_KEY").unwrap(),
                x25519_public_key: pub_hex,
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_dir.path().to_string_lossy().into_owned(),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: BackupDriverOptions {
                    docker_volume_name: Some("evil_vol".to_owned()),
                    ..Default::default()
                },
            },
            tx.clone(),
        )
        .await;
    assert!(matches!(
        evil_vol_backup,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Drain any backup progress frames before log streaming assertions.
    while rx.try_recv().is_ok() {}

    // C1 + C3: StreamSwarmServiceLogs oneshot redaction + follow cancel-safe teardown.
    let streams = StreamRegistry::standalone();
    let opened = disp
        .handle_command_with_context(
            77,
            AgentCommand::StreamSwarmServiceLogs {
                service_id: "svc_web".to_owned(),
                tail_lines: 100,
                follow: false,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert_eq!(opened, AgentResponse::StreamOpened { stream_id: 77 });

    let mut saw_stdout = false;
    let mut saw_stderr = false;
    let mut saw_done = false;
    while let Ok(Some(frame)) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await {
        if frame.stream_id == 77 && frame.kind == FrameKind::StreamData {
            let chunk: StreamOutputChunk = serde_json::from_slice(&frame.payload).unwrap();
            match chunk {
                StreamOutputChunk::Log {
                    fd: StreamFd::Stdout,
                    data,
                    ..
                } => {
                    assert!(data.contains("service started"));
                    assert!(!data.contains(&secret), "secret leaked in swarm stdout");
                    saw_stdout = true;
                }
                StreamOutputChunk::Log {
                    fd: StreamFd::Stderr,
                    data,
                    ..
                } => {
                    assert!(data.contains("slow upstream"));
                    saw_stderr = true;
                }
                StreamOutputChunk::Done { exit_code, .. } => {
                    assert_eq!(exit_code, 0);
                    saw_done = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(saw_stdout && saw_stderr && saw_done);

    // Follow stream canceled via StreamClose terminates cleanly.
    let opened_follow = disp
        .handle_command_with_context(
            78,
            AgentCommand::StreamSwarmServiceLogs {
                service_id: "svc_web".to_owned(),
                tail_lines: 50,
                follow: true,
            },
            tx,
            &streams,
        )
        .await;
    assert_eq!(opened_follow, AgentResponse::StreamOpened { stream_id: 78 });
    tokio::time::sleep(Duration::from_millis(80)).await;
    streams.dispatch_inbound(TunnelFrame {
        version: common::TUNNEL_PROTOCOL_VERSION,
        kind: FrameKind::StreamClose,
        stream_id: 78,
        payload: Vec::new(),
    });
    let mut closed_cleanly = false;
    while let Ok(Some(frame)) = tokio::time::timeout(Duration::from_secs(3), rx.recv()).await {
        if frame.stream_id == 78 && frame.kind == FrameKind::StreamClose {
            closed_cleanly = true;
            break;
        }
    }
    assert!(
        closed_cleanly,
        "follow stream did not close cleanly on cancel"
    );

    docker_srv.abort();
}

// ---------------------------------------------------------------------------
// Test 8: M9.5 Fail-Closed `etcd` `K8SBK1` Snapshot Backup, RAII Unlink & Quarantined Restore
// ---------------------------------------------------------------------------
#[tokio::test]
async fn etcd_k8sbk1_backup_fail_closed_raii_unlink_and_quarantined_restore() {
    let dir = TempDirGuard::new("stage9_etcd");
    let scratch_dir = dir.path().join("etcd-scratch");
    let nfs_dir = dir.path().join("nfs");
    fs::create_dir_all(&scratch_dir).unwrap();
    fs::create_dir_all(&nfs_dir).unwrap();

    // Startup orphan sweep deletes both `snap-*.db` and `snap-*.db.part` without touching completed `restored-*.db`.
    fs::write(scratch_dir.join("snap-stale-orphan.db"), b"stale").unwrap();
    fs::write(scratch_dir.join("snap-stale-orphan.db.part"), b"stale-part").unwrap();
    fs::write(scratch_dir.join("restored-keep.db"), b"keep").unwrap();
    assert_eq!(sweep_orphan_etcd_snapshots(&scratch_dir), 2);
    assert!(!scratch_dir.join("snap-stale-orphan.db").exists());
    assert!(!scratch_dir.join("snap-stale-orphan.db.part").exists());
    assert!(scratch_dir.join("restored-keep.db").exists());
    let _ = fs::remove_file(scratch_dir.join("restored-keep.db"));

    // C2: Config parser MUST reject live etcd/system directories for `AGENT_ETCD_SNAPSHOT_SCRATCH_DIR`.
    for bad_scratch in [
        "/",
        "/var/lib/etcd",
        "/var/lib/etcd/member",
        "/var/lib/etcd/",
        "//var//lib//etcd",
        "/etc",
        "/tmp",
        "/var",
    ] {
        let token = synthetic_agent_token();
        let vars = vec![
            (
                "CONTROL_PLANE_URL".to_owned(),
                "ws://127.0.0.1:8080/api/v1/agents/tunnel".to_owned(),
            ),
            ("AGENT_AUTH_TOKEN".to_owned(), token),
            ("AGENT_HOSTNAME".to_owned(), "edge-stage9-wave1a".to_owned()),
            (
                "AGENT_ETCD_SNAPSHOT_SCRATCH_DIR".to_owned(),
                bad_scratch.to_owned(),
            ),
        ];
        assert!(
            AgentConfig::from_vars(vars).is_err(),
            "expected AGENT_ETCD_SNAPSHOT_SCRATCH_DIR={bad_scratch} to be rejected"
        );
    }

    // Prepare deterministic 140 KiB (> 2 x 64 KiB chunks) snapshot payload source.
    let payload_src = dir.path().join("source-etcd.db");
    let expected_payload: Vec<u8> = (0..140_000usize).map(|i| (i % 251) as u8).collect();
    fs::write(&payload_src, &expected_payload).unwrap();
    let fail_flag = dir.path().join("force_zero_hash.flag");

    let etcdctl_script = write_temp_script(
        dir.path(),
        "fake-etcdctl",
        &format!(
            "for a in \"$@\"; do :; done\nif echo \"$*\" | grep -q 'snapshot save'; then\n  cp '{}' \"$a\"\n  printf 'part' > \"${{a}}.part\"\n  exit 0\nfi\nif echo \"$*\" | grep -q 'snapshot status'; then\n  if [ -f '{}' ]; then\n    echo '{{\"hash\":0,\"revision\":0,\"totalKey\":0,\"totalSize\":0}}'\n  else\n    echo '{{\"hash\":987654321,\"revision\":42,\"totalKey\":128,\"totalSize\":140000}}'\n  fi\n  exit 0\nfi\nexit 1",
            payload_src.display(),
            fail_flag.display()
        ),
        &format!(
            "set \"LAST=\"\r\n:argloop\r\nif \"%~1\"==\"\" goto argdone\r\nset \"LAST=%~1\"\r\nshift\r\ngoto argloop\r\n:argdone\r\necho %* | %SYSTEMROOT%\\System32\\findstr.exe /C:\"snapshot save\" >nul\r\nif %ERRORLEVEL%==0 (\r\n  copy /Y \"{}\" \"%LAST%\" >nul\r\n  echo part > \"%LAST%.part\"\r\n  exit /b 0\r\n)\r\necho %* | %SYSTEMROOT%\\System32\\findstr.exe /C:\"snapshot status\" >nul\r\nif %ERRORLEVEL%==0 (\r\n  if exist \"{}\" (\r\n    echo {{\"hash\":0,\"revision\":0,\"totalKey\":0,\"totalSize\":0}}\r\n  ) else (\r\n    echo {{\"hash\":987654321,\"revision\":42,\"totalKey\":128,\"totalSize\":140000}}\r\n  )\r\n  exit /b 0\r\n)\r\nexit /b 1",
            payload_src.display(),
            fail_flag.display()
        ),
    );

    let priv_key = StaticSecret::random_from_rng(OsRng);
    let pub_hex = hex::encode(PublicKey::from(&priv_key).as_bytes());
    let priv_hex = hex::encode(priv_key.to_bytes());

    // C2: Default fail-closed (`AGENT_ALLOW_ETCD_SNAPSHOT` unset -> false).
    let ro_cfg = build_config(&[(
        "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
        nfs_dir.to_string_lossy().into_owned(),
    )]);
    let ro_disp = AgentDispatcher::from_config(&ro_cfg);
    let (tx, _rx) = mpsc::channel(16);
    let denied = ro_disp
        .handle_command(
            0,
            AgentCommand::RunBackup {
                run_id: BackupRunId::new_v4(),
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::Etcd,
                target_path_or_db: "https://127.0.0.1:2379".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_ETCD").unwrap(),
                x25519_public_key: pub_hex.clone(),
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_dir.to_string_lossy().into_owned(),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: Default::default(),
            },
            tx.clone(),
        )
        .await;
    assert!(matches!(
        denied,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // C1: Enabled etcd snapshot streams 64 KiB chunks into K8SBK1, populates run_metadata, and unlinks temp file!
    let rw_cfg = build_config(&[
        ("AGENT_ALLOW_ETCD_SNAPSHOT", "true".to_owned()),
        (
            "AGENT_ETCD_SNAPSHOT_SCRATCH_DIR",
            scratch_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_ETCDCTL_BIN",
            etcdctl_script.to_string_lossy().into_owned(),
        ),
        ("AGENT_ETCD_ENDPOINTS", "https://127.0.0.1:2379".to_owned()),
        (
            "AGENT_ALLOWED_LOCAL_NFS_ROOTS",
            nfs_dir.to_string_lossy().into_owned(),
        ),
    ]);
    let rw_disp = AgentDispatcher::from_config(&rw_cfg);
    let backup_run_id = BackupRunId::new_v4();

    let backup_resp = rw_disp
        .handle_command(
            0,
            AgentCommand::RunBackup {
                run_id: backup_run_id,
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::Etcd,
                target_path_or_db: "https://127.0.0.1:2379".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_ETCD").unwrap(),
                x25519_public_key: pub_hex.clone(),
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_dir.to_string_lossy().into_owned(),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: Default::default(),
            },
            tx.clone(),
        )
        .await;
    let manifest = match backup_resp {
        AgentResponse::BackupManifest(m) => m,
        other => panic!("expected etcd BackupManifest, got {other:?}"),
    };
    assert_eq!(manifest.bytes_uncompressed, expected_payload.len() as u64);
    assert_eq!(manifest.run_metadata["etcd_hash"], 987654321);
    assert_eq!(manifest.run_metadata["etcd_total_key"], 128);
    assert_eq!(
        fs::read_dir(&scratch_dir).unwrap().count(),
        0,
        "RAII UnlinkOnDropGuard must leave zero temp snap-*.db files after backup"
    );

    // C1: Dry-run restore verifies manifest + etcdctl snapshot status and leaves scratch dir empty.
    let dry_restore = rw_disp
        .handle_command(
            0,
            AgentCommand::RunRestore {
                run_id: BackupRunId::new_v4(),
                source_run_id: backup_run_id,
                driver: BackupDriver::Etcd,
                target_path_or_db: "https://127.0.0.1:2379".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_ETCD").unwrap(),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: manifest.artifact_uri.clone(),
                dry_run: true,
                x25519_private_key: SecretString::from(priv_hex.clone()),
                presigned_get_url: None,
                expected_sha256_manifest: Some(manifest.sha256_manifest.clone()),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: Default::default(),
            },
            tx.clone(),
        )
        .await;
    assert!(matches!(dry_restore, AgentResponse::CommandOk { .. }));
    assert_eq!(fs::read_dir(&scratch_dir).unwrap().count(), 0);

    // C1: Non-dry-run restore writes quarantined `restored-<run_id>.db` matching exact bytes!
    let restore_run_id = BackupRunId::new_v4();
    let real_restore = rw_disp
        .handle_command(
            0,
            AgentCommand::RunRestore {
                run_id: restore_run_id,
                source_run_id: backup_run_id,
                driver: BackupDriver::Etcd,
                target_path_or_db: "https://127.0.0.1:2379".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_ETCD").unwrap(),
                dest_kind: BackupDestKind::LocalNfs,
                artifact_uri: manifest.artifact_uri,
                dry_run: false,
                x25519_private_key: SecretString::from(priv_hex),
                presigned_get_url: None,
                expected_sha256_manifest: Some(manifest.sha256_manifest),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: Default::default(),
            },
            tx.clone(),
        )
        .await;
    assert!(matches!(real_restore, AgentResponse::CommandOk { .. }));
    let quarantined = scratch_dir.join(format!("restored-{restore_run_id}.db"));
    assert_eq!(fs::read(&quarantined).unwrap(), expected_payload);
    let _ = fs::remove_file(&quarantined);

    // C2: Corrupt snapshot (`hash == 0` / `totalKey == 0`) fails AND RAII unlinks temp file!
    fs::write(&fail_flag, b"1").unwrap();
    let corrupt_backup = rw_disp
        .handle_command(
            0,
            AgentCommand::RunBackup {
                run_id: BackupRunId::new_v4(),
                policy_id: PolicyId::new_v4(),
                driver: BackupDriver::Etcd,
                target_path_or_db: "https://127.0.0.1:2379".to_owned(),
                secret_ref: SecretRefName::parse("env:UNUSED_ETCD").unwrap(),
                x25519_public_key: pub_hex,
                dest_kind: BackupDestKind::LocalNfs,
                dest_uri: nfs_dir.to_string_lossy().into_owned(),
                bwlimit_kbps: None,
                timeout_secs: Some(60),
                driver_options: Default::default(),
            },
            tx,
        )
        .await;
    assert!(matches!(corrupt_backup, AgentResponse::Error { .. }));
    assert_eq!(
        fs::read_dir(&scratch_dir).unwrap().count(),
        0,
        "RAII UnlinkOnDropGuard must clean up temp file on snapshot status verification failure"
    );
}
