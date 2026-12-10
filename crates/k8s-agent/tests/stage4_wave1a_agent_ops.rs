#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use common::{
    AgentCommand, AgentResponse, ErrorCode, InspectHostDeepTelemetryRequest,
    InspectK8sClusterDiscoveryRequest, ListSystemdUnitsRequest, ListeningProto, SystemdAction,
    ValidatedUnitName, generate_ca_cert,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::host_telemetry::{
    compute_per_core_pct, parse_proc_cpuinfo_model, parse_proc_diskstats, parse_proc_loadavg,
    parse_proc_meminfo, parse_proc_mounts, parse_proc_net_dev, parse_proc_net_listening,
    parse_proc_pid_stat, parse_proc_stat_cores, parse_proc_status_uid,
};
use k8s_agent::k8s_discovery::{
    DiscoveryPaths, discover_from_paths, extract_kubeconfig_server_url, rewrite_loopback_server_url,
};
use k8s_agent::systemd_units::parse_systemctl_list_units;
use tokio::sync::mpsc;
use uuid::Uuid;

fn test_agent_cfg(hostname: &str, allowed_units: Option<&str>) -> AgentConfig {
    let token = format!("k8sa_{}_secretvalue", common::WorkspaceId::new_v4());
    let mut vars: Vec<(&str, &str)> = vec![
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", &token),
        ("AGENT_HOSTNAME", hostname),
    ];
    if let Some(units) = allowed_units {
        vars.push(("AGENT_ALLOWED_SYSTEMD_UNITS", units));
    }
    AgentConfig::from_vars(vars).unwrap()
}

#[test]
fn proc_deep_telemetry_parsers_handle_all_linux_formats() {
    let stat_t1 = "\
cpu  1000 0 500 8500 0 0 0 0
cpu0 500 0 250 4250 0 0 0 0
cpu1 500 0 250 4250 0 0 0 0
intr 12345
";
    let stat_t2 = "\
cpu  1075 0 525 8600 0 0 0 0
cpu0 550 0 275 4275 0 0 0 0
cpu1 525 0 250 4325 0 0 0 0
";
    let cores1 = parse_proc_stat_cores(stat_t1);
    let cores2 = parse_proc_stat_cores(stat_t2);
    assert_eq!(cores1.len(), 2);
    assert_eq!(cores2.len(), 2);
    let pcts = compute_per_core_pct(&cores1, &cores2);
    assert_eq!(pcts.len(), 2);
    // cpu0: busy +75 / total +100 = 75.0%, cpu1: busy +25 / total +100 = 25.0%
    assert!((pcts[0] - 75.0).abs() < 0.01, "got {}", pcts[0]);
    assert!((pcts[1] - 25.0).abs() < 0.01, "got {}", pcts[1]);

    let (l1, l5, l15) = parse_proc_loadavg("1.25 0.75 0.50 2/340 12345\n");
    assert!((l1 - 1.25).abs() < 1e-6);
    assert!((l5 - 0.75).abs() < 1e-6);
    assert!((l15 - 0.50).abs() < 1e-6);
    assert_eq!(parse_proc_loadavg("NaN -1 bad"), (0.0, 0.0, 0.0));

    let meminfo = "\
MemTotal:       16384000 kB
MemFree:         2000000 kB
MemAvailable:   10000000 kB
Buffers:          500000 kB
Cached:          4000000 kB
SwapTotal:       2097152 kB
SwapFree:        1048576 kB
";
    let mem = parse_proc_meminfo(meminfo);
    assert_eq!(mem.total_bytes, 16_384_000 * 1024);
    assert_eq!(mem.available_bytes, 10_000_000 * 1024);
    assert_eq!(mem.used_bytes, 6_384_000 * 1024);
    assert_eq!(mem.buffers_bytes, 500_000 * 1024);
    assert_eq!(mem.cached_bytes, 4_000_000 * 1024);
    assert_eq!(mem.swap_total_bytes, 2_097_152 * 1024);
    assert_eq!(mem.swap_used_bytes, 1_048_576 * 1024);

    let cpuinfo = "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Gold 6338\n";
    assert_eq!(
        parse_proc_cpuinfo_model(cpuinfo),
        "Intel(R) Xeon(R) Gold 6338"
    );

    let diskstats = "\
   7       0 loop0 10 0 20 5 0 0 0 0 0 5 5
   1       0 ram0 0 0 0 0 0 0 0 0 0 0 0
 259       0 nvme0n1 1200 50 16000 300 800 20 8000 200 0 450 500
";
    let disks = parse_proc_diskstats(diskstats);
    assert_eq!(disks.len(), 1);
    assert_eq!(disks[0].device, "nvme0n1");
    assert_eq!(disks[0].reads_completed, 1200);
    assert_eq!(disks[0].writes_completed, 800);
    assert_eq!(disks[0].read_bytes, 16_000 * 512);
    assert_eq!(disks[0].write_bytes, 8_000 * 512);
    assert_eq!(disks[0].io_ms, 450);

    let netdev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 50000 500 2 1 0 0 0 0 90000 900 3 4 0 0 0 0
";
    let nics = parse_proc_net_dev(netdev);
    assert_eq!(nics.len(), 1);
    assert_eq!(nics[0].name, "eth0");
    assert_eq!(nics[0].rx_bytes, 50_000);
    assert_eq!(nics[0].rx_packets, 500);
    assert_eq!(nics[0].rx_errs, 2);
    assert_eq!(nics[0].rx_drop, 1);
    assert_eq!(nics[0].tx_bytes, 90_000);
    assert_eq!(nics[0].tx_packets, 900);
    assert_eq!(nics[0].tx_errs, 3);
    assert_eq!(nics[0].tx_drop, 4);

    let proc_tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:192B 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20001 1
   1: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 20002 1
   2: 0100007F:9999 0100007F:192B 01 00000000:00000000 00:00000000 00000000     0        0 20003 1
";
    let tcp_ports = parse_proc_net_listening(ListeningProto::Tcp, proc_tcp);
    assert_eq!(tcp_ports.len(), 2);
    assert_eq!(tcp_ports[0].bind_addr, "127.0.0.1");
    assert_eq!(tcp_ports[0].port, 6443);
    assert_eq!(tcp_ports[0].inode, 20001);
    assert_eq!(tcp_ports[1].bind_addr, "0.0.0.0");
    assert_eq!(tcp_ports[1].port, 80);

    let proc_tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:192B 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 30001 1
";
    let tcp6_ports = parse_proc_net_listening(ListeningProto::Tcp6, proc_tcp6);
    assert_eq!(tcp6_ports.len(), 1);
    assert_eq!(tcp6_ports[0].bind_addr, "::1");
    assert_eq!(tcp6_ports[0].port, 6443);

    let proc_udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 40001 2
";
    let udp_ports = parse_proc_net_listening(ListeningProto::Udp, proc_udp);
    assert_eq!(udp_ports.len(), 1);
    assert_eq!(udp_ports[0].port, 53);

    let pid_stat = "421 (Web Content (1)) S 1 421 421 0 -1 4194304 10 0 0 0 120 30 0 0 20 0 6 0 100 1048576 256 18446744";
    let parsed = parse_proc_pid_stat(pid_stat).unwrap();
    assert_eq!(parsed.pid, 421);
    assert_eq!(parsed.name, "Web Content (1)");
    assert_eq!(parsed.state, "S");
    assert_eq!(parsed.utime_ticks, 120);
    assert_eq!(parsed.stime_ticks, 30);
    assert_eq!(parsed.threads, 6);
    assert_eq!(parsed.rss_pages, 256);

    assert_eq!(
        parse_proc_status_uid("Name:\tnginx\nUid:\t33\t33\t33\t33\n"),
        33
    );

    let mounts = parse_proc_mounts(
        "proc /proc proc rw,nosuid 0 0\n\
         overlay /var/lib/docker/overlay2/abc/merged overlay rw 0 0\n\
         /dev/nvme0n1p1 / ext4 rw,relatime 0 0\n\
         /dev/sdb1 /mnt/backup\\040drive xfs ro,noatime 0 0\n",
    );
    assert_eq!(mounts.len(), 2);
    assert_eq!(
        mounts[0],
        ("/dev/nvme0n1p1".into(), "/".into(), "ext4".into(), false)
    );
    assert_eq!(
        mounts[1],
        (
            "/dev/sdb1".into(),
            "/mnt/backup drive".into(),
            "xfs".into(),
            true
        )
    );
}

#[test]
fn systemctl_list_units_parser_filters_and_marks_denylist_and_allowlist() {
    let raw = "\
nginx.service loaded active running A high performance web server
redis.service loaded active running Advanced key-value store
sshd.service loaded active running OpenBSD Secure Shell server
k8s-agent.service loaded active running K8sAgents Edge Daemon
openssh-server.service loaded inactive dead OpenSSH server
";
    let allow = vec!["nginx.service".to_owned()];
    let (units, total, truncated) = parse_systemctl_list_units(raw, None, 10, &allow);
    assert_eq!(total, 5);
    assert!(!truncated);
    assert_eq!(units.len(), 5);

    assert_eq!(units[0].unit, "nginx.service");
    assert!(!units[0].denied);
    assert!(units[0].mutation_allowed);

    assert_eq!(units[1].unit, "redis.service");
    assert!(!units[1].denied);
    assert!(!units[1].mutation_allowed);

    assert_eq!(units[2].unit, "sshd.service");
    assert!(units[2].denied);
    assert!(!units[2].mutation_allowed);

    assert_eq!(units[3].unit, "k8s-agent.service");
    assert!(units[3].denied);
    assert!(!units[3].mutation_allowed);

    assert_eq!(units[4].unit, "openssh-server.service");
    assert!(units[4].denied);
    assert!(!units[4].mutation_allowed);

    // SEC-P1-5: Empty AGENT_ALLOWED_SYSTEMD_UNITS fails closed — no unit mutations permitted.
    let (all_units, _, _) = parse_systemctl_list_units(raw, None, 10, &[]);
    assert!(!all_units[1].mutation_allowed);
    assert!(!all_units[2].mutation_allowed);

    // Search + truncation bounds.
    let (filtered, matched, trunc) = parse_systemctl_list_units(raw, Some("SERVER"), 1, &[]);
    assert_eq!(matched, 3);
    assert!(trunc);
    assert_eq!(filtered.len(), 1);
}

#[test]
fn kubeconfig_server_extractor_and_loopback_rewriter_ignore_secrets() {
    let synthetic_kc = format!(
        "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: LS0t\n    server: https://127.0.0.1:6443\n  name: kubernetes\nusers:\n- name: admin\n  user:\n    {} super-secret\n    {}: ZGF0YQ==\n",
        concat!("token", ":"),
        concat!("client-key", "-data"),
    );
    let server = extract_kubeconfig_server_url(&synthetic_kc).unwrap();
    assert_eq!(server, "https://127.0.0.1:6443");

    assert_eq!(
        rewrite_loopback_server_url("https://127.0.0.1:6443", Some("192.168.10.20")),
        "https://192.168.10.20:6443"
    );
    assert_eq!(
        rewrite_loopback_server_url("https://localhost:6443/k8s", Some("10.0.5.9")),
        "https://10.0.5.9:6443/k8s"
    );
    assert_eq!(
        rewrite_loopback_server_url("https://[::1]:6443", Some("10.0.5.9")),
        "https://10.0.5.9:6443"
    );
    assert_eq!(
        rewrite_loopback_server_url("https://10.20.30.40:6443", Some("10.0.5.9")),
        "https://10.20.30.40:6443"
    );
}

#[tokio::test]
async fn k8s_discovery_reads_real_ca_probes_loopback_and_rejects_poisoned_private_key_file() {
    let dir = std::env::temp_dir().join(format!("k8s-disc-{}", Uuid::new_v4()));
    std::fs::create_dir_all(dir.join("pki")).unwrap();

    let kubelet_conf = dir.join("kubelet.conf");
    std::fs::write(
        &kubelet_conf,
        "apiVersion: v1\nclusters:\n- cluster:\n    server: https://127.0.0.1:6443\n  name: k8s\n",
    )
    .unwrap();
    let ca = generate_ca_cert("disc-test-ca", 30).unwrap();
    let ca_path = dir.join("pki").join("ca.crt");
    std::fs::write(&ca_path, &ca.cert_pem).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe_port = listener.local_addr().unwrap().port();

    let snap = discover_from_paths(
        "k8s-master-01",
        &DiscoveryPaths {
            kubeconfig_candidates: vec![kubelet_conf.clone()],
            ca_cert_path: ca_path.clone(),
            probe_port,
            lan_ip_override: Some(Some("10.42.0.15".to_owned())),
        },
    )
    .await;
    snap.validate().unwrap();
    assert!(snap.kubeconfig_found);
    assert_eq!(
        snap.api_server_url.as_deref(),
        Some("https://10.42.0.15:6443")
    );
    assert_eq!(snap.ca_cert_pem.as_deref(), Some(ca.cert_pem.as_str()));
    assert!(snap.apiserver_port_listening);
    assert_eq!(snap.detected_lan_ip.as_deref(), Some("10.42.0.15"));
    assert!(!snap.suggested_cluster_name.is_empty());

    // Adversarial: if ca.crt contains a private key block, discovery MUST refuse to export it.
    let poisoned = format!(
        "{}\n{}\nbody\n{}",
        ca.cert_pem,
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
        concat!("-----END ", "PRIVATE KEY-----")
    );
    std::fs::write(&ca_path, poisoned).unwrap();
    let safe_snap = discover_from_paths(
        "k8s-master-01",
        &DiscoveryPaths {
            kubeconfig_candidates: vec![kubelet_conf],
            ca_cert_path: ca_path,
            probe_port,
            lan_ip_override: Some(Some("10.42.0.15".to_owned())),
        },
    )
    .await;
    safe_snap.validate().unwrap();
    assert!(safe_snap.ca_cert_pem.is_none());

    drop(listener);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn host_ops_allows_readonly_journal_and_status_for_non_denied_units_while_blocking_mutations_and_denylist()
 {
    let cfg = test_agent_cfg("systemd-policy-01", Some("nginx.service"));
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, DockerOps::unavailable());
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    // Non-denied unit outside allowlist: mutations MUST be Forbidden.
    for action in [
        SystemdAction::Start,
        SystemdAction::Stop,
        SystemdAction::Restart,
    ] {
        let resp = dispatcher
            .handle_command_with_context(
                1,
                AgentCommand::SystemdOp {
                    unit: ValidatedUnitName::parse("redis.service").unwrap(),
                    action,
                },
                tx.clone(),
                &streams,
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
            "expected Forbidden for mutation {action:?} on redis.service, got {resp:?}"
        );
    }

    // Non-denied unit outside allowlist: read-only Status and ReadJournal MUST NOT be Forbidden.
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
            .handle_command_with_context(2, cmd, tx.clone(), &streams)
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

    // Permanently denied units MUST be Forbidden even for ReadJournal and Status.
    for denied in [
        "sshd.service",
        "k8s-agent.service",
        "openssh-server.service",
    ] {
        for cmd in [
            AgentCommand::ReadJournal {
                unit: ValidatedUnitName::parse(denied).unwrap(),
                lines: 10,
            },
            AgentCommand::SystemdOp {
                unit: ValidatedUnitName::parse(denied).unwrap(),
                action: SystemdAction::Status,
            },
        ] {
            let resp = dispatcher
                .handle_command_with_context(3, cmd, tx.clone(), &streams)
                .await;
            assert!(
                matches!(
                    resp,
                    AgentResponse::Error {
                        code: ErrorCode::Forbidden,
                        ..
                    }
                ),
                "permanently denied unit {denied} must remain Forbidden for read-only ops: {resp:?}"
            );
        }
    }
}

#[tokio::test]
async fn unavailable_docker_degrades_gracefully_for_new_container_commands() {
    let cfg = test_agent_cfg("bare-metal-w1a", None);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, DockerOps::unavailable());
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    for cmd in [
        AgentCommand::StartContainer {
            container_id: "web-1".to_owned(),
        },
        AgentCommand::StopContainer {
            container_id: "web-1".to_owned(),
            timeout_secs: 10,
        },
        AgentCommand::RemoveContainer {
            container_id: "web-1".to_owned(),
            force: false,
        },
        AgentCommand::ReadContainerLogs {
            container_id: "web-1".to_owned(),
            tail_lines: 50,
        },
    ] {
        let resp = dispatcher
            .handle_command_with_context(1, cmd, tx.clone(), &streams)
            .await;
        match resp {
            AgentResponse::Error { code, message } => {
                assert_eq!(code, ErrorCode::AgentUnreachable);
                assert!(message.contains("RUNTIME_UNAVAILABLE"), "got {message}");
            }
            other => panic!("expected RUNTIME_UNAVAILABLE error, got {other:?}"),
        }
    }

    // Smoke dispatch for ListSystemdUnits, InspectHostDeepTelemetry, InspectK8sClusterDiscovery.
    let _ = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::InspectHostDeepTelemetry(InspectHostDeepTelemetryRequest::default()),
            tx.clone(),
            &streams,
        )
        .await;
    let _ = dispatcher
        .handle_command_with_context(
            3,
            AgentCommand::ListSystemdUnits(ListSystemdUnitsRequest::default()),
            tx.clone(),
            &streams,
        )
        .await;
    let _ = dispatcher
        .handle_command_with_context(
            4,
            AgentCommand::InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest::default()),
            tx,
            &streams,
        )
        .await;
}

#[test]
fn proc_mounts_skips_pseudo_fs_keeps_nfs_smb_and_prioritizes_dev_before_truncation() {
    let mut lines = String::new();
    // 40 kubelet tmpfs + fuse.sshfs mounts + 70 zfs + NFS/SMB mounts to verify /dev/* always stays prioritized.
    for i in 0..40 {
        lines.push_str(&format!(
            "tmpfs /var/lib/kubelet/pods/p{i}/volumes/secret tmpfs rw 0 0\n"
        ));
    }
    lines.push_str("10.0.0.5:/export /mnt/nfs nfs4 rw 0 0\n");
    lines.push_str("//files.local/share /mnt/smb cifs rw 0 0\n");
    lines.push_str("//files.local/s3 /mnt/smb3 smb3 rw 0 0\n");
    lines.push_str("sshfs#user@host:/ /mnt/ssh fuse.sshfs rw 0 0\n");
    for i in 0..70 {
        lines.push_str(&format!("zfs-pool/ds{i} /data/ds{i} zfs rw 0 0\n"));
    }
    lines.push_str("/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n");
    lines.push_str("/dev/nvme0n1p2 /var ext4 ro,relatime 0 0\n");

    let parsed = parse_proc_mounts(&lines);
    assert_eq!(parsed.len(), common::MAX_TELEMETRY_MOUNTS);
    assert!(
        parsed
            .iter()
            .all(|(_, _, fs, _)| !matches!(fs.as_str(), "tmpfs" | "fuse.sshfs"))
    );
    assert_eq!(parsed[0].0, "/dev/nvme0n1p1");
    assert_eq!(parsed[0].1, "/");
    assert!(!parsed[0].3);
    assert_eq!(parsed[1].0, "/dev/nvme0n1p2");
    assert_eq!(parsed[1].1, "/var");
    assert!(parsed[1].3);

    // When total real mounts fit within the 64 cap, NFS/SMB mounts are preserved (Stage 6 A4).
    let with_net = "\
tmpfs /run tmpfs rw 0 0
sshfs#user@host:/ /mnt/ssh fuse.sshfs rw 0 0
10.0.0.5:/export /mnt/nfs nfs4 rw 0 0
//files.local/share /mnt/smb cifs rw 0 0
//files.local/s3 /mnt/smb3 smb3 rw 0 0
/dev/nvme0n1p1 / ext4 rw,relatime 0 0
";
    let parsed_net = parse_proc_mounts(with_net);
    let net_fs: Vec<&str> = parsed_net.iter().map(|(_, _, fs, _)| fs.as_str()).collect();
    assert_eq!(net_fs, vec!["ext4", "nfs4", "cifs", "smb3"]);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn docker_lifecycle_logs_redaction_truncation_and_bounded_live_stats_over_real_bollard_http()
{
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let start_hits = Arc::new(AtomicUsize::new(0));
    let stop_hits = Arc::new(AtomicUsize::new(0));
    let remove_hits = Arc::new(AtomicUsize::new(0));
    let stats_hits = Arc::new(AtomicUsize::new(0));

    let s_start = Arc::clone(&start_hits);
    let s_stop = Arc::clone(&stop_hits);
    let s_remove = Arc::clone(&remove_hits);
    let s_stats = Arc::clone(&stats_hits);

    let secret_line = format!(
        "2026-12-09T10:00:00Z boot {}={} ok\n",
        concat!("pass", "word"),
        "SuperSecretDockerLog99"
    );

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let s_start = Arc::clone(&s_start);
            let s_stop = Arc::clone(&s_stop);
            let s_remove = Arc::clone(&s_remove);
            let s_stats = Arc::clone(&s_stats);
            let secret_line = secret_line.clone();
            tokio::spawn(async move {
                let mut req_buf = vec![0u8; 4096];
                let Ok(n) = sock.read(&mut req_buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let head = String::from_utf8_lossy(&req_buf[..n]);
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                let (route, query) = target.split_once('?').unwrap_or((target, ""));

                if method == "POST" && route.ends_with("/containers/cid-1/start") {
                    let hit = s_start.fetch_add(1, Ordering::SeqCst);
                    let status = if hit == 0 {
                        "204 No Content"
                    } else {
                        "304 Not Modified"
                    };
                    let _ = sock
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .as_bytes(),
                        )
                        .await;
                } else if method == "POST" && route.ends_with("/containers/cid-1/stop") {
                    assert!(query.contains("t=15"), "expected t=15 query, got {query}");
                    let hit = s_stop.fetch_add(1, Ordering::SeqCst);
                    let status = if hit == 0 {
                        "204 No Content"
                    } else {
                        "304 Not Modified"
                    };
                    let _ = sock
                        .write_all(
                            format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .as_bytes(),
                        )
                        .await;
                } else if method == "DELETE" && route.ends_with("/containers/cid-1") {
                    assert!(
                        query.contains("force=true"),
                        "expected force=true query, got {query}"
                    );
                    s_remove.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                } else if method == "GET" && route.ends_with("/containers/cid-1/logs") {
                    let mut frame = Vec::new();
                    let payload = secret_line.as_bytes();
                    frame.extend_from_slice(&[1, 0, 0, 0]);
                    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frame.extend_from_slice(payload);
                    let err_msg = b"2026-12-09T10:00:01Z stderr warning line\n";
                    frame.extend_from_slice(&[2, 0, 0, 0]);
                    frame.extend_from_slice(&(err_msg.len() as u32).to_be_bytes());
                    frame.extend_from_slice(err_msg);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        frame.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&frame).await;
                } else if method == "GET" && route.ends_with("/containers/cid-big/logs") {
                    let mut frame = Vec::new();
                    let chunk = format!("{}\n", "A".repeat(4000));
                    for _ in 0..80 {
                        let b = chunk.as_bytes();
                        frame.extend_from_slice(&[1, 0, 0, 0]);
                        frame.extend_from_slice(&(b.len() as u32).to_be_bytes());
                        frame.extend_from_slice(b);
                    }
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.docker.raw-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        frame.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&frame).await;
                } else if method == "GET" && route.ends_with("/containers/json") {
                    let list: Vec<_> = (0..6)
                        .map(|i| {
                            json!({
                                "Id": format!("ctr-{i}"),
                                "Names": [format!("/svc-{i}")],
                                "Image": "nginx:1.27",
                                "State": "running",
                                "Status": "Up 10m"
                            })
                        })
                        .collect();
                    let body = serde_json::to_string(&list).unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if method == "GET" && route.ends_with("/stats") {
                    s_stats.fetch_add(1, Ordering::SeqCst);
                    let body = json!({
                        "read": "2026-12-09T10:00:02Z",
                        "preread": "2026-12-09T10:00:01Z",
                        "num_procs": 0,
                        "pids_stats": { "current": 14 },
                        "networks": {
                            "eth0": {
                                "rx_bytes": 4096, "tx_bytes": 8192,
                                "rx_packets": 10, "tx_packets": 20,
                                "rx_errors": 0, "tx_errors": 0,
                                "rx_dropped": 0, "tx_dropped": 0
                            }
                        },
                        "memory_stats": {
                            "usage": 100_000_000_u64,
                            "limit": 500_000_000_u64,
                            "stats": {
                                "anon": 50_000_000_u64, "file": 20_000_000_u64,
                                "kernel_stack": 0, "slab": 0, "sock": 0, "shmem": 0,
                                "file_mapped": 0, "file_dirty": 0, "file_writeback": 0,
                                "anon_thp": 0, "inactive_anon": 0, "active_anon": 0,
                                "inactive_file": 10_000_000_u64, "active_file": 0,
                                "unevictable": 0, "slab_reclaimable": 0, "slab_unreclaimable": 0,
                                "pgfault": 0, "pgmajfault": 0, "workingset_refault": 0,
                                "workingset_activate": 0, "workingset_nodereclaim": 0,
                                "pgrefill": 0, "pgscan": 0, "pgsteal": 0, "pgactivate": 0,
                                "pgdeactivate": 0, "pglazyfree": 0, "pglazyfreed": 0,
                                "thp_fault_alloc": 0, "thp_collapse_alloc": 0
                            }
                        },
                        "blkio_stats": {
                            "io_service_bytes_recursive": [
                                { "major": 8, "minor": 0, "op": "Read", "value": 1024 },
                                { "major": 8, "minor": 0, "op": "Write", "value": 2048 }
                            ]
                        },
                        "cpu_stats": {
                            "cpu_usage": {
                                "total_usage": 200_000_000_u64,
                                "usage_in_kernelmode": 50_000_000_u64,
                                "usage_in_usermode": 150_000_000_u64
                            },
                            "system_cpu_usage": 2_000_000_000_u64,
                            "online_cpus": 2,
                            "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
                        },
                        "precpu_stats": {
                            "cpu_usage": {
                                "total_usage": 100_000_000_u64,
                                "usage_in_kernelmode": 25_000_000_u64,
                                "usage_in_usermode": 75_000_000_u64
                            },
                            "system_cpu_usage": 1_000_000_000_u64,
                            "online_cpus": 2,
                            "throttling_data": { "periods": 0, "throttled_periods": 0, "throttled_time": 0 }
                        },
                        "storage_stats": {}
                    })
                    .to_string();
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
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_millis(500))
            .unwrap();
    let cfg = test_agent_cfg("docker-w1a-01", None);
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker.clone());
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    // Concurrent idempotent Start + 304 check
    let (s1, s2) = tokio::join!(
        dispatcher.handle_command_with_context(
            1,
            AgentCommand::StartContainer {
                container_id: "cid-1".to_owned(),
            },
            tx.clone(),
            &streams
        ),
        dispatcher.handle_command_with_context(
            2,
            AgentCommand::StartContainer {
                container_id: "cid-1".to_owned(),
            },
            tx.clone(),
            &streams
        )
    );
    assert!(matches!(s1, AgentResponse::CommandOk { .. }), "{s1:?}");
    assert!(matches!(s2, AgentResponse::CommandOk { .. }), "{s2:?}");
    assert_eq!(start_hits.load(Ordering::SeqCst), 2);

    // Concurrent idempotent Stop + 304 check
    let (p1, p2) = tokio::join!(
        dispatcher.handle_command_with_context(
            3,
            AgentCommand::StopContainer {
                container_id: "cid-1".to_owned(),
                timeout_secs: 15,
            },
            tx.clone(),
            &streams
        ),
        dispatcher.handle_command_with_context(
            4,
            AgentCommand::StopContainer {
                container_id: "cid-1".to_owned(),
                timeout_secs: 15,
            },
            tx.clone(),
            &streams
        )
    );
    assert!(matches!(p1, AgentResponse::CommandOk { .. }), "{p1:?}");
    assert!(matches!(p2, AgentResponse::CommandOk { .. }), "{p2:?}");
    assert_eq!(stop_hits.load(Ordering::SeqCst), 2);

    // Remove with force=true
    let rm = dispatcher
        .handle_command_with_context(
            5,
            AgentCommand::RemoveContainer {
                container_id: "cid-1".to_owned(),
                force: true,
            },
            tx.clone(),
            &streams,
        )
        .await;
    assert!(matches!(rm, AgentResponse::CommandOk { .. }), "{rm:?}");
    assert_eq!(remove_hits.load(Ordering::SeqCst), 1);

    // ReadContainerLogs scrubs secrets & reads both stdout and stderr
    let logs = dispatcher
        .handle_command_with_context(
            6,
            AgentCommand::ReadContainerLogs {
                container_id: "cid-1".to_owned(),
                tail_lines: 50,
            },
            tx.clone(),
            &streams,
        )
        .await;
    match logs {
        AgentResponse::ContainerLogs {
            container_id,
            lines,
            truncated,
        } => {
            assert_eq!(container_id, "cid-1");
            assert!(!truncated);
            assert_eq!(lines.len(), 2);
            assert!(lines[0].contains("[REDACTED]"));
            assert!(!lines[0].contains("SuperSecretDockerLog99"));
            assert!(lines[1].contains("stderr warning line"));
        }
        other => panic!("unexpected ContainerLogs response: {other:?}"),
    }

    // Oversize container logs (> 256 KiB) truncated safely
    let big_logs = dispatcher
        .handle_command_with_context(
            7,
            AgentCommand::ReadContainerLogs {
                container_id: "cid-big".to_owned(),
                tail_lines: 500,
            },
            tx,
            &streams,
        )
        .await;
    match big_logs {
        AgentResponse::ContainerLogs {
            lines, truncated, ..
        } => {
            assert!(truncated, "expected >256 KiB logs to be marked truncated");
            let total_bytes: usize = lines.iter().map(String::len).sum();
            assert!(total_bytes <= common::MAX_CONTAINER_LOGS_BYTES);
        }
        other => panic!("unexpected big ContainerLogs response: {other:?}"),
    }

    // Bounded concurrent one-shot stats across 6 containers
    let stats = docker.collect_container_live_stats().await;
    assert_eq!(stats_hits.load(Ordering::SeqCst), 6);
    assert_eq!(stats.len(), 6);
    assert_eq!(stats[0].container_id, "ctr-0");
    assert_eq!(stats[0].name, "svc-0");
    assert!(
        (stats[0].cpu_pct - 20.0).abs() < 0.1,
        "cpu_pct={}",
        stats[0].cpu_pct
    );
    assert_eq!(stats[0].mem_usage_bytes, 90_000_000);
    assert_eq!(stats[0].mem_limit_bytes, 500_000_000);
    assert_eq!(stats[0].net_rx_bytes, 4096);
    assert_eq!(stats[0].net_tx_bytes, 8192);
    assert_eq!(stats[0].block_read_bytes, 1024);
    assert_eq!(stats[0].block_write_bytes, 2048);
    assert_eq!(stats[0].pids, 14);
}
