#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 12 Wave 12.1 — Host SecOps Posture, SSH/PAM Intrusion Radar, Reboot-Persistent
//! `K8SAGENTS_IP_BANLIST`, Node-Local Docker Registry v2, PG Live Stats & APT Lease Parity.
//!
//! 3-Class Real-Boundary Verification (all 6 agent state/data dirs isolated in `TempDir`,
//! real filesystem, real loopback HTTP Registry v2 & Docker servers, zero internal mocks):
//! - Class 1: `ip_banlist.json` `0600` persistence, `-i lo -j RETURN` -> `-s <ip> -j DROP` -> `-j RETURN`
//!   (`0` `-j ACCEPT`), unban, TTL expiry pruning, startup reconcile, rollback on netfilter error;
//!   CIS posture `0..=100` scoring + Docker runtime checks; auth-log offender aggregation, redaction
//!   and ban annotation; real loopback Docker Registry v2 (`_catalog`, `tags/list` + Bearer realm,
//!   OCI/v2 manifest digest/layers/config platform); `parse_pg_db_live_stats_csv`; discovery
//!   `local_registry_5000` + `active_ip_bans_count`; APT lease-override parity.
//! - Class 2: Anti-lockout rejection (`127.0.0.1`, `::1`, `169.254.169.254`, `caller_ip`, default
//!   gateway, host interface IP, control-plane peer IP); symlink/non-regular `ip_banlist.json` &
//!   auth log rejection; `EphemeralRegistryAuth` `Debug` secret redaction; Registry v2 `302` redirect
//!   to IMDS, Bearer realm SSRF to IMDS, sensitive port blocks (`:9100`, `:5432`, `:2379`, etc.),
//!   public IP & unapproved private IP blocks, OCI `../` path traversal rejection.
//! - Class 3: Concurrent `MutateHostIpBanlist` `ufw_sem` `Conflict` serialization & idempotent
//!   re-ban/unban; `4`-permit Registry v2 concurrency bound (`5th` call -> `RateLimited`).

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use common::{
    AgentResponse, AptUpgradeMode, DockerRegistryV2Result, EphemeralRegistryAuth, ErrorCode,
    HARDENING_CHAIN_IP_BANLIST, HostIpBanEntryDto, IP_BANLIST_FILENAME,
    InspectAuthIntrusionRadarRequest, InspectDockerRegistryV2Request, IpBanAction,
    MutateHostIpBanlistRequest, RegistryV2Op, SecOpsSeverity, UpgradeHostPackagesRequest,
    secops_grade_for_score,
};
use k8s_agent::config::AgentConfig;
use k8s_agent::db_ops::pg_inspector::parse_pg_db_live_stats_csv;
use k8s_agent::discovery::{DiscoveryProbePaths, probe_discovered_capabilities};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::registry_v2::RegistryV2Client;
use k8s_agent::sysops::HostSysOpsService;
use k8s_agent::sysops::hardening_policy::{
    HARDENING_POLICY_SCHEMA_VERSION, PersistedHardeningPolicy, save_persisted_hardening_policy,
};
use k8s_agent::sysops::ip_banlist::{
    IP_BANLIST_SCHEMA_VERSION, IpBanlistPaths, PersistedIpBanlist, build_ip_banlist_chain_rules,
    load_active_ip_banlist, mutate_host_ip_banlist_with_paths,
    reconcile_persisted_ip_banlist_with_paths, save_persisted_ip_banlist,
};
use k8s_agent::sysops::secops_scan::{
    SecOpsScanPaths, compute_secops_score_and_grade, inspect_auth_intrusion_radar,
    scan_host_secops_posture,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("k8sagent-s12-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn build_isolated_config(base: &Path, extra: &[(&str, &str)]) -> AgentConfig {
    let mut vars: Vec<(String, String)> = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://10.20.30.133:8443/api/v1/agents/tunnel".to_owned(),
        ),
        (
            "AGENT_AUTH_TOKEN".to_owned(),
            format!(
                "{}{}",
                concat!("k8sa_", "22222222-2222-4222-8222-222222222222_"),
                "stage12agenttoken0123456789abcdef"
            ),
        ),
        ("AGENT_HOSTNAME".to_owned(), "stage12-node".to_owned()),
    ];
    for (key, sub) in [
        ("AGENT_STATE_DIR", "state"),
        ("AGENT_COMPOSE_STACKS_DIR", "stacks"),
        ("AGENT_DEPLOY_APPS_DIR", "apps"),
        ("AGENT_DB_OPS_DUMP_DIR", "db-dumps"),
        ("AGENT_MTLS_CERT_DIR", "certs"),
        ("AGENT_ETCD_SNAPSHOT_SCRATCH_DIR", "etcd-scratch"),
    ] {
        if !extra.iter().any(|(k, _)| *k == key) {
            vars.push((
                key.to_owned(),
                base.join(sub).to_string_lossy().into_owned(),
            ));
        }
    }
    for (k, v) in extra {
        vars.push(((*k).to_owned(), (*v).to_owned()));
    }
    AgentConfig::from_vars(vars).unwrap()
}

fn write_temp_script(dir: &Path, stem: &str, unix_body: &str, windows_body: &str) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = windows_body;
        let path = dir.join(format!("{stem}.sh"));
        fs::write(&path, format!("#!/bin/sh\n{unix_body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        let path = dir.join(format!("{stem}.cmd"));
        fs::write(&path, format!("@echo off\r\n{windows_body}\r\n")).unwrap();
        path
    }
}

fn write_mock_iptables(dir: &Path, stem: &str, log_file: &Path, fail_on_append: bool) -> String {
    let log_str = log_file.to_string_lossy().into_owned();
    let unix_fail = if fail_on_append {
        "if [ \"$1\" = \"-A\" ]; then echo \"mock netfilter write error\" >&2; exit 1; fi\n"
    } else {
        ""
    };
    let win_fail = if fail_on_append {
        "if \"%1\"==\"-A\" (echo mock netfilter write error 1>&2 & exit /b 1)\r\n"
    } else {
        ""
    };
    let script = write_temp_script(
        dir,
        stem,
        &format!(
            "echo \"$*\" >> \"{log_str}\"\n\
             {unix_fail}\
             case \"$1\" in\n\
               -S) echo \"-N {HARDENING_CHAIN_IP_BANLIST}\"; exit 0 ;;\n\
               -L) if [ \"$2\" = \"INPUT\" ] || [ \"$2\" = \"DOCKER-USER\" ]; then exit 0; else exit 1; fi ;;\n\
               -C) exit 1 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{log_str}\"\r\n\
             {win_fail}\
             if \"%1\"==\"-S\" (echo -N {HARDENING_CHAIN_IP_BANLIST} & exit /b 0)\r\n\
             if \"%1\"==\"-L\" (if \"%2\"==\"INPUT\" (exit /b 0) else if \"%2\"==\"DOCKER-USER\" (exit /b 0) else (exit /b 1))\r\n\
             if \"%1\"==\"-C\" exit /b 1\r\n\
             exit /b 0"
        ),
    );
    script.to_string_lossy().into_owned()
}

fn ipv4_to_proc_route_hex(ip: Ipv4Addr) -> String {
    let word = u32::from_ne_bytes(ip.octets());
    format!("{word:08X}")
}

fn write_proc_anti_lockout_fixture(proc_root: &Path, iface_ip: Ipv4Addr, gw_ip: Ipv4Addr) {
    fs::create_dir_all(proc_root.join("net")).unwrap();
    let fib_trie =
        format!("Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- {iface_ip}\n        /32 host LOCAL\n");
    fs::write(proc_root.join("net/fib_trie"), fib_trie).unwrap();

    let gw_hex = ipv4_to_proc_route_hex(gw_ip);
    let route = format!(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
         eth0\t00000000\t{gw_hex}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    );
    fs::write(proc_root.join("net/route"), route).unwrap();
}

// ---------------------------------------------------------------------------
// Class 1A: Reboot-Persistent IP Banlist, Ordering, Unban, Expiry & Rollback
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_ip_banlist_persist_0600_ordering_unban_ttl_expiry_and_rollback() {
    let dir = TempDirGuard::new("banlist-c1");
    let cfg = build_isolated_config(dir.path(), &[]);
    let state_dir = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&state_dir).unwrap();
    write_proc_anti_lockout_fixture(
        &proc_root,
        Ipv4Addr::new(10, 20, 30, 40),
        Ipv4Addr::new(10, 20, 30, 1),
    );

    let v4_log = dir.path().join("v4.log");
    let v6_log = dir.path().join("v6.log");
    let paths = IpBanlistPaths {
        state_dir: state_dir.clone(),
        proc_root: proc_root.clone(),
        control_plane_url: "wss://10.20.30.133:8443/api/v1/agents/tunnel".to_owned(),
        iptables_bin: write_mock_iptables(dir.path(), "mock-ipt", &v4_log, false),
        ip6tables_bin: write_mock_iptables(dir.path(), "mock-ip6t", &v6_log, false),
        skip_host_firewall_cmds: false,
        extra_protected_ips: Vec::new(),
    };
    let sem = Arc::new(Semaphore::new(1));

    // Pure rule builder ordering invariant (`-i lo -j RETURN` -> `-s <ip> -j DROP` -> `-j RETURN`, 0 `-j ACCEPT`).
    let sample_entries = vec![
        HostIpBanEntryDto {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            reason: Some("ssh brute-force".to_owned()),
            created_at: Utc::now(),
            expires_at: None,
        },
        HostIpBanEntryDto {
            ip: IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap()),
            reason: None,
            created_at: Utc::now(),
            expires_at: None,
        },
    ];
    let v4_rules = build_ip_banlist_chain_rules(&sample_entries, false);
    assert_eq!(v4_rules[0], vec!["-i", "lo", "-j", "RETURN"]);
    assert_eq!(v4_rules[1], vec!["-s", "203.0.113.42/32", "-j", "DROP"]);
    assert_eq!(v4_rules[2], vec!["-j", "RETURN"]);
    assert!(!v4_rules.iter().flatten().any(|tok| tok == "ACCEPT"));

    let v6_rules = build_ip_banlist_chain_rules(&sample_entries, true);
    assert_eq!(v6_rules[0], vec!["-i", "lo", "-j", "RETURN"]);
    assert_eq!(v6_rules[1], vec!["-s", "2001:db8::99/128", "-j", "DROP"]);
    assert_eq!(v6_rules[2], vec!["-j", "RETURN"]);
    assert!(!v6_rules.iter().flatten().any(|tok| tok == "ACCEPT"));

    // 1. Ban IPv4 with TTL & IPv6 without TTL via real mutation path.
    let ban_v4 = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            ttl_secs: Some(3600),
            reason: Some("ssh brute-force".to_owned()),
            caller_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        },
        false,
        true,
        &paths,
    )
    .await;
    match ban_v4 {
        AgentResponse::HostIpBanlistMutated(res) => {
            assert_eq!(res.action, IpBanAction::Ban);
            assert!(res.chain_synced);
            assert!(res.persisted);
            assert_eq!(res.active_bans.len(), 1);
            assert!(res.active_bans[0].expires_at.is_some());
        }
        other => panic!("expected HostIpBanlistMutated, got {other:?}"),
    }

    let ban_v6 = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap()),
            ttl_secs: None,
            reason: Some("ipv6 scanner".to_owned()),
            caller_ip: None,
        },
        false,
        true,
        &paths,
    )
    .await;
    match ban_v6 {
        AgentResponse::HostIpBanlistMutated(res) => {
            assert_eq!(res.active_bans.len(), 2);
        }
        other => panic!("expected HostIpBanlistMutated for IPv6, got {other:?}"),
    }

    let ban_file = state_dir.join(IP_BANLIST_FILENAME);
    assert!(ban_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&ban_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "ip_banlist.json must be persisted 0600");
    }

    // Verify transcripts: lo RETURN -> DROP -> RETURN, 0 ACCEPT, hooked at INPUT 1 and DOCKER-USER 1.
    let v4_transcript = fs::read_to_string(&v4_log).unwrap();
    let v6_transcript = fs::read_to_string(&v6_log).unwrap();
    assert!(!v4_transcript.contains("-j ACCEPT"));
    assert!(!v6_transcript.contains("-j ACCEPT"));
    assert!(v4_transcript.contains("-I INPUT 1 -j K8SAGENTS_IP_BANLIST"));
    assert!(v4_transcript.contains("-I DOCKER-USER 1 -j K8SAGENTS_IP_BANLIST"));
    let lo_idx = v4_transcript
        .find("-A K8SAGENTS_IP_BANLIST -i lo -j RETURN")
        .unwrap();
    let drop_idx = v4_transcript
        .find("-A K8SAGENTS_IP_BANLIST -s 203.0.113.42/32 -j DROP")
        .unwrap();
    let ret_idx = v4_transcript
        .find("-A K8SAGENTS_IP_BANLIST -j RETURN")
        .unwrap();
    assert!(lo_idx < drop_idx && drop_idx < ret_idx);
    assert!(v6_transcript.contains("-A K8SAGENTS_IP_BANLIST -s 2001:db8::99/128 -j DROP"));

    // 2. Unban IPv4 cleanly leaves IPv6 active.
    let unban = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Unban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)),
            ttl_secs: None,
            reason: None,
            caller_ip: None,
        },
        false,
        true,
        &paths,
    )
    .await;
    match unban {
        AgentResponse::HostIpBanlistMutated(res) => {
            assert_eq!(res.active_bans.len(), 1);
            assert_eq!(
                res.active_bans[0].ip,
                IpAddr::V6("2001:db8::99".parse::<Ipv6Addr>().unwrap())
            );
        }
        other => panic!("expected unban success, got {other:?}"),
    }

    // 3. Startup reconciliation prunes expired entries from disk and syncs active entries.
    let expired_banlist = PersistedIpBanlist {
        schema_version: IP_BANLIST_SCHEMA_VERSION,
        entries: vec![
            HostIpBanEntryDto {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 100)),
                reason: Some("expired".to_owned()),
                created_at: Utc::now() - ChronoDuration::hours(2),
                expires_at: Some(Utc::now() - ChronoDuration::seconds(60)),
            },
            HostIpBanEntryDto {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 101)),
                reason: Some("still-active".to_owned()),
                created_at: Utc::now(),
                expires_at: Some(Utc::now() + ChronoDuration::hours(2)),
            },
        ],
        updated_at_ms: Utc::now().timestamp_millis(),
    };
    save_persisted_ip_banlist(&state_dir, &expired_banlist).unwrap();

    let count = reconcile_persisted_ip_banlist_with_paths(&cfg.sysops, &sem, &paths)
        .await
        .unwrap();
    assert_eq!(count, Some(1));
    let after_reconcile = load_active_ip_banlist(&state_dir, Utc::now()).unwrap();
    assert_eq!(after_reconcile.len(), 1);
    assert_eq!(
        after_reconcile[0].ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 101))
    );

    // 4. Netfilter sync failure MUST rollback ip_banlist.json atomically to exact prior state.
    let before_fail_raw = fs::read(&ban_file).unwrap();
    let fail_paths = IpBanlistPaths {
        ip6tables_bin: write_mock_iptables(dir.path(), "mock-ip6t-fail", &v6_log, true),
        ..paths.clone()
    };
    let failed = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 200)),
            ttl_secs: None,
            reason: Some("should rollback".to_owned()),
            caller_ip: None,
        },
        false,
        true,
        &fail_paths,
    )
    .await;
    assert!(matches!(
        failed,
        AgentResponse::Error {
            code: ErrorCode::InternalError,
            ..
        }
    ));
    let after_fail_raw = fs::read(&ban_file).unwrap();
    assert_eq!(
        before_fail_raw, after_fail_raw,
        "ip_banlist.json must roll back cleanly on netfilter apply error"
    );
}

// ---------------------------------------------------------------------------
// Class 1B: CIS/Runtime SecOps Posture Score, Grade & Docker Runtime Inspection
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_secops_posture_score_grade_and_hardened_delta() {
    let dir = TempDirGuard::new("secops-c1");
    let cfg = build_isolated_config(dir.path(), &[]);
    let root_mount = dir.path().join("root");
    let etc_root = root_mount.join("etc");
    let proc_root = dir.path().join("proc");
    let state_dir = dir.path().join("state");

    fs::create_dir_all(etc_root.join("ssh")).unwrap();
    fs::create_dir_all(root_mount.join("var/run")).unwrap();
    fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
    fs::create_dir_all(proc_root.join("sys/net/ipv4/conf/all")).unwrap();
    fs::create_dir_all(proc_root.join("sys/fs")).unwrap();
    fs::create_dir_all(proc_root.join("net")).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    // Weak fixture: root SSH yes, password auth yes, extra UID 0, ASLR=0, wildcard :2375, reboot-required, no policy.
    fs::write(
        etc_root.join("ssh/sshd_config"),
        "PermitRootLogin yes\nPasswordAuthentication yes\n",
    )
    .unwrap();
    fs::write(
        etc_root.join("passwd"),
        "root:x:0:0:root:/root:/bin/bash\nbackdoor:x:0:0:extra:/root:/bin/bash\n",
    )
    .unwrap();
    fs::write(etc_root.join("group"), "root:x:0:\nsudo:x:27:\n").unwrap();
    fs::write(etc_root.join("sudoers"), "ops ALL=(ALL) NOPASSWD: ALL\n").unwrap();
    fs::write(proc_root.join("sys/kernel/randomize_va_space"), "0\n").unwrap();
    fs::write(proc_root.join("sys/net/ipv4/tcp_syncookies"), "0\n").unwrap();
    fs::write(
        proc_root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 00000000:0947 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n",
    )
    .unwrap();
    fs::write(
        root_mount.join("var/run/reboot-required"),
        "*** System restart required ***\n",
    )
    .unwrap();

    let scan_paths = SecOpsScanPaths {
        proc_root: proc_root.clone(),
        root_mount: root_mount.clone(),
        etc_root: etc_root.clone(),
        state_dir: state_dir.clone(),
        journalctl_bin: None,
        run_apt_scan: false,
    };

    let weak_resp =
        scan_host_secops_posture(&cfg.sysops, &DockerOps::unavailable(), &scan_paths).await;
    let weak_snap = match weak_resp {
        AgentResponse::HostSecOpsPosture(snap) => snap,
        other => panic!("expected HostSecOpsPosture, got {other:?}"),
    };
    let (expected_score, expected_grade) = compute_secops_score_and_grade(&weak_snap.cis_checks);
    assert_eq!(weak_snap.score, expected_score);
    assert_eq!(weak_snap.grade, expected_grade);
    assert_eq!(weak_snap.grade, secops_grade_for_score(weak_snap.score));
    assert!(
        weak_snap.score < 60,
        "weak host should score < 60, got {}",
        weak_snap.score
    );
    assert!(weak_snap.reboot_required);
    assert!(!weak_snap.hardening_persisted);
    assert!(weak_snap.wildcard_listeners_count >= 1);
    assert!(weak_snap.fim_files_checked >= 3);
    assert!(
        weak_snap
            .cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-5.2.8" && c.severity == SecOpsSeverity::Critical)
    );
    assert!(
        weak_snap
            .cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-6.2.5" && c.severity == SecOpsSeverity::Critical)
    );
    assert!(
        weak_snap
            .cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-1.5.1" && c.severity == SecOpsSeverity::Critical)
    );

    // Hardened fixture -> score climbs to 100 / A.
    fs::write(
        etc_root.join("ssh/sshd_config"),
        "PermitRootLogin no\nPasswordAuthentication no\n",
    )
    .unwrap();
    fs::write(etc_root.join("passwd"), "root:x:0:0:root:/root:/bin/bash\n").unwrap();
    fs::write(etc_root.join("sudoers"), "# safe sudoers\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(etc_root.join("sudoers"), fs::Permissions::from_mode(0o440)).unwrap();
    }
    fs::write(proc_root.join("sys/kernel/randomize_va_space"), "2\n").unwrap();
    fs::write(proc_root.join("sys/net/ipv4/tcp_syncookies"), "1\n").unwrap();
    fs::write(
        proc_root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    )
    .unwrap();
    fs::remove_file(root_mount.join("var/run/reboot-required")).unwrap();
    save_persisted_hardening_policy(
        &state_dir,
        &PersistedHardeningPolicy {
            schema_version: HARDENING_POLICY_SCHEMA_VERSION,
            close_docker_tcp_2375: true,
            ..Default::default()
        },
    )
    .unwrap();

    let strong_resp =
        scan_host_secops_posture(&cfg.sysops, &DockerOps::unavailable(), &scan_paths).await;
    let strong_snap = match strong_resp {
        AgentResponse::HostSecOpsPosture(snap) => snap,
        other => panic!("expected HostSecOpsPosture, got {other:?}"),
    };
    assert_eq!(strong_snap.score, 100);
    assert_eq!(strong_snap.grade, "A");
    assert!(strong_snap.hardening_persisted);
    assert!(!strong_snap.reboot_required);
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_secops_posture_inspects_real_loopback_docker_engine_cis_risks() {
    let dir = TempDirGuard::new("secops-docker");
    let cfg = build_isolated_config(dir.path(), &[]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = if path.contains("/containers/json") {
                    r#"[{"Id":"cid111111111111","Names":["/risky-runner"],"Image":"alpine:latest","State":"running"}]"#
                } else if path.contains("/containers/cid111111111111/json") {
                    r#"{"Id":"cid111111111111","Name":"/risky-runner","Config":{"Image":"alpine:latest","User":""},"HostConfig":{"Privileged":true,"NetworkMode":"host","Binds":["/var/run/docker.sock:/var/run/docker.sock"]},"Mounts":[{"Source":"/var/run/docker.sock","Destination":"/var/run/docker.sock"}]}"#
                } else {
                    "{}"
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let docker =
        DockerOps::connect_http_for_tests(&format!("http://{addr}"), Duration::from_secs(3))
            .unwrap();
    let scan_paths = SecOpsScanPaths {
        proc_root: dir.path().join("proc"),
        root_mount: dir.path().join("root"),
        etc_root: dir.path().join("etc"),
        state_dir: dir.path().join("state"),
        journalctl_bin: None,
        run_apt_scan: false,
    };
    let resp = scan_host_secops_posture(&cfg.sysops, &docker, &scan_paths).await;
    server.abort();

    let snap = match resp {
        AgentResponse::HostSecOpsPosture(s) => s,
        other => panic!("expected HostSecOpsPosture, got {other:?}"),
    };
    assert_eq!(snap.privileged_containers, vec!["risky-runner"]);
    assert!(
        snap.cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-D-5.4" && c.severity == SecOpsSeverity::Critical)
    );
    assert!(
        snap.cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-D-5.31" && c.severity == SecOpsSeverity::Critical)
    );
    assert!(
        snap.cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-D-5.9" && c.severity == SecOpsSeverity::Warning)
    );
    assert!(
        snap.cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-D-4.1" && c.severity == SecOpsSeverity::Warning)
    );
    assert!(
        snap.cis_checks
            .iter()
            .any(|c| c.check_id == "CIS-D-4.7" && c.severity == SecOpsSeverity::Info)
    );
}

// ---------------------------------------------------------------------------
// Class 1C: Auth Intrusion Radar Aggregation, Redaction & Active Ban Annotation
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_auth_intrusion_radar_aggregates_offenders_redacts_tokens_and_marks_banned() {
    let dir = TempDirGuard::new("radar-c1");
    let cfg = build_isolated_config(dir.path(), &[]);
    let root_mount = dir.path().join("root");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(root_mount.join("var/log")).unwrap();
    fs::create_dir_all(&state_dir).unwrap();

    let now = Utc::now();
    let ts_recent = (now - ChronoDuration::seconds(120)).to_rfc3339();
    let ts_old = (now - ChronoDuration::days(10)).to_rfc3339();
    let synthetic_tok = concat!("ghp_", "0123456789abcdef0123456789abcdef0123");

    let auth_log = format!(
        "{ts_recent} host1 sshd[101]: Failed password for root from 203.0.113.55 port 52001 ssh2\n\
         {ts_recent} host1 sshd[102]: Failed password for invalid user admin from 203.0.113.55 port 52002 ssh2\n\
         {ts_recent} host1 sshd[103]: Invalid user {synthetic_tok} from 203.0.113.55 port 52003\n\
         {ts_recent} host1 sshd[104]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=198.51.100.88 user=deploy\n\
         {ts_recent} host1 sshd[105]: Accepted publickey for ubuntu from 10.10.10.5 port 51000 ssh2\n\
         {ts_old} host1 sshd[106]: Failed password for root from 203.0.113.99 port 52004 ssh2\n"
    );
    fs::write(root_mount.join("var/log/auth.log"), auth_log).unwrap();

    // Mark 203.0.113.55 as actively banned in ip_banlist.json.
    save_persisted_ip_banlist(
        &state_dir,
        &PersistedIpBanlist {
            schema_version: IP_BANLIST_SCHEMA_VERSION,
            entries: vec![HostIpBanEntryDto {
                ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55)),
                reason: Some("radar test".to_owned()),
                created_at: now,
                expires_at: None,
            }],
            updated_at_ms: now.timestamp_millis(),
        },
    )
    .unwrap();

    let paths = SecOpsScanPaths {
        proc_root: dir.path().join("proc"),
        root_mount,
        etc_root: dir.path().join("etc"),
        state_dir,
        journalctl_bin: None,
        run_apt_scan: false,
    };

    let resp = inspect_auth_intrusion_radar(
        &cfg.sysops,
        InspectAuthIntrusionRadarRequest {
            window_secs: 3600,
            max_offenders: 10,
        },
        &paths,
    )
    .await;

    let snap = match resp {
        AgentResponse::AuthIntrusionRadar(s) => s,
        other => panic!("expected AuthIntrusionRadar, got {other:?}"),
    };
    assert_eq!(snap.failed_attempts_total, 4);
    assert_eq!(snap.accepted_logins_total, 1);
    assert_eq!(snap.sources_scanned, vec!["/var/log/auth.log"]);
    assert!(!snap.truncated);
    assert_eq!(snap.offenders.len(), 2);

    assert_eq!(
        snap.offenders[0].source_ip,
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))
    );
    assert_eq!(snap.offenders[0].failed_count, 3);
    assert!(snap.offenders[0].currently_banned);
    assert!(
        !snap.offenders[0]
            .targeted_users_redacted
            .iter()
            .any(|u| u.contains(synthetic_tok)),
        "synthetic secret token in targeted username must be redacted"
    );

    assert_eq!(
        snap.offenders[1].source_ip,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88))
    );
    assert_eq!(snap.offenders[1].failed_count, 1);
    assert!(!snap.offenders[1].currently_banned);
    assert_eq!(snap.active_bans.len(), 1);
}

// ---------------------------------------------------------------------------
// Class 1D: Real Loopback Docker Registry v2 Server (_catalog, tags + Bearer, manifest + config)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_registry_v2_loopback_catalog_tags_bearer_and_manifest_layers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_bearer = format!("{}-{}", "regtok", Uuid::new_v4());
    let bearer_for_srv = expected_bearer.clone();

    let cfg_blob = r#"{"architecture":"amd64","os":"linux"}"#;
    let cfg_digest = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(cfg_blob.as_bytes()))
    );
    let cfg_digest_srv = cfg_digest.clone();
    let manifest_body = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","size":{},"digest":"{cfg_digest_srv}"}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":1024,"digest":"sha256:{}"}},{{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":2048,"digest":"sha256:{}"}}]}}"#,
        cfg_blob.len(),
        "a".repeat(64),
        "b".repeat(64),
    );
    let manifest_digest = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(manifest_body.as_bytes()))
    );
    let manifest_digest_srv = manifest_digest.clone();

    let server = tokio::spawn(async move {
        for _ in 0..12 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let bearer = bearer_for_srv.clone();
            let manifest = manifest_body.clone();
            let m_digest = manifest_digest_srv.clone();
            let c_digest = cfg_digest_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let has_bearer = req.contains(&format!("Bearer {bearer}"));

                let resp = if path.starts_with("/v2/_catalog") {
                    let body = r#"{"repositories":["app/api","app/web","infra/redis"]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if path.starts_with("/token") {
                    let body = format!(r#"{{"token":"{bearer}"}}"#);
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if path.starts_with("/v2/app/api/tags/list") {
                    if !has_bearer {
                        format!(
                            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"local-reg\",scope=\"repository:app/api:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        let body = r#"{"name":"app/api","tags":["v1.0.0","v1.1.0"]}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    }
                } else if path == "/v2/app/api/manifests/v1.1.0" {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.manifest.v1+json\r\nDocker-Content-Digest: {m_digest}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{manifest}",
                        manifest.len()
                    )
                } else if path == format!("/v2/app/api/blobs/{c_digest}") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.oci.image.config.v1+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cfg_blob}",
                        cfg_blob.len()
                    )
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client = RegistryV2Client::new(9100);
    let endpoint = format!("http://{addr}");

    // 1. Catalog with limit=2 verifies truncation.
    let cat_resp = client
        .inspect(InspectDockerRegistryV2Request {
            endpoint_url: endpoint.clone(),
            auth: None,
            allow_private_lan: false,
            op: RegistryV2Op::Catalog { limit: 2 },
        })
        .await;
    match cat_resp {
        AgentResponse::DockerRegistryV2 { result } => match *result {
            DockerRegistryV2Result::Catalog {
                repositories,
                truncated,
            } => {
                assert_eq!(repositories, vec!["app/api", "app/web"]);
                assert!(truncated);
            }
            other => panic!("expected Catalog result, got {other:?}"),
        },
        other => panic!("expected DockerRegistryV2, got {other:?}"),
    }

    // 2. ListTags exercises 401 -> WWW-Authenticate Bearer realm token exchange -> 200.
    let tags_resp = client
        .inspect(InspectDockerRegistryV2Request {
            endpoint_url: endpoint.clone(),
            auth: Some(EphemeralRegistryAuth {
                server_address: endpoint.clone(),
                username: Some("ci-reader".to_owned()),
                secret: zeroize::Zeroizing::new(format!("{}-{}", "pass", Uuid::new_v4())),
                tls_verify: false,
            }),
            allow_private_lan: false,
            op: RegistryV2Op::ListTags {
                repository: "app/api".to_owned(),
                limit: 50,
            },
        })
        .await;
    match tags_resp {
        AgentResponse::DockerRegistryV2 { result } => match *result {
            DockerRegistryV2Result::Tags {
                repository,
                tags,
                truncated,
            } => {
                assert_eq!(repository, "app/api");
                assert_eq!(tags, vec!["v1.0.0", "v1.1.0"]);
                assert!(!truncated);
            }
            other => panic!("expected Tags result, got {other:?}"),
        },
        other => panic!("expected DockerRegistryV2 tags, got {other:?}"),
    }

    // 3. InspectManifest verifies digest, layer count, summed size, and config blob arch/os.
    let man_resp = client
        .inspect(InspectDockerRegistryV2Request {
            endpoint_url: endpoint,
            auth: None,
            allow_private_lan: false,
            op: RegistryV2Op::InspectManifest {
                repository: "app/api".to_owned(),
                reference: "v1.1.0".to_owned(),
            },
        })
        .await;
    server.abort();
    match man_resp {
        AgentResponse::DockerRegistryV2 { result } => match *result {
            DockerRegistryV2Result::Manifest {
                digest,
                media_type,
                schema_version,
                architecture,
                os,
                total_size_bytes,
                layer_count,
                layers,
                ..
            } => {
                assert_eq!(digest, manifest_digest);
                assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
                assert_eq!(schema_version, 2);
                assert_eq!(architecture.as_deref(), Some("amd64"));
                assert_eq!(os.as_deref(), Some("linux"));
                assert_eq!(layer_count, 2);
                assert_eq!(layers.len(), 2);
                assert_eq!(total_size_bytes, 1024 + 2048 + cfg_blob.len() as u64);
            }
            other => panic!("expected Manifest result, got {other:?}"),
        },
        other => panic!("expected DockerRegistryV2 manifest, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Class 1E: PG Live Stats CSV Parser, Discovery :5000 + Ban Count & APT Lease Override
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_pg_db_live_stats_csv_discovery_and_apt_lease_override_parity() {
    // 1. PG db_stats CSV parsing (normal, zero-blocks, and unrelated pg_stat_activity CSV).
    let valid_csv = "size,hit,read,commit,rollback,deadlocks,temp,act,idle,itx,max\n\
                     104857600,9950,50,12000,4,1,65536,3,12,1,200\n";
    let parsed = parse_pg_db_live_stats_csv(valid_csv).unwrap();
    assert_eq!(parsed.database_size_bytes, 104_857_600);
    assert_eq!(parsed.cache_hit_ratio_pct, Some(99.5));
    assert_eq!(parsed.xact_commit, 12_000);
    assert_eq!(parsed.xact_rollback, 4);
    assert_eq!(parsed.deadlocks, 1);
    assert_eq!(parsed.temp_bytes, 65_536);
    assert_eq!(parsed.active_connections, 3);
    assert_eq!(parsed.idle_connections, 12);
    assert_eq!(parsed.idle_in_tx_connections, 1);
    assert_eq!(parsed.max_connections, 200);

    let zero_blks_csv = "a,b,c,d,e,f,g,h,i,j,k\n4096,0,0,10,0,0,0,1,0,0,100\n";
    let zero_parsed = parse_pg_db_live_stats_csv(zero_blks_csv).unwrap();
    assert_eq!(zero_parsed.cache_hit_ratio_pct, None);

    let activity_csv = "pid,usename,datname,app,addr,state,wt,we,ms,self,q\n\
                        42,postgres,appdb,psql,127.0.0.1,active,,,10,t,SELECT 1\n";
    assert!(parse_pg_db_live_stats_csv(activity_csv).is_none());

    // 2. Discovery probes local_registry_5000 (:5000 = 0x1388) and active_ip_bans_count.
    let dir = TempDirGuard::new("disc-apt-c1");
    let proc_root = dir.path().join("proc");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(proc_root.join("net")).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(
        proc_root.join("net/tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
           0: 0100007F:1388 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n",
    )
    .unwrap();
    save_persisted_ip_banlist(
        &state_dir,
        &PersistedIpBanlist {
            schema_version: IP_BANLIST_SCHEMA_VERSION,
            entries: vec![
                HostIpBanEntryDto {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)),
                    reason: None,
                    created_at: Utc::now(),
                    expires_at: None,
                },
                HostIpBanEntryDto {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)),
                    reason: None,
                    created_at: Utc::now(),
                    expires_at: None,
                },
            ],
            updated_at_ms: Utc::now().timestamp_millis(),
        },
    )
    .unwrap();

    let disc = probe_discovered_capabilities(
        &DiscoveryProbePaths {
            proc_root,
            manifests_dir: dir.path().join("manifests"),
            kubelet_conf_path: dir.path().join("kubelet.conf"),
            admin_kubeconfig_path: dir.path().join("admin.conf"),
            pod_logs_dir: dir.path().join("pod-logs"),
            state_dir: Some(state_dir),
            run_host_commands: false,
        },
        true,
        false,
    );
    assert!(disc.local_registry_5000);
    assert_eq!(disc.active_ip_bans_count, 2);

    // 3. APT lease-override parity when AGENT_ENABLE_SYSOPS=false + anti-brick denylist enforcement.
    let cfg = build_isolated_config(dir.path(), &[("AGENT_ENABLE_SYSOPS", "false")]);
    #[cfg(feature = "test-support")]
    let mut sysops = HostSysOpsService::from_agent_config(&cfg);
    #[cfg(not(feature = "test-support"))]
    let sysops = HostSysOpsService::from_agent_config(&cfg);

    // Without lease, refresh & upgrade are Forbidden.
    let denied = sysops
        .refresh_apt_index_with_lease(common::RefreshAptIndexRequest {}, false)
        .await;
    assert!(matches!(
        denied,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Even WITH lease, upgrading anti-brick denied package `k8s-agent` is Forbidden.
    let brick_denied = sysops
        .upgrade_packages_with_lease(
            UpgradeHostPackagesRequest {
                mode: AptUpgradeMode::SelectedPackages,
                packages: vec!["k8s-agent".to_owned()],
            },
            true,
        )
        .await;
    assert!(matches!(
        brick_denied,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    #[cfg(feature = "test-support")]
    {
        let fake_apt = write_temp_script(
            dir.path(),
            "fake-apt",
            "echo \"Listing...\"\necho \"openssl/noble-security 3.0.13-1 amd64 [upgradable from: 3.0.13-0]\"\nexit 0",
            "echo Listing...\r\necho openssl/noble-security 3.0.13-1 amd64 [upgradable from: 3.0.13-0]\r\nexit /b 0",
        );
        let fake_apt_get = write_temp_script(
            dir.path(),
            "fake-apt-get",
            "echo \"Reading package lists...\"\nexit 0",
            "echo Reading package lists...\r\nexit /b 0",
        );
        sysops.set_bin_overrides(k8s_agent::sysops::SysOpsBinOverrides {
            apt_bin: Some(fake_apt.to_string_lossy().into_owned()),
            apt_get_bin: Some(fake_apt_get.to_string_lossy().into_owned()),
            ..Default::default()
        });
        let leased_ok = sysops
            .refresh_apt_index_with_lease(common::RefreshAptIndexRequest {}, true)
            .await;
        assert!(
            matches!(leased_ok, AgentResponse::HostPackagesOpResult(_)),
            "expected leased apt refresh success, got {leased_ok:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Class 2A: Anti-Lockout Rejections & Symlink / Non-Regular File Guardrails
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_ip_banlist_anti_lockout_and_symlink_non_regular_rejections() {
    let dir = TempDirGuard::new("banlist-c2");
    let cfg = build_isolated_config(dir.path(), &[]);
    let state_dir = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    let root_mount = dir.path().join("root");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(root_mount.join("var/log")).unwrap();
    write_proc_anti_lockout_fixture(
        &proc_root,
        Ipv4Addr::new(10, 20, 30, 40),
        Ipv4Addr::new(10, 20, 30, 1),
    );

    let paths = IpBanlistPaths {
        state_dir: state_dir.clone(),
        proc_root,
        control_plane_url: "wss://10.20.30.133:8443/api/v1/agents/tunnel".to_owned(),
        iptables_bin: "iptables".to_owned(),
        ip6tables_bin: "ip6tables".to_owned(),
        skip_host_firewall_cmds: true,
        extra_protected_ips: Vec::new(),
    };
    let sem = Arc::new(Semaphore::new(1));

    // Missing lease & allow_host_hardening=false -> Forbidden.
    let no_lease = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 50)),
            ttl_secs: None,
            reason: None,
            caller_ip: None,
        },
        false,
        false,
        &paths,
    )
    .await;
    assert!(matches!(
        no_lease,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // All anti-lockout protected targets MUST be rejected fail-closed.
    let protected_ips: &[(&str, IpAddr, Option<IpAddr>)] = &[
        ("loopback v4", IpAddr::V4(Ipv4Addr::LOCALHOST), None),
        ("loopback v6", IpAddr::V6(Ipv6Addr::LOCALHOST), None),
        (
            "IMDS link-local",
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            None,
        ),
        (
            "caller_ip",
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))),
        ),
        (
            "host interface IP",
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)),
            None,
        ),
        (
            "default gateway IP",
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 1)),
            None,
        ),
        (
            "control-plane peer IP",
            IpAddr::V4(Ipv4Addr::new(10, 20, 30, 133)),
            None,
        ),
    ];

    for &(label, ip, caller_ip) in protected_ips {
        let resp = mutate_host_ip_banlist_with_paths(
            &cfg.sysops,
            &sem,
            MutateHostIpBanlistRequest {
                action: IpBanAction::Ban,
                ip,
                ttl_secs: Some(300),
                reason: Some("lockout test".to_owned()),
                caller_ip,
            },
            false,
            true,
            &paths,
        )
        .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
                    ..
                }
            ),
            "anti-lockout failed to reject {label} ({ip}): {resp:?}"
        );
    }

    // Non-regular directory (cross-OS) or symlink (Unix) at ip_banlist.json & auth.log MUST fail closed.
    #[cfg(unix)]
    {
        let decoy = dir.path().join("decoy.txt");
        fs::write(&decoy, "decoy\n").unwrap();
        std::os::unix::fs::symlink(&decoy, state_dir.join(IP_BANLIST_FILENAME)).unwrap();
        std::os::unix::fs::symlink(&decoy, root_mount.join("var/log/auth.log")).unwrap();
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(state_dir.join(IP_BANLIST_FILENAME)).unwrap();
        fs::create_dir_all(root_mount.join("var/log/auth.log")).unwrap();
    }

    let bad_banlist = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 66)),
            ttl_secs: None,
            reason: None,
            caller_ip: None,
        },
        false,
        true,
        &paths,
    )
    .await;
    assert!(matches!(bad_banlist, AgentResponse::Error { .. }));

    let bad_radar = inspect_auth_intrusion_radar(
        &cfg.sysops,
        InspectAuthIntrusionRadarRequest::default(),
        &SecOpsScanPaths {
            proc_root: dir.path().join("proc"),
            root_mount,
            etc_root: dir.path().join("etc"),
            state_dir,
            journalctl_bin: None,
            run_apt_scan: false,
        },
    )
    .await;
    assert!(matches!(
        bad_radar,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// Class 2B: Registry v2 SSRF Redirect, Bearer Realm SSRF, Sensitive Ports, Traversal & Redaction
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_registry_v2_ssrf_redirects_ports_traversal_and_secret_redaction() {
    // 1. EphemeralRegistryAuth Debug redaction.
    let synthetic_secret = format!("{}-{}", "regsec", Uuid::new_v4());
    let auth = EphemeralRegistryAuth {
        server_address: "127.0.0.1:5000".to_owned(),
        username: Some("ops".to_owned()),
        secret: zeroize::Zeroizing::new(synthetic_secret.clone()),
        tls_verify: true,
    };
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains(&synthetic_secret));
    assert!(dbg.contains("[REDACTED]"));

    let client = RegistryV2Client::new(9100);

    // 2. Real loopback server emitting 302 redirect to IMDS -> blocked with Forbidden (Policy::none()).
    let redir_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redir_addr = redir_listener.local_addr().unwrap();
    let redir_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = redir_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    let redir_res = client
        .inspect(InspectDockerRegistryV2Request {
            endpoint_url: format!("http://{redir_addr}"),
            auth: None,
            allow_private_lan: false,
            op: RegistryV2Op::Catalog { limit: 10 },
        })
        .await;
    redir_srv.abort();
    assert!(matches!(
        redir_res,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 3. Real loopback server returning 401 Bearer realm pointing at IMDS -> blocked with Forbidden!
    let realm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let realm_addr = realm_listener.local_addr().unwrap();
    let realm_srv = tokio::spawn(async move {
        if let Ok((mut stream, _)) = realm_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://169.254.169.254/latest/meta-data\",service=\"imds\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });
    let realm_res = client
        .inspect(InspectDockerRegistryV2Request {
            endpoint_url: format!("http://{realm_addr}"),
            auth: None,
            allow_private_lan: true,
            op: RegistryV2Op::Catalog { limit: 10 },
        })
        .await;
    realm_srv.abort();
    assert!(matches!(
        realm_res,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // 4. Sensitive ports, IMDS, public IPs, and disallowed private LAN targets blocked.
    for (url, allow_lan) in [
        ("http://127.0.0.1:9100", false),
        ("http://127.0.0.1:5432", false),
        ("http://127.0.0.1:2379", false),
        ("http://127.0.0.1:6379", false),
        ("http://127.0.0.1:6443", false),
        ("http://127.0.0.1:22", false),
        ("http://169.254.169.254:5000", true),
        ("http://[fd00:ec2::254]:5000", true),
        ("http://93.184.216.34:5000", true),
        ("http://10.10.10.5:5000", false),
    ] {
        let resp = client
            .inspect(InspectDockerRegistryV2Request {
                endpoint_url: url.to_owned(),
                auth: None,
                allow_private_lan: allow_lan,
                op: RegistryV2Op::Catalog { limit: 10 },
            })
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected SSRF/port Forbidden for {url} (allow_lan={allow_lan}), got {resp:?}"
        );
    }

    // 5. OCI repository path traversal / query injection rejected with InvalidInput.
    for bad_repo in [
        "../etc/passwd",
        "app/../secret",
        "app/api?x=1",
        "UPPER/case",
    ] {
        let resp = client
            .inspect(InspectDockerRegistryV2Request {
                endpoint_url: "http://127.0.0.1:5000".to_owned(),
                auth: None,
                allow_private_lan: false,
                op: RegistryV2Op::ListTags {
                    repository: bad_repo.to_owned(),
                    limit: 10,
                },
            })
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    ..
                }
            ),
            "expected InvalidInput for bad OCI repo '{bad_repo}', got {resp:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Class 3A: Concurrent IP Banlist Serialization & Idempotent Re-Ban / Unban
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class3_ip_banlist_semaphore_serialization_and_idempotency() {
    let dir = TempDirGuard::new("banlist-c3");
    let cfg = build_isolated_config(dir.path(), &[]);
    let state_dir = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(proc_root.join("net")).unwrap();

    let paths = IpBanlistPaths {
        state_dir: state_dir.clone(),
        proc_root,
        control_plane_url: "wss://10.20.30.133:8443/api/v1/agents/tunnel".to_owned(),
        iptables_bin: "iptables".to_owned(),
        ip6tables_bin: "ip6tables".to_owned(),
        skip_host_firewall_cmds: true,
        extra_protected_ips: Vec::new(),
    };
    let sem = Arc::new(Semaphore::new(1));

    // Hold ufw_sem permit -> concurrent ban immediately yields 409 Conflict.
    let held_permit = Arc::clone(&sem).acquire_owned().await.unwrap();
    let conflict = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
            ttl_secs: Some(600),
            reason: None,
            caller_ip: None,
        },
        false,
        true,
        &paths,
    )
    .await;
    assert!(matches!(
        conflict,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
    drop(held_permit);

    // Idempotent double-ban produces exactly 1 entry; double-unban produces 0 without error.
    let target_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
    for _ in 0..2 {
        let resp = mutate_host_ip_banlist_with_paths(
            &cfg.sysops,
            &sem,
            MutateHostIpBanlistRequest {
                action: IpBanAction::Ban,
                ip: target_ip,
                ttl_secs: Some(600),
                reason: Some("duplicate ban".to_owned()),
                caller_ip: None,
            },
            false,
            true,
            &paths,
        )
        .await;
        match resp {
            AgentResponse::HostIpBanlistMutated(r) => assert_eq!(r.active_bans.len(), 1),
            other => panic!("expected idempotent ban success, got {other:?}"),
        }
    }

    for _ in 0..2 {
        let resp = mutate_host_ip_banlist_with_paths(
            &cfg.sysops,
            &sem,
            MutateHostIpBanlistRequest {
                action: IpBanAction::Unban,
                ip: target_ip,
                ttl_secs: None,
                reason: None,
                caller_ip: None,
            },
            false,
            true,
            &paths,
        )
        .await;
        match resp {
            AgentResponse::HostIpBanlistMutated(r) => assert!(r.active_bans.is_empty()),
            other => panic!("expected idempotent unban success, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Class 3B: Registry v2 4-Permit Concurrency Bound
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class3_registry_v2_four_permit_concurrency_bound() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let body = r#"{"repositories":["app/slow"]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client = RegistryV2Client::new(9100);
    let endpoint = format!("http://{addr}");
    let mut handles = Vec::with_capacity(5);
    for _ in 0..5 {
        let c = client.clone();
        let ep = endpoint.clone();
        handles.push(tokio::spawn(async move {
            c.inspect(InspectDockerRegistryV2Request {
                endpoint_url: ep,
                auth: None,
                allow_private_lan: false,
                op: RegistryV2Op::Catalog { limit: 10 },
            })
            .await
        }));
    }

    let mut ok_count = 0usize;
    let mut rate_limited_count = 0usize;
    for h in handles {
        match h.await.unwrap() {
            AgentResponse::DockerRegistryV2 { .. } => ok_count += 1,
            AgentResponse::Error {
                code: ErrorCode::RateLimited,
                ..
            } => rate_limited_count += 1,
            other => panic!("unexpected concurrency test response: {other:?}"),
        }
    }
    srv.abort();

    assert_eq!(
        ok_count, 4,
        "4 concurrent Registry v2 permits should succeed"
    );
    assert_eq!(
        rate_limited_count, 1,
        "5th concurrent Registry v2 call must be rejected with RateLimited"
    );
}

fn write_stateful_mock_iptables(
    dir: &Path,
    stem: &str,
    state_sub: &Path,
    log_file: &Path,
) -> String {
    fs::create_dir_all(state_sub).unwrap();
    let log_str = log_file.to_string_lossy().into_owned();
    let st_str = state_sub.to_string_lossy().into_owned();
    let unix_body = format!(
        r#"echo "$*" >> "{log_str}"
ACT="$1"
CH="$2"
F="{st_str}/$CH.rules"
TMP="{st_str}/$CH.tmp"
case "$ACT" in
  -L) [ -f "$F" ] && exit 0 || exit 1 ;;
  -N) printf '%s\n' "-N $CH" > "$F"; exit 0 ;;
  -S) if [ -f "$F" ]; then cat "$F"; else printf '%s\n' "-N $CH"; fi; exit 0 ;;
  -F) printf '%s\n' "-N $CH" > "$F"; exit 0 ;;
  -A) printf '%s\n' "$*" >> "$F"; exit 0 ;;
  -C)
    WANT="-A $CH $3 $4"
    if [ -f "$F" ]; then
      while IFS= read -r line; do
        [ "$line" = "$WANT" ] && exit 0
      done < "$F"
    fi
    exit 1
    ;;
  -I)
    NEWLINE="-A $CH $4 $5"
    INSERTED=0
    : > "$TMP"
    if [ -f "$F" ]; then
      while IFS= read -r line; do
        case "$line" in
          "-A "*)
            if [ "$INSERTED" = "0" ]; then
              printf '%s\n' "$NEWLINE" >> "$TMP"
              INSERTED=1
            fi
            printf '%s\n' "$line" >> "$TMP"
            ;;
          *) printf '%s\n' "$line" >> "$TMP" ;;
        esac
      done < "$F"
    fi
    if [ "$INSERTED" = "0" ]; then
      printf '%s\n' "$NEWLINE" >> "$TMP"
    fi
    mv "$TMP" "$F"
    exit 0
    ;;
  -D)
    TARGET_NUM="$3"
    IDX=0
    : > "$TMP"
    if [ -f "$F" ]; then
      while IFS= read -r line; do
        case "$line" in
          "-A "*)
            IDX=$((IDX + 1))
            if [ "$IDX" != "$TARGET_NUM" ]; then
              printf '%s\n' "$line" >> "$TMP"
            fi
            ;;
          *) printf '%s\n' "$line" >> "$TMP" ;;
        esac
      done < "$F"
    fi
    mv "$TMP" "$F"
    exit 0
    ;;
  *) exit 0 ;;
esac"#
    );
    let win_body = format!(
        "setlocal enabledelayedexpansion\r\n\
         >>\"{log_str}\" echo %*\r\n\
         set \"ACT=%~1\"\r\n\
         set \"CH=%~2\"\r\n\
         set \"F={st_str}\\%CH%.rules\"\r\n\
         set \"TMP={st_str}\\%CH%.tmp\"\r\n\
         if \"%ACT%\"==\"-L\" (\r\n\
           if exist \"%F%\" (exit /b 0) else (exit /b 1)\r\n\
         )\r\n\
         if \"%ACT%\"==\"-N\" (\r\n\
           >\"%F%\" echo -N %CH%\r\n\
           exit /b 0\r\n\
         )\r\n\
         if \"%ACT%\"==\"-S\" (\r\n\
           if exist \"%F%\" (\r\n\
             type \"%F%\"\r\n\
             exit /b 0\r\n\
           )\r\n\
           echo -N %CH%\r\n\
           exit /b 0\r\n\
         )\r\n\
         if \"%ACT%\"==\"-F\" (\r\n\
           >\"%F%\" echo -N %CH%\r\n\
           exit /b 0\r\n\
         )\r\n\
         if \"%ACT%\"==\"-A\" (\r\n\
           >>\"%F%\" echo %*\r\n\
           exit /b 0\r\n\
         )\r\n\
         if \"%ACT%\"==\"-C\" (\r\n\
           set \"WANT=-A %CH% %~3 %~4\"\r\n\
           if exist \"%F%\" (\r\n\
             for /f \"usebackq delims=\" %%L in (\"%F%\") do (\r\n\
               if \"%%L\"==\"!WANT!\" exit /b 0\r\n\
             )\r\n\
           )\r\n\
           exit /b 1\r\n\
         )\r\n\
         if \"%ACT%\"==\"-I\" (\r\n\
           set \"NEWLINE=-A %CH% %~4 %~5\"\r\n\
           set \"INSERTED=0\"\r\n\
           >\"%TMP%\" (\r\n\
             if exist \"%F%\" (\r\n\
               for /f \"usebackq delims=\" %%L in (\"%F%\") do (\r\n\
                 set \"LINE=%%L\"\r\n\
                 if \"!LINE:~0,3!\"==\"-A \" (\r\n\
                   if \"!INSERTED!\"==\"0\" (\r\n\
                     echo !NEWLINE!\r\n\
                     set \"INSERTED=1\"\r\n\
                   )\r\n\
                   echo !LINE!\r\n\
                 ) else (\r\n\
                   echo !LINE!\r\n\
                 )\r\n\
               )\r\n\
             )\r\n\
             if \"!INSERTED!\"==\"0\" echo !NEWLINE!\r\n\
           )\r\n\
           move /y \"%TMP%\" \"%F%\" >nul\r\n\
           exit /b 0\r\n\
         )\r\n\
         if \"%ACT%\"==\"-D\" (\r\n\
           set \"IDX=0\"\r\n\
           >\"%TMP%\" (\r\n\
             if exist \"%F%\" (\r\n\
               for /f \"usebackq delims=\" %%L in (\"%F%\") do (\r\n\
                 set \"LINE=%%L\"\r\n\
                 if \"!LINE:~0,3!\"==\"-A \" (\r\n\
                   set /a IDX+=1\r\n\
                   if not \"!IDX!\"==\"%~3\" echo !LINE!\r\n\
                 ) else (\r\n\
                   echo !LINE!\r\n\
                 )\r\n\
               )\r\n\
             )\r\n\
           )\r\n\
           move /y \"%TMP%\" \"%F%\" >nul\r\n\
           exit /b 0\r\n\
         )\r\n\
         exit /b 0"
    );
    write_temp_script(dir, stem, &unix_body, &win_body)
        .to_string_lossy()
        .into_owned()
}

// ---------------------------------------------------------------------------
// Stage 12 Audit Regression 1 & 3 (Edge): Origin-Binding & Bearer HTTPS Downgrade
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_registry_v2_auth_origin_binding_and_bearer_https_downgrade() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let total_hits = Arc::new(AtomicUsize::new(0));
    let token_hits = Arc::new(AtomicUsize::new(0));
    let total_srv = Arc::clone(&total_hits);
    let token_srv = Arc::clone(&token_hits);

    let srv = tokio::spawn(async move {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let th = Arc::clone(&total_srv);
            let kh = Arc::clone(&token_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                th.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let resp = if path.starts_with("/token") {
                    kh.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"token":"should-never-be-fetched"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else if path.starts_with("/v2/downgrade/tags/list") {
                    format!(
                        "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"http://{addr}/token\",service=\"reg\",scope=\"repository:downgrade:pull\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                } else {
                    let body = r#"{"repositories":["leaked/repo"]}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let client = RegistryV2Client::new(9100);
    let endpoint = format!("http://{addr}");
    let other_port = if addr.port() == 59998 { 59997 } else { 59998 };

    // 1. Credential host mismatch, port mismatch, bare host + tls_verify=true downgrade,
    //    and explicit https:// downgraded to http:// MUST ALL fail with Forbidden and ZERO HTTP hits!
    for (label, server_address, tls_verify) in [
        (
            "host mismatch",
            "https://corp.registry.example:5000".to_owned(),
            true,
        ),
        (
            "port mismatch",
            format!("http://127.0.0.1:{other_port}"),
            false,
        ),
        (
            "tls_verify=true plaintext downgrade",
            addr.to_string(),
            true,
        ),
        (
            "explicit https:// downgraded to http://",
            format!("https://{addr}"),
            false,
        ),
    ] {
        let resp = client
            .inspect(InspectDockerRegistryV2Request {
                endpoint_url: endpoint.clone(),
                auth: Some(EphemeralRegistryAuth {
                    server_address,
                    username: Some("ci-reader".to_owned()),
                    secret: zeroize::Zeroizing::new(format!("{}-{}", "sec", Uuid::new_v4())),
                    tls_verify,
                }),
                allow_private_lan: false,
                op: RegistryV2Op::Catalog { limit: 10 },
            })
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for {label}, got {resp:?}"
        );
    }
    assert_eq!(
        total_hits.load(Ordering::SeqCst),
        0,
        "origin-mismatched credentials must never trigger outbound HTTP requests"
    );

    // 2. Bearer realm http:// downgrade rejected with Forbidden when tls_verify=true (auth=None).
    let downgrade_resp = client
        .inspect(InspectDockerRegistryV2Request {
            endpoint_url: endpoint,
            auth: None,
            allow_private_lan: false,
            op: RegistryV2Op::ListTags {
                repository: "downgrade".to_owned(),
                limit: 10,
            },
        })
        .await;
    srv.abort();
    assert!(
        matches!(
            downgrade_resp,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "expected Forbidden for http:// Bearer realm when tls_verify=true, got {downgrade_resp:?}"
    );
    assert_eq!(
        token_hits.load(Ordering::SeqCst),
        0,
        "downgraded http:// Bearer realm endpoint must never be contacted"
    );
}

// ---------------------------------------------------------------------------
// Stage 12 Audit Regression 4: K8SAGENTS_IP_BANLIST Drifted Hook Repinning
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_ip_banlist_repins_drifted_hook_to_position_1_and_removes_duplicates() {
    let dir = TempDirGuard::new("banlist-repin");
    let cfg = build_isolated_config(dir.path(), &[]);
    let state_dir = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&state_dir).unwrap();
    write_proc_anti_lockout_fixture(
        &proc_root,
        Ipv4Addr::new(10, 20, 30, 40),
        Ipv4Addr::new(10, 20, 30, 1),
    );

    let v4_state = dir.path().join("ipt-v4");
    let v6_state = dir.path().join("ipt-v6");
    let v4_log = dir.path().join("repin-v4.log");
    let v6_log = dir.path().join("repin-v6.log");
    let v4_bin = write_stateful_mock_iptables(dir.path(), "stateful-ipt4", &v4_state, &v4_log);
    let v6_bin = write_stateful_mock_iptables(dir.path(), "stateful-ipt6", &v6_state, &v6_log);

    // Seed drifted parent chains simulating ufw reload / Docker restart inserting rules above our jump.
    let drifted_input = format!(
        "-P INPUT DROP\n\
         -A INPUT -j ufw-before-input\n\
         -A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n\
         -A INPUT -j {HARDENING_CHAIN_IP_BANLIST}\n"
    );
    let drifted_docker = format!(
        "-N DOCKER-USER\n\
         -A DOCKER-USER -j ufw-docker-logging-deny\n\
         -A DOCKER-USER -j {HARDENING_CHAIN_IP_BANLIST}\n\
         -A DOCKER-USER -j RETURN\n"
    );
    fs::write(v4_state.join("INPUT.rules"), &drifted_input).unwrap();
    fs::write(v4_state.join("DOCKER-USER.rules"), &drifted_docker).unwrap();
    fs::write(v6_state.join("INPUT.rules"), &drifted_input).unwrap();

    let paths = IpBanlistPaths {
        state_dir,
        proc_root,
        control_plane_url: "wss://10.20.30.133:8443/api/v1/agents/tunnel".to_owned(),
        iptables_bin: v4_bin,
        ip6tables_bin: v6_bin,
        skip_host_firewall_cmds: false,
        extra_protected_ips: Vec::new(),
    };
    let sem = Arc::new(Semaphore::new(1));

    let resp = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 88)),
            ttl_secs: Some(3600),
            reason: Some("repin test".to_owned()),
            caller_ip: None,
        },
        false,
        true,
        &paths,
    )
    .await;
    assert!(
        matches!(resp, AgentResponse::HostIpBanlistMutated(_)),
        "expected ban success, got {resp:?}"
    );

    // Verify head insert occurred strictly BEFORE trailing duplicate delete (zero unprotected gap!).
    let v4_tx = fs::read_to_string(&v4_log).unwrap();
    let v6_tx = fs::read_to_string(&v6_log).unwrap();
    let ins_in4 = v4_tx
        .find(&format!("-I INPUT 1 -j {HARDENING_CHAIN_IP_BANLIST}"))
        .expect("expected -I INPUT 1 head insert on IPv4");
    let del_in4 = v4_tx
        .find("-D INPUT 4")
        .expect("expected -D INPUT 4 trailing duplicate delete on IPv4");
    assert!(
        ins_in4 < del_in4,
        "head insert MUST precede duplicate delete on IPv4 INPUT"
    );

    let ins_du4 = v4_tx
        .find(&format!("-I DOCKER-USER 1 -j {HARDENING_CHAIN_IP_BANLIST}"))
        .expect("expected -I DOCKER-USER 1 head insert on IPv4");
    let del_du4 = v4_tx
        .find("-D DOCKER-USER 3")
        .expect("expected -D DOCKER-USER 3 trailing duplicate delete on IPv4");
    assert!(
        ins_du4 < del_du4,
        "head insert MUST precede duplicate delete on IPv4 DOCKER-USER"
    );

    let ins_in6 = v6_tx
        .find(&format!("-I INPUT 1 -j {HARDENING_CHAIN_IP_BANLIST}"))
        .expect("expected -I INPUT 1 head insert on IPv6");
    let del_in6 = v6_tx
        .find("-D INPUT 4")
        .expect("expected -D INPUT 4 trailing duplicate delete on IPv6");
    assert!(
        ins_in6 < del_in6,
        "head insert MUST precede duplicate delete on IPv6 INPUT"
    );

    // Final chain state MUST have our jump at position 1 with ZERO duplicates.
    for (label, rules_file, expected_first) in [
        (
            "IPv4 INPUT",
            v4_state.join("INPUT.rules"),
            format!("-A INPUT -j {HARDENING_CHAIN_IP_BANLIST}"),
        ),
        (
            "IPv4 DOCKER-USER",
            v4_state.join("DOCKER-USER.rules"),
            format!("-A DOCKER-USER -j {HARDENING_CHAIN_IP_BANLIST}"),
        ),
        (
            "IPv6 INPUT",
            v6_state.join("INPUT.rules"),
            format!("-A INPUT -j {HARDENING_CHAIN_IP_BANLIST}"),
        ),
    ] {
        let raw = fs::read_to_string(&rules_file).unwrap();
        let append_lines: Vec<&str> = raw
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("-A "))
            .collect();
        assert_eq!(
            append_lines.first().copied(),
            Some(expected_first.as_str()),
            "{label} must pin {HARDENING_CHAIN_IP_BANLIST} strictly at position 1: {append_lines:?}"
        );
        assert_eq!(
            append_lines
                .iter()
                .filter(|&&l| l == expected_first)
                .count(),
            1,
            "{label} must have exactly 1 jump rule after dedup: {append_lines:?}"
        );
    }

    // Re-running an idempotent reconcile when already pinned at 1 emits ZERO -I / -D mutations.
    fs::write(&v4_log, "").unwrap();
    let count = reconcile_persisted_ip_banlist_with_paths(&cfg.sysops, &sem, &paths)
        .await
        .unwrap();
    assert_eq!(count, Some(1));
    let v4_tx2 = fs::read_to_string(&v4_log).unwrap();
    assert!(
        !v4_tx2.contains("-I ") && !v4_tx2.contains("-D "),
        "already-pinned chain should emit zero head mutations: {v4_tx2}"
    );
}

// ---------------------------------------------------------------------------
// Stage 12 Audit Regression 6: Fail-Closed CP DNS, Startup CP IP Filter & Edge APT Denylist Parity
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_ip_banlist_cp_dns_fail_closed_startup_cp_filter_and_apt_denylist_parity() {
    let dir = TempDirGuard::new("banlist-dns-apt");
    let cfg = build_isolated_config(dir.path(), &[]);
    let state_dir = dir.path().join("state");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(&state_dir).unwrap();
    write_proc_anti_lockout_fixture(
        &proc_root,
        Ipv4Addr::new(10, 20, 30, 40),
        Ipv4Addr::new(10, 20, 30, 1),
    );
    let sem = Arc::new(Semaphore::new(1));

    // 1. Unresolvable CP hostname MUST fail closed (Forbidden) during Ban mutation.
    let bad_dns_paths = IpBanlistPaths {
        state_dir: state_dir.clone(),
        proc_root: proc_root.clone(),
        control_plane_url: "wss://nonexistent.invalid:8443/api/v1/agents/tunnel".to_owned(),
        iptables_bin: "iptables".to_owned(),
        ip6tables_bin: "ip6tables".to_owned(),
        skip_host_firewall_cmds: true,
        extra_protected_ips: Vec::new(),
    };
    let dns_fail = mutate_host_ip_banlist_with_paths(
        &cfg.sysops,
        &sem,
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 120)),
            ttl_secs: Some(600),
            reason: Some("dns fail-closed test".to_owned()),
            caller_ip: None,
        },
        false,
        true,
        &bad_dns_paths,
    )
    .await;
    assert!(
        matches!(
            dns_fail,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "Ban mutation must fail closed when CP hostname DNS resolution fails, got {dns_fail:?}"
    );
    assert!(
        !state_dir.join(IP_BANLIST_FILENAME).exists(),
        "failed anti-lockout check must not persist ip_banlist.json"
    );

    // 2. Startup reconciliation MUST prune literal control_plane_url IP from ip_banlist.json.
    save_persisted_ip_banlist(
        &state_dir,
        &PersistedIpBanlist {
            schema_version: IP_BANLIST_SCHEMA_VERSION,
            entries: vec![
                HostIpBanEntryDto {
                    ip: IpAddr::V4(Ipv4Addr::new(10, 20, 30, 133)),
                    reason: Some("stale cp peer".to_owned()),
                    created_at: Utc::now(),
                    expires_at: None,
                },
                HostIpBanEntryDto {
                    ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 121)),
                    reason: Some("real attacker".to_owned()),
                    created_at: Utc::now(),
                    expires_at: None,
                },
            ],
            updated_at_ms: Utc::now().timestamp_millis(),
        },
    )
    .unwrap();
    let literal_cp_paths = IpBanlistPaths {
        state_dir: state_dir.clone(),
        proc_root,
        control_plane_url: "wss://10.20.30.133:8443/api/v1/agents/tunnel".to_owned(),
        iptables_bin: "iptables".to_owned(),
        ip6tables_bin: "ip6tables".to_owned(),
        skip_host_firewall_cmds: true,
        extra_protected_ips: Vec::new(),
    };
    let reconciled =
        reconcile_persisted_ip_banlist_with_paths(&cfg.sysops, &sem, &literal_cp_paths)
            .await
            .unwrap();
    assert_eq!(reconciled, Some(1));
    let active = load_active_ip_banlist(&state_dir, Utc::now()).unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 121)));

    // 3. Edge single-host SelectedPackages anti-brick denylist parity with fleet.rs.
    let sysops = HostSysOpsService::from_agent_config(&cfg);
    for denied_pkg in [
        "ssh",
        "openssh-server",
        "openssh-client:amd64",
        "sshd-custom",
        "k8s-agent",
        "k8s-agent-bin",
        "k8s-control-plane",
        "systemd",
        "systemd-sysv",
        "ufw",
        "iptables",
        "nftables",
        "dbus",
        "dbus-daemon",
    ] {
        let resp = sysops
            .upgrade_packages_with_lease(
                UpgradeHostPackagesRequest {
                    mode: AptUpgradeMode::SelectedPackages,
                    packages: vec![denied_pkg.to_owned()],
                },
                true,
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
            "edge APT denylist must forbid '{denied_pkg}', got {resp:?}"
        );
    }
}
