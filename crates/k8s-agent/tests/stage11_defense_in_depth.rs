#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 11 — Defense-in-Depth & Reboot-Persistent Zero-SSH Fleet Hardening Agent Test Suite.
//!
//! 3-Class Real-Boundary Verification (isolated `TempDir` `AGENT_STATE_DIR`, real filesystem,
//! real loopback HTTP Docker Engine stub, zero internal mocks):
//! - Class 1: Reboot-persistent `0600` `hardening_policy.json` save/monotonic OR-merge/startup
//!   reconciliation, Firewall v2 dedicated chains (`K8SAGENTS_LOCAL_8765`, `K8SAGENTS_INTERNAL_SVC`,
//!   `K8SAGENTS_K8S_PLANE`, `K8SAGENTS_SSH_22_GUARD`) with per-port jumps (zero `-m multiport`) and
//!   IPv4 + IPv6 `INPUT` + `DOCKER-USER` coverage, Stage 11 discovery probing, and HIDS/FIM
//!   zero-content SHA-256 + wildcard TCP listeners + `--privileged` container capture.
//! - Class 2: Missing `xt_hashlimit` safe fallback without touching `INPUT` (zero SSH lockout),
//!   `conntrack` -> `state` fallback, `dry_run = true` zero disk write, corrupt/symlink/insecure-mode
//!   `hardening_policy.json` rejection, and FIM symlink escape rejection with zero content leaks.
//! - Class 3: Double firewall v2 reconciliation idempotency and `Semaphore(1)` concurrent conflict
//!   serialization.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "test-support")]
use std::time::Duration;

use common::{AgentResponse, CaptureHostBaselineRequest, ErrorCode, HostSecurityHardeningRequest};
#[cfg(feature = "test-support")]
use k8s_agent::baseline::FIM_WATCHLIST_PATHS;
use k8s_agent::baseline::capture_host_baseline;
use k8s_agent::config::AgentConfig;
use k8s_agent::config::zero_ssh::{
    HARDENING_CHAIN_INTERNAL_SVC, HARDENING_CHAIN_K8S_PLANE, HARDENING_CHAIN_LOCAL_8765,
    HARDENING_CHAIN_SSH_22_GUARD, HARDENING_POLICY_FILENAME, HARDENING_PORTS_INTERNAL_SVC,
    HARDENING_PORTS_K8S_PLANE,
};
use k8s_agent::discovery::{
    DiscoveryProbePaths, ListeningPortsSnapshot, has_external_drop_for_port,
    has_external_drop_for_port_dual_stack, has_ssh_22_bruteforce_throttle,
    has_ssh_22_bruteforce_throttle_dual_stack, parse_proc_net_listening,
    probe_discovered_capabilities,
};
use k8s_agent::docker_ops::DockerOps;
use k8s_agent::sysops::HostSysOpsService;
use k8s_agent::sysops::hardening::{
    HARDENING_CHAIN_DOCKER_2375, HARDENING_CHAIN_REDIS_6379, HardeningPaths,
    apply_host_security_hardening_with_paths, build_docker_2375_chain_plan,
    build_internal_svc_v4_chain_plan, build_internal_svc_v6_chain_plan,
    build_k8s_plane_v4_chain_plan, build_k8s_plane_v6_chain_plan, build_local_8765_chain_plan,
    build_redis_6379_chain_plan, build_ssh_22_guard_rules,
};
use k8s_agent::sysops::hardening_policy::{
    PersistedHardeningPolicy, load_persisted_hardening_policy, save_persisted_hardening_policy,
};
#[cfg(feature = "test-support")]
use sha2::{Digest, Sha256};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
#[cfg(feature = "test-support")]
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("k8sagent-s11-{prefix}-{}", Uuid::new_v4()));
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

fn build_config(extra: &[(&str, &str)]) -> AgentConfig {
    let mut vars: Vec<(String, String)> = vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://127.0.0.1:8443/api/v1/agents/tunnel".to_owned(),
        ),
        (
            "AGENT_AUTH_TOKEN".to_owned(),
            format!(
                "{}{}",
                concat!("k8sa_", "11111111-1111-4111-8111-111111111111_"),
                "stage11agenttoken0123456789abcdef"
            ),
        ),
        ("AGENT_HOSTNAME".to_owned(), "stage11-node".to_owned()),
    ];
    let tmp = std::env::temp_dir().join(format!("k8sagent-s11-cfg-{}", Uuid::new_v4()));
    for (key, sub) in [
        ("AGENT_STATE_DIR", "state"),
        ("AGENT_COMPOSE_STACKS_DIR", "stacks"),
        ("AGENT_DEPLOY_APPS_DIR", "apps"),
        ("AGENT_DB_OPS_DUMP_DIR", "db-dumps"),
        ("AGENT_MTLS_CERT_DIR", "certs"),
        ("AGENT_ETCD_SNAPSHOT_SCRATCH_DIR", "etcd-scratch"),
    ] {
        if !extra.iter().any(|(k, _)| *k == key) {
            vars.push((key.to_owned(), tmp.join(sub).to_string_lossy().into_owned()));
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

fn write_minimal_proc_root(proc_root: &Path, tcp_content: &str, tcp6_content: &str) {
    fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
    fs::create_dir_all(proc_root.join("net")).unwrap();
    fs::write(proc_root.join("sys/kernel/osrelease"), "6.8.0-stage11\n").unwrap();
    fs::write(proc_root.join("net/tcp"), tcp_content).unwrap();
    fs::write(proc_root.join("net/tcp6"), tcp6_content).unwrap();
}

// ---------------------------------------------------------------------------
// Class 1A: Firewall v2 Chains (IPv4 + IPv6, INPUT + DOCKER-USER), Policy Persistence & Reboot Reconcile
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_hardening_v2_chains_ipv4_ipv6_per_port_jumps_and_policy_persistence() {
    let dir = TempDirGuard::new("hardening_v2");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let v4_log = dir.path().join("iptables_v4.log");
    let v6_log = dir.path().join("ip6tables_v6.log");
    let v4_str = v4_log.to_string_lossy().into_owned();
    let v6_str = v6_log.to_string_lossy().into_owned();

    let fake_v4 = write_temp_script(
        dir.path(),
        "fake-iptables",
        &format!(
            "echo \"$*\" >> \"{v4_str}\"\n\
             case \"$1\" in\n\
               -S) echo \"-P INPUT ACCEPT\"; exit 0 ;;\n\
               -L) if [ \"$2\" = \"INPUT\" ] || [ \"$2\" = \"DOCKER-USER\" ]; then exit 0; else exit 1; fi ;;\n\
               -C) exit 1 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{v4_str}\"\r\n\
             if \"%1\"==\"-S\" (echo -P INPUT ACCEPT & exit /b 0)\r\n\
             if \"%1\"==\"-L\" (if \"%2\"==\"INPUT\" (exit /b 0) else if \"%2\"==\"DOCKER-USER\" (exit /b 0) else (exit /b 1))\r\n\
             if \"%1\"==\"-C\" exit /b 1\r\n\
             exit /b 0"
        ),
    );
    let fake_v6 = write_temp_script(
        dir.path(),
        "fake-ip6tables",
        &format!(
            "echo \"$*\" >> \"{v6_str}\"\n\
             case \"$1\" in\n\
               -S) echo \"-P INPUT ACCEPT\"; exit 0 ;;\n\
               -L) if [ \"$2\" = \"INPUT\" ] || [ \"$2\" = \"DOCKER-USER\" ]; then exit 0; else exit 1; fi ;;\n\
               -C) exit 1 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{v6_str}\"\r\n\
             if \"%1\"==\"-S\" (echo -P INPUT ACCEPT & exit /b 0)\r\n\
             if \"%1\"==\"-L\" (if \"%2\"==\"INPUT\" (exit /b 0) else if \"%2\"==\"DOCKER-USER\" (exit /b 0) else (exit /b 1))\r\n\
             if \"%1\"==\"-C\" exit /b 1\r\n\
             exit /b 0"
        ),
    );
    let missing_bin = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();

    let paths = HardeningPaths {
        docker_service_candidates: Vec::new(),
        docker_dropin_dir: dir.path().join("docker.service.d"),
        iptables_bin: fake_v4.to_string_lossy().into_owned(),
        ip6tables_bin: fake_v6.to_string_lossy().into_owned(),
        ufw_bin: missing_bin.clone(),
        systemctl_bin: missing_bin,
        skip_host_firewall_cmds: false,
        state_dir: Some(state_dir.clone()),
    };

    let cfg = build_config(&[("AGENT_STATE_DIR", &state_dir.to_string_lossy())]);
    let sem = Arc::new(Semaphore::new(1));

    // 1. dry_run=true MUST NOT persist hardening_policy.json or execute netfilter mutations.
    let dry_req = HostSecurityHardeningRequest {
        dry_run: true,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: false,
        ensure_lan_safe_host_firewall: true,
        lock_down_exposed_internal_services: true,
        restrict_k8s_control_ports_to_lan: true,
        throttle_ssh_port_22_bruteforce: true,
    };
    let dry_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        dry_req,
        false,
        true,
        true,
        &paths,
    )
    .await;
    match dry_resp {
        AgentResponse::HostSecurityHardeningResult(rep) => {
            assert!(rep.dry_run);
            assert!(!rep.policy_persisted);
            assert!(!state_dir.join(HARDENING_POLICY_FILENAME).exists());
        }
        other => panic!("expected dry_run result, got {other:?}"),
    }

    // 2. Live apply installs all 5 requested chains across IPv4+IPv6 and writes 0600 policy.
    let live_req_1 = HostSecurityHardeningRequest {
        dry_run: false,
        close_docker_tcp_2375: true,
        restrict_redis_6379_to_local_and_lan: false,
        ensure_lan_safe_host_firewall: true,
        lock_down_exposed_internal_services: true,
        restrict_k8s_control_ports_to_lan: true,
        throttle_ssh_port_22_bruteforce: true,
    };
    let resp_1 = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        live_req_1,
        false,
        true,
        true,
        &paths,
    )
    .await;
    match resp_1 {
        AgentResponse::HostSecurityHardeningResult(rep) => {
            assert!(!rep.dry_run);
            assert!(rep.docker_tcp_2375_closed);
            assert!(rep.firewall_safe_active);
            assert!(rep.internal_services_locked_down);
            assert!(rep.k8s_control_ports_restricted);
            assert!(rep.ssh_port_22_throttled);
            assert!(rep.policy_persisted);
        }
        other => panic!("expected live hardening result, got {other:?}"),
    }

    let policy_path = state_dir.join(HARDENING_POLICY_FILENAME);
    assert!(policy_path.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&policy_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "hardening_policy.json must be strictly 0600");
    }

    let v4_lines = fs::read_to_string(&v4_log).unwrap().replace('"', "");
    let v6_lines = fs::read_to_string(&v6_log).unwrap().replace('"', "");

    // Verify ZERO `-m multiport` anywhere in IPv4 or IPv6 transcripts!
    assert!(!v4_lines.contains("multiport"));
    assert!(!v6_lines.contains("multiport"));

    // Verify every single expected chain and individual per-port jump exists on IPv4 & IPv6,
    // including `DOCKER-USER` on BOTH IPv4 and IPv6!
    for chain in [
        HARDENING_CHAIN_DOCKER_2375,
        HARDENING_CHAIN_LOCAL_8765,
        HARDENING_CHAIN_INTERNAL_SVC,
        HARDENING_CHAIN_K8S_PLANE,
        HARDENING_CHAIN_SSH_22_GUARD,
    ] {
        assert!(v4_lines.contains(chain), "IPv4 missing chain {chain}");
        assert!(v6_lines.contains(chain), "IPv6 missing chain {chain}");
    }
    for port in HARDENING_PORTS_INTERNAL_SVC {
        assert!(
            v4_lines.contains(&format!(
                "-I INPUT 1 -p tcp --dport {port} -j {HARDENING_CHAIN_INTERNAL_SVC}"
            )),
            "IPv4 missing INPUT jump for internal port {port}"
        );
        assert!(
            v4_lines.contains(&format!(
                "-I DOCKER-USER 1 -p tcp --dport {port} -j {HARDENING_CHAIN_INTERNAL_SVC}"
            )),
            "IPv4 missing DOCKER-USER jump for internal port {port}"
        );
        assert!(
            v6_lines.contains(&format!(
                "-I DOCKER-USER 1 -p tcp --dport {port} -j {HARDENING_CHAIN_INTERNAL_SVC}"
            )),
            "IPv6 missing DOCKER-USER jump for internal port {port}"
        );
    }
    for port in HARDENING_PORTS_K8S_PLANE {
        assert!(
            v4_lines.contains(&format!(
                "-I INPUT 1 -p tcp --dport {port} -j {HARDENING_CHAIN_K8S_PLANE}"
            )),
            "IPv4 missing INPUT jump for K8s port {port}"
        );
        assert!(
            v6_lines.contains(&format!(
                "-I INPUT 1 -p tcp --dport {port} -j {HARDENING_CHAIN_K8S_PLANE}"
            )),
            "IPv6 missing INPUT jump for K8s port {port}"
        );
    }
    assert!(v4_lines.contains(&format!(
        "-I INPUT 1 -p tcp --dport 8765 -j {HARDENING_CHAIN_LOCAL_8765}"
    )));
    assert!(v6_lines.contains(&format!(
        "-I DOCKER-USER 1 -p tcp --dport 8765 -j {HARDENING_CHAIN_LOCAL_8765}"
    )));
    assert!(v4_lines.contains(&format!(
        "-I INPUT 1 -p tcp --dport 22 -j {HARDENING_CHAIN_SSH_22_GUARD}"
    )));
    assert!(v6_lines.contains(&format!(
        "-I INPUT 1 -p tcp --dport 22 -j {HARDENING_CHAIN_SSH_22_GUARD}"
    )));

    // Verify ZERO `-j ACCEPT` rules inside ANY `K8SAGENTS_*` chain (CWE-284: must use `-j RETURN`
    // so host UFW, fail2ban, and DOCKER-ISOLATION remain authoritative downstream) and canonical
    // `RELATED,ESTABLISHED` order (zero `-F` flush churn against Linux `iptables -S`).
    assert!(
        !v4_lines.contains("-j ACCEPT"),
        "IPv4 K8SAGENTS_* chains MUST NEVER emit -j ACCEPT (use -j RETURN): {v4_lines}"
    );
    assert!(
        !v6_lines.contains("-j ACCEPT"),
        "IPv6 K8SAGENTS_* chains MUST NEVER emit -j ACCEPT (use -j RETURN): {v6_lines}"
    );
    assert!(
        !v4_lines.contains("ESTABLISHED,RELATED") && !v6_lines.contains("ESTABLISHED,RELATED"),
        "must emit canonical RELATED,ESTABLISHED order (not ESTABLISHED,RELATED)"
    );
    assert!(
        v4_lines.contains(&format!(
            "-A {HARDENING_CHAIN_INTERNAL_SVC} -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
        )),
        "IPv4 internal svc missing canonical RELATED,ESTABLISHED RETURN rule"
    );
    assert!(
        v4_lines.contains(&format!("-A {HARDENING_CHAIN_SSH_22_GUARD} -j RETURN"))
            && v6_lines.contains(&format!("-A {HARDENING_CHAIN_SSH_22_GUARD} -j RETURN")),
        "SSH 22 guard terminal rule must be -j RETURN on both IPv4 and IPv6"
    );

    // Verify pass-through RETURN rules ALWAYS precede DROP inside K8SAGENTS_INTERNAL_SVC.
    let v4_vec: Vec<&str> = v4_lines.lines().collect();
    let return_lo_pos = v4_vec
        .iter()
        .position(|l| {
            l.contains(&format!(
                "-A {HARDENING_CHAIN_INTERNAL_SVC} -i lo -j RETURN"
            ))
        })
        .expect("internal svc lo RETURN");
    let rfc1918_pos = v4_vec
        .iter()
        .position(|l| {
            l.contains(&format!(
                "-A {HARDENING_CHAIN_INTERNAL_SVC} -s 10.0.0.0/8 -j RETURN"
            ))
        })
        .expect("internal svc 10/8 RETURN");
    let drop_pos = v4_vec
        .iter()
        .position(|l| l.contains(&format!("-A {HARDENING_CHAIN_INTERNAL_SVC} -j DROP")))
        .expect("internal svc DROP");
    assert!(return_lo_pos < drop_pos && rfc1918_pos < drop_pos);

    // 3. Monotonic OR-merge: a second live apply enabling ONLY Redis :6379 preserves prior flags!
    let live_req_2 = HostSecurityHardeningRequest {
        dry_run: false,
        restrict_redis_6379_to_local_and_lan: true,
        ..Default::default()
    };
    let resp_2 = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        live_req_2,
        false,
        true,
        true,
        &paths,
    )
    .await;
    assert!(matches!(
        resp_2,
        AgentResponse::HostSecurityHardeningResult(ref r)
            if r.redis_6379_restricted && r.policy_persisted
    ));
    let merged = load_persisted_hardening_policy(&state_dir)
        .unwrap()
        .expect("merged policy must exist");
    assert!(merged.close_docker_tcp_2375);
    assert!(merged.restrict_redis_6379_to_local_and_lan);
    assert!(merged.ensure_lan_safe_host_firewall);
    assert!(merged.lock_down_exposed_internal_services);
    assert!(merged.restrict_k8s_control_ports_to_lan);
    assert!(merged.throttle_ssh_port_22_bruteforce);

    // 4. Reboot startup reconciliation re-applies EVERY persisted chain automatically!
    fs::write(&v4_log, "").unwrap();
    fs::write(&v6_log, "").unwrap();
    let sysops = HostSysOpsService::from_agent_config(&cfg);
    let boot_rep = sysops
        .reconcile_persisted_hardening_with_paths(true, &paths)
        .await
        .expect("startup reconcile must succeed")
        .expect("persisted policy must trigger startup reconciliation");
    assert!(boot_rep.policy_persisted);
    let boot_v4 = fs::read_to_string(&v4_log).unwrap();
    for chain in [
        HARDENING_CHAIN_DOCKER_2375,
        HARDENING_CHAIN_REDIS_6379,
        HARDENING_CHAIN_LOCAL_8765,
        HARDENING_CHAIN_INTERNAL_SVC,
        HARDENING_CHAIN_K8S_PLANE,
        HARDENING_CHAIN_SSH_22_GUARD,
    ] {
        assert!(
            boot_v4.contains(chain),
            "startup reconciliation must restore persisted chain {chain}"
        );
    }
}

// ---------------------------------------------------------------------------
// Class 1B: Discovery Probing of All 5 Stage 11 Exposure & Persistence Signals
// ---------------------------------------------------------------------------
#[test]
fn class1_discovery_probes_all_stage11_exposures_and_policy_persistence() {
    let dir = TempDirGuard::new("disc_v2");
    let proc_root = dir.path().join("proc");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Ports in hex: 8765=223D, 5000=1388, 5432=1538, 2379=094B, 10250=280A, 22=0016
    let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:223D 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100
   1: 00000000:1388 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 101
   2: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102
   3: 00000000:094B 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 103
   4: 00000000:280A 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 104
   5: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 105
";
    write_minimal_proc_root(&proc_root, tcp, "  sl local_address rem_address st\n");

    let probe_paths = DiscoveryProbePaths {
        proc_root,
        manifests_dir: dir.path().join("manifests"),
        kubelet_conf_path: dir.path().join("kubelet.conf"),
        admin_kubeconfig_path: dir.path().join("admin.conf"),
        pod_logs_dir: dir.path().join("pods"),
        state_dir: Some(state_dir.clone()),
        run_host_commands: false,
    };
    let cap_before = probe_discovered_capabilities(&probe_paths, true, false);
    assert!(cap_before.exposed_tmp_http_8765);
    assert_eq!(
        cap_before.unprotected_internal_service_ports,
        vec![5000, 5432]
    );
    assert_eq!(cap_before.unprotected_k8s_control_ports, vec![2379, 10250]);
    assert!(cap_before.ssh_port_22_unthrottled);
    assert!(!cap_before.hardening_policy_persisted);

    // Persisting valid hardening_policy.json flips `hardening_policy_persisted` -> true.
    let policy = PersistedHardeningPolicy {
        throttle_ssh_port_22_bruteforce: true,
        ..Default::default()
    };
    save_persisted_hardening_policy(&state_dir, &policy).unwrap();
    let cap_after = probe_discovered_capabilities(&probe_paths, true, false);
    assert!(cap_after.hardening_policy_persisted);

    // Pure firewall rule inspection recognizes dedicated Stage 11 `-j RETURN -> -j DROP` chains.
    let iptables_hardened = format!(
        "-P INPUT ACCEPT\n\
         -A INPUT -p tcp -m tcp --dport 8765 -j {HARDENING_CHAIN_LOCAL_8765}\n\
         -A INPUT -p tcp -m tcp --dport 5000 -j {HARDENING_CHAIN_INTERNAL_SVC}\n\
         -A INPUT -p tcp -m tcp --dport 2379 -j {HARDENING_CHAIN_K8S_PLANE}\n\
         -A INPUT -p tcp -m tcp --dport 22 -j {HARDENING_CHAIN_SSH_22_GUARD}\n\
         -A {HARDENING_CHAIN_LOCAL_8765} -i lo -j RETURN\n\
         -A {HARDENING_CHAIN_LOCAL_8765} -j DROP\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -s 10.0.0.0/8 -j RETURN\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -j DROP\n\
         -A {HARDENING_CHAIN_K8S_PLANE} -s 10.0.0.0/8 -j RETURN\n\
         -A {HARDENING_CHAIN_K8S_PLANE} -j DROP\n\
         -A {HARDENING_CHAIN_SSH_22_GUARD} -m conntrack --ctstate NEW -m hashlimit --hashlimit-above 12/min -j DROP\n\
         -A {HARDENING_CHAIN_SSH_22_GUARD} -j RETURN\n"
    );
    assert!(has_external_drop_for_port(8765, &iptables_hardened, ""));
    assert!(has_external_drop_for_port(5000, &iptables_hardened, ""));
    assert!(has_external_drop_for_port(2379, &iptables_hardened, ""));
    assert!(has_ssh_22_bruteforce_throttle(&iptables_hardened, ""));
    assert!(!has_ssh_22_bruteforce_throttle("-P INPUT ACCEPT\n", ""));

    // UFW prefix collision guard: `50000/tcp DENY` MUST NOT falsely mark `:5000` protected!
    let ufw_50000_only =
        "Status: active\n\nTo Action From\n-- ------ ----\n50000/tcp DENY Anywhere\n";
    assert!(
        !has_external_drop_for_port(5000, "-P INPUT ACCEPT\n", ufw_50000_only),
        "50000/tcp DENY must NOT collide with port 5000"
    );
    let ufw_5000_exact =
        "Status: active\n\nTo Action From\n-- ------ ----\n5000/tcp DENY Anywhere\n";
    assert!(has_external_drop_for_port(
        5000,
        "-P INPUT ACCEPT\n",
        ufw_5000_exact
    ));

    // When DOCKER-USER exists on the host:
    // 1) INPUT-only drop is NOT sufficient (published Docker ports traverse DOCKER-USER).
    // 2) DOCKER-USER-only drop is NOT sufficient (host sockets traverse INPUT).
    // 3) UFW alone MUST NEVER count when DOCKER-USER exists.
    // 4) BOTH INPUT and DOCKER-USER drops are required.
    let du_input_only = format!(
        "-P INPUT ACCEPT\n\
         -N DOCKER-USER\n\
         -A DOCKER-USER -j RETURN\n\
         -A INPUT -p tcp -m tcp --dport 5000 -j {HARDENING_CHAIN_INTERNAL_SVC}\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -s 10.0.0.0/8 -j RETURN\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -j DROP\n"
    );
    assert!(
        !has_external_drop_for_port(5000, &du_input_only, ufw_5000_exact),
        "INPUT-only + UFW MUST NOT count when DOCKER-USER exists without a DOCKER-USER drop"
    );
    let du_only = format!(
        "-P INPUT ACCEPT\n\
         -N DOCKER-USER\n\
         -A DOCKER-USER -p tcp -m tcp --dport 5000 -j {HARDENING_CHAIN_INTERNAL_SVC}\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -s 10.0.0.0/8 -j RETURN\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -j DROP\n"
    );
    assert!(
        !has_external_drop_for_port(5000, &du_only, ""),
        "DOCKER-USER-only MUST NOT count without an INPUT drop"
    );
    let du_both = format!(
        "-P INPUT ACCEPT\n\
         -N DOCKER-USER\n\
         -A INPUT -p tcp -m tcp --dport 5000 -j {HARDENING_CHAIN_INTERNAL_SVC}\n\
         -A DOCKER-USER -p tcp -m tcp --dport 5000 -j {HARDENING_CHAIN_INTERNAL_SVC}\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -s 10.0.0.0/8 -j RETURN\n\
         -A {HARDENING_CHAIN_INTERNAL_SVC} -j DROP\n"
    );
    assert!(has_external_drop_for_port(5000, &du_both, ""));

    // Dual-stack IPv6 `[::]` listener tracking + IPv6 parity enforcement for ports and SSH :22!
    let tcp6_dual = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:1388 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A
";
    let mut v6_snap = ListeningPortsSnapshot::default();
    let mut rem = 64;
    parse_proc_net_listening(tcp6_dual.as_bytes(), true, &mut v6_snap, &mut rem);
    assert!(v6_snap.ipv6_non_loopback_ports.contains(&5000));
    assert!(v6_snap.ipv6_non_loopback_ports.contains(&22));

    let v6_unhardened = "-P INPUT ACCEPT\n-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n";
    assert!(
        !has_external_drop_for_port_dual_stack(5000, &du_both, v6_unhardened, "", true),
        "[::]:5000 must report unprotected when ip6tables lacks drop rules"
    );
    assert!(
        !has_external_drop_for_port_dual_stack(5000, &du_both, "", "", true),
        "[::]:5000 must report unprotected when ip6tables is empty/inactive"
    );
    assert!(
        has_external_drop_for_port_dual_stack(5000, &du_both, &du_both, "", true),
        "[::]:5000 must pass when BOTH IPv4 and IPv6 guard INPUT + DOCKER-USER"
    );
    assert!(
        has_external_drop_for_port_dual_stack(5000, &du_both, v6_unhardened, "", false),
        "IPv4-only listener (has_ipv6_listener=false) is protected by IPv4 INPUT + DOCKER-USER"
    );

    // UFW v4-only rule does NOT satisfy IPv6 `[::]:5000` without matching `(v6)` deny rule.
    let ufw_v4_and_v6 = "Status: active\n\nTo Action From\n-- ------ ----\n5000/tcp DENY Anywhere\n5000/tcp (v6) DENY (v6) Anywhere (v6)\n";
    assert!(!has_external_drop_for_port_dual_stack(
        5000,
        "-P INPUT ACCEPT\n",
        "-P INPUT ACCEPT\n",
        ufw_5000_exact,
        true
    ));
    assert!(has_external_drop_for_port_dual_stack(
        5000,
        "-P INPUT ACCEPT\n",
        "-P INPUT ACCEPT\n",
        ufw_v4_and_v6,
        true
    ));

    // SSH :22 dual-stack throttle requires IPv6 K8SAGENTS_SSH_22_GUARD when `[::]:22` listens OR ip6tables is active!
    assert!(
        !has_ssh_22_bruteforce_throttle_dual_stack(
            &iptables_hardened,
            "-P INPUT ACCEPT\n",
            "",
            false
        ),
        "active ip6tables without IPv6 SSH guard must report unthrottled"
    );
    assert!(
        !has_ssh_22_bruteforce_throttle_dual_stack(&iptables_hardened, "", "", true),
        "[::]:22 listener without IPv6 SSH guard must report unthrottled"
    );
    assert!(has_ssh_22_bruteforce_throttle_dual_stack(
        &iptables_hardened,
        &iptables_hardened,
        "",
        true
    ));
    assert!(has_ssh_22_bruteforce_throttle_dual_stack(
        &iptables_hardened,
        "",
        "",
        false
    ));
}

// ---------------------------------------------------------------------------
// Class 1C: HIDS / FIM Zero-Content SHA-256, Wildcard Listeners & Privileged Containers
// ---------------------------------------------------------------------------
#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_hids_fim_zero_content_wildcard_listeners_and_privileged_containers() {
    let dir = TempDirGuard::new("hids_fim");
    let root_mount = dir.path().join("rootfs");
    let proc_root = dir.path().join("proc");

    fs::create_dir_all(root_mount.join("etc/ssh")).unwrap();
    fs::create_dir_all(root_mount.join("root/.ssh")).unwrap();

    let sentinel_body = format!(
        "root:x:0:0:{}:/root:/bin/sh\n",
        concat!("SENTINEL_FILE_", "BODY_ZERO_CONTENT_LEAK")
    );
    for rel in [
        "etc/passwd",
        "etc/group",
        "etc/sudoers",
        "etc/ssh/sshd_config",
        "root/.ssh/authorized_keys",
    ] {
        fs::write(root_mount.join(rel), &sentinel_body).unwrap();
    }
    let expected_sha = hex::encode(Sha256::digest(sentinel_body.as_bytes()));

    // tcp: 0.0.0.0:8080 (1F90) wildcard LISTEN + 127.0.0.1:5432 (1538) loopback LISTEN (must be ignored)
    let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 200
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 201
";
    // tcp6: [::]:443 (01BB) wildcard LISTEN + [::1]:6379 (18EB) loopback LISTEN (must be ignored)
    let tcp6 = "\
  sl  local_address                         remote_address                        st
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A
   1: 00000000000000000000000000000001:18EB 00000000000000000000000000000000:0000 0A
";
    write_minimal_proc_root(&proc_root, tcp, tcp6);

    // Real loopback Docker Engine HTTP stub serving /info, /containers/json, and /containers/{id}/json.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let cancel = stop.child_token();
    let srv = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break; };
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let n = sock.read(&mut buf).await.unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req.lines().next().unwrap_or("");
                        let body = if first_line.contains("/info") {
                            r#"{"ServerVersion":"27.3.1","Driver":"overlay2","CgroupDriver":"systemd"}"#
                        } else if first_line.contains("/containers/json") {
                            r#"[{"Id":"aaa111","Names":["/priv-escape-ctr"]},{"Id":"bbb222","Names":["/safe-web-ctr"]}]"#
                        } else if first_line.contains("/containers/aaa111/json") {
                            r#"{"Id":"aaa111","Name":"/priv-escape-ctr","HostConfig":{"Privileged":true}}"#
                        } else if first_line.contains("/containers/bbb222/json") {
                            r#"{"Id":"bbb222","Name":"/safe-web-ctr","HostConfig":{"Privileged":false}}"#
                        } else {
                            "{}"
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
        root_mount.clone(),
        &[],
        &docker,
    )
    .await;
    stop.cancel();
    let _ = srv.await;

    let snap = match resp {
        AgentResponse::HostBaseline(s) => s,
        other => panic!("expected HostBaseline, got {other:?}"),
    };
    assert_eq!(snap.fim_files.len(), FIM_WATCHLIST_PATHS.len());
    for p in FIM_WATCHLIST_PATHS {
        let digest = snap.fim_files.get(p).expect("watchlist entry must exist");
        assert!(digest.present);
        assert_eq!(digest.sha256.as_deref(), Some(expected_sha.as_str()));
        assert_eq!(digest.size_bytes, Some(sentinel_body.len() as u64));
    }
    let serialized = serde_json::to_string(&snap).unwrap();
    assert!(
        !serialized.contains("BODY_ZERO_CONTENT_LEAK"),
        "FIM snapshot MUST NEVER serialize file contents"
    );
    assert_eq!(
        snap.wildcard_listeners,
        vec!["0.0.0.0:8080/tcp".to_owned(), "[::]:443/tcp".to_owned()]
    );
    assert_eq!(
        snap.privileged_containers,
        vec!["priv-escape-ctr".to_owned()]
    );

    // Tampering /etc/passwd deterministically changes canonical SHA-256.
    let sha_before = snap.canonical_sha256_hex().unwrap();
    fs::write(
        root_mount.join("etc/passwd"),
        "tampered:x:0:0::/root:/bin/sh\n",
    )
    .unwrap();
    let snap2 = match capture_host_baseline(
        CaptureHostBaselineRequest {
            include_docker: false,
        },
        proc_root,
        root_mount,
        &[],
        &DockerOps::unavailable(),
    )
    .await
    {
        AgentResponse::HostBaseline(s) => s,
        other => panic!("expected HostBaseline, got {other:?}"),
    };
    assert_ne!(sha_before, snap2.canonical_sha256_hex().unwrap());
}

// ---------------------------------------------------------------------------
// Class 2A: Missing `xt_hashlimit` Fallback (Zero SSH Lockout) & `conntrack` -> `state` Fallback
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_missing_xt_hashlimit_falls_back_without_ssh_lockout_and_conntrack_falls_back_to_state()
 {
    let dir = TempDirGuard::new("xt_fallback");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let log_file = dir.path().join("iptables.log");
    let log_str = log_file.to_string_lossy().into_owned();

    // Fails whenever args contain `hashlimit` OR `conntrack`, succeeding on `-m state` and normal rules.
    let fake_iptables = write_temp_script(
        dir.path(),
        "fake-iptables-legacy",
        &format!(
            "echo \"$*\" >> \"{log_str}\"\n\
             case \"$*\" in\n\
               *hashlimit*) echo \"iptables: No chain/target/match by that name.\" >&2; exit 1 ;;\n\
               *conntrack*) echo \"iptables: No chain/target/match by that name.\" >&2; exit 1 ;;\n\
             esac\n\
             case \"$1\" in\n\
               -S) echo \"-P INPUT ACCEPT\"; exit 0 ;;\n\
               -L) exit 1 ;;\n\
               -C) exit 1 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{log_str}\"\r\n\
             set \"FIRST=%~1\"\r\n\
             :argloop\r\n\
             if \"%~1\"==\"\" goto argdone\r\n\
             if /I \"%~1\"==\"hashlimit\" (echo iptables: No chain/target/match by that name. 1>&2 & exit /b 1)\r\n\
             if /I \"%~1\"==\"conntrack\" (echo iptables: No chain/target/match by that name. 1>&2 & exit /b 1)\r\n\
             shift\r\n\
             goto argloop\r\n\
             :argdone\r\n\
             if \"%FIRST%\"==\"-S\" (echo -P INPUT ACCEPT & exit /b 0)\r\n\
             if \"%FIRST%\"==\"-L\" exit /b 1\r\n\
             if \"%FIRST%\"==\"-C\" exit /b 1\r\n\
             exit /b 0"
        ),
    );
    let missing_bin = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();

    let paths = HardeningPaths {
        docker_service_candidates: Vec::new(),
        docker_dropin_dir: dir.path().join("docker.service.d"),
        iptables_bin: fake_iptables.to_string_lossy().into_owned(),
        ip6tables_bin: missing_bin.clone(),
        ufw_bin: missing_bin.clone(),
        systemctl_bin: missing_bin,
        skip_host_firewall_cmds: false,
        state_dir: Some(state_dir),
    };
    let cfg = build_config(&[]);
    let sem = Arc::new(Semaphore::new(1));

    let resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        HostSecurityHardeningRequest {
            dry_run: false,
            lock_down_exposed_internal_services: true,
            throttle_ssh_port_22_bruteforce: true,
            ..Default::default()
        },
        false,
        true,
        false,
        &paths,
    )
    .await;

    let rep = match resp {
        AgentResponse::HostSecurityHardeningResult(r) => r,
        other => panic!("expected HostSecurityHardeningResult, got {other:?}"),
    };
    assert!(
        rep.internal_services_locked_down,
        "internal services must succeed via -m state fallback when conntrack is absent; steps={:?}",
        rep.steps
    );
    assert!(
        !rep.ssh_port_22_throttled,
        "missing xt_hashlimit must degrade cleanly without claiming SSH is throttled; steps={:?}",
        rep.steps
    );
    assert!(
        rep.steps
            .iter()
            .any(|s| s.status == "skipped_unsupported_kernel_module"),
        "expected skipped_unsupported_kernel_module step, got {:?}",
        rep.steps
    );

    let transcript = fs::read_to_string(&log_file).unwrap().replace('"', "");
    assert!(
        transcript.contains("-m state --state RELATED,ESTABLISHED -j RETURN"),
        "expected canonical -m state --state RELATED,ESTABLISHED -j RETURN fallback rule, got: {transcript}"
    );
    assert!(
        !transcript.contains("-j ACCEPT"),
        "fallback transcript MUST NOT emit -j ACCEPT: {transcript}"
    );
    assert!(
        transcript.contains(&format!("-X {HARDENING_CHAIN_SSH_22_GUARD}")),
        "failed unlinked SSH chain must be flushed & deleted"
    );
    assert!(
        !transcript.contains(&format!(
            "-I INPUT 1 -p tcp --dport 22 -j {HARDENING_CHAIN_SSH_22_GUARD}"
        )) && !transcript.contains(&format!(
            "-A INPUT -p tcp --dport 22 -j {HARDENING_CHAIN_SSH_22_GUARD}"
        )),
        "MUST NEVER insert/append INPUT:22 jump into a failed SSH guard chain (zero SSH lockout!)"
    );
}

// ---------------------------------------------------------------------------
// Class 2B: Corrupt / Symlink / Insecure-Mode Policy & FIM Symlink Rejection
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_adversarial_policy_and_fim_symlink_or_corrupt_rejection() {
    let dir = TempDirGuard::new("adversarial_files");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let policy_path = state_dir.join(HARDENING_POLICY_FILENAME);

    // 1. Corrupt JSON -> loader returns Err, startup reconcile degrades without crashing!
    fs::write(&policy_path, "{corrupt json").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(load_persisted_hardening_policy(&state_dir).is_err());

    let cfg = build_config(&[("AGENT_STATE_DIR", &state_dir.to_string_lossy())]);
    let sysops = HostSysOpsService::from_agent_config(&cfg);
    let paths = HardeningPaths {
        docker_service_candidates: Vec::new(),
        docker_dropin_dir: dir.path().join("docker.service.d"),
        iptables_bin: dir.path().join("missing").to_string_lossy().into_owned(),
        ip6tables_bin: dir.path().join("missing").to_string_lossy().into_owned(),
        ufw_bin: dir.path().join("missing").to_string_lossy().into_owned(),
        systemctl_bin: dir.path().join("missing").to_string_lossy().into_owned(),
        skip_host_firewall_cmds: true,
        state_dir: Some(state_dir.clone()),
    };
    // Must NEVER panic on corrupt policy file; returns Err cleanly!
    assert!(
        sysops
            .reconcile_persisted_hardening_with_paths(false, &paths)
            .await
            .is_err()
    );

    // 2. Unix world-readable 0644 policy file MUST be rejected!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        save_persisted_hardening_policy(&state_dir, &PersistedHardeningPolicy::default()).unwrap();
        fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_persisted_hardening_policy(&state_dir).is_err(),
            "0644 hardening_policy.json must be rejected fail-closed"
        );
    }

    // 3. Symlinked hardening_policy.json & symlinked FIM target MUST be rejected!
    let outside = dir.path().join("outside_target.txt");
    fs::write(&outside, "secret-outside-content\n").unwrap();
    let _ = fs::remove_file(&policy_path);
    #[cfg(unix)]
    let policy_sym_ok = std::os::unix::fs::symlink(&outside, &policy_path).is_ok();
    #[cfg(windows)]
    let policy_sym_ok = std::os::windows::fs::symlink_file(&outside, &policy_path).is_ok();
    if policy_sym_ok {
        assert!(
            load_persisted_hardening_policy(&state_dir).is_err(),
            "symlinked hardening_policy.json must be rejected"
        );
    }

    let root_mount = dir.path().join("rootfs");
    let proc_root = dir.path().join("proc");
    fs::create_dir_all(root_mount.join("etc")).unwrap();
    write_minimal_proc_root(&proc_root, "", "");
    let sudoers_link = root_mount.join("etc/sudoers");
    #[cfg(unix)]
    let fim_sym_ok = std::os::unix::fs::symlink(&outside, &sudoers_link).is_ok();
    #[cfg(windows)]
    let fim_sym_ok = std::os::windows::fs::symlink_file(&outside, &sudoers_link).is_ok();
    if fim_sym_ok {
        let resp = capture_host_baseline(
            CaptureHostBaselineRequest {
                include_docker: false,
            },
            proc_root,
            root_mount,
            &[],
            &DockerOps::unavailable(),
        )
        .await;
        match resp {
            AgentResponse::HostBaseline(snap) => {
                let entry = snap.fim_files.get("/etc/sudoers").unwrap();
                assert!(!entry.present, "symlinked FIM file must be rejected");
                assert_eq!(entry.sha256, None);
            }
            other => panic!("expected HostBaseline, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Class 3: Double Reconciliation Idempotency & Concurrent Apply Serialization
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class3_double_reconciliation_idempotency_and_concurrent_apply_serialization() {
    let dir = TempDirGuard::new("idempotency");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let log_file = dir.path().join("iptables.log");
    let rules_file = dir.path().join("rules.state");
    fs::write(&rules_file, "").unwrap();
    let log_str = log_file.to_string_lossy().into_owned();
    let rules_str = rules_file.to_string_lossy().into_owned();

    // Stateful fake iptables: `-C` checks if rule was already inserted; `-I` records rule.
    let fake_v4 = write_temp_script(
        dir.path(),
        "fake-iptables-stateful",
        &format!(
            "echo \"$*\" >> \"{log_str}\"\n\
             case \"$1\" in\n\
               -S) echo \"-P INPUT ACCEPT\"; exit 0 ;;\n\
               -L) exit 1 ;;\n\
               -C) shift; grep -Fx -- \"$*\" \"{rules_str}\" >/dev/null 2>&1; exit $? ;;\n\
               -I) chain=\"$2\"; shift 3; echo \"$chain $*\" >> \"{rules_str}\"; exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{log_str}\"\r\n\
             if \"%1\"==\"-S\" (echo -P INPUT ACCEPT & exit /b 0)\r\n\
             if \"%1\"==\"-L\" exit /b 1\r\n\
             if \"%1\"==\"-C\" (findstr /C:\"%2 %3 %4 %5 %6 %7 %8\" \"{rules_str}\" >nul 2>&1 & exit /b %ERRORLEVEL%)\r\n\
             if \"%1\"==\"-I\" (echo %2 %4 %5 %6 %7 %8 %9>>\"{rules_str}\" & exit /b 0)\r\n\
             exit /b 0"
        ),
    );
    let missing_bin = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();
    let paths = HardeningPaths {
        docker_service_candidates: Vec::new(),
        docker_dropin_dir: dir.path().join("docker.service.d"),
        iptables_bin: fake_v4.to_string_lossy().into_owned(),
        ip6tables_bin: missing_bin.clone(),
        ufw_bin: missing_bin.clone(),
        systemctl_bin: missing_bin,
        skip_host_firewall_cmds: false,
        state_dir: Some(state_dir),
    };
    let cfg = build_config(&[]);
    let sem = Arc::new(Semaphore::new(1));

    let req = HostSecurityHardeningRequest {
        dry_run: false,
        lock_down_exposed_internal_services: true,
        restrict_k8s_control_ports_to_lan: true,
        ..Default::default()
    };

    // Pass 1 inserts parent jumps.
    let r1 = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        req,
        false,
        true,
        false,
        &paths,
    )
    .await;
    assert!(matches!(
        r1,
        AgentResponse::HostSecurityHardeningResult(ref r)
            if r.internal_services_locked_down && r.k8s_control_ports_restricted
    ));

    // Pass 2 (idempotent reconciliation) MUST NOT insert duplicate `-I INPUT 1` parent jumps!
    fs::write(&log_file, "").unwrap();
    let r2 = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        req,
        false,
        true,
        false,
        &paths,
    )
    .await;
    assert!(matches!(
        r2,
        AgentResponse::HostSecurityHardeningResult(ref r)
            if r.internal_services_locked_down && r.k8s_control_ports_restricted
    ));
    let pass2_log = fs::read_to_string(&log_file).unwrap();
    assert!(
        !pass2_log.contains("-I INPUT 1"),
        "idempotent second pass must not duplicate existing INPUT jumps: {pass2_log}"
    );

    // Holding firewall semaphore forces concurrent apply to fail fast with Conflict (no partial overlap).
    let _held = sem.clone().try_acquire_owned().unwrap();
    let busy = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        req,
        false,
        true,
        false,
        &paths,
    )
    .await;
    assert!(matches!(
        busy,
        AgentResponse::Error {
            code: ErrorCode::Conflict,
            ..
        }
    ));
}

// ---------------------------------------------------------------------------
// Stage 11 Security Audit Regressions:
//   - IPv6 `ip6tables` failure propagation when IPv6 INPUT is active (all 6 firewall steps)
//   - IPv6 `xt_hashlimit` UnsupportedKernelModule stays non-fatal ONLY on SSH guard
//   - Linked `K8SAGENTS_SSH_22_GUARD` idempotency (`-j RETURN` fast-path vs legacy `-j ACCEPT` upgrade
//     vs fail-open `-j RETURN` recovery)
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_ipv6_active_error_propagation_and_linked_ssh_guard_return_fail_open() {
    let dir = TempDirGuard::new("ipv6_err_and_ssh_return");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let missing_bin = dir
        .path()
        .join("missing-bin")
        .to_string_lossy()
        .into_owned();

    // Fake IPv4 iptables that succeeds cleanly on all hardening operations.
    let fake_v4_ok = write_temp_script(
        dir.path(),
        "fake-v4-ok",
        "case \"$1\" in\n\
           -S) echo \"-P INPUT ACCEPT\"; exit 0 ;;\n\
           -L) if [ \"$2\" = \"INPUT\" ] || [ \"$2\" = \"DOCKER-USER\" ]; then exit 0; else exit 1; fi ;;\n\
           -C) exit 1 ;;\n\
           *) exit 0 ;;\n\
         esac",
        "if \"%1\"==\"-S\" (echo -P INPUT ACCEPT & exit /b 0)\r\n\
         if \"%1\"==\"-L\" (if \"%2\"==\"INPUT\" (exit /b 0) else if \"%2\"==\"DOCKER-USER\" (exit /b 0) else (exit /b 1))\r\n\
         if \"%1\"==\"-C\" exit /b 1\r\n\
         exit /b 0",
    );

    // Fake IPv6 ip6tables where `-L INPUT -n` succeeds (proving IPv6 netfilter IS active!),
    // while every mutation (`-N`, `-F`, `-A`, `-I`) fails with a hard netlink/permission error.
    let fake_v6_fail = write_temp_script(
        dir.path(),
        "fake-v6-fail",
        "case \"$1\" in\n\
           -L) if [ \"$2\" = \"INPUT\" ]; then exit 0; else exit 1; fi ;;\n\
           -C) exit 1 ;;\n\
           *) echo \"ip6tables: permission denied on netlink socket\" >&2; exit 4 ;;\n\
         esac",
        "if \"%1\"==\"-L\" (if \"%2\"==\"INPUT\" (exit /b 0) else (exit /b 1))\r\n\
         if \"%1\"==\"-C\" exit /b 1\r\n\
         echo ip6tables: permission denied on netlink socket 1>&2\r\n\
         exit /b 4",
    );

    let fail_paths = HardeningPaths {
        docker_service_candidates: Vec::new(),
        docker_dropin_dir: dir.path().join("docker.service.d"),
        iptables_bin: fake_v4_ok.to_string_lossy().into_owned(),
        ip6tables_bin: fake_v6_fail.to_string_lossy().into_owned(),
        ufw_bin: missing_bin.clone(),
        systemctl_bin: missing_bin.clone(),
        skip_host_firewall_cmds: false,
        state_dir: Some(state_dir.clone()),
    };
    let cfg = build_config(&[("AGENT_STATE_DIR", &state_dir.to_string_lossy())]);
    let sem = Arc::new(Semaphore::new(1));

    let resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        HostSecurityHardeningRequest {
            dry_run: false,
            close_docker_tcp_2375: true,
            restrict_redis_6379_to_local_and_lan: true,
            ensure_lan_safe_host_firewall: true,
            lock_down_exposed_internal_services: true,
            restrict_k8s_control_ports_to_lan: true,
            throttle_ssh_port_22_bruteforce: true,
        },
        false,
        true,
        false,
        &fail_paths,
    )
    .await;
    let rep = match resp {
        AgentResponse::HostSecurityHardeningResult(r) => r,
        other => panic!("expected HostSecurityHardeningResult, got {other:?}"),
    };
    assert!(rep.firewall_safe_active);
    assert!(
        !rep.docker_tcp_2375_closed,
        "ip6tables failure must fail docker_tcp_2375_closed: {:?}",
        rep.steps
    );
    assert!(
        !rep.redis_6379_restricted,
        "ip6tables failure must fail redis_6379_restricted: {:?}",
        rep.steps
    );
    assert!(
        !rep.internal_services_locked_down,
        "ip6tables failure must fail internal_services_locked_down: {:?}",
        rep.steps
    );
    assert!(
        !rep.k8s_control_ports_restricted,
        "ip6tables failure must fail k8s_control_ports_restricted: {:?}",
        rep.steps
    );
    assert!(
        !rep.ssh_port_22_throttled,
        "ip6tables hard error must fail ssh_port_22_throttled: {:?}",
        rep.steps
    );
    for step_name in [
        "close_docker_tcp_2375_firewall",
        "restrict_redis_6379_to_local_and_lan",
        "lock_down_local_8765",
        "lock_down_exposed_internal_services",
        "restrict_k8s_control_ports_to_lan",
        "throttle_ssh_port_22_bruteforce",
    ] {
        let step = rep
            .steps
            .iter()
            .find(|s| s.step == step_name)
            .unwrap_or_else(|| panic!("missing step {step_name}"));
        assert_eq!(
            step.status, "error",
            "step {step_name} must be error on active ip6tables failure: {step:?}"
        );
        assert!(
            step.detail.contains("ip6tables"),
            "step {step_name} detail must surface ip6tables failure: {step:?}"
        );
    }

    // IPv6 `xt_hashlimit` UnsupportedKernelModule stays non-fatal ONLY for `K8SAGENTS_SSH_22_GUARD`.
    let fake_v6_no_hashlimit = write_temp_script(
        dir.path(),
        "fake-v6-no-hashlimit",
        "case \"$*\" in\n\
           *hashlimit*) echo \"ip6tables: No chain/target/match by that name.\" >&2; exit 1 ;;\n\
         esac\n\
         case \"$1\" in\n\
           -L) if [ \"$2\" = \"INPUT\" ]; then exit 0; else exit 1; fi ;;\n\
           -C) exit 1 ;;\n\
           *) exit 0 ;;\n\
         esac",
        "set \"FIRST=%~1\"\r\n\
         set \"SECOND=%~2\"\r\n\
         :loop\r\n\
         if \"%~1\"==\"\" goto done\r\n\
         if /I \"%~1\"==\"hashlimit\" (echo ip6tables: No chain/target/match by that name. 1>&2 & exit /b 1)\r\n\
         shift\r\n\
         goto loop\r\n\
         :done\r\n\
         if \"%FIRST%\"==\"-L\" (if \"%SECOND%\"==\"INPUT\" (exit /b 0) else (exit /b 1))\r\n\
         if \"%FIRST%\"==\"-C\" exit /b 1\r\n\
         exit /b 0",
    );
    let ssh_v6_unsup_paths = HardeningPaths {
        ip6tables_bin: fake_v6_no_hashlimit.to_string_lossy().into_owned(),
        ..fail_paths.clone()
    };
    let ssh_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        HostSecurityHardeningRequest {
            dry_run: false,
            throttle_ssh_port_22_bruteforce: true,
            ..Default::default()
        },
        false,
        true,
        false,
        &ssh_v6_unsup_paths,
    )
    .await;
    match ssh_resp {
        AgentResponse::HostSecurityHardeningResult(r) => {
            assert!(
                r.ssh_port_22_throttled,
                "IPv6 xt_hashlimit UnsupportedKernelModule must remain non-fatal: {:?}",
                r.steps
            );
            let step = r
                .steps
                .iter()
                .find(|s| s.step == "throttle_ssh_port_22_bruteforce")
                .unwrap();
            assert_eq!(step.status, "applied");
            assert!(step.detail.contains("ip6tables skipped (xt_hashlimit)"));
        }
        other => panic!("expected HostSecurityHardeningResult, got {other:?}"),
    }

    // Already-linked `K8SAGENTS_SSH_22_GUARD` with legacy `-j ACCEPT` MUST re-stage to `-j RETURN`,
    // and when re-staging fails on an already-linked chain it MUST fail-open with `-j RETURN` (never `-j ACCEPT`).
    let linked_log = dir.path().join("ssh_linked_failopen.log");
    let linked_str = linked_log.to_string_lossy().into_owned();
    let fake_v4_linked_fail = write_temp_script(
        dir.path(),
        "fake-v4-linked-fail",
        &format!(
            "echo \"$*\" >> \"{linked_str}\"\n\
             case \"$*\" in\n\
               *hashlimit*) echo \"iptables: No chain/target/match by that name.\" >&2; exit 1 ;;\n\
             esac\n\
             case \"$1\" in\n\
               -S) if [ \"$2\" = \"INPUT\" ]; then echo \"-P INPUT ACCEPT\"; else echo \"-A {HARDENING_CHAIN_SSH_22_GUARD} -m hashlimit --hashlimit-above 12/min -j DROP\"; echo \"-A {HARDENING_CHAIN_SSH_22_GUARD} -j ACCEPT\"; fi; exit 0 ;;\n\
               -L) exit 0 ;;\n\
               -C) exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{linked_str}\"\r\n\
             set \"FIRST=%~1\"\r\n\
             set \"SECOND=%~2\"\r\n\
             :loop2\r\n\
             if \"%~1\"==\"\" goto done2\r\n\
             if /I \"%~1\"==\"hashlimit\" (echo iptables: No chain/target/match by that name. 1>&2 & exit /b 1)\r\n\
             shift\r\n\
             goto loop2\r\n\
             :done2\r\n\
             if \"%FIRST%\"==\"-S\" (if \"%SECOND%\"==\"INPUT\" (echo -P INPUT ACCEPT & exit /b 0) else (echo -A {HARDENING_CHAIN_SSH_22_GUARD} -m hashlimit --hashlimit-above 12/min -j DROP & echo -A {HARDENING_CHAIN_SSH_22_GUARD} -j ACCEPT & exit /b 0))\r\n\
             exit /b 0"
        ),
    );
    let linked_paths = HardeningPaths {
        iptables_bin: fake_v4_linked_fail.to_string_lossy().into_owned(),
        ip6tables_bin: missing_bin,
        ..fail_paths
    };
    let linked_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        HostSecurityHardeningRequest {
            dry_run: false,
            throttle_ssh_port_22_bruteforce: true,
            ..Default::default()
        },
        false,
        true,
        false,
        &linked_paths,
    )
    .await;
    assert!(matches!(
        linked_resp,
        AgentResponse::HostSecurityHardeningResult(ref r) if !r.ssh_port_22_throttled
    ));
    let linked_transcript = fs::read_to_string(&linked_log).unwrap();
    assert!(
        linked_transcript.contains(&format!("-A {HARDENING_CHAIN_SSH_22_GUARD} -j RETURN")),
        "linked SSH guard fail-open must restore -j RETURN: {linked_transcript}"
    );
    assert!(
        !linked_transcript.contains("-j ACCEPT"),
        "linked SSH guard fail-open MUST NEVER emit -j ACCEPT: {linked_transcript}"
    );

    // Pure chain plan invariant: ALL 6 chain builders emit ZERO `-j ACCEPT`, emit `-j RETURN` for
    // every pass-through rule, and emit canonical `RELATED,ESTABLISHED` (never `ESTABLISHED,RELATED`).
    let all_plans = [
        build_docker_2375_chain_plan(true),
        build_redis_6379_chain_plan(true),
        build_local_8765_chain_plan(true),
        build_internal_svc_v4_chain_plan(true, false),
        build_internal_svc_v4_chain_plan(true, true),
        build_internal_svc_v6_chain_plan(true, false),
        build_internal_svc_v6_chain_plan(true, true),
        build_k8s_plane_v4_chain_plan(false),
        build_k8s_plane_v4_chain_plan(true),
        build_k8s_plane_v6_chain_plan(false),
        build_k8s_plane_v6_chain_plan(true),
    ];
    for plan in &all_plans {
        assert_eq!(plan.drop_rule, vec!["-j", "DROP"]);
        for rule in &plan.accept_rules {
            let joined = rule.join(" ");
            assert!(
                joined.ends_with("-j RETURN"),
                "chain {} rule must end in -j RETURN: {joined}",
                plan.chain_name
            );
            assert!(
                !joined.contains("ACCEPT"),
                "chain {} rule must NEVER contain ACCEPT: {joined}",
                plan.chain_name
            );
            assert!(
                !joined.contains("ESTABLISHED,RELATED"),
                "chain {} rule must use canonical RELATED,ESTABLISHED: {joined}",
                plan.chain_name
            );
        }
    }
    for (is_v6, state_fb) in [(false, false), (false, true), (true, false), (true, true)] {
        let rules = build_ssh_22_guard_rules(is_v6, state_fb);
        assert_eq!(rules.last().unwrap(), &vec!["-j", "RETURN"]);
        for rule in &rules {
            let joined = rule.join(" ");
            assert!(
                !joined.contains("ACCEPT"),
                "SSH guard rule must NEVER contain ACCEPT: {joined}"
            );
            assert!(
                !joined.contains("ESTABLISHED,RELATED"),
                "SSH guard rule must use canonical RELATED,ESTABLISHED: {joined}"
            );
        }
    }

    // Already-linked `K8SAGENTS_SSH_22_GUARD` with canonical `-j RETURN` takes idempotent fast-path (zero `-F` flush)!
    let fast_log = dir.path().join("ssh_linked_fastpath.log");
    let fast_str = fast_log.to_string_lossy().into_owned();
    let fake_v4_fast = write_temp_script(
        dir.path(),
        "fake-v4-ssh-fastpath",
        &format!(
            "echo \"$*\" >> \"{fast_str}\"\n\
             case \"$1\" in\n\
               -S) if [ \"$2\" = \"INPUT\" ]; then echo \"-P INPUT ACCEPT\"; else echo \"-A {HARDENING_CHAIN_SSH_22_GUARD} -m hashlimit --hashlimit-above 12/min -j DROP\"; echo \"-A {HARDENING_CHAIN_SSH_22_GUARD} -j RETURN\"; fi; exit 0 ;;\n\
               *) exit 0 ;;\n\
             esac"
        ),
        &format!(
            "echo %*>>\"{fast_str}\"\r\n\
             if \"%1\"==\"-S\" (if \"%2\"==\"INPUT\" (echo -P INPUT ACCEPT & exit /b 0) else (echo -A {HARDENING_CHAIN_SSH_22_GUARD} -m hashlimit --hashlimit-above 12/min -j DROP & echo -A {HARDENING_CHAIN_SSH_22_GUARD} -j RETURN & exit /b 0))\r\n\
             exit /b 0"
        ),
    );
    let fast_paths = HardeningPaths {
        iptables_bin: fake_v4_fast.to_string_lossy().into_owned(),
        ..linked_paths
    };
    let fast_resp = apply_host_security_hardening_with_paths(
        &cfg.sysops,
        &sem,
        HostSecurityHardeningRequest {
            dry_run: false,
            throttle_ssh_port_22_bruteforce: true,
            ..Default::default()
        },
        false,
        true,
        false,
        &fast_paths,
    )
    .await;
    assert!(matches!(
        fast_resp,
        AgentResponse::HostSecurityHardeningResult(ref r) if r.ssh_port_22_throttled
    ));
    let fast_transcript = fs::read_to_string(&fast_log).unwrap();
    assert!(
        !fast_transcript.contains(&format!("-F {HARDENING_CHAIN_SSH_22_GUARD}")),
        "already-active -j RETURN SSH guard must take idempotent fast-path with zero -F flush: {fast_transcript}"
    );
}
