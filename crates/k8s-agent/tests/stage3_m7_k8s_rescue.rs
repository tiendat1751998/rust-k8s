#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
#[cfg(feature = "test-support")]
use std::collections::HashMap;
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::net::{Ipv4Addr, TcpListener};
#[cfg(feature = "test-support")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "test-support")]
use std::sync::Arc;
#[cfg(feature = "test-support")]
use std::time::{Duration, Instant};

use chrono::Utc;
#[cfg(feature = "test-support")]
use common::{
    AgentCommand, InspectK8sNodeHealthRequest, RpcRequest, RpcResponse, TunnelFrame,
    generate_ca_cert,
};
use common::{
    AgentResponse, ErrorCode, K8sCertHealthStatus, K8sCriContainerSummary, K8sDiagnosticFinding,
    K8sFindingCode, K8sFindingSeverity, K8sPkiCertStatus, K8sPortProbe, K8sRemediationAction,
    K8sServiceStatus, K8sSwapEntry, MAX_K8S_RESCUE_FINDINGS, MAX_K8S_RESCUE_STATIC_PODS,
    MAX_K8S_RESCUE_SWAP_ENTRIES, RemediateK8sNodeRequest, ValidatedUnitName,
};
#[cfg(feature = "test-support")]
use k8s_agent::config::AgentConfig;
use k8s_agent::config::K8sRescueAgentConfig;
use k8s_agent::config::k8s_rescue::{
    DEFAULT_K8S_PKI_DIR, DEFAULT_K8S_VAR_LIB_DIR, parse_allowed_k8s_remediations,
    parse_crictl_endpoint, parse_k8s_rescue_abs_dir,
};
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::host_ops::validate_systemd_unit_policy;
#[cfg(feature = "test-support")]
use k8s_agent::k8s_rescue::{
    K8sRescueOverrides, inspect_k8s_node_health_with_overrides, remediate_k8s_node_with_overrides,
};
use k8s_agent::k8s_rescue::{
    build_diagnostic_findings, classify_cert_status, evaluate_disk_check, inspect::FindingsInput,
    parse_crictl_ps_output, parse_proc_swaps, parse_systemctl_show_output, remediate_k8s_node,
};
#[cfg(feature = "test-support")]
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use tokio::task::JoinSet;
#[cfg(feature = "test-support")]
use uuid::Uuid;

#[cfg(feature = "test-support")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-support")]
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

#[cfg(feature = "test-support")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
        .expect("rustc must compile test shim binary");
    assert!(
        out.status.success(),
        "rustc shim `{name}` compilation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

fn empty_k8s_rescue_cfg() -> K8sRescueAgentConfig {
    K8sRescueAgentConfig {
        allowed_remediations: BTreeSet::new(),
        pki_dir: PathBuf::from(DEFAULT_K8S_PKI_DIR),
        var_lib_dir: PathBuf::from(DEFAULT_K8S_VAR_LIB_DIR),
        crictl_endpoint: None,
    }
}

#[cfg(feature = "test-support")]
fn cfg_map<'a>(pairs: &[(&'a str, &'a str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[cfg(feature = "test-support")]
fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa", "_m7btest_"),
        "99887766554433221100aabbcc"
    )
}

#[cfg(feature = "test-support")]
fn synthetic_aws_key() -> String {
    format!("{}{}", concat!("AK", "IA"), "IOSFODNN7M7BEXMP")
}

#[cfg(feature = "test-support")]
fn synthetic_pg_dsn() -> String {
    format!(
        "{}://{}:{}@10.20.30.40:5432/prod_db",
        concat!("post", "gres"),
        "svc_k8s",
        concat!("M7bPass", "99!")
    )
}

#[test]
fn class1_config_parses_defaults_allowlist_and_rejects_invalid_values() {
    let allowed_empty = parse_allowed_k8s_remediations(None).unwrap();
    assert!(allowed_empty.is_empty());

    let pki_default =
        parse_k8s_rescue_abs_dir(None, DEFAULT_K8S_PKI_DIR, "AGENT_K8S_PKI_DIR").unwrap();
    assert_eq!(pki_default.to_string_lossy(), DEFAULT_K8S_PKI_DIR);

    let var_default =
        parse_k8s_rescue_abs_dir(None, DEFAULT_K8S_VAR_LIB_DIR, "AGENT_K8S_VAR_LIB_DIR").unwrap();
    assert_eq!(var_default.to_string_lossy(), DEFAULT_K8S_VAR_LIB_DIR);
    assert_eq!(parse_crictl_endpoint(None).unwrap(), None);

    let parsed_all = parse_allowed_k8s_remediations(Some(
        "restart_kubelet, restart_containerd, restart_etcd, disable_swap, prune_dead_containers, renew_kubeadm_certs, restart_kubelet"
            .to_owned(),
    ))
    .unwrap();
    assert_eq!(parsed_all.len(), 6);
    assert!(parsed_all.contains("restart_kubelet"));
    assert!(parsed_all.contains("renew_kubeadm_certs"));
    assert_eq!(
        parse_crictl_endpoint(Some("unix:///run/containerd/containerd.sock".to_owned()))
            .unwrap()
            .as_deref(),
        Some("unix:///run/containerd/containerd.sock")
    );

    assert!(
        parse_allowed_k8s_remediations(Some("restart_kubelet,wipe_cluster".to_owned())).is_err()
    );

    for bad_path in [
        "relative/pki",
        "/etc/kubernetes/../pki",
        "   ",
        "/etc/pki\0evil",
    ] {
        assert!(
            parse_k8s_rescue_abs_dir(
                Some(bad_path.to_owned()),
                DEFAULT_K8S_PKI_DIR,
                "AGENT_K8S_PKI_DIR",
            )
            .is_err()
        );
    }

    for bad_ep in [
        "http://127.0.0.1:2375",
        "unix://relative.sock",
        "unix:///run/../containerd.sock",
        "unix:///run/with space.sock",
    ] {
        assert!(
            parse_crictl_endpoint(Some(bad_ep.to_owned())).is_err(),
            "endpoint `{bad_ep}` must fail"
        );
    }
}

#[test]
fn class1_parsers_proc_swaps_crictl_ps_systemctl_and_disk_pressure() {
    let mut swaps_raw = String::from("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
    for i in 0..40 {
        swaps_raw.push_str(&format!("/swap/file_{i}\tfile\t2048\t128\t-2\n"));
    }
    let swaps = parse_proc_swaps(&swaps_raw);
    assert_eq!(swaps.len(), MAX_K8S_RESCUE_SWAP_ENTRIES);
    assert_eq!(swaps[0].filename, "/swap/file_0");
    assert_eq!(swaps[0].size_bytes, 2048 * 1024);
    assert_eq!(swaps[0].used_bytes, 128 * 1024);
    assert_eq!(swaps[0].priority, -2);

    let svc_active =
        parse_systemctl_show_output("kubelet.service", "loaded\nactive\nrunning\n", None);
    assert!(svc_active.installed);
    assert_eq!(svc_active.active_state, "active");
    assert_eq!(svc_active.sub_state, "running");

    let svc_missing = parse_systemctl_show_output(
        "etcd.service",
        "LoadState=not-found\nActiveState=inactive\nSubState=dead\n",
        None,
    );
    assert!(!svc_missing.installed);
    assert_eq!(svc_missing.active_state, "inactive");

    let low_disk = evaluate_disk_check("/var/lib/kubelet", 1_000, 300);
    assert!(!low_disk.pressure);
    let warn_disk = evaluate_disk_check("/var/lib/kubelet", 1_000, 150);
    assert!(warn_disk.pressure);
    assert!(warn_disk.used_pct >= 85.0);

    let mut cri_entries = Vec::new();
    cri_entries.push(serde_json::json!({
        "id": "ctr_api_dead",
        "state": "CONTAINER_EXITED",
        "createdAt": "1700000000000000000",
        "metadata": { "name": "kube-apiserver" },
        "labels": {
            "io.kubernetes.pod.name": "kube-apiserver-node1",
            "io.kubernetes.pod.namespace": "kube-system"
        }
    }));
    cri_entries.push(serde_json::json!({
        "id": "ctr_app_ok",
        "state": "CONTAINER_RUNNING",
        "metadata": { "name": "web" },
        "labels": {
            "io.kubernetes.pod.name": "web-7b8d",
            "io.kubernetes.pod.namespace": "default"
        }
    }));
    for i in 0..140 {
        cri_entries.push(serde_json::json!({
            "id": format!("ctr_extra_{i:03}"),
            "state": "CONTAINER_RUNNING",
            "metadata": { "name": format!("sidecar-{i:03}") },
            "labels": { "io.kubernetes.pod.namespace": "default" }
        }));
    }
    let raw_cri = serde_json::json!({ "containers": cri_entries }).to_string();
    let parsed_cri = parse_crictl_ps_output(&raw_cri).unwrap();
    assert_eq!(parsed_cri.len(), MAX_K8S_RESCUE_STATIC_PODS);
    assert!(parsed_cri[0].is_control_plane);
    assert_eq!(parsed_cri[0].id, "ctr_api_dead");
}

#[test]
fn class1_classify_cert_status_and_findings_rules_are_deterministic() {
    let now = Utc::now();
    assert_eq!(
        classify_cert_status(now + chrono::Duration::days(45), now).1,
        K8sCertHealthStatus::Ok
    );
    assert_eq!(
        classify_cert_status(now + chrono::Duration::days(15), now).1,
        K8sCertHealthStatus::ExpiringSoon
    );
    assert_eq!(
        classify_cert_status(now + chrono::Duration::days(3), now).1,
        K8sCertHealthStatus::Critical
    );
    assert_eq!(
        classify_cert_status(now - chrono::Duration::seconds(60), now).1,
        K8sCertHealthStatus::Expired
    );

    // Worker node without apiserver/etcd should NOT alert on closed 6443/2379.
    let worker_healthy = build_diagnostic_findings(FindingsInput {
        services: &[
            K8sServiceStatus {
                unit: "kubelet.service".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                installed: true,
                detail: None,
            },
            K8sServiceStatus {
                unit: "containerd.service".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                installed: true,
                detail: None,
            },
        ],
        ports: &[
            K8sPortProbe {
                port: 6443,
                label: "kube-apiserver".into(),
                listening: false,
                error: Some("refused".into()),
            },
            K8sPortProbe {
                port: 2379,
                label: "etcd".into(),
                listening: false,
                error: Some("refused".into()),
            },
            K8sPortProbe {
                port: 10250,
                label: "kubelet".into(),
                listening: true,
                error: None,
            },
        ],
        swaps: &[],
        disk_checks: &[],
        crictl_available: true,
        crictl_error: None,
        static_pods: &[],
        pki_dir_present: true,
        pki_dir_err: None,
        pki_certs: &[],
        journal_errors: &[],
    });
    assert_eq!(worker_healthy.len(), 1);
    assert_eq!(worker_healthy[0].code, K8sFindingCode::NodeHealthy);
    assert_eq!(worker_healthy[0].severity, K8sFindingSeverity::Info);

    // Unhealthy control-plane node produces prioritized deterministic remediation suggestions.
    let cp_findings: Vec<K8sDiagnosticFinding> = build_diagnostic_findings(FindingsInput {
        services: &[
            K8sServiceStatus {
                unit: "kubelet.service".into(),
                active_state: "failed".into(),
                sub_state: "failed".into(),
                installed: true,
                detail: None,
            },
            K8sServiceStatus {
                unit: "containerd.service".into(),
                active_state: "inactive".into(),
                sub_state: "dead".into(),
                installed: true,
                detail: None,
            },
            K8sServiceStatus {
                unit: "etcd.service".into(),
                active_state: "inactive".into(),
                sub_state: "dead".into(),
                installed: true,
                detail: None,
            },
        ],
        ports: &[
            K8sPortProbe {
                port: 6443,
                label: "kube-apiserver".into(),
                listening: false,
                error: Some("conn refused".into()),
            },
            K8sPortProbe {
                port: 10250,
                label: "kubelet".into(),
                listening: false,
                error: Some("conn refused".into()),
            },
        ],
        swaps: &[K8sSwapEntry {
            filename: "/swapfile".into(),
            swap_type: "file".into(),
            size_bytes: 1024,
            used_bytes: 512,
            priority: -2,
        }],
        disk_checks: &[evaluate_disk_check("/var/lib/kubelet", 1000, 50)],
        crictl_available: true,
        crictl_error: None,
        static_pods: &[K8sCriContainerSummary {
            id: "dead_api_1".into(),
            name: "kube-apiserver-cp1".into(),
            namespace: "kube-system".into(),
            state: "CONTAINER_EXITED".into(),
            is_control_plane: true,
            created_at: None,
        }],
        pki_dir_present: true,
        pki_dir_err: None,
        pki_certs: &[K8sPkiCertStatus {
            file_name: "apiserver.crt".into(),
            subject: "CN=kube-apiserver".into(),
            not_after: Some(now - chrono::Duration::days(1)),
            days_remaining: Some(-1),
            status: K8sCertHealthStatus::Expired,
        }],
        journal_errors: &[],
    });
    assert!(cp_findings.len() <= MAX_K8S_RESCUE_FINDINGS);
    assert_eq!(cp_findings[0].severity, K8sFindingSeverity::Critical);
    assert!(
        cp_findings
            .iter()
            .any(|f| f.code == K8sFindingCode::KubeletInactive
                && f.suggested_action == Some(K8sRemediationAction::RestartKubelet))
    );
    assert!(
        cp_findings
            .iter()
            .any(|f| f.code == K8sFindingCode::SwapActive
                && f.suggested_action == Some(K8sRemediationAction::DisableSwap))
    );
    assert!(
        cp_findings
            .iter()
            .any(|f| f.code == K8sFindingCode::DiskPressure
                && f.suggested_action
                    == Some(K8sRemediationAction::PruneDeadContainers {
                        include_unused_images: true
                    }))
    );
    assert!(
        cp_findings
            .iter()
            .any(|f| f.code == K8sFindingCode::ControlPlanePodUnhealthy
                && f.suggested_action
                    == Some(K8sRemediationAction::PruneDeadContainers {
                        include_unused_images: false
                    }))
    );
    assert!(
        cp_findings
            .iter()
            .any(|f| f.code == K8sFindingCode::PkiCertExpired
                && f.suggested_action
                    == Some(K8sRemediationAction::RenewKubeadmCerts { dry_run: false }))
    );
}

#[tokio::test]
async fn class2_remediate_fails_closed_when_allowlist_empty_and_enforces_systemd_policy() {
    let cfg_empty = empty_k8s_rescue_cfg();
    let allowed_systemd = vec![
        "kubelet.service".to_owned(),
        "containerd.service".to_owned(),
    ];

    for action in [
        K8sRemediationAction::RestartKubelet,
        K8sRemediationAction::RestartContainerd,
        K8sRemediationAction::RestartEtcd,
        K8sRemediationAction::DisableSwap,
        K8sRemediationAction::PruneDeadContainers {
            include_unused_images: true,
        },
        K8sRemediationAction::RenewKubeadmCerts { dry_run: true },
    ] {
        let resp = remediate_k8s_node(
            RemediateK8sNodeRequest { action },
            &cfg_empty,
            &allowed_systemd,
        )
        .await;
        match resp {
            AgentResponse::Error { code, message } => {
                assert_eq!(
                    code,
                    ErrorCode::Forbidden,
                    "expected Forbidden for {action:?}"
                );
                assert!(message.contains("AGENT_ALLOWED_K8S_REMEDIATIONS"));
            }
            other => panic!("expected Forbidden for {action:?}, got {other:?}"),
        }
    }

    // Even if restart_kubelet is enabled in AGENT_ALLOWED_K8S_REMEDIATIONS, AGENT_ALLOWED_SYSTEMD_UNITS must ALSO permit kubelet.service.
    let mut cfg_restart = cfg_empty.clone();
    cfg_restart
        .allowed_remediations
        .insert("restart_kubelet".into());
    let resp = remediate_k8s_node(
        RemediateK8sNodeRequest {
            action: K8sRemediationAction::RestartKubelet,
        },
        &cfg_restart,
        &["nginx.service".to_owned()],
    )
    .await;
    assert!(matches!(
        resp,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // Permanent denylist rejects openssh-daemon even if configured in allowed_systemd_units.
    let unit = ValidatedUnitName::parse("openssh-daemon.service").unwrap();
    let policy_res = validate_systemd_unit_policy(&unit, &["openssh-daemon.service".to_owned()]);
    assert!(matches!(policy_res, Err((ErrorCode::Forbidden, _))));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_inspect_pki_scan_handles_missing_dir_symlinks_ignores_keys_and_classifies_dynamic_certs()
 {
    let tmp = TempDirGuard::new("m7b_pki_scan");
    let missing_pki = tmp.path().join("missing_pki");
    let mut cfg = empty_k8s_rescue_cfg();
    cfg.pki_dir = missing_pki;
    cfg.var_lib_dir = tmp.path().to_path_buf();

    let ovr = K8sRescueOverrides {
        systemctl_bin: Some("nonexistent_systemctl_m7b".into()),
        journalctl_bin: Some("nonexistent_journalctl_m7b".into()),
        crictl_bin: Some("nonexistent_crictl_m7b".into()),
        probe_ports: Some(Vec::new()),
        ..Default::default()
    };
    let resp = inspect_k8s_node_health_with_overrides(
        InspectK8sNodeHealthRequest { journal_lines: 10 },
        tmp.path(),
        tmp.path(),
        &cfg,
        Some(&ovr),
    )
    .await;
    match resp {
        AgentResponse::K8sNodeHealth(snap) => {
            assert!(!snap.pki_dir_present);
            assert!(!snap.crictl_available);
            assert!(
                snap.findings
                    .iter()
                    .any(|f| f.code == K8sFindingCode::PkiDirMissing)
            );
            assert!(
                snap.findings
                    .iter()
                    .any(|f| f.code == K8sFindingCode::CrictlUnavailable)
            );
        }
        other => panic!("expected K8sNodeHealth when PKI dir & CLIs missing, got {other:?}"),
    }

    // Populate PKI dir with dynamic X.509 certs, *.key file, invalid .crt, and symlink outside.
    let pki_dir = tmp.path().join("pki");
    let etcd_sub = pki_dir.join("etcd");
    fs::create_dir_all(&etcd_sub).unwrap();

    let warn_cert = generate_ca_cert("kube-apiserver", 20).unwrap();
    fs::write(pki_dir.join("apiserver.crt"), warn_cert.cert_pem.as_bytes()).unwrap();

    let critical_cert = generate_ca_cert("front-proxy-client", 9).unwrap();
    fs::write(
        pki_dir.join("front-proxy.crt"),
        critical_cert.cert_pem.as_bytes(),
    )
    .unwrap();

    let soon_exp_cert = generate_ca_cert("etcd-peer", 2).unwrap();
    fs::write(etcd_sub.join("peer.crt"), soon_exp_cert.cert_pem.as_bytes()).unwrap();

    fs::write(
        pki_dir.join("corrupt.crt"),
        b"not-a-valid-x509-certificate\n",
    )
    .unwrap();
    fs::write(
        pki_dir.join("apiserver.key"),
        format!(
            "{}-KEY-MATERIAL-SHOULD-NEVER-BE-OPENED\n",
            concat!("SYNTH", "ETIC")
        ),
    )
    .unwrap();

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside.crt");
        fs::write(&outside, warn_cert.cert_pem.as_bytes()).unwrap();
        std::os::unix::fs::symlink(&outside, pki_dir.join("symlinked.crt")).unwrap();
    }

    cfg.pki_dir = pki_dir;
    let ovr_future = K8sRescueOverrides {
        now_override: Some(Utc::now() + chrono::Duration::days(4)),
        ..ovr
    };
    let resp2 = inspect_k8s_node_health_with_overrides(
        InspectK8sNodeHealthRequest { journal_lines: 10 },
        tmp.path(),
        tmp.path(),
        &cfg,
        Some(&ovr_future),
    )
    .await;
    match resp2 {
        AgentResponse::K8sNodeHealth(snap) => {
            assert!(snap.pki_dir_present);
            let names: Vec<&str> = snap
                .pki_certs
                .iter()
                .map(|c| c.file_name.as_str())
                .collect();
            assert!(
                !names.contains(&"apiserver.key"),
                "*.key MUST NOT be scanned"
            );
            assert!(!names.contains(&"symlinked.crt"), "symlink MUST be skipped");
            let api = snap
                .pki_certs
                .iter()
                .find(|c| c.file_name == "apiserver.crt")
                .unwrap();
            assert_eq!(api.status, K8sCertHealthStatus::ExpiringSoon);
            let fp = snap
                .pki_certs
                .iter()
                .find(|c| c.file_name == "front-proxy.crt")
                .unwrap();
            assert_eq!(fp.status, K8sCertHealthStatus::Critical);
            let peer = snap
                .pki_certs
                .iter()
                .find(|c| c.file_name == "etcd/peer.crt")
                .unwrap();
            assert_eq!(peer.status, K8sCertHealthStatus::Expired);
            let bad = snap
                .pki_certs
                .iter()
                .find(|c| c.file_name == "corrupt.crt")
                .unwrap();
            assert_eq!(bad.status, K8sCertHealthStatus::Invalid);
        }
        other => panic!("expected K8sNodeHealth with parsed PKI certs, got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_timeout_reaps_child_and_redacts_secrets_in_stdout_and_stderr() {
    let tmp = TempDirGuard::new("m7b_timeout_redact");
    let tok = synthetic_agent_token();
    let aws = synthetic_aws_key();
    let dsn = synthetic_pg_dsn();

    let sleeper_src = r#"
fn main() {
    std::thread::sleep(std::time::Duration::from_secs(10));
}
"#;
    let sleeper_bin = compile_rust_shim(tmp.path(), "sleeper_shim", sleeper_src);
    let sleeper_str = sleeper_bin.to_string_lossy().into_owned();

    let leak_src = format!(
        r#"
fn main() {{
    let tok = "{tok}";
    let aws = "{aws}";
    let dsn = "{dsn}";
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "fail") || args.iter().any(|a| a == "check-expiration") {{
        eprintln!("ERR token={{tok}} aws={{aws}} dsn={{dsn}}");
        std::process::exit(1);
    }}
    println!("LOG token={{tok}} aws={{aws}} dsn={{dsn}}");
}}
"#
    );
    let leak_bin = compile_rust_shim(tmp.path(), "leak_shim", &leak_src);
    let leak_str = leak_bin.to_string_lossy().into_owned();

    let mut cfg = empty_k8s_rescue_cfg();
    cfg.pki_dir = tmp.path().join("no_pki");
    cfg.var_lib_dir = tmp.path().to_path_buf();
    cfg.allowed_remediations.insert("disable_swap".into());

    // Timeout on inspect + remediate aborts promptly (<2s) -> UpstreamTimeout.
    let ovr_timeout = K8sRescueOverrides {
        systemctl_bin: Some(sleeper_str.clone()),
        swapoff_bin: Some(sleeper_str),
        probe_ports: Some(Vec::new()),
        inspect_timeout: Some(Duration::from_millis(120)),
        remediate_timeout: Some(Duration::from_millis(120)),
        ..Default::default()
    };
    let t0 = Instant::now();
    let insp_to = inspect_k8s_node_health_with_overrides(
        InspectK8sNodeHealthRequest::default(),
        tmp.path(),
        tmp.path(),
        &cfg,
        Some(&ovr_timeout),
    )
    .await;
    assert!(t0.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        insp_to,
        AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            ..
        }
    ));

    let t1 = Instant::now();
    let rem_to = remediate_k8s_node_with_overrides(
        RemediateK8sNodeRequest {
            action: K8sRemediationAction::DisableSwap,
        },
        &cfg,
        &[],
        Some(&ovr_timeout),
    )
    .await;
    assert!(t1.elapsed() < Duration::from_secs(2));
    assert!(matches!(
        rem_to,
        AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            ..
        }
    ));

    // Secrets in journalctl stdout and failing kubeadm stderr are completely redacted.
    cfg.allowed_remediations
        .insert("renew_kubeadm_certs".into());
    let ovr_leak = K8sRescueOverrides {
        systemctl_bin: Some("nonexistent_sys".into()),
        journalctl_bin: Some(leak_str.clone()),
        crictl_bin: Some("nonexistent_cri".into()),
        kubeadm_bin: Some(leak_str),
        probe_ports: Some(Vec::new()),
        ..Default::default()
    };
    let insp_leak = inspect_k8s_node_health_with_overrides(
        InspectK8sNodeHealthRequest { journal_lines: 5 },
        tmp.path(),
        tmp.path(),
        &cfg,
        Some(&ovr_leak),
    )
    .await;
    let json_insp = serde_json::to_string(&insp_leak).unwrap();
    assert!(!json_insp.contains(&tok));
    assert!(!json_insp.contains(&aws));
    assert!(!json_insp.contains("M7bPass"));
    assert!(json_insp.contains("[REDACTED]"));

    let rem_leak = remediate_k8s_node_with_overrides(
        RemediateK8sNodeRequest {
            action: K8sRemediationAction::RenewKubeadmCerts { dry_run: true },
        },
        &cfg,
        &[],
        Some(&ovr_leak),
    )
    .await;
    match rem_leak {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InternalError);
            assert!(!message.contains(&tok));
            assert!(!message.contains(&aws));
            assert!(!message.contains("M7bPass"));
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected redacted InternalError, got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_dispatcher_wire_roundtrip_end_to_end_inspect_remediate_and_concurrency() {
    let tmp = TempDirGuard::new("m7b_e2e");
    let proc_dir = tmp.path().join("proc");
    let pki_dir = tmp.path().join("pki");
    let log_file = tmp.path().join("shim_calls.log");
    fs::create_dir_all(&proc_dir).unwrap();
    fs::create_dir_all(&pki_dir).unwrap();
    fs::write(
        proc_dir.join("swaps"),
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swapfile\t\t\t\tfile\t\t1048576\t\t4096\t\t-2\n",
    )
    .unwrap();
    let api_cert = generate_ca_cert("kube-apiserver", 15).unwrap();
    fs::write(pki_dir.join("apiserver.crt"), api_cert.cert_pem.as_bytes()).unwrap();

    // Real TCP port probe targets: one live ephemeral listener ("kubelet") + one closed port ("kube-apiserver").
    let live_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let live_port = live_listener.local_addr().unwrap().port();
    let dead_port = {
        let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        dead.local_addr().unwrap().port()
    };

    let log_esc = log_file.to_string_lossy().replace('\\', "\\\\");
    let sys_src = format!(
        r#"
use std::io::Write;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open("{log_esc}").unwrap();
    writeln!(f, "systemctl {{}}", args.join(" ")).unwrap();
    if args.first().map(String::as_str) == Some("show") {{
        let unit = args.last().map(String::as_str).unwrap_or("");
        match unit {{
            "kubelet.service" => println!("loaded\ninactive\ndead"),
            "containerd.service" => println!("loaded\nactive\nrunning"),
            "etcd.service" => println!("not-found\ninactive\ndead"),
            _ => println!("not-found\ninactive\ndead"),
        }}
    }}
}}
"#
    );
    let jrn_src = r#"
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "kubelet.service") && args.iter().any(|a| a == "-p") {
        // Return empty for priority query to exercise fallback `-n` invocation!
        return;
    }
    println!("Dec 04 kubelet[1234]: E1204 apiserver connection refused");
}
"#;
    let cri_src = format!(
        r##"
use std::io::Write;
const PS_JSON: &str = r#"{{"containers":[
    {{"id":"run_ctr_1","state":"CONTAINER_RUNNING","metadata":{{"name":"coredns"}},"labels":{{"io.kubernetes.pod.name":"coredns-1","io.kubernetes.pod.namespace":"kube-system"}}}},
    {{"id":"dead_api_1","state":"CONTAINER_EXITED","metadata":{{"name":"kube-apiserver"}},"labels":{{"io.kubernetes.pod.name":"kube-apiserver-cp1","io.kubernetes.pod.namespace":"kube-system"}}}},
    {{"id":"dead_worker_2","state":"CONTAINER_EXITED","metadata":{{"name":"busybox"}},"labels":{{"io.kubernetes.pod.name":"job-2","io.kubernetes.pod.namespace":"default"}}}}
]}}"#;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open("{log_esc}").unwrap();
    writeln!(f, "crictl {{}}", args.join(" ")).unwrap();
    if args.iter().any(|a| a == "ps") {{
        println!("{{}}", PS_JSON);
    }} else if args.iter().any(|a| a == "rm") {{
        println!("removed containers");
    }} else if args.iter().any(|a| a == "rmi") {{
        println!("pruned unused images");
    }}
}}
"##
    );
    let kubeadm_src = format!(
        r#"
use std::io::Write;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open("{log_esc}").unwrap();
    writeln!(f, "kubeadm {{}}", args.join(" ")).unwrap();
    if args.ends_with(&["check-expiration".to_owned()]) {{
        println!("apiserver 15d remaining");
    }} else {{
        println!("all certificates renewed");
    }}
}}
"#
    );
    let swapoff_src = format!(
        r#"
use std::io::Write;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open("{log_esc}").unwrap();
    writeln!(f, "swapoff {{}}", args.join(" ")).unwrap();
}}
"#
    );

    let bin_sys = compile_rust_shim(tmp.path(), "fake_systemctl", &sys_src);
    let bin_jrn = compile_rust_shim(tmp.path(), "fake_journalctl", jrn_src);
    let bin_cri = compile_rust_shim(tmp.path(), "fake_crictl", &cri_src);
    let bin_kadm = compile_rust_shim(tmp.path(), "fake_kubeadm", &kubeadm_src);
    let bin_swap = compile_rust_shim(tmp.path(), "fake_swapoff", &swapoff_src);

    let secrets_path = tmp.path().join("secrets.env");
    fs::write(&secrets_path, "").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&secrets_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let ws = Uuid::new_v4();
    let auth_tok = format!("{}{ws}_m7btok", concat!("k8sa", "_"));
    let cfg = AgentConfig::from_vars(cfg_map(&[
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", &auth_tok),
        ("AGENT_HOSTNAME", "edge-m7b-e2e"),
        ("AGENT_SECRETS_ENV_PATH", &secrets_path.to_string_lossy()),
        ("AGENT_PROC_ROOT", &proc_dir.to_string_lossy()),
        ("AGENT_ROOT_MOUNT", &tmp.path().to_string_lossy()),
        ("AGENT_K8S_PKI_DIR", &pki_dir.to_string_lossy()),
        ("AGENT_K8S_VAR_LIB_DIR", &tmp.path().to_string_lossy()),
        (
            "AGENT_ALLOWED_SYSTEMD_UNITS",
            "kubelet.service,containerd.service",
        ),
        (
            "AGENT_ALLOWED_K8S_REMEDIATIONS",
            "restart_kubelet,disable_swap,prune_dead_containers,renew_kubeadm_certs",
        ),
        (
            "AGENT_CRICTL_ENDPOINT",
            "unix:///run/containerd/containerd.sock",
        ),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ]))
    .unwrap();

    let mut dispatcher = AgentDispatcher::from_config(&cfg);
    dispatcher.k8s_rescue_overrides = Some(K8sRescueOverrides {
        systemctl_bin: Some(bin_sys.to_string_lossy().into_owned()),
        journalctl_bin: Some(bin_jrn.to_string_lossy().into_owned()),
        crictl_bin: Some(bin_cri.to_string_lossy().into_owned()),
        kubeadm_bin: Some(bin_kadm.to_string_lossy().into_owned()),
        swapoff_bin: Some(bin_swap.to_string_lossy().into_owned()),
        probe_ports: Some(vec![
            (dead_port, "kube-apiserver".to_owned()),
            (live_port, "kubelet".to_owned()),
        ]),
        ..Default::default()
    });
    let dispatcher = Arc::new(dispatcher);
    let (tx, _rx) = mpsc::channel(8);

    // 1. TunnelFrame wire round-trip for InspectK8sNodeHealth.
    let req_bytes = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::InspectK8sNodeHealth(InspectK8sNodeHealthRequest { journal_lines: 10 }),
        auth: None,
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded = TunnelFrame::decode(&req_bytes)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    let resp = dispatcher.handle_command(1, decoded.cmd, tx.clone()).await;
    let wire_resp = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: decoded.id,
        resp,
    })
    .unwrap()
    .encode()
    .unwrap();
    let final_resp = TunnelFrame::decode(&wire_resp)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    match final_resp.resp {
        AgentResponse::K8sNodeHealth(snap) => {
            assert!(snap.swap_active);
            assert!(snap.crictl_available);
            assert!(snap.pki_dir_present);
            assert_eq!(snap.ports.len(), 2);
            assert!(!snap.ports[0].listening);
            assert!(snap.ports[1].listening);
            assert_eq!(snap.pki_certs[0].status, K8sCertHealthStatus::ExpiringSoon);
            assert!(snap.journal_tails.iter().any(|t| !t.lines.is_empty()));
            assert!(
                snap.findings
                    .iter()
                    .any(|f| f.code == K8sFindingCode::KubeletInactive)
            );
            assert!(
                snap.findings
                    .iter()
                    .any(|f| f.code == K8sFindingCode::SwapActive)
            );
            assert!(
                snap.findings
                    .iter()
                    .any(|f| f.code == K8sFindingCode::ControlPlanePodUnhealthy)
            );
        }
        other => panic!("expected K8sNodeHealth snapshot, got {other:?}"),
    }

    // 2. DisableSwap + RestartKubelet + PruneDeadContainers + RenewKubeadmCerts (dry_run vs apply).
    let r_swap = dispatcher
        .handle_command(
            2,
            AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
                action: K8sRemediationAction::DisableSwap,
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(r_swap, AgentResponse::K8sNodeRemediation(res) if res.succeeded && !res.dry_run)
    );

    let r_kube = dispatcher
        .handle_command(
            3,
            AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
                action: K8sRemediationAction::RestartKubelet,
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(r_kube, AgentResponse::K8sNodeRemediation(res) if res.succeeded));

    let r_prune = dispatcher
        .handle_command(
            4,
            AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
                action: K8sRemediationAction::PruneDeadContainers {
                    include_unused_images: true,
                },
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(r_prune, AgentResponse::K8sNodeRemediation(res) if res.succeeded && res.summary.contains("2 exited"))
    );

    let r_dry = dispatcher
        .handle_command(
            5,
            AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
                action: K8sRemediationAction::RenewKubeadmCerts { dry_run: true },
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(r_dry, AgentResponse::K8sNodeRemediation(res) if res.succeeded && res.dry_run)
    );

    let r_renew = dispatcher
        .handle_command(
            6,
            AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
                action: K8sRemediationAction::RenewKubeadmCerts { dry_run: false },
            }),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(r_renew, AgentResponse::K8sNodeRemediation(res) if res.succeeded && !res.dry_run)
    );

    let logged = fs::read_to_string(&log_file).unwrap();
    assert!(logged.contains("swapoff -a"));
    assert!(logged.contains("systemctl restart kubelet.service"));
    assert!(logged.contains("crictl --runtime-endpoint unix:///run/containerd/containerd.sock rm dead_api_1 dead_worker_2"));
    assert!(
        !logged.contains("rm run_ctr_1") && !logged.contains(" -f "),
        "must NEVER remove running containers or use -f:\n{logged}"
    );
    assert!(
        logged.contains(
            "crictl --runtime-endpoint unix:///run/containerd/containerd.sock rmi --prune"
        )
    );
    assert!(logged.contains("kubeadm certs check-expiration"));
    assert!(logged.contains("kubeadm certs renew all"));

    // 3. Concurrent JoinSet inspection calls.
    let mut set = JoinSet::new();
    for sid in 10..18_u64 {
        let d = Arc::clone(&dispatcher);
        let t = tx.clone();
        set.spawn(async move {
            d.handle_command(
                sid,
                AgentCommand::InspectK8sNodeHealth(InspectK8sNodeHealthRequest::default()),
                t,
            )
            .await
        });
    }
    while let Some(joined) = set.join_next().await {
        assert!(matches!(joined.unwrap(), AgentResponse::K8sNodeHealth(_)));
    }
    drop(live_listener);
}
