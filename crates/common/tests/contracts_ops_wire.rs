#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, DomainError, ErrorCode, RpcRequest, RpcResponse, TunnelFrame,
    ValidatedUnitName,
};
use uuid::Uuid;

#[test]
fn host_baseline_snapshot_canonical_sha256_excludes_captured_at_and_bounds_maps() {
    use chrono::Duration as ChronoDuration;
    use common::{
        AgentTokenRotatedAck, CaptureHostBaselineRequest, HostBaselineSnapshot,
        MAX_HOST_BASELINE_SYSCTL_KEYS, MAX_HOST_BASELINE_SYSTEMD_UNITS, RpcResponse,
    };
    use std::collections::BTreeMap;

    let mut sysctl_a = BTreeMap::new();
    sysctl_a.insert("net.ipv4.ip_forward".to_owned(), "1".to_owned());
    sysctl_a.insert("fs.file-max".to_owned(), "2097152".to_owned());

    let mut sysctl_b = BTreeMap::new();
    sysctl_b.insert("fs.file-max".to_owned(), "2097152".to_owned());
    sysctl_b.insert("net.ipv4.ip_forward".to_owned(), "1".to_owned());

    let mut units_a = BTreeMap::new();
    units_a.insert("docker.service".to_owned(), "active".to_owned());
    units_a.insert("containerd.service".to_owned(), "active".to_owned());

    let t1 = Utc::now();
    let snap1 = HostBaselineSnapshot {
        kernel_release: "6.8.0-45-generic".to_owned(),
        os_arch: "x86_64".to_owned(),
        sysctl: sysctl_a,
        systemd_units: units_a.clone(),
        docker_server_version: Some("27.1.1".to_owned()),
        docker_storage_driver: Some("overlay2".to_owned()),
        docker_cgroup_driver: Some("systemd".to_owned()),
        fim_files: BTreeMap::new(),
        wildcard_listeners: Vec::new(),
        privileged_containers: Vec::new(),
        captured_at: t1,
    };
    let snap2 = HostBaselineSnapshot {
        kernel_release: "6.8.0-45-generic".to_owned(),
        os_arch: "x86_64".to_owned(),
        sysctl: sysctl_b,
        systemd_units: units_a,
        docker_server_version: Some("27.1.1".to_owned()),
        docker_storage_driver: Some("overlay2".to_owned()),
        docker_cgroup_driver: Some("systemd".to_owned()),
        fim_files: BTreeMap::new(),
        wildcard_listeners: Vec::new(),
        privileged_containers: Vec::new(),
        captured_at: t1 + ChronoDuration::seconds(300),
    };

    let hash1 = snap1.canonical_sha256_hex().unwrap();
    let hash2 = snap2.canonical_sha256_hex().unwrap();
    assert_eq!(hash1.len(), 64);
    assert_eq!(hash1, hash2, "canonical hash must ignore captured_at");

    let mut snap_mutated = snap2.clone();
    snap_mutated
        .sysctl
        .insert("net.ipv4.ip_forward".to_owned(), "0".to_owned());
    assert_ne!(hash1, snap_mutated.canonical_sha256_hex().unwrap());

    // Round-trip CaptureHostBaseline & HostBaseline through tunnel framing
    let cmd_req = RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::CaptureHostBaseline(CaptureHostBaselineRequest {
            include_docker: true,
        }),
        auth: None,
    };
    let encoded = TunnelFrame::encode_rpc_request(&cmd_req).unwrap();
    let decoded = TunnelFrame::decode(&encoded.encode().unwrap())
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    assert!(matches!(
        decoded.cmd,
        AgentCommand::CaptureHostBaseline(CaptureHostBaselineRequest {
            include_docker: true
        })
    ));

    let resp = RpcResponse {
        id: cmd_req.id,
        resp: AgentResponse::HostBaseline(snap1.clone()),
    };
    let resp_roundtrip: RpcResponse =
        serde_json::from_str(&serde_json::to_string(&resp).unwrap()).unwrap();
    assert_eq!(resp_roundtrip, resp);

    let ack_resp = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::AgentTokenRotated(AgentTokenRotatedAck {
            applied: true,
            persisted_path: Some("/etc/k8s-agent/token".to_owned()),
            message: "rotated".to_owned(),
        }),
    };
    let ack_roundtrip: RpcResponse =
        serde_json::from_str(&serde_json::to_string(&ack_resp).unwrap()).unwrap();
    assert_eq!(ack_roundtrip, ack_resp);

    // Reject > 64 sysctl entries and > 64 systemd units
    let mut too_many_sysctl = snap1.clone();
    for idx in 0..=MAX_HOST_BASELINE_SYSCTL_KEYS {
        too_many_sysctl
            .sysctl
            .insert(format!("k.{idx}"), "1".to_owned());
    }
    assert!(too_many_sysctl.validate().is_err());

    let mut too_many_units = snap1;
    for idx in 0..=MAX_HOST_BASELINE_SYSTEMD_UNITS {
        too_many_units
            .systemd_units
            .insert(format!("svc-{idx}.service"), "active".to_owned());
    }
    assert!(too_many_units.validate().is_err());
}

#[test]
fn rotate_agent_token_command_redacts_debug_and_normal_json_and_roundtrips_wire_frame() {
    use common::RotateAgentTokenRequest;
    use secrecy::{ExposeSecret, SecretString};

    let secret_raw = format!(
        "{}{}",
        concat!("k8sa", "_super_secret_"),
        "rotated_token_999"
    );
    let cmd = AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
        new_token: SecretString::from(secret_raw.clone()),
        grace_secs: 3600,
    });

    let dbg_out = format!("{cmd:?}");
    assert!(!dbg_out.contains(&secret_raw));

    let plain_json = serde_json::to_string(&cmd).unwrap();
    assert!(!plain_json.contains(&secret_raw));
    assert!(plain_json.contains("[REDACTED]"));

    let rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd,
        auth: None,
    };
    let wire_frame = TunnelFrame::encode_rpc_request(&rpc).unwrap();
    let wire_bytes = wire_frame.encode().unwrap();
    let decoded = TunnelFrame::decode(&wire_bytes)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    match decoded.cmd {
        AgentCommand::RotateAgentToken(req) => {
            assert_eq!(req.new_token.expose_secret(), secret_raw.as_str());
            assert_eq!(req.grace_secs, 3600);
        }
        _ => panic!("expected RotateAgentToken"),
    }

    for bad_grace in [0_u64, 59, 86_401] {
        let bad = RotateAgentTokenRequest {
            new_token: SecretString::from(secret_raw.clone()),
            grace_secs: bad_grace,
        };
        assert!(bad.validate().is_err(), "grace {bad_grace} must fail");
    }
    for ok_grace in [60_u64, 86_400] {
        let ok = RotateAgentTokenRequest {
            new_token: SecretString::from(secret_raw.clone()),
            grace_secs: ok_grace,
        };
        assert!(ok.validate().is_ok(), "grace {ok_grace} must pass");
    }
    assert!(
        RotateAgentTokenRequest {
            new_token: SecretString::from("[REDACTED]".to_owned()),
            grace_secs: 300,
        }
        .validate()
        .is_err()
    );
    assert!(
        RotateAgentTokenRequest {
            new_token: SecretString::from("   ".to_owned()),
            grace_secs: 300,
        }
        .validate()
        .is_err()
    );
}

#[test]
fn pki_inspect_pem_certificates_extracts_subject_issuer_and_dates() {
    use common::pki::{
        P256SigningKey, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
        inspect_pem_certificates, sign_agent_leaf_cert, verify_agent_csr,
    };
    use common::{NodeId, WorkspaceId};

    let ca = generate_ca_cert("devsecops-test-ca", 30).unwrap();
    let ws = WorkspaceId::new_v4();
    let node = NodeId::new_v4();
    let key = P256SigningKey::generate().unwrap();
    let spiffe = format_node_spiffe_uri(ws, node);
    let csr = generate_agent_csr(&key, "node-01", &spiffe).unwrap();
    let verified = verify_agent_csr(&csr).unwrap();
    let (leaf_pem, signed_meta) =
        sign_agent_leaf_cert(&ca.cert_pem, &ca.key_pem, &verified, ws, node, 7).unwrap();

    let combined_pem = format!("{}\n{}", ca.cert_pem, leaf_pem);
    let certs = inspect_pem_certificates(combined_pem.as_bytes()).unwrap();
    assert_eq!(certs.len(), 2);
    assert!(!certs[0].serial.is_empty());
    assert!(certs[0].subject.contains("devsecops-test-ca"));
    assert!(certs[1].issuer.contains("devsecops-test-ca"));
    assert_eq!(certs[1].serial, signed_meta.serial);
    assert!(certs[1].not_after > certs[1].not_before);
}

#[test]
fn pg_ha_wire_contracts_validate_secret_ref_pg_data_dir_wait_secs_and_roundtrip() {
    use common::{
        AgentCommand, AgentResponse, InspectPgReplicationRequest, PgReplicaPeerStat,
        PgReplicationSnapshot, PromotePgStandbyRequest, PromotePgStandbyResult, SecretRefName,
    };

    // 1. SecretRefName MUST reject raw PostgreSQL DSNs (secrets never cross the wire).
    assert!(
        SecretRefName::parse(concat!("postgres", "://user:pass@10.0.0.1:5432/postgres")).is_err()
    );
    assert!(SecretRefName::parse("postgresql://localhost/db").is_err());
    assert!(
        serde_json::from_str::<InspectPgReplicationRequest>(concat!(
            r#"{"dsn_secret_ref":"postgres"#,
            r#"://user:pass@host/db"}"#,
        ))
        .is_err()
    );
    let dsn = SecretRefName::parse("env:PG_REPL_DSN").unwrap();

    let inspect = AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
        dsn_secret_ref: dsn.clone(),
    });
    let rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd: inspect,
        auth: None,
    };
    let wire = TunnelFrame::encode_rpc_request(&rpc)
        .unwrap()
        .encode()
        .unwrap();
    let decoded = TunnelFrame::decode(&wire)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    match decoded.cmd {
        AgentCommand::InspectPgReplication(inner) => {
            assert_eq!(inner.dsn_secret_ref.as_str(), "env:PG_REPL_DSN");
        }
        other => panic!("expected InspectPgReplication, got {other:?}"),
    }

    // 2. Promote validation: wait_secs 5..=120 and safe absolute pg_data_dir <= 512 chars.
    let valid_promote = PromotePgStandbyRequest {
        dsn_secret_ref: dsn.clone(),
        pg_data_dir: Some("/var/lib/postgresql/16/main".to_owned()),
        wait_secs: 30,
    };
    valid_promote.validate().unwrap();

    for bad_wait in [0_u16, 4, 121] {
        let mut bad = valid_promote.clone();
        bad.wait_secs = bad_wait;
        assert!(bad.validate().is_err(), "wait_secs={bad_wait} must fail");
    }
    for bad_dir in [
        "relative/pg/data".to_owned(),
        "/var/lib/../etc".to_owned(),
        "/var/lib/pg\0data".to_owned(),
        "/var/lib/pg\ndata".to_owned(),
        format!("/{}", "a".repeat(512)),
    ] {
        let mut bad = valid_promote.clone();
        bad.pg_data_dir = Some(bad_dir.clone());
        assert!(bad.validate().is_err(), "pg_data_dir={bad_dir:?} must fail");
    }

    let promote_wire = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::PromotePgStandby(valid_promote),
        auth: None,
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded_promote = TunnelFrame::decode(&promote_wire)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    assert!(matches!(
        decoded_promote.cmd,
        AgentCommand::PromotePgStandby(_)
    ));

    // 3. Reject > 32 replica peer stats across RPC decode and roundtrip valid responses.
    let snap = PgReplicationSnapshot {
        is_in_recovery: false,
        pg_version: "16.4".to_owned(),
        current_or_receive_lsn: "0/16B2D80".to_owned(),
        replay_lsn: Some("0/16B2D80".to_owned()),
        replay_lag_bytes: 0,
        wal_receiver_status: None,
        replicas: vec![PgReplicaPeerStat {
            application_name: "standby-01".to_owned(),
            client_addr: Some("10.0.1.12".to_owned()),
            state: "streaming".to_owned(),
            sync_state: "async".to_owned(),
            replay_lag_bytes: 1024,
        }],
        captured_at: Utc::now(),
    };
    let snap_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::PgReplication(snap.clone()),
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded_snap = TunnelFrame::decode(&snap_wire)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    assert_eq!(
        decoded_snap.resp,
        AgentResponse::PgReplication(snap.clone())
    );

    let mut too_many_peers = snap;
    too_many_peers.replicas = (0..33)
        .map(|i| PgReplicaPeerStat {
            application_name: format!("standby-{i}"),
            client_addr: None,
            state: "streaming".to_owned(),
            sync_state: "async".to_owned(),
            replay_lag_bytes: 0,
        })
        .collect();
    let too_many_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::PgReplication(too_many_peers),
    })
    .unwrap()
    .encode()
    .unwrap();
    assert!(
        TunnelFrame::decode(&too_many_wire)
            .unwrap()
            .decode_rpc_response()
            .is_err()
    );

    let promoted = PromotePgStandbyResult {
        promoted: true,
        post_promote_in_recovery: false,
        timeline_or_lsn: Some("0/1700000".to_owned()),
        message: "promoted".to_owned(),
    };
    let promoted_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::PgStandbyPromoted(promoted.clone()),
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded_promoted = TunnelFrame::decode(&promoted_wire)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    assert_eq!(
        decoded_promoted.resp,
        AgentResponse::PgStandbyPromoted(promoted)
    );
}

#[test]
fn k8s_rescue_contracts_validate_bounds_four_eyes_denylist_and_roundtrip_wire_frames() {
    use common::k8s_rescue::{
        InspectK8sNodeHealthRequest, K8sCertHealthStatus, K8sCriContainerSummary,
        K8sDiagnosticFinding, K8sDiskCheck, K8sFindingCode, K8sFindingSeverity, K8sJournalTail,
        K8sNodeHealthSnapshot, K8sNodeRemediationResult, K8sPkiCertStatus, K8sPortProbe,
        K8sRemediationAction, K8sServiceStatus, K8sSwapEntry, RemediateK8sNodeRequest,
        is_permanently_denied_systemd_unit,
    };

    // 1. K8sRemediationAction allowlist names, 4-Eyes policy, serde tag & deny_unknown_fields.
    let cases = [
        (
            K8sRemediationAction::RestartKubelet,
            "restart_kubelet",
            false,
            r#"{"kind":"restart_kubelet"}"#,
        ),
        (
            K8sRemediationAction::RestartContainerd,
            "restart_containerd",
            false,
            r#"{"kind":"restart_containerd"}"#,
        ),
        (
            K8sRemediationAction::RestartEtcd,
            "restart_etcd",
            true,
            r#"{"kind":"restart_etcd"}"#,
        ),
        (
            K8sRemediationAction::DisableSwap,
            "disable_swap",
            false,
            r#"{"kind":"disable_swap"}"#,
        ),
        (
            K8sRemediationAction::PruneDeadContainers {
                include_unused_images: false,
            },
            "prune_dead_containers",
            true,
            r#"{"kind":"prune_dead_containers"}"#,
        ),
        (
            K8sRemediationAction::PruneDeadContainers {
                include_unused_images: true,
            },
            "prune_dead_containers",
            true,
            r#"{"kind":"prune_dead_containers","include_unused_images":true}"#,
        ),
        (
            K8sRemediationAction::RenewKubeadmCerts { dry_run: true },
            "renew_kubeadm_certs",
            false,
            r#"{"kind":"renew_kubeadm_certs","dry_run":true}"#,
        ),
        (
            K8sRemediationAction::RenewKubeadmCerts { dry_run: false },
            "renew_kubeadm_certs",
            true,
            r#"{"kind":"renew_kubeadm_certs"}"#,
        ),
    ];
    for (action, allowlist, four_eyes, raw_json) in cases {
        assert_eq!(action.as_allowlist_name(), allowlist);
        assert_eq!(action.requires_four_eyes(), four_eyes);
        let parsed: K8sRemediationAction = serde_json::from_str(raw_json).unwrap();
        assert_eq!(parsed, action);
        let roundtrip: K8sRemediationAction =
            serde_json::from_str(&serde_json::to_string(&action).unwrap()).unwrap();
        assert_eq!(roundtrip, action);
    }
    assert!(
        serde_json::from_str::<K8sRemediationAction>(
            r#"{"kind":"restart_kubelet","extra":"nope"}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<RemediateK8sNodeRequest>(
            r#"{"action":{"kind":"restart_kubelet"},"extra":1}"#
        )
        .is_err()
    );

    // 2. InspectK8sNodeHealthRequest defaults to 50 and validates 1..=50.
    let def_req: InspectK8sNodeHealthRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(def_req.journal_lines, 50);
    def_req.validate().unwrap();
    for bad_lines in [0_u16, 51, 200] {
        let bad = InspectK8sNodeHealthRequest {
            journal_lines: bad_lines,
        };
        assert!(bad.validate().is_err());
        assert!(
            serde_json::from_str::<AgentCommand>(&format!(
                r#"{{"kind":"inspect_k8s_node_health","journal_lines":{bad_lines}}}"#
            ))
            .is_err()
        );
    }

    // 3. Shared systemd permanent denylist parity with agent host_ops.
    for denied in [
        "k8s-agent.service",
        "k8s-agent",
        "SSHD@0.SOCKET",
        "ssh.service",
        "openssh.service",
        "openssh-daemon.service",
        "OpenSSH-Server@prod.Device",
        "dbus.socket",
        "reboot.target",
        "poweroff.target",
        "shutdown.target",
        "halt.target",
        "systemd-journald.service",
        "systemd-udevd",
    ] {
        let unit = ValidatedUnitName::parse(denied).unwrap();
        assert!(
            is_permanently_denied_systemd_unit(&unit),
            "expected {denied} to be permanently denied"
        );
    }
    for allowed in [
        "kubelet.service",
        "containerd.service",
        "etcd.service",
        "docker.service",
        "nginx@worker1.service",
    ] {
        let unit = ValidatedUnitName::parse(allowed).unwrap();
        assert!(
            !is_permanently_denied_systemd_unit(&unit),
            "expected {allowed} to pass permanent denylist"
        );
    }

    // 4. TunnelFrame wire roundtrip for both commands & responses + redaction + bounds enforcement.
    let inspect_rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::InspectK8sNodeHealth(InspectK8sNodeHealthRequest { journal_lines: 25 }),
        auth: None,
    };
    let inspect_wire = TunnelFrame::encode_rpc_request(&inspect_rpc)
        .unwrap()
        .encode()
        .unwrap();
    let decoded_inspect = TunnelFrame::decode(&inspect_wire)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    assert!(matches!(
        decoded_inspect.cmd,
        AgentCommand::InspectK8sNodeHealth(InspectK8sNodeHealthRequest { journal_lines: 25 })
    ));

    let remediate_rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
            action: K8sRemediationAction::RenewKubeadmCerts { dry_run: true },
        }),
        auth: None,
    };
    let rem_wire = TunnelFrame::encode_rpc_request(&remediate_rpc)
        .unwrap()
        .encode()
        .unwrap();
    let decoded_rem = TunnelFrame::decode(&rem_wire)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    assert!(matches!(
        decoded_rem.cmd,
        AgentCommand::RemediateK8sNode(RemediateK8sNodeRequest {
            action: K8sRemediationAction::RenewKubeadmCerts { dry_run: true }
        })
    ));

    let syn_bearer = format!("Authorization: Bearer {}", "tok_rescue_secret_xyz");
    let mut snap = K8sNodeHealthSnapshot {
        checked_at: Utc::now(),
        services: vec![K8sServiceStatus {
            unit: "kubelet.service".to_owned(),
            active_state: "inactive".to_owned(),
            sub_state: "dead".to_owned(),
            installed: true,
            detail: Some(syn_bearer.clone()),
        }],
        ports: vec![K8sPortProbe {
            port: 10250,
            label: "kubelet".to_owned(),
            listening: false,
            error: Some("connection refused".to_owned()),
        }],
        swap_active: true,
        swap_entries: vec![K8sSwapEntry {
            filename: "/swapfile".to_owned(),
            swap_type: "file".to_owned(),
            size_bytes: 2_147_483_648,
            used_bytes: 1_048_576,
            priority: -2,
        }],
        disk_checks: vec![K8sDiskCheck {
            path: "/var/lib/kubelet".to_owned(),
            total_bytes: 100_000_000_000,
            available_bytes: 5_000_000_000,
            used_pct: 95.0,
            pressure: true,
        }],
        static_pods: vec![K8sCriContainerSummary {
            id: "ctr-1".to_owned(),
            name: "kube-apiserver-node1".to_owned(),
            namespace: "kube-system".to_owned(),
            state: "Exited".to_owned(),
            is_control_plane: true,
            created_at: Some("2026-12-04T08:00:00Z".to_owned()),
        }],
        crictl_available: true,
        crictl_error: None,
        pki_certs: vec![K8sPkiCertStatus {
            file_name: "apiserver.crt".to_owned(),
            subject: "CN=kube-apiserver".to_owned(),
            not_after: Some(Utc::now()),
            days_remaining: Some(5),
            status: K8sCertHealthStatus::Critical,
        }],
        pki_dir_present: true,
        journal_tails: vec![K8sJournalTail {
            unit: "kubelet.service".to_owned(),
            lines: vec![format!("failed handshake {syn_bearer}")],
        }],
        findings: vec![K8sDiagnosticFinding {
            code: K8sFindingCode::KubeletInactive,
            severity: K8sFindingSeverity::Critical,
            summary: "kubelet service is inactive".to_owned(),
            detail: Some(syn_bearer),
            suggested_action: Some(K8sRemediationAction::RestartKubelet),
        }],
        static_pod_diagnostics: Vec::new(),
        etcd_corruption_detail: None,
    };
    snap.redact_in_place();
    assert!(
        !serde_json::to_string(&snap)
            .unwrap()
            .contains("tok_rescue_secret_xyz")
    );

    let snap_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::K8sNodeHealth(snap.clone()),
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded_snap = TunnelFrame::decode(&snap_wire)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    assert_eq!(
        decoded_snap.resp,
        AgentResponse::K8sNodeHealth(snap.clone())
    );

    let mut bad_snap_swap = snap.clone();
    bad_snap_swap.swap_entries = (0..33)
        .map(|i| K8sSwapEntry {
            filename: format!("/dev/zram{i}"),
            swap_type: "partition".to_owned(),
            size_bytes: 1024,
            used_bytes: 0,
            priority: -1,
        })
        .collect();
    let bad_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::K8sNodeHealth(bad_snap_swap),
    })
    .unwrap()
    .encode()
    .unwrap();
    assert!(
        TunnelFrame::decode(&bad_wire)
            .unwrap()
            .decode_rpc_response()
            .is_err()
    );

    let mut bad_tail = snap;
    bad_tail.journal_tails[0].lines = (0..51).map(|i| format!("line {i}")).collect();
    assert!(bad_tail.validate().is_err());

    let mut rem_res = K8sNodeRemediationResult {
        action: K8sRemediationAction::RenewKubeadmCerts { dry_run: true },
        succeeded: true,
        dry_run: true,
        summary: "checked kubeadm cert renewal".to_owned(),
        output: format!("line1\n{}=\"top_secret_val\"", "password"),
        duration_ms: 142,
        executed_at: Utc::now(),
    };
    rem_res.redact_in_place();
    assert!(!rem_res.output.contains("top_secret_val"));
    let rem_resp_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::K8sNodeRemediation(rem_res.clone()),
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded_rem_resp = TunnelFrame::decode(&rem_resp_wire)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    assert_eq!(
        decoded_rem_resp.resp,
        AgentResponse::K8sNodeRemediation(rem_res.clone())
    );

    let bad_rem_id = Uuid::new_v4();
    let mut bad_rem = rem_res;
    bad_rem.summary = String::new();
    let bad_rem_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: bad_rem_id,
        resp: AgentResponse::K8sNodeRemediation(bad_rem),
    })
    .unwrap()
    .encode()
    .unwrap();
    let bad_rem_frame = TunnelFrame::decode(&bad_rem_wire).unwrap();
    assert!(matches!(
        bad_rem_frame.decode_rpc_response(),
        Err(DomainError::InvalidInput(_))
    ));
    let fast_err = bad_rem_frame.decode_rpc_response_or_rpc_error().unwrap();
    assert_eq!(fast_err.id, bad_rem_id);
    assert!(matches!(
        fast_err.resp,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
}

#[test]
fn stage5_m1_wire_contracts_roundtrip_and_preserve_legacy_heartbeat() {
    use common::{
        AbortHostFileWriteRequest, AppendHostFileChunkRequest, BeginHostFileWriteRequest,
        CommitHostFileWriteRequest, CreateHostDirRequest, DeleteHostPathRequest, GovernanceMode,
        HostDirListing, HostFileChunk, HostFileEntryDto, HostFileEntryKind, HostFileWriteResult,
        HostFileWriteStaged, HostScriptOutcome, ListHostDirRequest, ReadHostFileChunkRequest,
        RunHostScriptRequest, ScriptShellKind, ScriptTargetStatus, TunnelHeartbeat,
        WriteHostFileRequest,
    };

    // Legacy heartbeat JSON omitting Stage 5 M1 flags must default both to false.
    let legacy_hb: TunnelHeartbeat = serde_json::from_value(serde_json::json!({
        "agent_version": "0.1.0",
        "os_arch": "x86_64",
        "host_shell_enabled": false,
        "dropped_logs_total": 0
    }))
    .unwrap();
    assert!(!legacy_hb.script_runner_enabled);
    assert!(!legacy_hb.file_manager_enabled);
    assert_eq!(GovernanceMode::default(), GovernanceMode::TeamFourEyes);

    let upload_id = Uuid::new_v4();
    let run_id = Uuid::new_v4();
    let sha = "a".repeat(64);
    let cmds = vec![
        AgentCommand::ListHostDir(ListHostDirRequest {
            path: "/etc/nginx".into(),
        }),
        AgentCommand::ReadHostFileChunk(ReadHostFileChunkRequest {
            path: "/etc/nginx/nginx.conf".into(),
            offset: 0,
            length: 4096,
            from_end: false,
        }),
        AgentCommand::WriteHostFile(WriteHostFileRequest {
            path: "/tmp/test.conf".into(),
            content_b64: "aGVsbG8=".into(),
            expected_sha256: Some(sha.clone()),
            create_backup: true,
            mode: Some(0o644),
        }),
        AgentCommand::BeginHostFileWrite(BeginHostFileWriteRequest {
            path: "/tmp/big.conf".into(),
            total_size: 1_048_576,
            expected_sha256: None,
            create_backup: false,
            mode: Some(0o640),
        }),
        AgentCommand::AppendHostFileChunk(AppendHostFileChunkRequest {
            upload_id,
            offset: 0,
            data_b64: "aGVsbG8=".into(),
        }),
        AgentCommand::CommitHostFileWrite(CommitHostFileWriteRequest {
            upload_id,
            expected_content_sha256: Some(sha.clone()),
        }),
        AgentCommand::AbortHostFileWrite(AbortHostFileWriteRequest { upload_id }),
        AgentCommand::CreateHostDir(CreateHostDirRequest {
            path: "/tmp/newdir".into(),
            mode: Some(0o755),
        }),
        AgentCommand::DeleteHostPath(DeleteHostPathRequest {
            path: "/tmp/old.txt".into(),
            recursive: false,
        }),
        AgentCommand::RunHostScript(RunHostScriptRequest {
            run_id,
            shell: ScriptShellKind::Bash,
            script: "echo hi".into(),
            timeout_secs: 30,
            working_dir: Some("/tmp".into()),
        }),
        AgentCommand::CancelScriptRun { run_id },
    ];
    for cmd in cmds {
        let req = RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        };
        let wire = TunnelFrame::encode_rpc_request(&req)
            .unwrap()
            .encode()
            .unwrap();
        let decoded = TunnelFrame::decode(&wire)
            .unwrap()
            .decode_rpc_request()
            .unwrap();
        assert_eq!(decoded.id, req.id);
    }

    let resps = vec![
        AgentResponse::HostDirListing(HostDirListing {
            path: "/tmp".into(),
            entries: vec![HostFileEntryDto {
                name: "demo.conf".into(),
                path: "/tmp/demo.conf".into(),
                kind: HostFileEntryKind::File,
                size_bytes: 5,
                mode: 0o644,
                mode_octal: "0644".into(),
                uid: 0,
                gid: 0,
                owner: Some("root".into()),
                group: Some("root".into()),
                modified_at: Some(Utc::now()),
                is_symlink: false,
                symlink_target: None,
            }],
            truncated: false,
            total_entries: 1,
        }),
        AgentResponse::HostFileChunk(HostFileChunk {
            path: "/tmp/demo.conf".into(),
            offset: 0,
            data_b64: "aGVsbG8=".into(),
            bytes_read: 5,
            total_size: 5,
            sha256: sha.clone(),
            is_binary: false,
            eof: true,
            mode: 0o644,
            mode_octal: "0644".into(),
        }),
        AgentResponse::HostFileWritten(HostFileWriteResult {
            path: "/tmp/demo.conf".into(),
            bytes_written: 5,
            sha256: sha,
            backup_path: Some("/tmp/demo.conf.bak".into()),
            mode: 0o644,
            mode_octal: "0644".into(),
        }),
        AgentResponse::HostFileWriteStaged(HostFileWriteStaged {
            upload_id,
            path: "/tmp/big.conf".into(),
            bytes_received: 5,
            expires_at: Utc::now(),
        }),
        AgentResponse::HostScriptResult(HostScriptOutcome {
            run_id,
            status: ScriptTargetStatus::Succeeded,
            exit_code: Some(0),
            stdout: "hi\n".into(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 12,
            timed_out: false,
            cancelled: false,
        }),
    ];
    for resp in resps {
        let rpc = RpcResponse {
            id: Uuid::new_v4(),
            resp,
        };
        let wire = TunnelFrame::encode_rpc_response(&rpc)
            .unwrap()
            .encode()
            .unwrap();
        let decoded = TunnelFrame::decode(&wire)
            .unwrap()
            .decode_rpc_response()
            .unwrap();
        assert_eq!(decoded, rpc);
    }
}

#[test]
fn stage5_m2_sysops_wire_contracts_roundtrip_and_enforce_validators() {
    use common::*;

    assert_eq!(MAX_SYSOPS_OUTPUT_BYTES, 256 * 1024);
    assert_eq!(MAX_NGINX_VHOST_BYTES, 256 * 1024);
    assert_eq!(MAX_APT_UPGRADE_PACKAGES, 50);
    assert_eq!(MAX_APT_LIST_PACKAGES, 500);
    assert_eq!(MAX_FIREWALL_RULES, 256);
    assert_eq!(MAX_SYSTEMD_TIMERS, 256);
    assert_eq!(MAX_CRON_JOBS, 128);
    assert_eq!(MAX_NGINX_VHOSTS, 128);
    assert_eq!(PROTECTED_FIREWALL_TCP_PORTS, &[22, 443, 8080, 8443]);
    assert_eq!(LINUX_PF_KTHREAD, 0x0020_0000);

    // Legacy heartbeat omitting sysops_enabled must default to false.
    let legacy_hb: TunnelHeartbeat = serde_json::from_value(serde_json::json!({
        "agent_version": "0.1.0",
        "os_arch": "x86_64",
        "host_shell_enabled": false,
        "dropped_logs_total": 0
    }))
    .unwrap();
    assert!(!legacy_hb.sysops_enabled);

    // Validators: positive + negative checks.
    assert!(validate_debian_package_name("openssl").is_ok());
    assert!(validate_debian_package_name("libssl3t64:amd64").is_ok());
    assert!(validate_debian_package_name("g++").is_ok());
    for bad in ["", "a", "-evil", "--option", "foo;rm", "UPPER", "pkg:a:b"] {
        assert!(validate_debian_package_name(bad).is_err(), "pkg={bad}");
    }

    assert!(validate_managed_cron_slug("db-vacuum-01").is_ok());
    for bad in ["", "bad.slug", "-lead", "UPPER", "a/b", "a_b"] {
        assert!(validate_managed_cron_slug(bad).is_err(), "slug={bad}");
    }

    assert!(validate_cron_username("root").is_ok());
    assert!(validate_cron_username("_apt").is_ok());
    for bad in ["", "0root", "Root", "a:b", "a b"] {
        assert!(validate_cron_username(bad).is_err(), "user={bad}");
    }

    assert!(validate_cron_command(r"/usr/bin/date +\%Y-\%m-\%d").is_ok());
    for bad in ["", "echo 100%", "echo \\\\%", "echo hi\nid", "echo\0hi"] {
        assert!(validate_cron_command(bad).is_err(), "cmd={bad}");
    }

    assert!(validate_cron_schedule("*/5 0-23 1,15 * 1-5").is_ok());
    for bad in [
        "* * * *",
        "* * * * * *",
        "60 * * * *",
        "*/0 * * * *",
        "5-2 * * * *",
    ] {
        assert!(validate_cron_schedule(bad).is_err(), "sched={bad}");
    }

    assert!(validate_nginx_vhost_name("app.example.com.conf").is_ok());
    for bad in [
        "",
        ".hidden",
        "../evil",
        "a/b.conf",
        "a\\b.conf",
        "-dash.conf",
    ] {
        assert!(validate_nginx_vhost_name(bad).is_err(), "vhost={bad}");
    }

    let fp = "b".repeat(64);
    let now = Utc::now();
    let cmds = vec![
        AgentCommand::SignalHostProcess(SignalHostProcessRequest {
            pid: 4242,
            expected_start_time_ticks: 99_123,
            signal: HostProcessSignal::Sigterm,
        }),
        AgentCommand::InspectHostFirewall(InspectHostFirewallRequest {}),
        AgentCommand::AddFirewallRule(AddFirewallRuleRequest {
            action: FirewallRuleAction::Allow,
            direction: FirewallDirection::In,
            protocol: FirewallProtocol::Tcp,
            port_spec: "80".into(),
            from_cidr: Some("10.0.0.0/8".into()),
            comment: Some("web".into()),
        }),
        AgentCommand::DeleteFirewallRule(DeleteFirewallRuleRequest {
            rule_number: 2,
            expected_rule_fingerprint: fp.clone(),
        }),
        AgentCommand::ListHostPackages(ListHostPackagesRequest {}),
        AgentCommand::RefreshAptIndex(RefreshAptIndexRequest {}),
        AgentCommand::UpgradeHostPackages(UpgradeHostPackagesRequest {
            mode: AptUpgradeMode::SelectedPackages,
            packages: vec!["openssl".into(), "curl:amd64".into()],
        }),
        AgentCommand::ListHostSchedules(ListHostSchedulesRequest {}),
        AgentCommand::UpsertManagedCronJob(UpsertManagedCronJobRequest {
            slug: "nightly-clean".into(),
            schedule: "30 2 * * *".into(),
            user: "root".into(),
            command: "/usr/local/bin/clean-tmp".into(),
            enabled: true,
            comment: Some("nightly cleanup".into()),
        }),
        AgentCommand::DeleteManagedCronJob(DeleteManagedCronJobRequest {
            slug: "nightly-clean".into(),
        }),
        AgentCommand::InspectHostNginx(InspectHostNginxRequest {}),
        AgentCommand::ReadHostNginxVhost(ReadHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: Some(NginxVhostLayout::SitesAvailable),
        }),
        AgentCommand::ApplyHostNginxVhost(ApplyHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: Some(NginxVhostLayout::SitesAvailable),
            content: "server { listen 80; server_name app.local; }\n".into(),
            enabled: true,
            expected_sha256: Some(fp.clone()),
        }),
        AgentCommand::DeleteHostNginxVhost(DeleteHostNginxVhostRequest {
            name: "app.conf".into(),
            layout: Some(NginxVhostLayout::SitesAvailable),
            expected_sha256: Some(fp.clone()),
        }),
    ];
    assert_eq!(cmds.len(), 14);
    for cmd in cmds {
        let req = RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        };
        let wire = TunnelFrame::encode_rpc_request(&req)
            .unwrap()
            .encode()
            .unwrap();
        let decoded = TunnelFrame::decode(&wire)
            .unwrap()
            .decode_rpc_request()
            .unwrap();
        assert_eq!(decoded.id, req.id);
    }

    let fw_snap = HostFirewallSnapshot {
        checked_at: now,
        backend: FirewallBackend::Ufw,
        active: true,
        writable: true,
        default_incoming: Some("deny".into()),
        default_outgoing: Some("allow".into()),
        protected_tcp_ports: vec![22, 443, 8080, 8443],
        rules: vec![FirewallRuleDto {
            number: Some(1),
            action: FirewallRuleAction::Allow,
            direction: FirewallDirection::In,
            protocol: FirewallProtocol::Tcp,
            port_spec: "22".into(),
            from: "Anywhere".into(),
            to: Some("22/tcp".into()),
            interface: None,
            v6: false,
            comment: Some("SSH".into()),
            raw: "22/tcp ALLOW IN Anywhere".into(),
            rule_fingerprint: fp.clone(),
            protected: true,
        }],
        raw_ruleset: None,
        truncated: false,
    };
    let pkg_snap = HostPackagesSnapshot {
        checked_at: now,
        apt_available: true,
        upgradable: vec![HostPackageUpdateDto {
            name: "openssl".into(),
            current_version: "3.0.13-1".into(),
            candidate_version: "3.0.13-2".into(),
            arch: "amd64".into(),
            suite: "noble-security".into(),
            is_security: true,
        }],
        total_upgradable: 1,
        security_upgradable: 1,
        truncated: false,
        reboot_required: false,
        reboot_required_pkgs: Vec::new(),
    };
    let cert_dto = NginxCertStatusDto {
        cert_path: "/etc/ssl/certs/app.pem".into(),
        subject: Some("CN=app.local".into()),
        not_after: Some(now),
        days_remaining: Some(45),
        status: NginxCertHealthStatus::Ok,
    };
    let resps = vec![
        AgentResponse::HostProcessSignaled(HostProcessSignaled {
            pid: 4242,
            name: "worker".into(),
            signal: HostProcessSignal::Sigterm,
            start_time_ticks: 99_123,
            signaled_at: now,
        }),
        AgentResponse::HostFirewallSnapshot(fw_snap.clone()),
        AgentResponse::FirewallRuleMutated(FirewallRuleMutated {
            backend: FirewallBackend::Ufw,
            summary: "Rule added".into(),
            output: "Rule added\n".into(),
            snapshot: fw_snap,
        }),
        AgentResponse::HostPackagesSnapshot(pkg_snap.clone()),
        AgentResponse::HostPackagesOpResult(HostPackagesOpResult {
            mode: Some(AptUpgradeMode::SelectedPackages),
            upgraded_packages: vec!["openssl".into()],
            exit_code: 0,
            duration_ms: 1500,
            output: "upgraded openssl\n".into(),
            output_truncated: false,
            reboot_required: false,
            snapshot: pkg_snap,
        }),
        AgentResponse::HostSchedulesSnapshot(HostSchedulesSnapshot {
            checked_at: now,
            timers: vec![SystemdTimerDto {
                unit: "apt-daily.timer".into(),
                activates: "apt-daily.service".into(),
                next_run: Some("Thu 2026-12-10 06:00:00 UTC".into()),
                left: Some("6h left".into()),
                last_run: None,
                passed: None,
            }],
            cron_jobs: vec![CronJobDto {
                source_file: "/etc/cron.d/k8sagents-nightly-clean".into(),
                slug: Some("nightly-clean".into()),
                managed: true,
                enabled: true,
                schedule: "30 2 * * *".into(),
                user: "root".into(),
                command: "/usr/local/bin/clean-tmp".into(),
                comment: Some("nightly cleanup".into()),
            }],
            timers_truncated: false,
            cron_truncated: false,
        }),
        AgentResponse::ManagedCronJobDto(ManagedCronJobDto {
            slug: "nightly-clean".into(),
            file_path: "/etc/cron.d/k8sagents-nightly-clean".into(),
            schedule: "30 2 * * *".into(),
            user: "root".into(),
            command: "/usr/local/bin/clean-tmp".into(),
            enabled: true,
            comment: Some("nightly cleanup".into()),
            sha256: fp.clone(),
            updated_at: now,
        }),
        AgentResponse::HostNginxSnapshot(HostNginxSnapshot {
            checked_at: now,
            installed: true,
            active: true,
            version: Some("nginx/1.24.0".into()),
            layout: NginxVhostLayout::SitesAvailable,
            vhosts: vec![NginxVhostSummaryDto {
                name: "app.conf".into(),
                layout: NginxVhostLayout::SitesAvailable,
                path: "/etc/nginx/sites-available/app.conf".into(),
                enabled: true,
                size_bytes: 48,
                sha256: fp.clone(),
                server_names: vec!["app.local".into()],
                listens: vec!["80".into()],
                proxy_passes: vec!["http://127.0.0.1:8080".into()],
                ssl_certs: vec![cert_dto.clone()],
                modified_at: Some(now),
            }],
            truncated: false,
        }),
        AgentResponse::HostNginxVhostContent(HostNginxVhostContent {
            name: "app.conf".into(),
            layout: NginxVhostLayout::SitesAvailable,
            path: "/etc/nginx/sites-available/app.conf".into(),
            enabled: true,
            content: "server { listen 80; }\n".into(),
            sha256: fp.clone(),
            size_bytes: 22,
            server_names: vec!["app.local".into()],
            listens: vec!["80".into()],
            proxy_passes: Vec::new(),
            ssl_certs: vec![cert_dto],
        }),
        AgentResponse::HostNginxVhostApplied(HostNginxVhostApplied {
            name: "app.conf".into(),
            layout: NginxVhostLayout::SitesAvailable,
            path: "/etc/nginx/sites-available/app.conf".into(),
            enabled: true,
            change_kind: NginxRevisionChangeKind::Update,
            sha256: fp.clone(),
            previous_sha256: Some("a".repeat(64)),
            bytes_written: 22,
            test_output: "syntax is ok\n".into(),
            reloaded: true,
            applied_at: now,
        }),
        AgentResponse::HostNginxVhostDeleted(HostNginxVhostDeleted {
            name: "app.conf".into(),
            layout: NginxVhostLayout::SitesAvailable,
            path: "/etc/nginx/sites-available/app.conf".into(),
            previous_sha256: fp,
            test_output: "syntax is ok\n".into(),
            reloaded: true,
            deleted_at: now,
        }),
        AgentResponse::NginxConfigTestFailed(NginxConfigTestFailed {
            name: "app.conf".into(),
            layout: NginxVhostLayout::SitesAvailable,
            path: "/etc/nginx/sites-available/app.conf".into(),
            exit_code: 1,
            stderr: "nginx: [emerg] unexpected end of file".into(),
            rolled_back: true,
            restore_error: None,
        }),
    ];
    assert_eq!(resps.len(), 12);
    for resp in resps {
        let rpc = RpcResponse {
            id: Uuid::new_v4(),
            resp,
        };
        let wire = TunnelFrame::encode_rpc_response(&rpc)
            .unwrap()
            .encode()
            .unwrap();
        let decoded = TunnelFrame::decode(&wire)
            .unwrap()
            .decode_rpc_response()
            .unwrap();
        assert_eq!(decoded, rpc);
    }
}
