#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ContainerLiveStatsDto, ErrorCode, HostDeepTelemetrySnapshot,
    HostDiskIoDto, HostListeningPortDto, HostMountTelemetryDto, HostNicTelemetryDto,
    HostProcessTelemetryDto, HostThermalZoneDto, InspectHostDeepTelemetryRequest,
    InspectK8sClusterDiscoveryRequest, K8sClusterDiscoverySnapshot, ListSystemdUnitsRequest,
    ListeningProto, MAX_DEEP_TELEMETRY_JSON_BYTES, MAX_SYSTEMD_UNITS_JSON_BYTES, RpcRequest,
    RpcResponse, SystemdUnitSummaryDto, SystemdUnitsSnapshot, TunnelFrame, generate_ca_cert,
};
use uuid::Uuid;

fn sample_deep_telemetry() -> HostDeepTelemetrySnapshot {
    HostDeepTelemetrySnapshot {
        checked_at: Utc::now(),
        cpu_model: "AMD EPYC 7763 64-Core Processor".to_owned(),
        logical_cores: 4,
        per_core_pct: vec![12.5, 25.0, 0.0, 99.5],
        load_1m: 0.42,
        load_5m: 0.35,
        load_15m: 0.28,
        uptime_secs: 86_400,
        kernel_version: "6.8.0-49-generic".to_owned(),
        os_pretty_name: "Ubuntu 24.04.1 LTS".to_owned(),
        mem_total_bytes: 16 * 1024 * 1024 * 1024,
        mem_used_bytes: 6 * 1024 * 1024 * 1024,
        mem_available_bytes: 10 * 1024 * 1024 * 1024,
        mem_buffers_bytes: 256 * 1024 * 1024,
        mem_cached_bytes: 2 * 1024 * 1024 * 1024,
        swap_total_bytes: 4 * 1024 * 1024 * 1024,
        swap_used_bytes: 128 * 1024 * 1024,
        mounts: vec![HostMountTelemetryDto {
            device: "/dev/nvme0n1p1".to_owned(),
            mount_point: "/".to_owned(),
            fs_type: "ext4".to_owned(),
            read_only: false,
            total_bytes: 100_000_000_000,
            used_bytes: 40_000_000_000,
            available_bytes: 55_000_000_000,
            inodes_total: 6_000_000,
            inodes_used: 400_000,
        }],
        disk_io: vec![HostDiskIoDto {
            device: "nvme0n1".to_owned(),
            reads_completed: 1000,
            writes_completed: 2000,
            read_bytes: 8_192_000,
            write_bytes: 16_384_000,
            io_ms: 450,
        }],
        network_interfaces: vec![HostNicTelemetryDto {
            name: "eth0".to_owned(),
            oper_state: "up".to_owned(),
            mtu: 1500,
            speed_mbps: Some(10_000),
            rx_bytes: 1_000_000,
            tx_bytes: 2_000_000,
            rx_packets: 1000,
            tx_packets: 2000,
            rx_errs: 0,
            tx_errs: 0,
            rx_drop: 0,
            tx_drop: 0,
        }],
        listening_ports: vec![HostListeningPortDto {
            protocol: ListeningProto::Tcp,
            bind_addr: "0.0.0.0".to_owned(),
            port: 6443,
            inode: 42_001,
            pid: Some(1234),
            process_name: Some("kube-apiserver".to_owned()),
        }],
        top_processes: vec![HostProcessTelemetryDto {
            pid: 1234,
            uid: 0,
            name: "kube-apiserver".to_owned(),
            state: "S".to_owned(),
            threads: 18,
            cpu_pct: 7.5,
            rss_bytes: 512 * 1024 * 1024,
            cmdline: "kube-apiserver --authorization-mode=Node,RBAC".to_owned(),
            start_time_ticks: Some(420),
        }],
        thermal_zones: vec![HostThermalZoneDto {
            label: "x86_pkg_temp".to_owned(),
            temp_celsius: 46.5,
        }],
        containers: vec![ContainerLiveStatsDto {
            container_id: "c1234567890ab".to_owned(),
            name: "api-gw".to_owned(),
            image: "ghcr.io/example/api:1.2.3".to_owned(),
            state: "running".to_owned(),
            cpu_pct: 3.25,
            mem_usage_bytes: 64 * 1024 * 1024,
            mem_limit_bytes: 512 * 1024 * 1024,
            net_rx_bytes: 4096,
            net_tx_bytes: 8192,
            block_read_bytes: 1024,
            block_write_bytes: 2048,
            pids: 12,
        }],
        docker_available: true,
    }
}

#[test]
fn stage4_wave1a_commands_defaults_validation_and_wire_roundtrip() {
    let deep_req: InspectHostDeepTelemetryRequest = serde_json::from_str("{}").unwrap();
    assert_eq!(deep_req.process_limit, 25);
    assert!(deep_req.include_containers);
    assert!(deep_req.validate().is_ok());

    for bad_limit in [0_u16, 51, 500] {
        let req = InspectHostDeepTelemetryRequest {
            process_limit: bad_limit,
            include_containers: true,
        };
        assert_eq!(
            req.validate().unwrap_err().error_code(),
            ErrorCode::InvalidInput
        );
    }

    let units_req: ListSystemdUnitsRequest = serde_json::from_str("{}").unwrap();
    assert!(units_req.search.is_none());
    assert!((1..=300).contains(&units_req.limit));
    assert!(units_req.validate().is_ok());

    assert!(
        ListSystemdUnitsRequest {
            search: None,
            limit: 0,
        }
        .validate()
        .is_err()
    );
    assert!(
        ListSystemdUnitsRequest {
            search: None,
            limit: 301,
        }
        .validate()
        .is_err()
    );
    assert!(
        ListSystemdUnitsRequest {
            search: Some("a".repeat(129)),
            limit: 10,
        }
        .validate()
        .is_err()
    );
    assert!(
        ListSystemdUnitsRequest {
            search: Some("nginx\n--evil".to_owned()),
            limit: 10,
        }
        .validate()
        .is_err()
    );

    let stop_cmd: AgentCommand =
        serde_json::from_str(r#"{"kind":"stop_container","container_id":"web-1"}"#).unwrap();
    assert!(matches!(
        stop_cmd,
        AgentCommand::StopContainer {
            timeout_secs: 10,
            ..
        }
    ));
    let logs_cmd: AgentCommand =
        serde_json::from_str(r#"{"kind":"read_container_logs","container_id":"web-1"}"#).unwrap();
    assert!(matches!(
        logs_cmd,
        AgentCommand::ReadContainerLogs {
            tail_lines: 200,
            ..
        }
    ));

    for bad_cmd in [
        AgentCommand::StartContainer {
            container_id: "../bad".to_owned(),
        },
        AgentCommand::StopContainer {
            container_id: "web-1".to_owned(),
            timeout_secs: 0,
        },
        AgentCommand::StopContainer {
            container_id: "web-1".to_owned(),
            timeout_secs: 121,
        },
        AgentCommand::RemoveContainer {
            container_id: "-bad".to_owned(),
            force: true,
        },
        AgentCommand::ReadContainerLogs {
            container_id: "web-1".to_owned(),
            tail_lines: 0,
        },
        AgentCommand::ReadContainerLogs {
            container_id: "web-1".to_owned(),
            tail_lines: 501,
        },
    ] {
        assert_eq!(
            bad_cmd.validate().unwrap_err().error_code(),
            ErrorCode::InvalidInput,
            "expected InvalidInput for {bad_cmd:?}"
        );
    }

    for cmd in [
        AgentCommand::InspectHostDeepTelemetry(deep_req),
        AgentCommand::ListSystemdUnits(ListSystemdUnitsRequest {
            search: Some("kube".to_owned()),
            limit: 50,
        }),
        AgentCommand::InspectK8sClusterDiscovery(InspectK8sClusterDiscoveryRequest::default()),
        AgentCommand::StartContainer {
            container_id: "api-1".to_owned(),
        },
        AgentCommand::StopContainer {
            container_id: "api-1".to_owned(),
            timeout_secs: 15,
        },
        AgentCommand::RemoveContainer {
            container_id: "api-1".to_owned(),
            force: false,
        },
        AgentCommand::ReadContainerLogs {
            container_id: "api-1".to_owned(),
            tail_lines: 100,
        },
    ] {
        let req = RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        };
        let frame = TunnelFrame::encode_rpc_request(&req).unwrap();
        let bytes = frame.encode().unwrap();
        let decoded = TunnelFrame::decode(&bytes)
            .unwrap()
            .decode_rpc_request()
            .unwrap();
        assert_eq!(decoded.id, req.id);
    }
}

#[test]
fn deep_telemetry_enforces_caps_finite_floats_size_and_idempotent_redaction() {
    let mut snap = sample_deep_telemetry();
    snap.validate().unwrap();

    // Redaction scrubs synthetic secrets idempotently.
    let secret_pw = concat!("pass", "word=SuperSecret123!");
    let secret_tok = concat!("ghp_", "1234567890abcdef1234567890abcdef1234");
    snap.top_processes[0].cmdline = format!("worker --auth {secret_pw} --tok {secret_tok}");
    snap.containers[0].image = format!("registry.local/app:{secret_tok}");
    snap.redact_in_place();
    let once = snap.clone();
    snap.redact_in_place();
    assert_eq!(snap, once, "redact_in_place must be idempotent");
    assert!(!snap.top_processes[0].cmdline.contains("SuperSecret123!"));
    assert!(snap.top_processes[0].cmdline.contains("[REDACTED]"));
    assert!(!snap.containers[0].image.contains("1234567890abcdef"));

    // Wire roundtrip via RpcResponse.
    let resp = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::HostDeepTelemetry(Box::new(snap.clone())),
    };
    let frame = TunnelFrame::encode_rpc_response(&resp).unwrap();
    let decoded = frame.decode_rpc_response().unwrap();
    assert_eq!(decoded, resp);

    // NaN/Inf floats rejected.
    let mut nan_snap = snap.clone();
    nan_snap.per_core_pct.push(f32::NAN);
    assert!(nan_snap.validate().is_err());

    let mut inf_load = snap.clone();
    inf_load.load_1m = f64::INFINITY;
    assert!(inf_load.validate().is_err());

    // Collection caps enforced.
    let mut too_many_procs = snap.clone();
    too_many_procs.top_processes = vec![snap.top_processes[0].clone(); 51];
    assert!(too_many_procs.validate().is_err());

    let mut too_many_cores = snap.clone();
    too_many_cores.per_core_pct = vec![10.0; 257];
    assert!(too_many_cores.validate().is_err());

    let mut too_many_ports = snap.clone();
    too_many_ports.listening_ports = vec![snap.listening_ports[0].clone(); 129];
    assert!(too_many_ports.validate().is_err());

    // > 512 KiB serialized snapshot rejected.
    let mut huge_snap = snap;
    huge_snap.mounts = (0..64)
        .map(|i| HostMountTelemetryDto {
            device: format!("/dev/disk-{i}-{}", "x".repeat(4500)),
            mount_point: format!("/mnt/m-{i}-{}", "y".repeat(4500)),
            fs_type: "ext4".to_owned(),
            read_only: false,
            total_bytes: 1,
            used_bytes: 1,
            available_bytes: 0,
            inodes_total: 1,
            inodes_used: 0,
        })
        .collect();
    assert!(serde_json::to_vec(&huge_snap).unwrap().len() > MAX_DEEP_TELEMETRY_JSON_BYTES);
    assert!(huge_snap.validate().is_err());
}

#[test]
fn systemd_units_snapshot_validates_bounds_and_redacts() {
    let mut snap = SystemdUnitsSnapshot {
        checked_at: Utc::now(),
        total_matched: 2,
        truncated: false,
        units: vec![SystemdUnitSummaryDto {
            unit: "nginx.service".to_owned(),
            load_state: "loaded".to_owned(),
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
            description: format!(
                "Web server {}",
                concat!("token=", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc")
            ),
            denied: false,
            mutation_allowed: true,
        }],
    };
    snap.redact_in_place();
    let first = snap.clone();
    snap.redact_in_place();
    assert_eq!(snap, first);
    assert!(snap.units[0].description.contains("[REDACTED]"));
    snap.validate().unwrap();

    let mut too_many = snap.clone();
    too_many.units = vec![snap.units[0].clone(); 301];
    assert!(too_many.validate().is_err());

    let mut huge = snap;
    huge.units = (0..300)
        .map(|i| SystemdUnitSummaryDto {
            unit: format!("svc-{i}.service"),
            load_state: "loaded".to_owned(),
            active_state: "active".to_owned(),
            sub_state: "running".to_owned(),
            description: "d".repeat(1200),
            denied: false,
            mutation_allowed: false,
        })
        .collect();
    assert!(serde_json::to_vec(&huge).unwrap().len() > MAX_SYSTEMD_UNITS_JSON_BYTES);
    assert!(huge.validate().is_err());
}

#[test]
fn k8s_discovery_snapshot_accepts_valid_ca_and_rejects_any_private_key_or_token() {
    let ca = generate_ca_cert("test-k8s-discovery-ca", 30).unwrap();
    let valid = K8sClusterDiscoverySnapshot {
        checked_at: Utc::now(),
        kubeconfig_found: true,
        source_path: Some("/etc/kubernetes/kubelet.conf".to_owned()),
        api_server_url: Some("https://192.168.1.10:6443".to_owned()),
        ca_cert_pem: Some(ca.cert_pem.clone()),
        apiserver_port_listening: true,
        detected_lan_ip: Some("192.168.1.10".to_owned()),
        suggested_cluster_name: "k8s-node-01".to_owned(),
        notes: vec!["Detected local kubelet kubeconfig".to_owned()],
    };
    valid.validate().unwrap();

    // Adversarial: synthetic PRIVATE KEY header in ca_cert_pem MUST be rejected.
    let mut with_priv_key = valid.clone();
    with_priv_key.ca_cert_pem = Some(format!(
        "{}\n{}\nbody\n{}",
        ca.cert_pem,
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
        concat!("-----END ", "PRIVATE KEY-----")
    ));
    let err = with_priv_key.validate().unwrap_err();
    assert!(matches!(
        err.error_code(),
        ErrorCode::Forbidden | ErrorCode::InvalidInput
    ));

    // Adversarial: client-key-data in notes MUST be rejected.
    let mut with_client_key = valid.clone();
    with_client_key.notes = vec![format!("{}: LS0t", concat!("client-key", "-data"))];
    assert!(with_client_key.validate().is_err());

    // Adversarial: token: in notes or api_server_url MUST be rejected.
    let mut with_token = valid.clone();
    with_token.notes = vec![format!("{} abcdef123456", concat!("token", ":"))];
    assert!(with_token.validate().is_err());

    // Adversarial: decode_rpc_response_or_rpc_error converts poisoned discovery response to RPC Error.
    let bad_resp = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::K8sClusterDiscovery(with_priv_key),
    };
    let frame = TunnelFrame::encode_rpc_response(&bad_resp).unwrap();
    let guarded = frame.decode_rpc_response_or_rpc_error().unwrap();
    assert_eq!(guarded.id, bad_resp.id);
    assert!(matches!(guarded.resp, AgentResponse::Error { .. }));
}
