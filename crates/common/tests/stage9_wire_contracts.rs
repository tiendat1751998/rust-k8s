#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 9 Wave 9.0 wire protocol round-trip and fail-closed validation tests for `crates/common`.

use std::collections::BTreeMap;

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ApplySysctlDropInRequest, ApplySysctlDropInResponse,
    AuthorizedKeySummary, BackupDestKind, BackupDriver, BackupDriverOptions, ContainerEnvSecret,
    DiskUsageNode, DiskUsageRequest, DiskUsageResponse, EphemeralRegistryAuth, ErrorCode,
    HostSshPostureReport, InspectSysctlRequest, InspectSysctlResponse,
    KernelPriorityJournalRequest, LoginUserSummary, MANAGED_SYSCTL_FILENAME, MAX_DU_DEPTH,
    MAX_NET_PROBE_TIMEOUT_MS, MAX_SWARM_SERVICE_LOG_TAIL_LINES, MAX_SWARM_TASKS_RETURNED,
    MAX_SYSCTL_ENTRIES, MAX_TCP_REMOTE_PEERS, NetProbeHttpMethod, NetProbeKind, NetProbeRequest,
    NetProbeResult, RemotePeerCount, ResolvedDockerVolumeMount, RpcRequest, RpcResponse,
    SudoNopasswdSummary, SwarmNodeAvailability, SwarmTaskSummary, SysctlEntry, SysctlKeyValue,
    TcpSocketState, TcpSocketSummary, TunnelFrame, UpdateSwarmServiceRequest, ValidatedUnitName,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

fn roundtrip_cmd(cmd: AgentCommand) -> AgentCommand {
    let req = RpcRequest {
        id: Uuid::new_v4(),
        cmd,
        auth: None,
    };
    let frame = TunnelFrame::encode_rpc_request(&req).expect("encode_rpc_request");
    let raw = frame.encode().expect("frame encode");
    let decoded_frame = TunnelFrame::decode(&raw).expect("frame decode");
    let decoded = decoded_frame
        .decode_rpc_request()
        .expect("decode_rpc_request");
    assert_eq!(decoded.id, req.id);
    decoded.cmd
}

fn roundtrip_resp(resp: AgentResponse) -> AgentResponse {
    let env = RpcResponse {
        id: Uuid::new_v4(),
        resp,
    };
    let frame = TunnelFrame::encode_rpc_response(&env).expect("encode_rpc_response");
    let raw = frame.encode().expect("frame encode");
    let decoded_frame = TunnelFrame::decode(&raw).expect("frame decode");
    let decoded = decoded_frame
        .decode_rpc_response()
        .expect("decode_rpc_response");
    assert_eq!(decoded.id, env.id);
    decoded.resp
}

#[test]
fn all_twelve_stage9_rpc_pairs_roundtrip_and_validate() {
    let now = Utc::now();

    // 1. RunNodeNetProbe <-> NodeNetProbeResult
    let c1 = roundtrip_cmd(AgentCommand::RunNodeNetProbe(NetProbeRequest {
        probe_kind: NetProbeKind::Tls,
        target: "api.example.com".to_owned(),
        port: Some(443),
        http_method: None,
        timeout_ms: 2_500,
        allow_private_targets: false,
    }));
    assert!(matches!(c1, AgentCommand::RunNodeNetProbe(_)));
    let r1 = roundtrip_resp(AgentResponse::NodeNetProbeResult(NetProbeResult {
        probe_kind: NetProbeKind::Tls,
        target: "api.example.com".to_owned(),
        ok: true,
        latency_ms: 42,
        resolved_ips: vec!["203.0.113.10".to_owned()],
        http_status: None,
        tls_subject: Some("CN=api.example.com".to_owned()),
        tls_issuer: Some("CN=Example CA".to_owned()),
        tls_not_after: Some(now),
        tls_days_remaining: Some(89),
        tls_protocol: Some("TLSv1.3".to_owned()),
        body_snippet: None,
        error: None,
    }));
    assert!(matches!(r1, AgentResponse::NodeNetProbeResult(_)));

    // 2. InspectTcpSocketSummary <-> TcpSocketSummary
    let c2 = roundtrip_cmd(AgentCommand::InspectTcpSocketSummary);
    assert!(matches!(c2, AgentCommand::InspectTcpSocketSummary));
    let r2 = roundtrip_resp(AgentResponse::TcpSocketSummary(TcpSocketSummary {
        total_sockets: 120,
        states: BTreeMap::from([
            (TcpSocketState::Established, 95),
            (TcpSocketState::TimeWait, 15),
            (TcpSocketState::Listen, 10),
        ]),
        top_remote_peers: vec![RemotePeerCount {
            remote_ip: "10.0.1.15".to_owned(),
            connection_count: 24,
            established_count: 20,
            time_wait_count: 4,
        }],
        truncated: false,
        collected_at: now,
    }));
    assert!(matches!(r2, AgentResponse::TcpSocketSummary(_)));

    // 3. ReadKernelAndPriorityJournal <-> CommandOk (existing response variant)
    let c3 = roundtrip_cmd(AgentCommand::ReadKernelAndPriorityJournal(
        KernelPriorityJournalRequest {
            kernel_only: true,
            max_priority: Some(3),
            unit: Some(ValidatedUnitName::parse("kubelet.service").unwrap()),
            lines: 150,
            since_secs: Some(3_600),
        },
    ));
    assert!(matches!(c3, AgentCommand::ReadKernelAndPriorityJournal(_)));
    let r3 = roundtrip_resp(AgentResponse::CommandOk {
        message: Some("kernel journal lines".to_owned()),
        detail: Some(serde_json::json!({"kernel_only": true, "lines": 150})),
    });
    assert!(matches!(r3, AgentResponse::CommandOk { .. }));

    // 4. InspectSysctl <-> SysctlInspection
    let c4 = roundtrip_cmd(AgentCommand::InspectSysctl(InspectSysctlRequest {
        prefix: Some("net.core".to_owned()),
        keys: vec!["net.core.somaxconn".to_owned()],
    }));
    assert!(matches!(c4, AgentCommand::InspectSysctl(_)));
    let r4 = roundtrip_resp(AgentResponse::SysctlInspection(InspectSysctlResponse {
        entries: vec![SysctlEntry {
            key: "net.core.somaxconn".to_owned(),
            value: "4096".to_owned(),
            managed: true,
            writable: true,
        }],
        managed_file: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
        truncated: false,
        collected_at: now,
    }));
    assert!(matches!(r4, AgentResponse::SysctlInspection(_)));

    // 5. ApplySysctlDropIn <-> SysctlDropInApplied
    let kv = SysctlKeyValue {
        key: "vm.swappiness".to_owned(),
        value: "10".to_owned(),
    };
    let c5 = roundtrip_cmd(AgentCommand::ApplySysctlDropIn(ApplySysctlDropInRequest {
        entries: vec![kv.clone()],
        persist: true,
    }));
    assert!(matches!(c5, AgentCommand::ApplySysctlDropIn(_)));
    let r5 = roundtrip_resp(AgentResponse::SysctlDropInApplied(
        ApplySysctlDropInResponse {
            applied: vec![kv],
            drop_in_path: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
            persisted: true,
            applied_at: now,
        },
    ));
    assert!(matches!(r5, AgentResponse::SysctlDropInApplied(_)));

    // 6. AuditHostSshAndUsers <-> HostSshPosture(Box<HostSshPostureReport>)
    let c6 = roundtrip_cmd(AgentCommand::AuditHostSshAndUsers);
    assert!(matches!(c6, AgentCommand::AuditHostSshAndUsers));
    let r6 = roundtrip_resp(AgentResponse::HostSshPosture(Box::new(
        HostSshPostureReport {
            sshd_installed: true,
            sshd_active: true,
            permit_root_login: Some("prohibit-password".to_owned()),
            password_authentication: Some(false),
            pubkey_authentication: Some(true),
            ssh_port: Some(22),
            login_users: vec![LoginUserSummary {
                username: "deploy".to_owned(),
                uid: 1000,
                gid: 1000,
                home_dir: "/home/deploy".to_owned(),
                shell: "/bin/bash".to_owned(),
                is_locked: false,
                has_sudo_group: true,
                authorized_keys_count: 1,
            }],
            authorized_keys: vec![AuthorizedKeySummary {
                username: "deploy".to_owned(),
                key_type: "ssh-ed25519".to_owned(),
                fingerprint_sha256: "SHA256:abcd1234".to_owned(),
                comment: Some("ops-key".to_owned()),
                has_options: false,
            }],
            sudo_nopasswd: vec![SudoNopasswdSummary {
                source_file: "/etc/sudoers.d/90-deploy".to_owned(),
                principal: "deploy".to_owned(),
                rule_summary: "NOPASSWD: /usr/bin/systemctl status *".to_owned(),
            }],
            warnings: vec![],
            collected_at: now,
        },
    )));
    assert!(matches!(r6, AgentResponse::HostSshPosture(_)));

    // 7. AnalyzeDiskUsage <-> DiskUsageReport
    let c7 = roundtrip_cmd(AgentCommand::AnalyzeDiskUsage(DiskUsageRequest {
        root_path: "/var/lib".to_owned(),
        max_depth: 2,
        top_n: 20,
        one_file_system: true,
    }));
    assert!(matches!(c7, AgentCommand::AnalyzeDiskUsage(_)));
    let r7 = roundtrip_resp(AgentResponse::DiskUsageReport(DiskUsageResponse {
        root_path: "/var/lib".to_owned(),
        total_bytes: 1_048_576,
        visited_entries: 42,
        truncated: false,
        truncated_reason: None,
        root: DiskUsageNode {
            path: "/var/lib".to_owned(),
            size_bytes: 1_048_576,
            file_count: 40,
            dir_count: 2,
            is_dir: true,
            children: vec![DiskUsageNode {
                path: "/var/lib/docker".to_owned(),
                size_bytes: 1_000_000,
                file_count: 38,
                dir_count: 1,
                is_dir: true,
                children: vec![],
            }],
        },
        elapsed_ms: 14,
        collected_at: now,
    }));
    assert!(matches!(r7, AgentResponse::DiskUsageReport(_)));

    // 8. SetSwarmNodeAvailability <-> SwarmNodeAvailabilityUpdated
    let c8 = roundtrip_cmd(AgentCommand::SetSwarmNodeAvailability {
        target_node: "node-worker-01".to_owned(),
        availability: SwarmNodeAvailability::Drain,
    });
    assert!(matches!(
        c8,
        AgentCommand::SetSwarmNodeAvailability {
            availability: SwarmNodeAvailability::Drain,
            ..
        }
    ));
    let r8 = roundtrip_resp(AgentResponse::SwarmNodeAvailabilityUpdated {
        target_node: "node-worker-01".to_owned(),
        availability: SwarmNodeAvailability::Drain,
    });
    assert!(matches!(
        r8,
        AgentResponse::SwarmNodeAvailabilityUpdated {
            availability: SwarmNodeAvailability::Drain,
            ..
        }
    ));

    // 9. ListSwarmTasks <-> SwarmTasks
    let c9 = roundtrip_cmd(AgentCommand::ListSwarmTasks {
        service_id: "svc_api_01".to_owned(),
    });
    assert!(matches!(c9, AgentCommand::ListSwarmTasks { .. }));
    let r9 = roundtrip_resp(AgentResponse::SwarmTasks {
        tasks: vec![SwarmTaskSummary {
            id: "task-01".to_owned(),
            service_id: "svc_api_01".to_owned(),
            node_id: Some("node-01".to_owned()),
            node_hostname: Some("worker-1".to_owned()),
            slot: Some(1),
            desired_state: "running".to_owned(),
            current_state: "running".to_owned(),
            message: Some("started".to_owned()),
            error: None,
            container_id: Some("abcdef123456".to_owned()),
            image: "nginx:1.27-alpine".to_owned(),
            updated_at: Some(now),
        }],
    });
    assert!(matches!(r9, AgentResponse::SwarmTasks { .. }));

    // 10. UpdateSwarmService <-> SwarmServiceUpdated (verifies secret redaction in plain JSON + live wire passthrough)
    let swarm_env_secret = format!("{}{}", concat!("wire_", "sw_env_"), "token_4455");
    let swarm_reg_secret = format!("{}{}", concat!("wire_", "sw_reg_"), "token_6677");
    let update_cmd = AgentCommand::UpdateSwarmService(UpdateSwarmServiceRequest {
        service_id: "svc_api_01".to_owned(),
        image: Some("nginx:1.27.3-alpine".to_owned()),
        replicas: Some(4),
        force_update: false,
        rollback: false,
        env: Some(vec![ContainerEnvSecret {
            key: "APP_MODE".to_owned(),
            value: SecretString::from(swarm_env_secret.clone()),
        }]),
        labels: Some(BTreeMap::from([("tier".to_owned(), "web".to_owned())])),
        registry: Some(EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("ci-bot".to_owned()),
            secret: Zeroizing::new(swarm_reg_secret.clone()),
            tls_verify: true,
        }),
    });
    let plain_cmd_json = serde_json::to_string(&update_cmd).unwrap();
    assert!(!plain_cmd_json.contains(&swarm_env_secret));
    assert!(!plain_cmd_json.contains(&swarm_reg_secret));
    let c10 = roundtrip_cmd(update_cmd);
    match c10 {
        AgentCommand::UpdateSwarmService(decoded) => {
            assert_eq!(
                decoded.env.as_ref().unwrap()[0].value.expose_secret(),
                swarm_env_secret
            );
            assert_eq!(
                decoded.registry.as_ref().unwrap().secret.as_str(),
                swarm_reg_secret
            );
        }
        other => panic!("unexpected command variant: {other:?}"),
    }
    let r10 = roundtrip_resp(AgentResponse::SwarmServiceUpdated {
        service_id: "svc_api_01".to_owned(),
        warnings: vec!["image digest pinned".to_owned()],
    });
    assert!(matches!(r10, AgentResponse::SwarmServiceUpdated { .. }));

    // 11. StreamSwarmServiceLogs <-> StreamOpened
    let c11 = roundtrip_cmd(AgentCommand::StreamSwarmServiceLogs {
        service_id: "svc_api_01".to_owned(),
        tail_lines: 200,
        follow: true,
    });
    assert!(matches!(c11, AgentCommand::StreamSwarmServiceLogs { .. }));
    let r11 = roundtrip_resp(AgentResponse::StreamOpened { stream_id: 77 });
    assert!(matches!(r11, AgentResponse::StreamOpened { stream_id: 77 }));

    // 12. ResolveDockerVolumeMount <-> DockerVolumeMountResolved
    let c12 = roundtrip_cmd(AgentCommand::ResolveDockerVolumeMount {
        volume_name: "pg_data_primary".to_owned(),
    });
    assert!(matches!(c12, AgentCommand::ResolveDockerVolumeMount { .. }));
    let r12 = roundtrip_resp(AgentResponse::DockerVolumeMountResolved(
        ResolvedDockerVolumeMount {
            volume_name: "pg_data_primary".to_owned(),
            mountpoint: "/var/lib/docker/volumes/pg_data_primary/_data".to_owned(),
            driver: "local".to_owned(),
            scope: Some("local".to_owned()),
        },
    ));
    assert!(matches!(r12, AgentResponse::DockerVolumeMountResolved(_)));
}

#[test]
fn backup_etcd_driver_s3_standard_and_docker_volume_option_contracts() {
    assert_eq!(BackupDriver::Etcd.as_str(), "etcd");
    assert_eq!(BackupDriver::parse("etcd").unwrap(), BackupDriver::Etcd);
    assert_eq!(
        serde_json::to_string(&BackupDriver::Etcd).unwrap(),
        "\"etcd\""
    );

    assert_eq!(
        serde_json::to_string(&BackupDestKind::S3Standard).unwrap(),
        "\"s3_standard\""
    );
    assert_eq!(
        serde_json::from_str::<BackupDestKind>("\"s3_standard\"").unwrap(),
        BackupDestKind::S3Standard
    );

    let opts = BackupDriverOptions {
        docker_volume_name: Some("app_uploads".to_owned()),
        ..Default::default()
    };
    assert!(opts.validate(BackupDriver::VolumeDir).is_ok());
    assert!(opts.validate(BackupDriver::Postgres).is_err());
    assert!(opts.validate(BackupDriver::Etcd).is_err());

    let bad_vol = BackupDriverOptions {
        docker_volume_name: Some("../escape".to_owned()),
        ..Default::default()
    };
    assert!(bad_vol.validate(BackupDriver::VolumeDir).is_err());
}

#[test]
fn stage9_wire_rejects_oversized_and_invalid_frames_fail_closed() {
    let now = Utc::now();

    // Command validation rejections
    let bad_cmds = vec![
        AgentCommand::RunNodeNetProbe(NetProbeRequest {
            probe_kind: NetProbeKind::Http,
            target: "http://example.com".to_owned(),
            port: None,
            http_method: Some(NetProbeHttpMethod::Get),
            timeout_ms: MAX_NET_PROBE_TIMEOUT_MS + 1,
            allow_private_targets: false,
        }),
        AgentCommand::AnalyzeDiskUsage(DiskUsageRequest {
            root_path: "/var/log".to_owned(),
            max_depth: MAX_DU_DEPTH + 1,
            top_n: 10,
            one_file_system: true,
        }),
        AgentCommand::StreamSwarmServiceLogs {
            service_id: "svc_api".to_owned(),
            tail_lines: MAX_SWARM_SERVICE_LOG_TAIL_LINES + 1,
            follow: false,
        },
        AgentCommand::StreamSwarmServiceLogs {
            service_id: "svc_api".to_owned(),
            tail_lines: 0,
            follow: false,
        },
        AgentCommand::SetSwarmNodeAvailability {
            target_node: "../bad".to_owned(),
            availability: SwarmNodeAvailability::Active,
        },
        AgentCommand::ResolveDockerVolumeMount {
            volume_name: "-leading-dash".to_owned(),
        },
    ];
    for cmd in bad_cmds {
        let req = RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        };
        assert!(TunnelFrame::encode_rpc_request(&req).is_err());
    }

    // Response validation rejections via decode_rpc_response and decode_rpc_response_or_rpc_error
    let oversized_peers = TcpSocketSummary {
        total_sockets: 999,
        states: BTreeMap::new(),
        top_remote_peers: (0..=MAX_TCP_REMOTE_PEERS)
            .map(|i| RemotePeerCount {
                remote_ip: format!("10.0.0.{i}"),
                connection_count: 1,
                established_count: 1,
                time_wait_count: 0,
            })
            .collect(),
        truncated: false,
        collected_at: now,
    };
    let env = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::TcpSocketSummary(oversized_peers),
    };
    let frame = TunnelFrame::encode_rpc_response(&env).unwrap();
    assert!(frame.decode_rpc_response().is_err());
    let fallback = frame.decode_rpc_response_or_rpc_error().unwrap();
    assert_eq!(fallback.id, env.id);
    assert!(matches!(
        fallback.resp,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    let oversized_sysctl = InspectSysctlResponse {
        entries: (0..=MAX_SYSCTL_ENTRIES)
            .map(|i| SysctlEntry {
                key: format!("net.core.k{i}"),
                value: "1".to_owned(),
                managed: false,
                writable: false,
            })
            .collect(),
        managed_file: format!("/etc/sysctl.d/{MANAGED_SYSCTL_FILENAME}"),
        truncated: true,
        collected_at: now,
    };
    let sysctl_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::SysctlInspection(oversized_sysctl),
    })
    .unwrap();
    assert!(sysctl_frame.decode_rpc_response().is_err());

    let oversized_tasks = AgentResponse::SwarmTasks {
        tasks: (0..=MAX_SWARM_TASKS_RETURNED)
            .map(|i| SwarmTaskSummary {
                id: format!("t-{i}"),
                service_id: "svc".to_owned(),
                node_id: None,
                node_hostname: None,
                slot: None,
                desired_state: "running".to_owned(),
                current_state: "running".to_owned(),
                message: None,
                error: None,
                container_id: None,
                image: "alpine:3".to_owned(),
                updated_at: None,
            })
            .collect(),
    };
    let tasks_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: oversized_tasks,
    })
    .unwrap();
    assert!(tasks_frame.decode_rpc_response().is_err());

    // SwarmServiceUpdated rejects NUL / control chars in warnings
    let bad_warn_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::SwarmServiceUpdated {
            service_id: "svc_api".to_owned(),
            warnings: vec!["bad\0warning".to_owned()],
        },
    })
    .unwrap();
    assert!(bad_warn_frame.decode_rpc_response().is_err());

    // Stage 9 response DTOs enforce deny_unknown_fields
    let unknown_field_json = r#"{"volume_name":"vol1","mountpoint":"/var/lib/docker/volumes/vol1/_data","driver":"local","extra_field":1}"#;
    assert!(serde_json::from_str::<ResolvedDockerVolumeMount>(unknown_field_json).is_err());
}
