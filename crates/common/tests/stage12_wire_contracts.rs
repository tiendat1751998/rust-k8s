#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 12 Wave 12.1 shared wire contract roundtrip, secret redaction, and fail-closed validation tests.

use std::net::IpAddr;

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, AuthIntrusionOffenderDto, AuthIntrusionRadarSnapshot,
    DbActivityListResult, DockerRegistryV2Result, EphemeralRegistryAuth, HostIpBanEntryDto,
    HostSecOpsPostureSnapshot, InspectAuthIntrusionRadarRequest, InspectDockerRegistryV2Request,
    IpBanAction, MAX_INTRUSION_OFFENDERS, MAX_INTRUSION_WINDOW_SECS, MAX_IP_BAN_TTL_SECS,
    MAX_REGISTRY_V2_ITEMS, MIN_INTRUSION_WINDOW_SECS, MIN_IP_BAN_TTL_SECS,
    MutateHostIpBanlistRequest, MutateHostIpBanlistResult, NodeDiscoveredCapabilities,
    PgDatabaseLiveStatsDto, RegistryLayerSummaryDto, RegistryV2Op, RpcRequest, RpcResponse,
    ScanHostSecOpsPostureRequest, SecOpsCategory, SecOpsCheckFindingDto, SecOpsSeverity,
    TunnelFrame, TunnelHeartbeat, compute_rpc_cmd_digest, secops_grade_for_score,
    validate_oci_reference, validate_oci_repository,
};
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
    let decoded = TunnelFrame::decode(&raw)
        .expect("frame decode")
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
    let decoded = TunnelFrame::decode(&raw)
        .expect("frame decode")
        .decode_rpc_response()
        .expect("decode_rpc_response");
    assert_eq!(decoded.id, env.id);
    decoded.resp
}

#[test]
fn stage12_secops_and_banlist_commands_responses_roundtrip_and_enforce_bounds() {
    let now = Utc::now();

    // 1. ScanHostSecOpsPosture <-> HostSecOpsPosture
    let c1 = roundtrip_cmd(AgentCommand::ScanHostSecOpsPosture(
        ScanHostSecOpsPostureRequest {},
    ));
    assert!(matches!(c1, AgentCommand::ScanHostSecOpsPosture(_)));
    let (kind1, sha1) = compute_rpc_cmd_digest(&c1).unwrap();
    assert_eq!(kind1, "scan_host_sec_ops_posture");
    assert_eq!(sha1.len(), 64);

    let r1 = roundtrip_resp(AgentResponse::HostSecOpsPosture(Box::new(
        HostSecOpsPostureSnapshot {
            score: 85,
            grade: secops_grade_for_score(85).to_owned(),
            cis_checks: vec![SecOpsCheckFindingDto {
                check_id: "cis-sysctl-aslr".to_owned(),
                category: SecOpsCategory::LinuxSysctl,
                severity: SecOpsSeverity::Pass,
                title: "ASLR enabled".to_owned(),
                detail: "kernel.randomize_va_space=2".to_owned(),
                remediation_hint: "Keep randomize_va_space=2".to_owned(),
            }],
            fim_files_checked: 5,
            wildcard_listeners_count: 2,
            privileged_containers: vec!["debug-shell".to_owned()],
            security_upgradable: 1,
            reboot_required: false,
            hardening_persisted: true,
            active_ip_bans: 3,
            scanned_at: now,
        },
    )));
    assert!(matches!(r1, AgentResponse::HostSecOpsPosture(_)));

    // 2. InspectAuthIntrusionRadar <-> AuthIntrusionRadar
    let c2 = roundtrip_cmd(AgentCommand::InspectAuthIntrusionRadar(
        InspectAuthIntrusionRadarRequest::default(),
    ));
    match c2 {
        AgentCommand::InspectAuthIntrusionRadar(r) => {
            assert_eq!(r.window_secs, 86_400);
            assert_eq!(r.max_offenders, 25);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
    let r2 = roundtrip_resp(AgentResponse::AuthIntrusionRadar(
        AuthIntrusionRadarSnapshot {
            failed_attempts_total: 42,
            accepted_logins_total: 4,
            offenders: vec![AuthIntrusionOffenderDto {
                source_ip: "198.51.100.77".parse().unwrap(),
                failed_count: 35,
                targeted_users_redacted: vec!["root".to_owned(), "admin".to_owned()],
                last_seen: Some(now),
                currently_banned: false,
            }],
            active_bans: vec![HostIpBanEntryDto {
                ip: "203.0.113.9".parse().unwrap(),
                reason: Some("ssh brute force".to_owned()),
                created_at: now,
                expires_at: Some(now + chrono::Duration::seconds(3600)),
            }],
            sources_scanned: vec!["/var/log/auth.log".to_owned()],
            truncated: false,
        },
    ));
    assert!(matches!(r2, AgentResponse::AuthIntrusionRadar(_)));

    // 3. MutateHostIpBanlist <-> HostIpBanlistMutated
    let ban_req = MutateHostIpBanlistRequest {
        action: IpBanAction::Ban,
        ip: "203.0.113.55".parse().unwrap(),
        ttl_secs: Some(3_600),
        reason: Some("repeated failed ssh auth".to_owned()),
        caller_ip: Some("10.10.10.10".parse().unwrap()),
    };
    let c3 = roundtrip_cmd(AgentCommand::MutateHostIpBanlist(ban_req.clone()));
    assert!(matches!(c3, AgentCommand::MutateHostIpBanlist(ref r) if r == &ban_req));
    let r3 = roundtrip_resp(AgentResponse::HostIpBanlistMutated(
        MutateHostIpBanlistResult {
            action: IpBanAction::Ban,
            ip: "203.0.113.55".parse().unwrap(),
            chain_synced: true,
            persisted: true,
            active_bans: vec![HostIpBanEntryDto {
                ip: "203.0.113.55".parse().unwrap(),
                reason: Some("repeated failed ssh auth".to_owned()),
                created_at: now,
                expires_at: Some(now + chrono::Duration::seconds(3_600)),
            }],
        },
    ));
    assert!(matches!(r3, AgentResponse::HostIpBanlistMutated(_)));

    // Bounds & anti-lockout rejections on wire
    for bad_window in [MIN_INTRUSION_WINDOW_SECS - 1, MAX_INTRUSION_WINDOW_SECS + 1] {
        assert!(
            InspectAuthIntrusionRadarRequest {
                window_secs: bad_window,
                max_offenders: 10,
            }
            .validate()
            .is_err()
        );
    }
    for bad_max in [0, MAX_INTRUSION_OFFENDERS + 1] {
        assert!(
            InspectAuthIntrusionRadarRequest {
                window_secs: 3_600,
                max_offenders: bad_max,
            }
            .validate()
            .is_err()
        );
    }

    for protected_ip in [
        "127.0.0.1",
        "::1",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "255.255.255.255",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ] {
        let ip: IpAddr = protected_ip.parse().unwrap();
        let err = MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip,
            ttl_secs: None,
            reason: None,
            caller_ip: None,
        }
        .validate();
        assert!(
            err.is_err(),
            "special-use IP {protected_ip} MUST be rejected for ban"
        );
    }

    // Self-caller ban rejected even via IPv4-mapped IPv6
    assert!(
        MutateHostIpBanlistRequest {
            action: IpBanAction::Ban,
            ip: "::ffff:203.0.113.10".parse().unwrap(),
            ttl_secs: None,
            reason: None,
            caller_ip: Some("203.0.113.10".parse().unwrap()),
        }
        .validate()
        .is_err()
    );

    // TTL out-of-bounds rejected
    for bad_ttl in [MIN_IP_BAN_TTL_SECS - 1, MAX_IP_BAN_TTL_SECS + 1] {
        assert!(
            MutateHostIpBanlistRequest {
                action: IpBanAction::Ban,
                ip: "203.0.113.55".parse().unwrap(),
                ttl_secs: Some(bad_ttl),
                reason: None,
                caller_ip: None,
            }
            .validate()
            .is_err()
        );
    }

    // deny_unknown_fields enforced
    assert!(
        serde_json::from_str::<AgentCommand>(
            r#"{"kind":"scan_host_sec_ops_posture","unexpected":1}"#
        )
        .is_err()
    );
}

#[test]
fn stage12_registry_v2_redacts_secrets_and_roundtrips_over_wire() {
    let synthetic_secret = format!("{}_{}", concat!("reg", "tok"), "9988776655");
    let req = InspectDockerRegistryV2Request {
        endpoint_url: "http://127.0.0.1:5000".to_owned(),
        auth: Some(EphemeralRegistryAuth {
            server_address: "127.0.0.1:5000".to_owned(),
            username: Some("ci-reader".to_owned()),
            secret: Zeroizing::new(synthetic_secret.clone()),
            tls_verify: false,
        }),
        allow_private_lan: false,
        op: RegistryV2Op::InspectManifest {
            repository: "team-a/web_api.svc".to_owned(),
            reference: "v1.4.2".to_owned(),
        },
    };

    // Debug AND non-wire serde_json::to_string MUST redact the secret!
    let dbg = format!("{req:?}");
    assert!(
        !dbg.contains(&synthetic_secret),
        "Debug leaked secret: {dbg}"
    );
    assert!(dbg.contains("[REDACTED]"));

    let non_wire_json = serde_json::to_string(&req).unwrap();
    assert!(
        !non_wire_json.contains(&synthetic_secret),
        "non-wire Serialize leaked secret: {non_wire_json}"
    );
    assert!(non_wire_json.contains("[REDACTED]"));

    let cmd = AgentCommand::InspectDockerRegistryV2(req);
    let non_wire_cmd_json = serde_json::to_string(&cmd).unwrap();
    assert!(!non_wire_cmd_json.contains(&synthetic_secret));

    // Encrypted WSS TunnelFrame preserves live credential for agent execution!
    let decoded_cmd = roundtrip_cmd(cmd);
    match decoded_cmd {
        AgentCommand::InspectDockerRegistryV2(decoded_req) => {
            let auth = decoded_req.auth.expect("auth must survive wire roundtrip");
            assert_eq!(auth.secret.as_str(), synthetic_secret);
            assert_eq!(auth.username.as_deref(), Some("ci-reader"));
            assert!(!auth.tls_verify);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }

    // All 3 DockerRegistryV2Result variants survive AgentResponse wire roundtrip with zero `kind` tag collision!
    let manifest_resp = roundtrip_resp(AgentResponse::DockerRegistryV2 {
        result: Box::new(DockerRegistryV2Result::Manifest {
            repository: "team-a/web_api.svc".to_owned(),
            reference: "v1.4.2".to_owned(),
            digest: format!("sha256:{}", "a".repeat(64)),
            media_type: "application/vnd.oci.image.manifest.v1+json".to_owned(),
            schema_version: 2,
            architecture: Some("amd64".to_owned()),
            os: Some("linux".to_owned()),
            total_size_bytes: 12_345_678,
            layer_count: 2,
            layers: vec![RegistryLayerSummaryDto {
                digest: format!("sha256:{}", "b".repeat(64)),
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".to_owned(),
                size_bytes: 12_345_678,
            }],
        }),
    });
    assert!(matches!(
        manifest_resp,
        AgentResponse::DockerRegistryV2 { result } if matches!(*result, DockerRegistryV2Result::Manifest { total_size_bytes: 12_345_678, .. })
    ));

    let tags_resp = roundtrip_resp(AgentResponse::DockerRegistryV2 {
        result: Box::new(DockerRegistryV2Result::Tags {
            repository: "team-a/web_api.svc".to_owned(),
            tags: vec!["v1.4.2".to_owned(), "latest".to_owned()],
            truncated: false,
        }),
    });
    assert!(matches!(tags_resp, AgentResponse::DockerRegistryV2 { .. }));

    // Strict OCI repository & reference validators
    for good_repo in ["nginx", "library/nginx", "org-1/sub_dir/app.v2"] {
        validate_oci_repository(good_repo).unwrap();
    }
    for bad_repo in [
        "",
        "../etc/passwd",
        "org/../secret",
        "Upper/Case",
        "repo?foo=bar",
        "repo#frag",
        "repo%2fbad",
        "repo with space",
        "-leading-dash",
        "trailing-dash-",
        "double..dot",
        "double--dash",
        "/leading/slash",
        "trailing/slash/",
    ] {
        assert!(
            validate_oci_repository(bad_repo).is_err(),
            "repository '{bad_repo}' must be rejected"
        );
    }

    let valid_digest = format!("sha256:{}", "0123456789abcdef".repeat(4));
    for good_ref in ["latest", "v1.2.3-rc_1", "_internal", valid_digest.as_str()] {
        validate_oci_reference(good_ref).unwrap();
    }
    for bad_ref in [
        "",
        "..",
        "../escape",
        ".leading-dot",
        "-leading-dash",
        "tag?x=1",
        "tag#frag",
        "sha256:short",
        &format!("sha256:{}", "A".repeat(64)),
    ] {
        assert!(
            validate_oci_reference(bad_ref).is_err(),
            "reference '{bad_ref}' must be rejected"
        );
    }

    // Over-limit catalog rejected
    assert!(
        RegistryV2Op::Catalog {
            limit: (MAX_REGISTRY_V2_ITEMS as u16) + 1
        }
        .validate()
        .is_err()
    );
}

#[test]
fn stage12_pg_database_live_stats_and_discovery_fields_roundtrip() {
    let now = Utc::now();
    let stats = PgDatabaseLiveStatsDto {
        database_size_bytes: 512 * 1024 * 1024,
        cache_hit_ratio_pct: Some(99.42),
        xact_commit: 100_000,
        xact_rollback: 12,
        deadlocks: 0,
        temp_bytes: 4096,
        active_connections: 6,
        idle_connections: 14,
        idle_in_tx_connections: 1,
        max_connections: 100,
    };
    stats.validate().unwrap();

    let resp = roundtrip_resp(AgentResponse::DbActivityList(DbActivityListResult {
        sessions: Vec::new(),
        truncated: false,
        captured_at: now,
        duration_ms: 9,
        db_stats: Some(stats.clone()),
    }));
    match resp {
        AgentResponse::DbActivityList(res) => assert_eq!(res.db_stats, Some(stats)),
        other => panic!("unexpected resp: {other:?}"),
    }

    // Non-finite or out-of-range cache_hit_ratio_pct rejected
    for bad_pct in [f64::NAN, f64::INFINITY, -0.1, 100.1] {
        let bad = PgDatabaseLiveStatsDto {
            database_size_bytes: 0,
            cache_hit_ratio_pct: Some(bad_pct),
            xact_commit: 0,
            xact_rollback: 0,
            deadlocks: 0,
            temp_bytes: 0,
            active_connections: 0,
            idle_connections: 0,
            idle_in_tx_connections: 0,
            max_connections: 100,
        };
        assert!(bad.validate().is_err());
    }

    // Discovery heartbeat fields roundtrip
    let hb = TunnelHeartbeat {
        agent_version: "0.1.0".to_owned(),
        os_arch: "x86_64".to_owned(),
        host_shell_enabled: false,
        dropped_logs_total: 0,
        sent_at_ms: Some(1_700_000_000_000),
        docker_available: Some(true),
        swarm_active: Some(false),
        script_runner_enabled: false,
        file_manager_enabled: false,
        sysops_enabled: true,
        health_summary: None,
        agent_x25519_pubkey_hex: None,
        discovered_capabilities: Some(NodeDiscoveredCapabilities {
            local_registry_5000: true,
            active_ip_bans_count: 7,
            ..Default::default()
        }),
    };
    let hb_frame = TunnelFrame::encode_heartbeat(&hb).unwrap();
    let decoded_hb = hb_frame.decode_heartbeat().unwrap().unwrap();
    assert_eq!(decoded_hb, hb);
}
