#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, BackupDestKind, BackupDriver, BackupDriverOptions, BackupJobPhase,
    BackupManifestInfo, BackupProgressFrame, BackupRunId, DomainError, ErrorCode, FrameKind,
    HostDiskInfo, HostInspectInfo, HostProcessInfo, InStreamRedactor, LogBatchItem,
    LogHistogramBucket, LogLevel, MAX_TUNNEL_FRAME_BYTES, NodeId, REDACTOR_TAIL_CAPACITY,
    RetentionPolicySpec, RpcRequest, RpcResponse, SecretRefName, TUNNEL_PROTOCOL_VERSION,
    TunnelFrame, ValidatedUnitName,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

fn mk_frame(payload: Vec<u8>) -> TunnelFrame {
    TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id: 7,
        kind: FrameKind::LogBatch,
        payload,
    }
}

fn stream_chunks(chunks: &[&[u8]]) -> String {
    let mut r = InStreamRedactor::new();
    let mut out = Vec::new();
    for c in chunks {
        out.extend_from_slice(&r.redact_chunk(c));
        assert!(r.tail_len() <= REDACTOR_TAIL_CAPACITY);
    }
    out.extend_from_slice(&r.finish());
    String::from_utf8(out).unwrap()
}

#[test]
fn tunnel_frame_roundtrips_at_1mib_and_rejects_oversize() {
    let exact = mk_frame(vec![0xAB; MAX_TUNNEL_FRAME_BYTES]);
    let wire = exact.encode().unwrap();
    assert_eq!(TunnelFrame::decode(&wire).unwrap(), exact);

    let oversize = mk_frame(vec![0xCD; MAX_TUNNEL_FRAME_BYTES + 1]);
    assert_eq!(
        oversize.encode().unwrap_err().error_code(),
        ErrorCode::InvalidInput
    );

    let mut forged = vec![1, FrameKind::RpcRequest as u8, 0, 0, 0, 0, 0, 0, 0, 8];
    forged.extend_from_slice(&1_048_577u32.to_be_bytes());
    let err = TunnelFrame::decode(&forged).unwrap_err();
    assert!(matches!(
        err,
        DomainError::FrameTooLarge {
            size: 1_048_577,
            max: 1_048_576
        }
    ));
}

#[test]
fn validated_unit_name_and_secret_ref_enforce_allowlists() {
    assert_eq!(
        ValidatedUnitName::parse("docker.service").unwrap().as_str(),
        "docker.service"
    );
    let long = "a".repeat(129);
    for bad in [
        "",
        "nginx;rm",
        "nginx|cat",
        "$(id)",
        "../etc",
        "-rf",
        long.as_str(),
    ] {
        assert!(ValidatedUnitName::parse(bad).is_err());
    }
    let secret = SecretRefName::parse("env:PG_BACKUP_DSN").unwrap();
    assert_eq!(secret.env_var_name(), "PG_BACKUP_DSN");
    for bad in [
        "postgres://u:p@h/d",
        "env:",
        "env:lower",
        "env:BAD-DASH",
        "PG_BACKUP_DSN",
    ] {
        assert!(SecretRefName::parse(bad).is_err());
    }
}

#[test]
fn run_restore_redacts_default_serialize_and_roundtrips_over_tunnel_wire() {
    let raw_key = "AGE-SECRET-KEY-1TESTPRIVATEKEYMATERIAL999999";
    let raw_url = "https://s3.example.com/backups/run-1.k8sbk?X-Amz-Signature=deadbeef999";
    let expected_sha = "a".repeat(64);
    let src_id = BackupRunId::new_v4();
    let cmd = AgentCommand::RunRestore {
        run_id: BackupRunId::new_v4(),
        source_run_id: src_id,
        driver: BackupDriver::Postgres,
        target_path_or_db: "prod_db".into(),
        secret_ref: SecretRefName::parse("env:PG_BACKUP_DSN").unwrap(),
        dest_kind: BackupDestKind::S3Worm,
        artifact_uri: "s3://backups/run-1.k8sbk".into(),
        dry_run: true,
        x25519_private_key: SecretString::from(raw_key),
        presigned_get_url: Some(SecretString::from(raw_url)),
        expected_sha256_manifest: Some(expected_sha.clone()),
        bwlimit_kbps: None,
        timeout_secs: None,
        driver_options: BackupDriverOptions::default(),
    };
    let dbg = format!("{cmd:?}");
    assert!(dbg.contains("[REDACTED]") && !dbg.contains(raw_key) && !dbg.contains("deadbeef999"));

    let audit_json = serde_json::to_string(&cmd).unwrap();
    assert!(audit_json.contains(r#""x25519_private_key":"[REDACTED]""#));
    assert!(audit_json.contains(r#""presigned_get_url":"[REDACTED]""#));
    assert!(audit_json.contains(&expected_sha));
    assert!(!audit_json.contains(raw_key) && !audit_json.contains("deadbeef999"));

    let req = RpcRequest {
        id: Uuid::new_v4(),
        cmd,
    };
    let req_json = serde_json::to_string(&req).unwrap();
    assert!(req_json.contains("[REDACTED]") && !req_json.contains(raw_key));

    let wire = TunnelFrame::encode_rpc_request(&req)
        .unwrap()
        .encode()
        .unwrap();
    let decoded_frame = TunnelFrame::decode(&wire).unwrap();
    assert_eq!(decoded_frame.kind, FrameKind::RpcRequest);
    let decoded_req = decoded_frame.decode_rpc_request().unwrap();
    assert_eq!(decoded_req.id, req.id);
    match decoded_req.cmd {
        AgentCommand::RunRestore {
            source_run_id,
            x25519_private_key,
            presigned_get_url,
            expected_sha256_manifest,
            ..
        } => {
            assert_eq!(source_run_id, src_id);
            assert_eq!(x25519_private_key.expose_secret(), raw_key);
            assert_eq!(presigned_get_url.unwrap().expose_secret(), raw_url);
            assert_eq!(
                expected_sha256_manifest.as_deref(),
                Some(expected_sha.as_str())
            );
        }
        _ => panic!("expected RunRestore variant"),
    }

    let wrong_kind = TunnelFrame {
        kind: FrameKind::Heartbeat,
        ..decoded_frame
    };
    assert!(wrong_kind.decode_rpc_request().is_err());

    let hb = common::TunnelHeartbeat {
        agent_version: "0.1.0".into(),
        os_arch: "x86_64".into(),
        host_shell_enabled: false,
        dropped_logs_total: 42,
        sent_at_ms: Some(1_732_350_000_000),
        docker_available: Some(true),
        swarm_active: Some(false),
        script_runner_enabled: false,
        file_manager_enabled: true,
        sysops_enabled: false,
        health_summary: None,
    };
    let hb_wire = TunnelFrame::encode_heartbeat(&hb)
        .unwrap()
        .encode()
        .unwrap();
    let decoded_hb_frame = TunnelFrame::decode(&hb_wire).unwrap();
    assert_eq!(decoded_hb_frame.kind, FrameKind::Heartbeat);
    assert_eq!(decoded_hb_frame.decode_heartbeat().unwrap(), Some(hb));

    let empty_hb = TunnelFrame {
        version: TUNNEL_PROTOCOL_VERSION,
        stream_id: 0,
        kind: FrameKind::Heartbeat,
        payload: Vec::new(),
    };
    assert_eq!(empty_hb.decode_heartbeat().unwrap(), None);

    let rpc_resp = RpcResponse {
        id: req.id,
        resp: AgentResponse::CommandOk {
            message: Some("ok".into()),
            detail: None,
        },
    };
    let resp_wire = TunnelFrame::encode_rpc_response(&rpc_resp)
        .unwrap()
        .encode()
        .unwrap();
    let decoded_resp_frame = TunnelFrame::decode(&resp_wire).unwrap();
    assert_eq!(decoded_resp_frame.kind, FrameKind::RpcResponse);
    assert_eq!(decoded_resp_frame.decode_rpc_response().unwrap(), rpc_resp);
}

#[test]
fn agent_command_deserialize_enforces_validate_and_unknown_field_rejection() {
    assert!(
        serde_json::from_str::<AgentCommand>(r#"{"kind":"inspect_host","shell":"id"}"#).is_err()
    );
    let ok: AgentCommand = serde_json::from_str(r#"{"kind":"inspect_host"}"#).unwrap();
    assert!(matches!(ok, AgentCommand::InspectHost {}));

    let invalid_json = [
        r#"{"kind":"scale_swarm_service","service_id":"web","replicas":501}"#,
        r#"{"kind":"query_logs","source":null,"query":null,"limit":101}"#,
        r#"{"kind":"query_log_histogram","source":null,"query":null,"window_secs":3600,"bucket_secs":0}"#,
        r#"{"kind":"query_log_histogram","source":null,"query":null,"window_secs":3600,"bucket_secs":10}"#,
        r#"{"kind":"exec_container","container_id":"c1","cmd":[],"cols":80,"rows":24}"#,
        r#"{"kind":"exec_container","container_id":"c1","cmd":["   "],"cols":80,"rows":24}"#,
        r#"{"kind":"exec_container","container_id":"c1","cmd":["sh"],"cols":0,"rows":24}"#,
    ];
    for raw in invalid_json {
        assert!(
            serde_json::from_str::<AgentCommand>(raw).is_err(),
            "expected deserialize failure for {raw}"
        );
    }

    let ok_exec: AgentCommand = serde_json::from_str(
        r#"{"kind":"exec_container","container_id":"c1","cmd":["/bin/sh","-i"],"cols":80,"rows":24}"#,
    )
    .unwrap();
    assert!(ok_exec.validate().is_ok());
}

#[test]
fn all_agent_response_variants_roundtrip_serde() {
    let now = Utc::now();
    let variants = [
        AgentResponse::CommandOk {
            message: Some("restarted".into()),
            detail: Some(serde_json::json!({ "ok": true })),
        },
        AgentResponse::HostInspect(HostInspectInfo {
            hostname: "node-01".into(),
            os_name: "Ubuntu 24.04".into(),
            os_arch: "x86_64".into(),
            kernel_version: "6.8.0".into(),
            uptime_secs: 4200,
            agent_version: "0.1.0".into(),
            docker_available: true,
            swarm_active: false,
            host_shell_enabled: false,
        }),
        AgentResponse::BackupManifest(BackupManifestInfo {
            run_id: BackupRunId::new_v4(),
            artifact_uri: "s3://backups/b1.k8sbk".into(),
            sha256_manifest: "deadbeef".into(),
            bytes_uncompressed: 1024,
            bytes_compressed: 512,
            run_metadata: serde_json::Value::Null,
        }),
        AgentResponse::StreamOpened { stream_id: 3 },
        AgentResponse::LogQueryResult {
            items: vec![LogBatchItem {
                ts: now,
                node: "node-01".into(),
                source: "systemd:docker".into(),
                level: LogLevel::Warn,
                line: "retrying".into(),
            }],
            has_more: true,
        },
        AgentResponse::LogHistogramResult {
            buckets: vec![LogHistogramBucket {
                bucket_at: now,
                error_count: 1,
                warn_count: 2,
                info_count: 10,
            }],
        },
        AgentResponse::DisksList {
            disks: vec![HostDiskInfo {
                mount_point: "/".into(),
                fs_type: "ext4".into(),
                total_bytes: 1000,
                used_bytes: 400,
                available_bytes: 600,
            }],
        },
        AgentResponse::ProcessesList {
            processes: vec![HostProcessInfo {
                pid: 1,
                name: "systemd".into(),
                state: "S".into(),
                rss_bytes: 8192,
                cpu_pct: Some(0.1),
                start_time_ticks: Some(10),
            }],
        },
        AgentResponse::Error {
            code: ErrorCode::HostShellDisabled,
            message: "disabled".into(),
        },
    ];
    for resp in variants {
        let rpc = RpcResponse {
            id: Uuid::new_v4(),
            resp,
        };
        let encoded = serde_json::to_string(&rpc).unwrap();
        let decoded: RpcResponse = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, rpc);
    }
    let _nid = NodeId::new_v4();
}

#[test]
fn redacts_all_secret_families_idempotently_and_avoids_false_positives() {
    assert_eq!(InStreamRedactor::redact_str(""), "");
    assert!(InStreamRedactor::new().finish().is_empty());
    let ok = "2026-11-23T08:00:00Z level=INFO url=https://host:8080/cb?user=a@b.com msg=\"ok\"\n";
    assert_eq!(InStreamRedactor::redact_str(ok), ok);

    let line = concat!(
        "Authorization: Bearer tok_super_secret_123 ",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig_xyz ",
        "dsn=postgres://app_user:MyDbPass99!@10.0.0.5:5432/k8 ",
        "aws=AKIAIOSFODNN7EXAMPLE password=hunter2 secret=\"top_secret\" token=abc123 api_key='key_999'\n",
    );
    let scrubbed = InStreamRedactor::redact_str(line);
    assert!(scrubbed.contains("Authorization: Bearer [REDACTED]"));
    assert!(scrubbed.contains("postgres://app_user:[REDACTED]@10.0.0.5:5432/k8"));
    assert!(scrubbed.contains(
        "password=[REDACTED] secret=\"[REDACTED]\" token=[REDACTED] api_key='[REDACTED]'"
    ));
    assert_eq!(InStreamRedactor::redact_str(&scrubbed), scrubbed);
    assert_eq!(
        InStreamRedactor::redact_str("password=[REDACTED]"),
        "password=[REDACTED]"
    );
    assert_eq!(
        InStreamRedactor::redact_str("arr=[password=[REDACTED]]"),
        "arr=[password=[REDACTED]]"
    );
    for secret in [
        "tok_super_secret_123",
        "eyJhbGciOiJIUzI1NiJ9",
        "MyDbPass99!",
        "AKIAIOSFODNN7EXAMPLE",
        "hunter2",
        "top_secret",
        "abc123",
        "key_999",
    ] {
        assert!(!scrubbed.contains(secret));
    }

    let repeated_schemes = "a://".repeat(5000);
    assert_eq!(
        InStreamRedactor::redact_str(&repeated_schemes),
        repeated_schemes
    );
}

#[test]
fn scrubs_split_schemes_prefixed_kv_long_jwts_long_uris_and_pem_edge_cases() {
    let split_8k = |d: &[u8]| stream_chunks(&d.chunks(8192).collect::<Vec<_>>());
    let mut stream = vec![b'a'; 8174];
    stream.extend_from_slice(b" Bearer split_secret_token_across_8kb_boundary done\n");
    assert!(split_8k(&stream).contains(" Bearer [REDACTED] done\n"));

    let mut emoji = vec![b'a'; 8190];
    emoji.extend_from_slice("🚀".as_bytes());
    emoji.extend_from_slice(b" postgres://u:s3cr3t@db/app\n");
    let t2 = split_8k(&emoji);
    assert!(t2.contains("🚀") && t2.contains("postgres://u:[REDACTED]@db/app\n"));

    // Split URI schemes & prefixed KV keys across chunks.
    assert_eq!(
        stream_chunks(&[b"...postgres", b"://user:MyDbPass99!@host ok\n"]),
        "...postgres://user:[REDACTED]@host ok\n"
    );
    assert_eq!(
        stream_chunks(&[b"...postgre", b"s://user:pass@host\n"]),
        "...postgres://user:[REDACTED]@host\n"
    );
    assert_eq!(
        stream_chunks(&[
            b"db_pass",
            b"word=hunter2 x=pass",
            b"word=s3cr3t svc_api_k",
            b"ey=tok99\n"
        ]),
        "db_password=[REDACTED] x=password=[REDACTED] svc_api_key=[REDACTED]\n"
    );

    // >256-byte JWT and >256-byte URI userinfo across chunks.
    let long_jwt = format!(
        "jwt=eyJhbGciOiJIUzI1NiJ9.{}.sig_tail next=ok\n",
        "A".repeat(300)
    );
    let j_mid = 300usize;
    let out_jwt = stream_chunks(&[&long_jwt.as_bytes()[..j_mid], &long_jwt.as_bytes()[j_mid..]]);
    assert_eq!(out_jwt, "jwt=[REDACTED] next=ok\n");

    let long_uri = format!(
        "dsn=postgres://svc:{}@db.internal:5432/app\n",
        "p".repeat(300)
    );
    assert_eq!(
        InStreamRedactor::redact_str(&long_uri),
        "dsn=postgres://svc:[REDACTED]@db.internal:5432/app\n"
    );
    for u_mid in [268usize, 275usize] {
        let out_uri =
            stream_chunks(&[&long_uri.as_bytes()[..u_mid], &long_uri.as_bytes()[u_mid..]]);
        assert_eq!(
            out_uri,
            "dsn=postgres://svc:[REDACTED]@db.internal:5432/app\n"
        );
    }

    // False -----END CERTIFICATE----- inside PEM private key block + split footer.
    let pem = [
        b"prefix\n-----BEGIN RSA PRI".as_slice(),
        b"VATE KEY-----\nSECRET1\n-----END CERTIFICATE-----\nSECRET2\n-----END RSA PRI".as_slice(),
        b"VATE KEY-----\nsuffix ok\n".as_slice(),
    ];
    assert_eq!(stream_chunks(&pem), "prefix\n[REDACTED]\nsuffix ok\n");

    // Unclosed PEM block failsafe resets after 64 KiB cap instead of blackholing stream.
    let mut unclosed = b"-----BEGIN PRIVATE KEY-----\n".to_vec();
    unclosed.extend(vec![b'x'; 70_000]);
    unclosed.extend_from_slice(b"\nafter_failsafe password=leaked_if_not_scrubbed\n");
    let out_unclosed = split_8k(&unclosed);
    assert!(out_unclosed.starts_with("[REDACTED]"));
    assert!(out_unclosed.contains("after_failsafe password=[REDACTED]\n"));
    assert!(!out_unclosed.contains("leaked_if_not_scrubbed"));
}

#[test]
fn metrics_batch_frame_roundtrips_and_rejects_wrong_kind_or_oversize() {
    let batch = common::MetricsBatch {
        samples: vec![common::NodeMetricsSample {
            node_id: NodeId::new_v4(),
            recorded_at: Utc::now(),
            cpu_pct: 37.5,
            mem_used_bytes: 2_048_000,
            mem_total_bytes: 8_192_000,
            disk_used_bytes: 10_000_000,
            disk_total_bytes: 50_000_000,
            net_rx_bytes_sec: 12_345,
            net_tx_bytes_sec: 6_789,
            load_1m: 0.85,
            dropped_logs_total: 4,
        }],
    };
    let frame = TunnelFrame::encode_metrics_batch(&batch).unwrap();
    assert_eq!(frame.kind, FrameKind::MetricsBatch);
    let wire = frame.encode().unwrap();
    let decoded = TunnelFrame::decode(&wire).unwrap();
    assert_eq!(decoded.decode_metrics_batch().unwrap(), batch);

    let wrong_kind = TunnelFrame {
        kind: FrameKind::Heartbeat,
        ..decoded
    };
    assert!(wrong_kind.decode_metrics_batch().is_err());
}

#[test]
fn backup_driver_and_phase_enums_cover_all_stage3_m1_variants() {
    let drivers = [
        (BackupDriver::Postgres, "postgres"),
        (BackupDriver::VolumeDir, "volume_dir"),
        (BackupDriver::Mysql, "mysql"),
        (BackupDriver::Mongodb, "mongodb"),
        (BackupDriver::Valkey, "valkey"),
    ];
    for (variant, expected) in drivers {
        assert_eq!(variant.as_str(), expected);
        assert_eq!(variant.to_string(), expected);
        assert_eq!(expected.parse::<BackupDriver>().unwrap(), variant);
        assert_eq!(BackupDriver::try_from(expected).unwrap(), variant);
        assert_eq!(
            serde_json::to_string(&variant).unwrap(),
            format!("\"{expected}\"")
        );
        assert_eq!(
            serde_json::from_str::<BackupDriver>(&format!("\"{expected}\"")).unwrap(),
            variant
        );
    }
    assert!("sqlite".parse::<BackupDriver>().is_err());

    let phases = [
        (BackupJobPhase::Queued, "queued"),
        (BackupJobPhase::Preflight, "preflight"),
        (BackupJobPhase::Dumping, "dumping"),
        (BackupJobPhase::Encrypting, "encrypting"),
        (BackupJobPhase::Uploading, "uploading"),
        (BackupJobPhase::Verifying, "verifying"),
        (BackupJobPhase::Restoring, "restoring"),
        (BackupJobPhase::Swapping, "swapping"),
        (BackupJobPhase::RolledBack, "rolled_back"),
        (BackupJobPhase::Completed, "completed"),
        (BackupJobPhase::Failed, "failed"),
    ];
    for (phase, expected) in phases {
        assert_eq!(phase.as_str(), expected);
        assert_eq!(phase.to_string(), expected);
        assert_eq!(expected.parse::<BackupJobPhase>().unwrap(), phase);
        assert_eq!(
            serde_json::to_string(&phase).unwrap(),
            format!("\"{expected}\"")
        );
    }
    assert!("unknown_phase".parse::<BackupJobPhase>().is_err());
}

#[test]
fn backup_driver_options_and_retention_policy_reject_unknown_fields_and_invalid_bounds() {
    assert!(
        serde_json::from_str::<BackupDriverOptions>(r#"{"unknown_flag":true}"#).is_err(),
        "BackupDriverOptions must deny_unknown_fields"
    );
    assert!(
        serde_json::from_str::<RetentionPolicySpec>(r#"{"yearly":5}"#).is_err(),
        "RetentionPolicySpec must deny_unknown_fields"
    );

    let pg_ok = BackupDriverOptions {
        prefer_replica: true,
        max_replica_lag_secs: Some(30),
        create_pre_restore_snapshot: Some(true),
        ..Default::default()
    };
    assert!(pg_ok.validate(BackupDriver::Postgres).is_ok());

    let mysql_ok = BackupDriverOptions {
        prefer_replica: true,
        max_replica_lag_secs: Some(60),
        mysql_gtid_purged_off: true,
        strip_definer: true,
        ..Default::default()
    };
    assert!(mysql_ok.validate(BackupDriver::Mysql).is_ok());
    assert!(mysql_ok.validate(BackupDriver::Postgres).is_err());

    let mongo_ok = BackupDriverOptions {
        prefer_replica: true,
        max_replica_lag_secs: Some(15),
        mongo_oplog: true,
        ..Default::default()
    };
    assert!(mongo_ok.validate(BackupDriver::Mongodb).is_ok());
    assert!(mongo_ok.validate(BackupDriver::Valkey).is_err());

    let vol_bad = BackupDriverOptions {
        prefer_replica: true,
        ..Default::default()
    };
    assert!(vol_bad.validate(BackupDriver::VolumeDir).is_err());

    let lag_zero = BackupDriverOptions {
        prefer_replica: true,
        max_replica_lag_secs: Some(0),
        ..Default::default()
    };
    assert!(lag_zero.validate(BackupDriver::Postgres).is_err());

    let lag_huge = BackupDriverOptions {
        prefer_replica: true,
        max_replica_lag_secs: Some(86_401),
        ..Default::default()
    };
    assert!(lag_huge.validate(BackupDriver::Postgres).is_err());

    let ret_ok = RetentionPolicySpec {
        daily: Some(7),
        weekly: Some(4),
        monthly: Some(12),
        min_free_bytes: Some(1_073_741_824),
    };
    assert!(ret_ok.validate().is_ok());

    for bad_ret in [
        RetentionPolicySpec {
            daily: Some(0),
            ..Default::default()
        },
        RetentionPolicySpec {
            weekly: Some(3_651),
            ..Default::default()
        },
        RetentionPolicySpec {
            monthly: Some(3_651),
            ..Default::default()
        },
        RetentionPolicySpec {
            min_free_bytes: Some(0),
            ..Default::default()
        },
        RetentionPolicySpec {
            min_free_bytes: Some(u64::MAX),
            ..Default::default()
        },
    ] {
        assert!(bad_ret.validate().is_err(), "expected invalid {bad_ret:?}");
    }
}

#[test]
fn backup_progress_frame_redacts_secrets_truncates_utf8_and_roundtrips_wire_8() {
    assert_eq!(FrameKind::BackupProgress as u8, 8);

    let run_id = Uuid::new_v4();
    let secret_line = "dumping postgres://backup_user:TopSecretPass99!@10.0.0.8:5432/prod Authorization: Bearer jwt_secret_token_xyz";
    let frame_dto = BackupProgressFrame::new_redacted(
        run_id,
        BackupJobPhase::Dumping,
        65_536,
        Some(1_048_576),
        Some(secret_line),
    );
    let log_out = frame_dto.log_line.as_deref().unwrap();
    assert!(!log_out.contains("TopSecretPass99!"));
    assert!(!log_out.contains("jwt_secret_token_xyz"));
    assert!(log_out.contains("postgres://backup_user:[REDACTED]@10.0.0.8:5432/prod"));
    assert!(log_out.contains("Authorization: Bearer [REDACTED]"));

    let mut long_utf8 = "x".repeat(2046);
    long_utf8.push('🚀'); // 4 bytes: straddles 2048-byte boundary
    long_utf8.push_str("tail password=must_not_leak");
    let truncated = BackupProgressFrame::new_redacted(
        run_id,
        BackupJobPhase::Encrypting,
        128_000,
        None,
        Some(&long_utf8),
    );
    let trunc_line = truncated.log_line.as_deref().unwrap();
    assert!(trunc_line.len() <= 2048);
    assert!(!trunc_line.contains("must_not_leak"));
    assert!(std::str::from_utf8(trunc_line.as_bytes()).is_ok());

    let wire_frame = TunnelFrame::backup_progress(&frame_dto).unwrap();
    assert_eq!(wire_frame.kind, FrameKind::BackupProgress);
    let wire_bytes = wire_frame.encode().unwrap();
    let decoded_frame = TunnelFrame::decode(&wire_bytes).unwrap();
    assert_eq!(decoded_frame.kind, FrameKind::BackupProgress);
    assert_eq!(decoded_frame.decode_backup_progress().unwrap(), frame_dto);

    let mut bad_kind = wire_bytes.clone();
    bad_kind[1] = 10;
    assert!(TunnelFrame::decode(&bad_kind).is_err());

    let wrong_kind = TunnelFrame {
        kind: FrameKind::Heartbeat,
        ..decoded_frame
    };
    assert!(wrong_kind.decode_backup_progress().is_err());

    let oversize_dto = BackupProgressFrame {
        run_id,
        phase: BackupJobPhase::Uploading,
        bytes_processed: 0,
        throughput_bps: None,
        log_line: Some("a".repeat(2049)),
    };
    assert!(TunnelFrame::backup_progress(&oversize_dto).is_err());

    let mut forged_oversize = vec![1, FrameKind::BackupProgress as u8, 0, 0, 0, 0, 0, 0, 0, 0];
    forged_oversize.extend_from_slice(&(MAX_TUNNEL_FRAME_BYTES as u32 + 1).to_be_bytes());
    assert!(matches!(
        TunnelFrame::decode(&forged_oversize).unwrap_err(),
        DomainError::FrameTooLarge { .. }
    ));
}

#[test]
fn run_backup_restore_and_manifest_validate_stage3_bounds_and_preserve_legacy_compat() {
    let run_id = BackupRunId::new_v4();
    let policy_id = common::PolicyId::new_v4();
    let source_run_id = BackupRunId::new_v4();

    // Legacy RunBackup JSON omitting bwlimit_kbps / timeout_secs / driver_options must deserialize.
    let legacy_backup_json = serde_json::json!({
        "kind": "run_backup",
        "run_id": run_id,
        "policy_id": policy_id,
        "driver": "mysql",
        "target_path_or_db": "orders_db",
        "secret_ref": "env:MYSQL_DSN",
        "x25519_public_key": "deadbeef",
        "dest_kind": "s3_worm",
        "dest_uri": "s3://backups/mysql"
    });
    let decoded_legacy: AgentCommand = serde_json::from_value(legacy_backup_json).unwrap();
    assert!(decoded_legacy.validate().is_ok());

    // Out-of-range timeout_secs and bwlimit_kbps must fail validation & deserialize.
    for (timeout, bw) in [
        (Some(59), None),
        (Some(14_401), None),
        (None, Some(255)),
        (None, Some(10_485_761)),
    ] {
        let bad_cmd = AgentCommand::RunBackup {
            run_id,
            policy_id,
            driver: BackupDriver::Mysql,
            target_path_or_db: "orders_db".into(),
            secret_ref: SecretRefName::parse("env:MYSQL_DSN").unwrap(),
            x25519_public_key: "deadbeef".into(),
            dest_kind: BackupDestKind::S3Worm,
            dest_uri: "s3://backups/mysql".into(),
            bwlimit_kbps: bw,
            timeout_secs: timeout,
            driver_options: BackupDriverOptions::default(),
        };
        assert!(bad_cmd.validate().is_err());

        let bad_json = serde_json::json!({
            "kind": "run_backup",
            "run_id": run_id,
            "policy_id": policy_id,
            "driver": "mysql",
            "target_path_or_db": "orders_db",
            "secret_ref": "env:MYSQL_DSN",
            "x25519_public_key": "deadbeef",
            "dest_kind": "s3_worm",
            "dest_uri": "s3://backups/mysql",
            "bwlimit_kbps": bw,
            "timeout_secs": timeout
        });
        assert!(serde_json::from_value::<AgentCommand>(bad_json).is_err());
    }

    // Extended RunRestore roundtrips bwlimit_kbps, timeout_secs, driver_options via WireRunRestore.
    let restore_cmd = AgentCommand::RunRestore {
        run_id,
        source_run_id,
        driver: BackupDriver::Mysql,
        target_path_or_db: "orders_clone".into(),
        secret_ref: SecretRefName::parse("env:MYSQL_DSN").unwrap(),
        dest_kind: BackupDestKind::S3Worm,
        artifact_uri: "s3://backups/mysql/run.k8sbk".into(),
        dry_run: false,
        x25519_private_key: SecretString::from("AGE-SECRET-KEY-1TESTPRIVATEKEY"),
        presigned_get_url: Some(SecretString::from("https://s3.example.com/obj?sig=1")),
        expected_sha256_manifest: Some("a".repeat(64)),
        bwlimit_kbps: Some(102_400),
        timeout_secs: Some(7_200),
        driver_options: BackupDriverOptions {
            mysql_gtid_purged_off: true,
            strip_definer: true,
            create_pre_restore_snapshot: Some(true),
            ..Default::default()
        },
    };
    let req = RpcRequest {
        id: Uuid::new_v4(),
        cmd: restore_cmd,
    };
    let wire = TunnelFrame::encode_rpc_request(&req)
        .unwrap()
        .encode()
        .unwrap();
    let decoded = TunnelFrame::decode(&wire)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    match decoded.cmd {
        AgentCommand::RunRestore {
            bwlimit_kbps,
            timeout_secs,
            driver_options,
            ..
        } => {
            assert_eq!(bwlimit_kbps, Some(102_400));
            assert_eq!(timeout_secs, Some(7_200));
            assert!(driver_options.mysql_gtid_purged_off);
            assert!(driver_options.strip_definer);
            assert_eq!(driver_options.create_pre_restore_snapshot, Some(true));
        }
        _ => panic!("expected RunRestore"),
    }

    // Legacy BackupManifestInfo without run_metadata defaults to Value::Null.
    let legacy_manifest: BackupManifestInfo = serde_json::from_value(serde_json::json!({
        "run_id": run_id,
        "artifact_uri": "s3://b/k",
        "sha256_manifest": "a".repeat(64),
        "bytes_uncompressed": 100,
        "bytes_compressed": 50
    }))
    .unwrap();
    assert!(legacy_manifest.run_metadata.is_null());
}

#[test]
fn k8s_api_proxy_contracts_validate_redact_zeroize_and_ssrf_in_cluster() {
    use common::{
        AgentCommand, AgentResponse, K8sApiProxyRequest, K8sApiProxyResponse,
        validate_k8s_https_url,
    };
    use zeroize::Zeroizing;

    let req = K8sApiProxyRequest {
        method: "GET".into(),
        path_and_query: "/api/v1/pods?limit=100".into(),
        content_type: None,
        accept: Some("application/json".into()),
        body_b64: None,
        api_server_url: "https://kubernetes.default.svc:443".into(),
        ca_pem: Some("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----".into()),
        bearer_token: Some(Zeroizing::new("secret-sa-token-xyz".to_owned())),
        client_cert_pem: None,
        client_key_pem: Some(Zeroizing::new(
            "-----BEGIN EC PRIVATE KEY-----\nSECRET\n-----END EC PRIVATE KEY-----".to_owned(),
        )),
        use_in_cluster_sa: false,
    };
    // Mismatched cert/key must fail validation.
    assert!(req.validate().is_err());

    let valid_req = K8sApiProxyRequest {
        client_key_pem: None,
        ..req.clone()
    };
    valid_req.validate().unwrap();

    let dbg = format!("{req:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("secret-sa-token-xyz"));
    assert!(!dbg.contains("SECRET"));

    let cmd = AgentCommand::K8sApiProxy(valid_req);
    let rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd,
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
        AgentCommand::K8sApiProxy(inner) => {
            assert_eq!(inner.method, "GET");
            assert_eq!(
                inner.bearer_token.as_ref().map(|s| s.as_str()),
                Some("secret-sa-token-xyz")
            );
        }
        _ => panic!("expected K8sApiProxy"),
    }

    // Invalid paths & oversized body rejected.
    let mut bad_path = K8sApiProxyRequest {
        method: "POST".into(),
        path_and_query: "/api/../secrets".into(),
        content_type: Some("application/json".into()),
        accept: None,
        body_b64: None,
        api_server_url: "https://kubernetes.default.svc.cluster.local:6443".into(),
        ca_pem: None,
        bearer_token: None,
        client_cert_pem: None,
        client_key_pem: None,
        use_in_cluster_sa: true,
    };
    assert!(bad_path.validate().is_err());
    bad_path.path_and_query = "api/v1/pods".into();
    assert!(bad_path.validate().is_err());
    bad_path.path_and_query = "/api/v1/pods\r\n".into();
    assert!(bad_path.validate().is_err());

    // Response roundtrip & size bound (<= 700 KiB decoded, leaving headroom inside 1 MiB TunnelFrame).
    assert_eq!(common::MAX_K8S_PROXY_RESPONSE_BODY_BYTES, 700 * 1024);
    let max_body_b64 = format!("{}{}", "AAAA".repeat(716_800 / 3), "AA==");
    let max_resp = K8sApiProxyResponse {
        status: 200,
        content_type: Some("application/json".into()),
        body_b64: max_body_b64,
        is_gzip: false,
    };
    max_resp.validate().unwrap();
    let max_rpc_resp = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::K8sApiProxied(max_resp.clone()),
    };
    let wire_resp = TunnelFrame::encode_rpc_response(&max_rpc_resp)
        .unwrap()
        .encode()
        .unwrap();
    assert!(
        wire_resp.len() <= MAX_TUNNEL_FRAME_BYTES,
        "wire len {} exceeded MAX_TUNNEL_FRAME_BYTES {}",
        wire_resp.len(),
        MAX_TUNNEL_FRAME_BYTES
    );
    let decoded_resp = TunnelFrame::decode(&wire_resp)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    assert_eq!(decoded_resp.resp, AgentResponse::K8sApiProxied(max_resp));

    let over_max_resp = K8sApiProxyResponse {
        status: 200,
        content_type: Some("application/json".into()),
        body_b64: format!("{}{}", "AAAA".repeat(716_800 / 3), "AAA="),
        is_gzip: false,
    };
    assert!(over_max_resp.validate().is_err());

    // SSRF rule: kubernetes.default.svc(.cluster.local) allowed ONLY when allow_in_cluster_k8s == true.
    assert!(validate_k8s_https_url("https://kubernetes.default.svc:443", false, &[]).is_err());
    assert!(
        validate_k8s_https_url(
            "https://kubernetes.default.svc.cluster.local:6443",
            false,
            &[]
        )
        .is_err()
    );
    assert!(validate_k8s_https_url("https://kubernetes.default.svc", true, &[]).is_ok());
    assert!(
        validate_k8s_https_url(
            "https://kubernetes.default.svc.cluster.local:6443",
            true,
            &[]
        )
        .is_ok()
    );
    // Disallow wrong port on in-cluster service.
    assert!(validate_k8s_https_url("https://kubernetes.default.svc:8080", true, &[]).is_err());
    assert!(validate_k8s_https_url("https://169.254.169.254:443", true, &[]).is_err());
}

#[test]
fn log_archive_manifest_frame_9_query_params_and_prefix_validation() {
    use chrono::Duration as ChronoDuration;
    use common::{
        LogArchiveCodec, LogArchiveManifestFrame, LogSourceInfoDto, WorkspaceId,
        validate_archive_object_key_for_node, validate_archive_object_key_for_node_with_prefix,
    };

    assert_eq!(FrameKind::LogArchiveManifest as u8, 9);

    let ws_id = WorkspaceId::new_v4();
    let other_ws = WorkspaceId::new_v4();
    let node_id = NodeId::new_v4();
    let other_node = NodeId::new_v4();
    let now = Utc::now();

    let valid_key = format!("{ws_id}/{node_id}/docker-api/2026-12-01T10-00-00Z.log.zst");
    validate_archive_object_key_for_node(ws_id, node_id, &valid_key).unwrap();

    for spoofed in [
        format!("{other_ws}/{node_id}/docker-api/a.log.zst"),
        format!("{ws_id}/{other_node}/docker-api/a.log.zst"),
        format!("{ws_id}/{node_id}/"),
        format!("{ws_id}/{node_id}/../escape.log.zst"),
        format!("{ws_id}/{node_id}/pct%2fencode.log.zst"),
        format!("{ws_id}/{node_id}//double-slash.log.zst"),
        "unscoped/a.log.zst".to_owned(),
    ] {
        assert!(
            validate_archive_object_key_for_node(ws_id, node_id, &spoofed).is_err(),
            "spoofed key must fail prefix validation: {spoofed}"
        );
    }

    let prefixed_ok = format!("prod-logs/{ws_id}/{node_id}/syslog.log.gz");
    validate_archive_object_key_for_node_with_prefix(ws_id, node_id, "prod-logs/", &prefixed_ok)
        .unwrap();
    assert!(
        validate_archive_object_key_for_node_with_prefix(
            ws_id,
            node_id,
            "prod-logs",
            &format!("{ws_id}/{node_id}/syslog.log.gz"),
        )
        .is_err()
    );

    let manifest = LogArchiveManifestFrame {
        source: "docker:api".to_owned(),
        bucket: "k8sagents-logs".to_owned(),
        object_key: valid_key,
        codec: LogArchiveCodec::Zstd,
        min_ts: now - ChronoDuration::minutes(10),
        max_ts: now,
        line_count: 150,
        raw_bytes: 32_768,
        compressed_bytes: 4_096,
        sha256_hex: "ab".repeat(32),
    };
    let wire_frame = TunnelFrame::encode_log_archive_manifest(&manifest).unwrap();
    assert_eq!(wire_frame.kind, FrameKind::LogArchiveManifest);
    let wire_bytes = wire_frame.encode().unwrap();
    let decoded = TunnelFrame::decode(&wire_bytes)
        .unwrap()
        .decode_log_archive_manifest()
        .unwrap();
    assert_eq!(decoded, manifest);

    // Reject invalid sha256 or inverted timestamps.
    let mut bad_manifest = manifest.clone();
    bad_manifest.max_ts = bad_manifest.min_ts - ChronoDuration::seconds(1);
    assert!(TunnelFrame::encode_log_archive_manifest(&bad_manifest).is_err());

    let mut bad_sha = manifest;
    bad_sha.sha256_hex = "not-hex".to_owned();
    assert!(TunnelFrame::encode_log_archive_manifest(&bad_sha).is_err());

    // Backward-compatible QueryLogs / QueryLogHistogram + ListLogSources / ShipLogArchives serde.
    let legacy_query = serde_json::json!({
        "kind": "query_logs",
        "source": "docker:api",
        "query": "timeout",
        "limit": 50
    });
    let parsed_legacy: AgentCommand = serde_json::from_value(legacy_query).unwrap();
    assert!(matches!(
        parsed_legacy,
        AgentCommand::QueryLogs {
            since: None,
            until: None,
            include_rotated: false,
            ..
        }
    ));

    let bad_window_query = serde_json::json!({
        "kind": "query_logs",
        "source": null,
        "query": null,
        "limit": 20,
        "since": now,
        "until": now - ChronoDuration::seconds(5),
        "include_rotated": true
    });
    assert!(serde_json::from_value::<AgentCommand>(bad_window_query).is_err());

    let list_sources_cmd: AgentCommand =
        serde_json::from_value(serde_json::json!({"kind": "list_log_sources"})).unwrap();
    assert!(matches!(list_sources_cmd, AgentCommand::ListLogSources));
    let ship_cmd: AgentCommand = serde_json::from_value(serde_json::json!({
        "kind": "ship_log_archives",
        "s3_uri": "s3://k8sagents-logs/archives"
    }))
    .unwrap();
    assert!(matches!(
        ship_cmd,
        AgentCommand::ShipLogArchives { ref s3_uri } if s3_uri == "s3://k8sagents-logs/archives"
    ));
    assert!(
        serde_json::from_value::<AgentCommand>(serde_json::json!({
            "kind": "ship_log_archives",
            "s3_uri": "https://not-s3/bucket"
        }))
        .is_err()
    );

    let resp = AgentResponse::LogSources {
        sources: vec![LogSourceInfoDto {
            path: "/var/log/syslog".to_owned(),
            active_bytes: 4096,
            rotated_segments: 2,
            rotated_bytes: 8192,
        }],
    };
    let rpc = RpcResponse {
        id: Uuid::new_v4(),
        resp: resp.clone(),
    };
    let roundtrip: RpcResponse =
        serde_json::from_str(&serde_json::to_string(&rpc).unwrap()).unwrap();
    assert_eq!(roundtrip.resp, resp);
}

#[test]
fn decompress_log_archive_bounded_roundtrips_gzip_and_zstd_and_blocks_16mib_bombs() {
    use common::{
        LogArchiveCodec, MAX_ARCHIVE_INFLATE_BYTES, compress_log_archive_gzip,
        compress_log_archive_zstd_rle, decompress_log_archive_bounded,
    };

    let sample = format!(
        "{}\n{}\n",
        "2026-12-01T10:00:00Z INFO hello world ".repeat(100),
        "2026-12-01T10:00:01Z ERROR spike detected ".repeat(80),
    );
    let gz = compress_log_archive_gzip(sample.as_bytes()).unwrap();
    let gz_out =
        decompress_log_archive_bounded(&gz, LogArchiveCodec::Gzip, MAX_ARCHIVE_INFLATE_BYTES)
            .unwrap();
    assert_eq!(gz_out, sample.as_bytes());

    let zst = compress_log_archive_zstd_rle(sample.as_bytes()).unwrap();
    let zst_out =
        decompress_log_archive_bounded(&zst, LogArchiveCodec::Zstd, MAX_ARCHIVE_INFLATE_BYTES)
            .unwrap();
    assert_eq!(zst_out, sample.as_bytes());

    // > 16 MiB gzip bomb MUST abort cleanly before exceeding cap.
    let bomb_plain = vec![b'A'; MAX_ARCHIVE_INFLATE_BYTES + 65_536];
    let gz_bomb = compress_log_archive_gzip(&bomb_plain).unwrap();
    assert!(gz_bomb.len() < 128 * 1024);
    assert!(
        decompress_log_archive_bounded(&gz_bomb, LogArchiveCodec::Gzip, MAX_ARCHIVE_INFLATE_BYTES)
            .is_err()
    );

    // > 16 MiB zstd RLE bomb (both header-declared FCS and headerless stream) MUST abort.
    let zst_bomb = compress_log_archive_zstd_rle(&bomb_plain).unwrap();
    assert!(zst_bomb.len() < 16 * 1024);
    assert!(
        decompress_log_archive_bounded(&zst_bomb, LogArchiveCodec::Zstd, MAX_ARCHIVE_INFLATE_BYTES)
            .is_err()
    );

    // Headerless RFC 8878 RLE stream exceeding 16 MiB (tests incremental block bound guard).
    let mut headerless_zst_bomb = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]; // magic + FHD(0) + Window(0)
    let blocks = 130_usize; // 130 * 128 KiB = 16.25 MiB > 16 MiB
    for idx in 0..blocks {
        let last = u32::from(idx + 1 == blocks);
        let blk_size = 131_072_u32; // 128 KiB RLE block
        let hdr = last | (1_u32 << 1) | (blk_size << 3);
        headerless_zst_bomb.extend_from_slice(&hdr.to_le_bytes()[..3]);
        headerless_zst_bomb.push(b'Z');
    }
    assert!(
        decompress_log_archive_bounded(
            &headerless_zst_bomb,
            LogArchiveCodec::Zstd,
            MAX_ARCHIVE_INFLATE_BYTES
        )
        .is_err()
    );

    // Pure-Rust zstd decoder cleanly rejects unsupported compressed block type 2 on all platforms.
    let mut zst_type2_frame = vec![0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00];
    let type2_hdr = 1_u32 | (2_u32 << 1) | (4_u32 << 3);
    zst_type2_frame.extend_from_slice(&type2_hdr.to_le_bytes()[..3]);
    zst_type2_frame.extend_from_slice(&[0u8; 4]);
    let type2_err = decompress_log_archive_bounded(
        &zst_type2_frame,
        LogArchiveCodec::Zstd,
        MAX_ARCHIVE_INFLATE_BYTES,
    )
    .unwrap_err();
    assert!(type2_err.to_string().contains("pure-Rust archive decoder"));
}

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

    let secret_raw = "k8sa_super_secret_rotated_token_999";
    let cmd = AgentCommand::RotateAgentToken(RotateAgentTokenRequest {
        new_token: SecretString::from(secret_raw.to_owned()),
        grace_secs: 3600,
    });

    let dbg_out = format!("{cmd:?}");
    assert!(!dbg_out.contains(secret_raw));

    let plain_json = serde_json::to_string(&cmd).unwrap();
    assert!(!plain_json.contains(secret_raw));
    assert!(plain_json.contains("[REDACTED]"));

    let rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd,
    };
    let wire_frame = TunnelFrame::encode_rpc_request(&rpc).unwrap();
    let wire_bytes = wire_frame.encode().unwrap();
    let decoded = TunnelFrame::decode(&wire_bytes)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    match decoded.cmd {
        AgentCommand::RotateAgentToken(req) => {
            assert_eq!(req.new_token.expose_secret(), secret_raw);
            assert_eq!(req.grace_secs, 3600);
        }
        _ => panic!("expected RotateAgentToken"),
    }

    for bad_grace in [0_u64, 59, 86_401] {
        let bad = RotateAgentTokenRequest {
            new_token: SecretString::from(secret_raw.to_owned()),
            grace_secs: bad_grace,
        };
        assert!(bad.validate().is_err(), "grace {bad_grace} must fail");
    }
    for ok_grace in [60_u64, 86_400] {
        let ok = RotateAgentTokenRequest {
            new_token: SecretString::from(secret_raw.to_owned()),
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
