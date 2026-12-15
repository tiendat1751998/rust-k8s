#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use common::{
    AgentCommand, ChmodHostPathRequest, ComposeActionKind, ComposeStackActionRequest,
    CompressHostPathsRequest, ContainerEnvSecret, ContainerPortBinding, CopyHostPathRequest,
    DbAccessMode, DbConnectionCredentials, DbDumpDestination, DbDumpPrepareRequest, DbEngine,
    DbExplainRequest, DbExplainResult, DbInspectLocksRequest, DbInspectTableRequest,
    DbListActivityRequest, DbListTablesRequest, DbRestoreBeginRequest, DbRestoreChunkRequest,
    DbRestoreCommitRequest, DbSignalSessionRequest, DbTargetSpec, DbTlsMode, DockerPortProtocol,
    DockerRestartPolicy, ErrorCode, ExtractHostArchiveRequest, MAX_DB_EXPLAIN_JSON_DEPTH,
    MAX_DB_RESTORE_BYTES, MAX_HEALTH_SUMMARY_ITEMS, MAX_HOST_FILE_TAIL_OFFSET_BYTES,
    MoveHostPathRequest, NodeHealthSummary, PgSessionSignalKind, ReadHostFileChunkRequest,
    RecreateContainerRequest, RedisBrowseKeysRequest, RedisGetKeyRequest,
    RedisInspectDiagnosticsRequest, RedisMutateAction, RedisMutateKeyRequest,
    RedisStreamMutationField, RpcRequest, SearchHostFilesRequest, TunnelFrame, TunnelHeartbeat,
    is_valid_container_exec_user, quote_pg_identifier, validate_archive_member_rel_path,
    validate_chmod_host_mode, validate_pg_identifier, validate_redis_key,
    validate_redis_match_pattern, validate_redis_score, validate_redis_stream_bound,
    validate_redis_stream_id,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

fn pg_target() -> DbTargetSpec {
    DbTargetSpec {
        engine: DbEngine::Postgres,
        access_mode: DbAccessMode::HostTcp,
        container_name: None,
        host: Some("127.0.0.1".to_owned()),
        port: Some(5432),
        database: Some("appdb".to_owned()),
        redis_db: None,
        tls_mode: DbTlsMode::Prefer,
    }
}

fn redis_target() -> DbTargetSpec {
    DbTargetSpec {
        engine: DbEngine::Redis,
        access_mode: DbAccessMode::HostTcp,
        container_name: None,
        host: Some("127.0.0.1".to_owned()),
        port: Some(6379),
        database: None,
        redis_db: Some(0),
        tls_mode: DbTlsMode::Disable,
    }
}

#[test]
fn chmod_mode_validator_enforces_strict_bitmask_and_bounds() {
    for ok in [
        0o0600, 0o0640, 0o0644, 0o0664, 0o0700, 0o0750, 0o0755, 0o0775,
    ] {
        assert!(
            validate_chmod_host_mode(ok).is_ok(),
            "expected {ok:#o} to be valid"
        );
    }

    for forbidden in [0o4755, 0o2755, 0o1755, 0o0777, 0o0666, 0o0602, 0o0757] {
        let err = validate_chmod_host_mode(forbidden).unwrap_err();
        assert_eq!(
            err.error_code(),
            ErrorCode::Forbidden,
            "mode {forbidden:#o} must be Forbidden, got {err:?}"
        );
    }

    for out_of_range in [0o0000, 0o0400, 0o0555] {
        let err = validate_chmod_host_mode(out_of_range).unwrap_err();
        assert_eq!(err.error_code(), ErrorCode::InvalidInput);
    }
}

#[test]
fn archive_member_path_validator_blocks_zipslip_and_drive_escapes() {
    assert_eq!(
        validate_archive_member_rel_path("app/config/nginx.conf").unwrap(),
        "app/config/nginx.conf"
    );
    assert_eq!(
        validate_archive_member_rel_path("./dir/sub/").unwrap(),
        "dir/sub"
    );

    for bad in [
        "",
        "/etc/passwd",
        "../outside.txt",
        "a/../../escape.txt",
        "dir\\sub\\file.txt",
        "C:/Windows/System32",
        "~/secret",
        "a//b",
        "a/./b",
        "file\0name",
        "file\nname",
        ".",
    ] {
        assert!(
            validate_archive_member_rel_path(bad).is_err(),
            "expected archive path '{bad:?}' to be rejected"
        );
    }
}

#[test]
fn host_files_ext_requests_and_tail_paging_validate_bounds() {
    let tail_req = ReadHostFileChunkRequest {
        path: "/var/log/syslog".to_owned(),
        offset: 0,
        length: 65_536,
        from_end: true,
    };
    tail_req.validate().unwrap();

    // Backward-compatible legacy JSON without `from_end` defaults to false.
    let legacy: ReadHostFileChunkRequest =
        serde_json::from_str(r#"{"path":"/var/log/syslog","offset":0,"length":4096}"#).unwrap();
    assert!(!legacy.from_end);

    assert!(
        ReadHostFileChunkRequest {
            path: "/var/log/syslog".to_owned(),
            offset: MAX_HOST_FILE_TAIL_OFFSET_BYTES + 1,
            length: 4096,
            from_end: true,
        }
        .validate()
        .is_err()
    );

    assert!(
        MoveHostPathRequest {
            src_path: "/srv/a".to_owned(),
            dst_path: "/srv/a".to_owned(),
            overwrite: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        CopyHostPathRequest {
            src_path: "/srv/a".to_owned(),
            dst_path: "/srv/b".to_owned(),
            recursive: true,
            overwrite: false,
        }
        .validate()
        .is_ok()
    );
    assert!(
        ChmodHostPathRequest {
            path: "/srv/a".to_owned(),
            mode: 0o4755,
        }
        .validate()
        .is_err()
    );
    assert!(
        SearchHostFilesRequest {
            root_path: "/srv".to_owned(),
            name_query: None,
            content_query: None,
            case_sensitive: false,
            max_depth: 4,
            max_results: 50,
        }
        .validate()
        .is_err()
    );
    assert!(
        SearchHostFilesRequest {
            root_path: "/srv".to_owned(),
            name_query: Some("*.conf".to_owned()),
            content_query: None,
            case_sensitive: false,
            max_depth: 13,
            max_results: 50,
        }
        .validate()
        .is_err()
    );
    assert!(
        CompressHostPathsRequest {
            source_paths: vec!["/srv/a".to_owned()],
            archive_path: "/srv/out.zip".to_owned(),
            overwrite: false,
        }
        .validate()
        .is_err()
    );
    assert!(
        ExtractHostArchiveRequest {
            archive_path: "/srv/out.tar.gz".to_owned(),
            destination_dir: "/srv/dest".to_owned(),
            overwrite: false,
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn docker_recreate_overrides_exec_user_and_compose_restart_enforce_security_bounds() {
    let synth_env_secret = format!("{}_{}", concat!("synth_env", "_tok"), "991122");
    let valid_recreate = RecreateContainerRequest {
        container_id: "web-01".to_owned(),
        new_image: Some("nginx:1.27".to_owned()),
        pull_image: false,
        stop_timeout_secs: 15,
        allow_bind_mounts: false,
        allow_existing_volumes: false,
        env_overrides: vec![ContainerEnvSecret {
            key: "APP_SECRET".to_owned(),
            value: SecretString::from(synth_env_secret.clone()),
        }],
        port_bindings: Some(vec![ContainerPortBinding {
            host_ip: Some("127.0.0.1".to_owned()),
            host_port: Some(8080),
            container_port: 80,
            protocol: DockerPortProtocol::Tcp,
        }]),
        allow_privileged_ports: false,
        restart_policy: Some(DockerRestartPolicy::UnlessStopped),
        memory_mb: Some(512),
        cpu_millicores: Some(1000),
        registry: None,
    };
    valid_recreate.validate().unwrap();

    // Redaction in Debug/Serialize + live passthrough in TunnelFrame::encode_rpc_request.
    let cmd = AgentCommand::RecreateContainer(valid_recreate.clone());
    assert!(
        !serde_json::to_string(&cmd)
            .unwrap()
            .contains(&synth_env_secret)
    );
    assert!(!format!("{cmd:?}").contains(&synth_env_secret));
    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd,
        auth: None,
    })
    .unwrap();
    match frame.decode_rpc_request().unwrap().cmd {
        AgentCommand::RecreateContainer(decoded) => {
            assert_eq!(decoded.env_overrides.len(), 1);
            assert_eq!(
                decoded.env_overrides[0].value.expose_secret(),
                synth_env_secret
            );
            assert_eq!(decoded.memory_mb, Some(512));
            assert_eq!(decoded.cpu_millicores, Some(1000));
            assert_eq!(
                decoded.restart_policy,
                Some(DockerRestartPolicy::UnlessStopped)
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Blocked proxy env key rejected.
    let mut bad_proxy = valid_recreate.clone();
    bad_proxy.env_overrides = vec![ContainerEnvSecret {
        key: "HTTP_PROXY".to_owned(),
        value: SecretString::from("http://127.0.0.1:9000".to_owned()),
    }];
    assert_eq!(
        bad_proxy.validate().unwrap_err().error_code(),
        ErrorCode::Forbidden
    );

    // Privileged host port (< 1024) rejected unless allow_privileged_ports=true.
    let mut bad_port = valid_recreate.clone();
    bad_port.port_bindings = Some(vec![ContainerPortBinding {
        host_ip: None,
        host_port: Some(443),
        container_port: 443,
        protocol: DockerPortProtocol::Tcp,
    }]);
    assert_eq!(
        bad_port.validate().unwrap_err().error_code(),
        ErrorCode::Forbidden
    );
    bad_port.allow_privileged_ports = true;
    bad_port.validate().unwrap();

    // Memory / CPU bounds enforced.
    let mut bad_mem = valid_recreate.clone();
    bad_mem.memory_mb = Some(32);
    assert!(bad_mem.validate().is_err());
    bad_mem.memory_mb = Some(65_537);
    assert!(bad_mem.validate().is_err());
    let mut bad_cpu = valid_recreate;
    bad_cpu.cpu_millicores = Some(50);
    assert!(bad_cpu.validate().is_err());
    bad_cpu.cpu_millicores = Some(64_001);
    assert!(bad_cpu.validate().is_err());

    // ExecContainer.user strict validation.
    for good_u in [
        "root",
        "1000",
        "1000:1000",
        "www-data:www-data",
        "app.user_1",
    ] {
        assert!(is_valid_container_exec_user(good_u), "{good_u}");
    }
    for bad_u in [
        "",
        "-u",
        "root:-1",
        "root:a:b",
        "root;id",
        "root id",
        "../root",
        &"a".repeat(65),
    ] {
        assert!(!is_valid_container_exec_user(bad_u), "{bad_u}");
    }

    // ComposeActionKind::Restart + service validation.
    let restart_req = ComposeStackActionRequest {
        stack_name: "demo".to_owned(),
        action: ComposeActionKind::Restart,
        compose_yaml: None,
        env_dotenv: None,
        clear_env: false,
        remove_volumes: false,
        remove_files: false,
        allow_existing_volumes: false,
        service: Some("api_1".to_owned()),
        tail_lines: None,
        registries: Vec::new(),
    };
    restart_req.validate().unwrap();
    let mut bad_svc = restart_req;
    bad_svc.service = Some("-exec".to_owned());
    assert!(bad_svc.validate().is_err());
}

#[test]
fn db_and_redis_workbench_validators_and_wire_secret_passthrough() {
    assert_eq!(
        quote_pg_identifier("orders_2026").unwrap(),
        "\"orders_2026\""
    );
    for bad_ident in [
        "",
        "1table",
        "a;DROP TABLE x",
        "a\"b",
        "a-b",
        &"a".repeat(64),
    ] {
        assert!(validate_pg_identifier(bad_ident).is_err(), "{bad_ident}");
    }

    assert!(validate_redis_key("session:user:42").is_ok());
    assert!(validate_redis_key("").is_err());
    assert!(validate_redis_key("bad\r\nSET x 1").is_err());
    assert!(validate_redis_match_pattern("user:*").is_ok());
    assert!(validate_redis_match_pattern("user: *").is_err());

    let db_pw = format!("{}_{}", concat!("synth_pg", "_cred"), "334455");
    let redis_val = format!("{}_{}", concat!("synth_rd", "_val"), "889900");
    let creds = DbConnectionCredentials {
        username: Some("postgres".to_owned()),
        password: Some(SecretString::from(db_pw.clone())),
    };

    let cmds = vec![
        AgentCommand::DbListTables(Box::new(DbListTablesRequest {
            target: pg_target(),
            credentials: creds.clone(),
            schema: Some("public".to_owned()),
            search: Some("ord".to_owned()),
        })),
        AgentCommand::DbInspectTable(Box::new(DbInspectTableRequest {
            target: pg_target(),
            credentials: creds.clone(),
            schema: "public".to_owned(),
            table: "orders".to_owned(),
            preview_limit: 200,
            preview_offset: 0,
        })),
        AgentCommand::DbListActivity(Box::new(DbListActivityRequest {
            target: pg_target(),
            credentials: creds.clone(),
            include_idle: true,
        })),
        AgentCommand::DbSignalSession(Box::new(DbSignalSessionRequest {
            target: pg_target(),
            credentials: creds.clone(),
            pid: 9001,
            signal: PgSessionSignalKind::Cancel,
        })),
        AgentCommand::StreamDbDump(Box::new(DbDumpPrepareRequest {
            dump_id: Uuid::new_v4(),
            target: pg_target(),
            credentials: creds.clone(),
            destination: DbDumpDestination::Download,
            s3_uri: None,
            timeout_secs: Some(60),
        })),
        AgentCommand::DbRestoreBegin(Box::new(DbRestoreBeginRequest {
            restore_id: Uuid::new_v4(),
            target: pg_target(),
            credentials: creds.clone(),
            total_compressed_bytes: 1024,
            expected_sha256: Some("a".repeat(64)),
        })),
        AgentCommand::RedisBrowseKeys(Box::new(RedisBrowseKeysRequest {
            target: redis_target(),
            credentials: creds.clone(),
            cursor: 0,
            pattern: "session:*".to_owned(),
            count: 100,
        })),
        AgentCommand::RedisGetKey(Box::new(RedisGetKeyRequest {
            target: redis_target(),
            credentials: creds.clone(),
            key: "session:1".to_owned(),
            max_items: 50,
            cursor: 0,
            list_offset: 0,
            field_pattern: None,
            stream_start: None,
            stream_end: None,
            stream_reverse: false,
            zset_use_scan: false,
        })),
        AgentCommand::RedisMutateKey(Box::new(RedisMutateKeyRequest {
            target: redis_target(),
            credentials: creds.clone(),
            key: "session:1".to_owned(),
            action: RedisMutateAction::Set,
            value: Some(SecretString::from(redis_val.clone())),
            ttl_secs: Some(120),
            field: None,
            index: None,
            count: None,
            score: None,
            stream_id: None,
            stream_fields: None,
        })),
        AgentCommand::RedisInspectDiagnostics(Box::new(RedisInspectDiagnosticsRequest {
            target: redis_target(),
            credentials: creds.clone(),
            slowlog_count: 64,
        })),
        AgentCommand::DbExplain(Box::new(DbExplainRequest {
            target: pg_target(),
            credentials: creds.clone(),
            sql: "SELECT 1".to_owned(),
            analyze: true,
            timeout_ms: Some(2500),
        })),
        AgentCommand::DbInspectLocks(Box::new(DbInspectLocksRequest {
            target: pg_target(),
            credentials: creds,
            only_blocking: true,
        })),
    ];

    for cmd in cmds {
        let plain = serde_json::to_string(&cmd).unwrap();
        let dbg = format!("{cmd:?}");
        assert!(
            !plain.contains(&db_pw),
            "plain serialize leaked password: {plain}"
        );
        assert!(!dbg.contains(&db_pw), "Debug leaked password: {dbg}");
        assert!(!plain.contains(&redis_val));
        assert!(!dbg.contains(&redis_val));

        let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        })
        .unwrap();
        let decoded = frame.decode_rpc_request().unwrap();
        match decoded.cmd {
            AgentCommand::DbListTables(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::DbInspectTable(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::DbListActivity(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::DbSignalSession(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::StreamDbDump(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::DbRestoreBegin(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::RedisBrowseKeys(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::RedisGetKey(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
            }
            AgentCommand::RedisMutateKey(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
                assert_eq!(r.value.unwrap().expose_secret(), redis_val);
            }
            AgentCommand::RedisInspectDiagnostics(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
                assert_eq!(r.slowlog_count, 64);
            }
            AgentCommand::DbExplain(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
                assert!(r.analyze);
                assert_eq!(r.timeout_ms, Some(2500));
            }
            AgentCommand::DbInspectLocks(r) => {
                assert_eq!(r.credentials.password.unwrap().expose_secret(), db_pw);
                assert!(r.only_blocking);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    // Negative DB & Redis validation bounds.
    assert!(
        DbSignalSessionRequest {
            target: pg_target(),
            credentials: DbConnectionCredentials::default(),
            pid: 0,
            signal: PgSessionSignalKind::Terminate,
        }
        .validate()
        .is_err()
    );
    assert!(
        DbRestoreBeginRequest {
            restore_id: Uuid::new_v4(),
            target: pg_target(),
            credentials: DbConnectionCredentials::default(),
            total_compressed_bytes: MAX_DB_RESTORE_BYTES + 1,
            expected_sha256: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        DbRestoreChunkRequest {
            restore_id: Uuid::new_v4(),
            offset: MAX_DB_RESTORE_BYTES,
            data_b64: "QQ==".to_owned(),
        }
        .validate()
        .is_err()
    );
    assert!(
        DbRestoreCommitRequest {
            restore_id: Uuid::new_v4(),
            expected_sha256: None,
            timeout_secs: Some(301),
        }
        .validate()
        .is_err()
    );
    assert!(
        RedisMutateKeyRequest {
            target: redis_target(),
            credentials: DbConnectionCredentials::default(),
            key: "k".to_owned(),
            action: RedisMutateAction::Expire,
            value: None,
            ttl_secs: Some(0),
            field: None,
            index: None,
            count: None,
            score: None,
            stream_id: None,
            stream_fields: None,
        }
        .validate()
        .is_err()
    );
    assert!(
        RedisMutateKeyRequest {
            target: redis_target(),
            credentials: DbConnectionCredentials::default(),
            key: "k".to_owned(),
            action: RedisMutateAction::Delete,
            value: Some(SecretString::from("nope".to_owned())),
            ttl_secs: None,
            field: None,
            index: None,
            count: None,
            score: None,
            stream_id: None,
            stream_fields: None,
        }
        .validate()
        .is_err()
    );
}

#[test]
fn stage8_m3_redis_studio_and_pg_explain_contracts_enforce_bounds_and_redaction() {
    // Stream bounds & IDs
    for ok in [
        "-",
        "+",
        "1700000000000-0",
        "(1700000000000-0",
        "1700000000000",
    ] {
        assert!(validate_redis_stream_bound(ok).is_ok(), "bound {ok}");
    }
    for bad in [
        "",
        "*",
        "1-2-3",
        "((1-0",
        "1-0 ",
        "1-0\nFLUSHALL",
        &format!("1-{}", "9".repeat(21)),
    ] {
        assert!(
            validate_redis_stream_bound(bad).is_err(),
            "bad bound {bad:?}"
        );
    }
    assert!(validate_redis_stream_id("*", true).is_ok());
    assert!(validate_redis_stream_id("*", false).is_err());
    assert!(validate_redis_stream_id("1700000000000-0", false).is_ok());

    // Scores
    for ok in ["0", "-3.14", "1e5", "42.5"] {
        assert!(validate_redis_score(ok).is_ok(), "score {ok}");
    }
    for bad in [
        "", "NaN", "inf", "-inf", "Infinity", "1.0 NX", " 1.0", "1.0\n",
    ] {
        assert!(validate_redis_score(bad).is_err(), "bad score {bad:?}");
    }

    // Backward-compatible legacy JSON for RedisGetKeyRequest (without new Stage 8.3 fields)
    let legacy_get: RedisGetKeyRequest = serde_json::from_value(serde_json::json!({
        "target": redis_target(),
        "key": "session:1",
        "max_items": 50
    }))
    .unwrap();
    assert_eq!(legacy_get.cursor, 0);
    assert_eq!(legacy_get.list_offset, 0);
    assert!(!legacy_get.stream_reverse);
    assert!(!legacy_get.zset_use_scan);
    legacy_get.validate().unwrap();

    // XADD stream_fields redaction in Debug/Serialize + live passthrough in TunnelFrame
    let stream_secret = format!("{}_{}", concat!("synth_strm", "_val"), "556677");
    let xadd_cmd = AgentCommand::RedisMutateKey(Box::new(RedisMutateKeyRequest {
        target: redis_target(),
        credentials: DbConnectionCredentials::default(),
        key: "events:orders".to_owned(),
        action: RedisMutateAction::Xadd,
        value: None,
        ttl_secs: None,
        field: None,
        index: None,
        count: None,
        score: None,
        stream_id: Some("*".to_owned()),
        stream_fields: Some(vec![RedisStreamMutationField {
            field: "payload".to_owned(),
            value: SecretString::from(stream_secret.clone()),
        }]),
    }));
    assert!(
        !serde_json::to_string(&xadd_cmd)
            .unwrap()
            .contains(&stream_secret)
    );
    assert!(!format!("{xadd_cmd:?}").contains(&stream_secret));
    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: xadd_cmd,
        auth: None,
    })
    .unwrap();
    match frame.decode_rpc_request().unwrap().cmd {
        AgentCommand::RedisMutateKey(r) => {
            assert_eq!(
                r.stream_fields.unwrap()[0].value.expose_secret(),
                stream_secret
            );
        }
        other => panic!("unexpected: {other:?}"),
    }

    // DbExplainResult rejects nesting depth > 64
    let mut deep = serde_json::json!({ "leaf": 1 });
    for _ in 0..MAX_DB_EXPLAIN_JSON_DEPTH {
        deep = serde_json::json!({ "Plans": [deep] });
    }
    let bad_explain = DbExplainResult {
        analyze: false,
        planning_time_ms: Some(0.1),
        execution_time_ms: None,
        total_cost: Some(1.0),
        plan_json: deep,
        truncated: false,
        duration_ms: 1,
    };
    assert!(bad_explain.validate().is_err());

    // DbExplainRequest rejects EXPLAIN / DML / timeout outside 500..=10_000
    assert!(
        DbExplainRequest {
            target: pg_target(),
            credentials: DbConnectionCredentials::default(),
            sql: "EXPLAIN SELECT 1".to_owned(),
            analyze: false,
            timeout_ms: Some(5000),
        }
        .validate()
        .is_err()
    );
    assert!(
        DbExplainRequest {
            target: pg_target(),
            credentials: DbConnectionCredentials::default(),
            sql: "SELECT 1".to_owned(),
            analyze: false,
            timeout_ms: Some(499),
        }
        .validate()
        .is_err()
    );
    assert!(
        DbExplainRequest {
            target: pg_target(),
            credentials: DbConnectionCredentials::default(),
            sql: "SELECT 1".to_owned(),
            analyze: false,
            timeout_ms: Some(10_001),
        }
        .validate()
        .is_err()
    );
}

#[test]
fn heartbeat_health_summary_is_backward_compatible_and_bounded() {
    let legacy: TunnelHeartbeat = serde_json::from_value(serde_json::json!({
        "agent_version": "0.1.0",
        "os_arch": "x86_64",
        "host_shell_enabled": false,
        "dropped_logs_total": 0
    }))
    .unwrap();
    assert_eq!(legacy.health_summary, None);

    let hb = TunnelHeartbeat {
        agent_version: "0.1.0".to_owned(),
        os_arch: "x86_64".to_owned(),
        host_shell_enabled: false,
        dropped_logs_total: 0,
        sent_at_ms: Some(1_732_350_000_000),
        docker_available: Some(true),
        swarm_active: Some(false),
        script_runner_enabled: true,
        file_manager_enabled: true,
        sysops_enabled: true,
        health_summary: Some(NodeHealthSummary {
            stopped_containers: vec!["worker-1".to_owned()],
            oom_killed_containers: vec!["api-2".to_owned()],
            failed_systemd_units: vec!["nginx.service".to_owned()],
        }),
        agent_x25519_pubkey_hex: None,
        discovered_capabilities: None,
    };
    let frame = TunnelFrame::encode_heartbeat(&hb).unwrap();
    let decoded = frame.decode_heartbeat().unwrap().unwrap();
    assert_eq!(decoded, hb);

    let mut bad_hb = hb;
    bad_hb.health_summary = Some(NodeHealthSummary {
        stopped_containers: (0..=MAX_HEALTH_SUMMARY_ITEMS)
            .map(|i| format!("c-{i}"))
            .collect(),
        oom_killed_containers: Vec::new(),
        failed_systemd_units: Vec::new(),
    });
    assert!(TunnelFrame::encode_heartbeat(&bad_hb).is_err());
}

#[test]
fn compose_down_rejects_service_filter_and_db_name_rejects_conninfo_uri() {
    let bad_compose = ComposeStackActionRequest {
        stack_name: "demo-stack".to_owned(),
        action: ComposeActionKind::Down,
        compose_yaml: None,
        env_dotenv: None,
        clear_env: false,
        service: Some("web".to_owned()),
        tail_lines: None,
        remove_volumes: false,
        remove_files: false,
        allow_existing_volumes: false,
        registries: Vec::new(),
    };
    assert!(bad_compose.validate().is_err());

    let mut bad_eq = pg_target();
    bad_eq.database = Some("dbname=evil host=169.254.169.254".to_owned());
    assert!(bad_eq.validate().is_err());

    let mut bad_eq_no_space = pg_target();
    bad_eq_no_space.database = Some("host=169.254.169.254".to_owned());
    assert!(bad_eq_no_space.validate().is_err());

    let mut bad_uri = pg_target();
    bad_uri.database = Some("postgres://127.0.0.1/app".to_owned());
    assert!(bad_uri.validate().is_err());

    let forbidden_samples = [
        "app'db",
        "app\\db",
        "app\"db",
        "app$$db",
        "app/*comment*/",
        "app;drop",
        "app--comment",
        "app/path",
        "app*glob",
        "app=val",
        "postgres://127.0.0.1/app",
    ];
    for bad_db in forbidden_samples {
        let mut t = pg_target();
        t.database = Some(bad_db.to_owned());
        assert!(
            t.validate().is_err(),
            "database {bad_db:?} must be rejected"
        );
        let mut h = pg_target();
        h.host = Some(bad_db.to_owned());
        assert!(h.validate().is_err(), "host {bad_db:?} must be rejected");
        let c = DbConnectionCredentials {
            username: Some(bad_db.to_owned()),
            password: None,
        };
        assert!(
            c.validate().is_err(),
            "username {bad_db:?} must be rejected"
        );
    }
    // Valid IPv6 / hostname / hyphenated identifier must still pass.
    let mut ipv6 = pg_target();
    ipv6.host = Some("::1".to_owned());
    ipv6.database = Some("prod-app_1".to_owned());
    assert!(ipv6.validate().is_ok());
}
