#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use common::{
    AgentCommand, AgentResponse, ApplyHostNginxVhostRequest, AptUpgradeMode, ComposeActionKind,
    ComposeStackActionRequest, DEFAULT_STREAM_STALL_TIMEOUT_SECS, DeployBuildKind,
    DeployReleaseStatus, DeployRuntimeEnvSecret, DeploySlot, DeployVolumeBinding,
    EphemeralRegistryAuth, ErrorCode, FrameKind, GitDeployBuildRequest, GitDeployOutcome,
    GitDeployRollbackRequest, GitDeployTeardownRequest, GitDeployTeardownResult, HealthcheckKind,
    InStreamRedactor, IssueNginxTlsCertRequest, IssueNginxTlsCertResult,
    MAX_STREAM_BINARY_CHUNK_B64_LEN, MAX_STREAM_LABEL_LEN, MAX_STREAM_MESSAGE_LEN,
    MAX_STREAM_PHASE_LEN, NginxReverseProxySpec, PullDockerImageRequest, RpcRequest, RpcResponse,
    RunHostScriptRequest, STREAM_BINARY_CHUNK_MAX_BYTES, STREAM_OUTPUT_CHANNEL_CAP,
    STREAM_TEXT_CHUNK_MAX_BYTES, ScriptShellKind, StreamFd, StreamOutputChunk, TunnelFrame,
    UpgradeHostPackagesRequest, ValidatedUnitName, validate_healthcheck_path,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroizing;

#[test]
fn stream_output_chunk_exhaustive_roundtrip_and_bounds() {
    assert_eq!(STREAM_OUTPUT_CHANNEL_CAP, 64);
    assert_eq!(STREAM_TEXT_CHUNK_MAX_BYTES, 32_768);
    assert_eq!(STREAM_BINARY_CHUNK_MAX_BYTES, 262_144);
    assert_eq!(DEFAULT_STREAM_STALL_TIMEOUT_SECS, 15);
    assert_eq!(MAX_STREAM_PHASE_LEN, 64);
    assert_eq!(MAX_STREAM_LABEL_LEN, 256);
    assert_eq!(MAX_STREAM_MESSAGE_LEN, 4096);

    let samples = vec![
        StreamOutputChunk::Log {
            seq: 1,
            fd: StreamFd::Stdout,
            data: "hello stdout\n".to_owned(),
        },
        StreamOutputChunk::Log {
            seq: 2,
            fd: StreamFd::Stderr,
            data: "hello stderr\n".to_owned(),
        },
        StreamOutputChunk::Log {
            seq: 3,
            fd: StreamFd::System,
            data: "system notice\n".to_owned(),
        },
        StreamOutputChunk::Phase {
            seq: 4,
            phase: "build".to_owned(),
            message: "Building Docker image".to_owned(),
        },
        StreamOutputChunk::Progress {
            seq: 5,
            current: 1024,
            total: Some(4096),
            label: "layer-abc".to_owned(),
        },
        StreamOutputChunk::Binary {
            seq: 6,
            data_b64: "aGVsbG8=".to_owned(),
        },
        StreamOutputChunk::Done {
            seq: 7,
            exit_code: 0,
            summary_json: Some(json!({"status": "succeeded"})),
        },
        StreamOutputChunk::Error {
            seq: 8,
            code: ErrorCode::UpstreamTimeout,
            message: "stream timed out".to_owned(),
        },
    ];

    for chunk in samples {
        let frame = TunnelFrame::encode_stream_chunk(42, &chunk).unwrap();
        assert_eq!(frame.kind, FrameKind::StreamData);
        assert_eq!(frame.stream_id, 42);
        let wire = frame.encode().unwrap();
        let decoded_frame = TunnelFrame::decode(&wire).unwrap();
        let decoded = decoded_frame.decode_stream_chunk().unwrap();
        assert_eq!(decoded, chunk);
    }

    // Reject unknown fields (deny_unknown_fields)
    let unknown: Result<StreamOutputChunk, _> = serde_json::from_str(
        r#"{"kind":"phase","seq":1,"phase":"clone","message":"ok","extra":1}"#,
    );
    assert!(unknown.is_err());

    // Reject oversize Log chunk (> STREAM_TEXT_CHUNK_MAX_BYTES)
    let oversize_log = StreamOutputChunk::Log {
        seq: 9,
        fd: StreamFd::Stdout,
        data: "x".repeat(STREAM_TEXT_CHUNK_MAX_BYTES + 1),
    };
    assert!(TunnelFrame::encode_stream_chunk(1, &oversize_log).is_err());

    // Reject NUL byte in Log chunk
    let nul_log = StreamOutputChunk::Log {
        seq: 10,
        fd: StreamFd::Stderr,
        data: "bad\0line".to_owned(),
    };
    assert!(TunnelFrame::encode_stream_chunk(1, &nul_log).is_err());

    // P1-7: Binary chunk rejects non-multiple-of-4 base64, malformed/non-canonical padding, and >256KiB decoded payload
    for bad_b64 in ["abc", "===A", "aGVsbG8", "AB=="] {
        let bad = StreamOutputChunk::Binary {
            seq: 11,
            data_b64: bad_b64.to_owned(),
        };
        assert!(bad.validate().is_err(), "expected rejection for {bad_b64}");
    }
    let exact_max_b64 = format!("{}AA==", "A".repeat(MAX_STREAM_BINARY_CHUNK_B64_LEN - 4));
    assert!(
        StreamOutputChunk::Binary {
            seq: 12,
            data_b64: exact_max_b64,
        }
        .validate()
        .is_ok(),
        "exact 256 KiB decoded payload must pass"
    );
    let oversize_262145_b64 = format!("{}AAA=", "A".repeat(MAX_STREAM_BINARY_CHUNK_B64_LEN - 4));
    assert!(
        StreamOutputChunk::Binary {
            seq: 13,
            data_b64: oversize_262145_b64,
        }
        .validate()
        .is_err(),
        "262145 decoded bytes (same b64 length as max) must be rejected"
    );
    let oversize_262146_b64 = "A".repeat(MAX_STREAM_BINARY_CHUNK_B64_LEN);
    assert!(
        StreamOutputChunk::Binary {
            seq: 14,
            data_b64: oversize_262146_b64,
        }
        .validate()
        .is_err()
    );
}

#[test]
fn nginx_reverse_proxy_wizard_renders_ast_allowlisted_vhosts_and_blocks_ssrf() {
    let http_spec = NginxReverseProxySpec {
        vhost_filename: "k8sagents-app-web.conf".to_owned(),
        server_names: vec!["web.example.com".to_owned()],
        upstream_url: "http://127.0.0.1:41234".to_owned(),
        enable_websocket: true,
        client_max_body_size_mb: 64,
        force_https_redirect: false,
        enable_tls: false,
        ssl_cert_path: None,
        ssl_key_path: None,
        extra_security_headers: true,
        rate_limit_rps: Some(50),
    };
    let rendered_http = http_spec.render_nginx_vhost().unwrap();
    let apply_http = ApplyHostNginxVhostRequest {
        name: http_spec.vhost_filename.clone(),
        layout: None,
        content: rendered_http.clone(),
        enabled: true,
        expected_sha256: None,
    };
    apply_http
        .validate()
        .expect("HTTP wizard output must pass SEC-P0-1 AST");
    assert!(rendered_http.contains("proxy_pass http://127.0.0.1:41234;"));
    assert!(rendered_http.contains("proxy_set_header Upgrade $http_upgrade;"));
    // P2: rate_limit_rps emits valid top-level limit_req_zone matching location limit_req!
    assert!(rendered_http.contains(
        "limit_req_zone $binary_remote_addr zone=k8sagents_rl_k8sagents_app_web_conf:1m rate=50r/s;"
    ));
    assert!(
        rendered_http
            .contains("limit_req zone=k8sagents_rl_k8sagents_app_web_conf burst=50 nodelay;")
    );

    let tls_spec = NginxReverseProxySpec {
        vhost_filename: "api.example.com.conf".to_owned(),
        server_names: vec![
            "api.example.com".to_owned(),
            "www.api.example.com".to_owned(),
        ],
        upstream_url: "http://127.0.0.1:39001".to_owned(),
        enable_websocket: false,
        client_max_body_size_mb: 16,
        force_https_redirect: true,
        enable_tls: true,
        ssl_cert_path: Some("/etc/letsencrypt/live/api.example.com/fullchain.pem".to_owned()),
        ssl_key_path: Some("/etc/letsencrypt/live/api.example.com/privkey.pem".to_owned()),
        extra_security_headers: true,
        rate_limit_rps: None,
    };
    let rendered_tls = tls_spec.render_nginx_vhost().unwrap();
    let apply_tls = ApplyHostNginxVhostRequest {
        name: tls_spec.vhost_filename.clone(),
        layout: None,
        content: rendered_tls.clone(),
        enabled: true,
        expected_sha256: None,
    };
    apply_tls
        .validate()
        .expect("TLS wizard output must pass SEC-P0-1 AST");
    assert!(rendered_tls.contains("return 301 https://$host$request_uri;"));
    assert!(
        rendered_tls
            .contains("ssl_certificate /etc/letsencrypt/live/api.example.com/fullchain.pem;")
    );

    // Reject SSRF IMDS, sensitive local ports, shell injection in domain, bad cert path, bad body size
    let bad_cases = [
        NginxReverseProxySpec {
            upstream_url: "http://169.254.169.254/latest".to_owned(),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            upstream_url: "http://127.0.0.1:8080".to_owned(),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            upstream_url: "http://127.0.0.1:9100".to_owned(),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            server_names: vec!["bad.example.com; include /etc/shadow".to_owned()],
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            client_max_body_size_mb: 0,
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            client_max_body_size_mb: 1025,
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            enable_tls: true,
            ssl_cert_path: Some("/etc/shadow".to_owned()),
            ssl_key_path: Some("/etc/letsencrypt/live/api.example.com/privkey.pem".to_owned()),
            ..http_spec.clone()
        },
        // P0-1: Nginx directive injection via ssl_cert_path / ssl_key_path MUST be rejected!
        NginxReverseProxySpec {
            enable_tls: true,
            ssl_cert_path: Some(
                "/etc/letsencrypt/live/app.example.com/fullchain.pem; listen 8080; access_log off; #"
                    .to_owned(),
            ),
            ssl_key_path: Some("/etc/letsencrypt/live/app.example.com/privkey.pem".to_owned()),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            enable_tls: true,
            ssl_cert_path: Some("/etc/letsencrypt/live/app.example.com/fullchain.pem".to_owned()),
            ssl_key_path: Some(
                "/etc/letsencrypt/live/app.example.com/privkey.pem; return 200 ok; #".to_owned(),
            ),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            enable_tls: false,
            ssl_cert_path: Some("/etc/letsencrypt/live/app.example.com/fullchain.pem; #".to_owned()),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            upstream_url: "http://127.0.0.1:6443".to_owned(),
            ..http_spec.clone()
        },
        NginxReverseProxySpec {
            upstream_url: "http://127.0.0.1:2375".to_owned(),
            ..http_spec.clone()
        },
    ];
    for bad in bad_cases {
        assert!(
            bad.render_nginx_vhost().is_err(),
            "expected rejection for {bad:?}"
        );
    }

    // P2: Top-level limit_req_zone directives are strictly capped at MAX_NGINX_LIMIT_REQ_ZONES (4).
    let make_zones = |n: usize| {
        let mut s = String::new();
        for idx in 1..=n {
            s.push_str(&format!(
                "limit_req_zone $binary_remote_addr zone=k8sagents_rl_z{idx}:1m rate=10r/s;\n"
            ));
        }
        s.push_str("server {\n    listen 80;\n    server_name rl.example.com;\n}\n");
        s
    };
    assert!(
        ApplyHostNginxVhostRequest {
            name: "rl4.conf".to_owned(),
            layout: None,
            content: make_zones(common::MAX_NGINX_LIMIT_REQ_ZONES),
            enabled: true,
            expected_sha256: None,
        }
        .validate()
        .is_ok(),
        "4 top-level limit_req_zone directives must pass"
    );
    let err_5 = ApplyHostNginxVhostRequest {
        name: "rl5.conf".to_owned(),
        layout: None,
        content: make_zones(common::MAX_NGINX_LIMIT_REQ_ZONES + 1),
        enabled: true,
        expected_sha256: None,
    }
    .validate()
    .unwrap_err();
    assert_eq!(err_5.error_code(), ErrorCode::InvalidInput);
}

#[test]
fn issue_nginx_tls_cert_validates_strict_rfc_domain_and_email() {
    let ok = IssueNginxTlsCertRequest {
        domain: "app.example.com".to_owned(),
        email: "ops+tls@example.com".to_owned(),
        staging: true,
    };
    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::IssueNginxTlsCert(ok.clone()),
        auth: None,
    })
    .unwrap();
    let decoded = frame.decode_rpc_request().unwrap();
    assert!(matches!(decoded.cmd, AgentCommand::IssueNginxTlsCert(r) if r == ok));

    for (domain, email) in [
        ("-evil.example.com", "ops@example.com"),
        ("*.example.com", "ops@example.com"),
        ("app.example.com;id", "ops@example.com"),
        ("127.0.0.1", "ops@example.com"),
        ("localhost", "ops@example.com"),
        ("api.localhost", "ops@example.com"),
        ("app.local", "ops@example.com"),
        ("svc.internal", "ops@example.com"),
        ("foo.localdomain", "ops@example.com"),
        ("host.arpa", "ops@example.com"),
        ("foo.invalid", "ops@example.com"),
        ("foo.test", "ops@example.com"),
        ("xn--bcher-kva.example.com", "ops@example.com"),
        ("app.example.com", "-admin@example.com"),
        ("app.example.com", "ops$(id)@example.com"),
        ("app.example.com", "not-an-email"),
    ] {
        let bad = IssueNginxTlsCertRequest {
            domain: domain.to_owned(),
            email: email.to_owned(),
            staging: false,
        };
        assert!(
            bad.validate().is_err(),
            "expected rejection for ({domain}, {email})"
        );
    }

    let ok_res = IssueNginxTlsCertResult {
        domain: "app.example.com".to_owned(),
        cert_path: "/etc/letsencrypt/live/app.example.com/fullchain.pem".to_owned(),
        key_path: "/etc/letsencrypt/live/app.example.com/privkey.pem".to_owned(),
        output: "Successfully received certificate.".to_owned(),
        renewed: true,
    };
    let rframe = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::IssueNginxTlsCert(ok_res.clone()),
    })
    .unwrap();
    let rdec = rframe.decode_rpc_response().unwrap();
    assert_eq!(rdec.resp, AgentResponse::IssueNginxTlsCert(ok_res));
}

#[test]
fn git_deploy_additive_fields_preserve_backward_compat_and_wire_secrets_on_streaming_cmds() {
    // Legacy JSON without any Stage 6 Track 3A fields deserializes cleanly with defaults
    let legacy_req_json = json!({
        "release_id": Uuid::new_v4(),
        "slug": "web-api",
        "repo_url": "https://example.com/org/repo.git",
        "branch": "main",
        "build_kind": "dockerfile"
    });
    let legacy_req: GitDeployBuildRequest = serde_json::from_value(legacy_req_json).unwrap();
    assert_eq!(legacy_req.healthcheck_kind, HealthcheckKind::Tcp);
    assert_eq!(legacy_req.healthcheck_path, "/healthz");
    assert_eq!(legacy_req.healthcheck_timeout_secs, 15);
    assert!(!legacy_req.nginx_auto_proxy);
    assert!(!legacy_req.allow_existing_volumes);
    assert!(legacy_req.validate().is_ok());

    // P1-5: Default-valued new fields are omitted on wire for older-agent compatibility!
    let legacy_wire = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::GitDeployBuild(Box::new(legacy_req.clone())),
        auth: None,
    })
    .unwrap();
    let legacy_wire_str = String::from_utf8(legacy_wire.payload).unwrap();
    for omitted in [
        "healthcheck_kind",
        "healthcheck_path",
        "healthcheck_timeout_secs",
        "nginx_auto_proxy",
        "volume_bindings",
        "allow_existing_volumes",
    ] {
        assert!(
            !legacy_wire_str.contains(omitted),
            "default field {omitted} must be skipped on wire for older agents: {legacy_wire_str}"
        );
    }

    // P2: Strict docker_network (no untrimmed whitespace/CRLF/ns:/service:) & healthcheck_path (ASCII excl #)
    for bad_net in [
        " app-net",
        "app-net\r\n",
        "ns:123",
        "service:web",
        "container:abc",
    ] {
        let mut r = legacy_req.clone();
        r.docker_network = Some(bad_net.to_owned());
        assert!(
            r.validate().is_err(),
            "expected rejection for docker_network={bad_net:?}"
        );
    }
    for bad_path in [
        "/health#frag",
        "/health\u{00e9}",
        "/health space",
        "healthz",
    ] {
        assert!(
            validate_healthcheck_path(bad_path).is_err(),
            "expected rejection for healthcheck_path={bad_path:?}"
        );
    }

    // P1-5: GitDeployRollbackRequest carries blue-green auto-proxy fields cleanly
    let rb_bg = GitDeployRollbackRequest {
        release_id: Uuid::new_v4(),
        slug: "web-api".to_owned(),
        image_tag: "k8sagents-app-web-api:112233445566".to_owned(),
        env_vars: Vec::new(),
        replace_env: false,
        target_port: Some(8080),
        host_port: None,
        allow_privileged_ports: false,
        nginx_auto_proxy: true,
        public_domain: Some("web.example.com".to_owned()),
        active_slot: Some(DeploySlot::Green),
    };
    let rb_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: AgentCommand::GitDeployRollback(Box::new(rb_bg)),
        auth: None,
    })
    .unwrap();
    match rb_frame.decode_rpc_request().unwrap().cmd {
        AgentCommand::GitDeployRollback(dec) => {
            assert!(dec.nginx_auto_proxy);
            assert_eq!(dec.public_domain.as_deref(), Some("web.example.com"));
            assert_eq!(dec.active_slot, Some(DeploySlot::Green));
        }
        other => panic!("unexpected rollback decoded cmd: {other:?}"),
    }

    // Legacy GitDeployOutcome JSON deserializes cleanly
    let legacy_out_json = json!({
        "release_id": Uuid::new_v4(),
        "slug": "web-api",
        "status": "succeeded",
        "duration_ms": 120
    });
    let legacy_out: GitDeployOutcome = serde_json::from_value(legacy_out_json).unwrap();
    assert_eq!(legacy_out.status, DeployReleaseStatus::Succeeded);
    assert_eq!(legacy_out.active_slot, None);
    assert_eq!(legacy_out.active_upstream_port, None);
    assert_eq!(legacy_out.nginx_vhost_filename, None);

    // Full Blue-Green StreamGitDeployBuild redacts in plain Serialize/Debug but passes secrets on wire
    let pat = format!("{}_{}", concat!("synth_s6", "_pat"), "112233");
    let env_sec = format!("{}_{}", concat!("synth_s6", "_env"), "445566");
    let reg_sec = format!("{}_{}", concat!("synth_s6", "_reg"), "778899");
    let full_req = GitDeployBuildRequest {
        release_id: Uuid::new_v4(),
        slug: "shop-web".to_owned(),
        repo_url: "https://example.com/org/shop.git".to_owned(),
        branch: "main".to_owned(),
        pinned_commit_sha: None,
        build_kind: DeployBuildKind::Dockerfile,
        dockerfile_path: Some("Dockerfile".to_owned()),
        build_context_dir: Some(".".to_owned()),
        compose_path: None,
        build_args: BTreeMap::new(),
        env_vars: vec![DeployRuntimeEnvSecret {
            key: "APP_KEY".to_owned(),
            value: SecretString::from(env_sec.clone()),
        }],
        target_port: Some(3000),
        host_port: None,
        allow_bind_mounts: false,
        allow_privileged_ports: false,
        deploy_username: Some("ci".to_owned()),
        deploy_token: Some(SecretString::from(pat.clone())),
        registries: vec![EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("bot".to_owned()),
            secret: Zeroizing::new(reg_sec.clone()),
            tls_verify: true,
        }],
        timeout_secs: Some(120),
        healthcheck_kind: HealthcheckKind::Http,
        healthcheck_path: "/ready".to_owned(),
        healthcheck_timeout_secs: 20,
        nginx_auto_proxy: true,
        public_domain: Some("shop.example.com".to_owned()),
        active_slot: Some(DeploySlot::Blue),
        active_upstream_port: Some(41001),
        memory_mb: Some(512),
        cpu_millicores: Some(1000),
        docker_network: Some("app-net".to_owned()),
        volume_bindings: vec![DeployVolumeBinding {
            source: "shop-data".to_owned(),
            target: "/data".to_owned(),
            read_only: false,
        }],
        allow_existing_volumes: true,
    };
    let stream_cmd = AgentCommand::StreamGitDeployBuild(Box::new(full_req));
    let plain = serde_json::to_string(&stream_cmd).unwrap();
    for s in [&pat, &env_sec, &reg_sec] {
        assert!(!plain.contains(s), "plain Serialize leaked secret");
    }
    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: stream_cmd,
        auth: None,
    })
    .unwrap();
    match frame.decode_rpc_request().unwrap().cmd {
        AgentCommand::StreamGitDeployBuild(dec) => {
            assert_eq!(dec.deploy_token.unwrap().expose_secret(), pat);
            assert_eq!(dec.env_vars[0].value.expose_secret(), env_sec);
            assert_eq!(dec.registries[0].secret.as_str(), reg_sec);
            assert_eq!(dec.active_slot, Some(DeploySlot::Blue));
            assert_eq!(dec.memory_mb, Some(512));
            assert_eq!(dec.cpu_millicores, Some(1000));
            assert_eq!(dec.volume_bindings.len(), 1);
            assert!(dec.allow_existing_volumes);
        }
        other => panic!("unexpected cmd: {other:?}"),
    }

    // StreamComposeAction & StreamDockerPull secret passthrough + other streaming commands
    let dotenv_sec = format!("{}_{}", concat!("synth_dot", "_env"), "334455");
    let compose_cmd = AgentCommand::StreamComposeAction(Box::new(ComposeStackActionRequest {
        stack_name: "demo".to_owned(),
        action: ComposeActionKind::Up,
        compose_yaml: Some("services:\n  web:\n    image: nginx:1.27\n".to_owned()),
        env_dotenv: Some(SecretString::from(format!("TOKEN={dotenv_sec}\n"))),
        clear_env: false,
        remove_volumes: false,
        remove_files: false,
        allow_existing_volumes: false,
        service: None,
        tail_lines: None,
        registries: Vec::new(),
    }));
    assert!(
        !serde_json::to_string(&compose_cmd)
            .unwrap()
            .contains(&dotenv_sec)
    );
    let cframe = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: compose_cmd,
        auth: None,
    })
    .unwrap();
    match cframe.decode_rpc_request().unwrap().cmd {
        AgentCommand::StreamComposeAction(req) => {
            assert!(
                req.env_dotenv
                    .unwrap()
                    .expose_secret()
                    .contains(&dotenv_sec)
            );
        }
        other => panic!("unexpected compose cmd: {other:?}"),
    }

    let pull_cmd = AgentCommand::StreamDockerPull(PullDockerImageRequest {
        image: "ghcr.io/org/app:1.0".to_owned(),
        registry: Some(EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("ci".to_owned()),
            secret: Zeroizing::new(reg_sec.clone()),
            tls_verify: true,
        }),
    });
    assert!(!serde_json::to_string(&pull_cmd).unwrap().contains(&reg_sec));
    let pframe = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: pull_cmd,
        auth: None,
    })
    .unwrap();
    match pframe.decode_rpc_request().unwrap().cmd {
        AgentCommand::StreamDockerPull(req) => {
            assert_eq!(req.registry.unwrap().secret.as_str(), reg_sec);
        }
        other => panic!("unexpected pull cmd: {other:?}"),
    }

    for cmd in [
        AgentCommand::StreamScriptExecution(RunHostScriptRequest {
            run_id: Uuid::new_v4(),
            shell: ScriptShellKind::Sh,
            script: "echo hi".to_owned(),
            timeout_secs: 30,
            working_dir: None,
        }),
        AgentCommand::StreamDockerLogs {
            container_id: "c123456789ab".to_owned(),
            tail: 100,
            timestamps: true,
            follow: true,
        },
        AgentCommand::StreamHostJournal {
            unit: ValidatedUnitName::parse("nginx.service").unwrap(),
            lines: 50,
            follow: true,
        },
        AgentCommand::StreamAptUpgrade(UpgradeHostPackagesRequest {
            mode: AptUpgradeMode::SecurityOnly,
            packages: Vec::new(),
        }),
        AgentCommand::GitDeployTeardown(GitDeployTeardownRequest {
            app_slug: "shop-web".to_owned(),
            build_kind: DeployBuildKind::Dockerfile,
            remove_nginx_vhost: true,
        }),
    ] {
        let f = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd,
            auth: None,
        })
        .unwrap();
        assert!(f.decode_rpc_request().is_ok());
    }

    let td_res = GitDeployTeardownResult {
        removed_containers: 2,
        removed_nginx_vhost: true,
        warnings: vec![],
    };
    let td_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::GitDeployTeardown(td_res.clone()),
    })
    .unwrap();
    assert_eq!(
        td_frame.decode_rpc_response().unwrap().resp,
        AgentResponse::GitDeployTeardown(td_res)
    );
}

#[test]
fn redactor_scrubs_k8sa_glpat_sk_and_github_oauth_tokens_inline_and_across_chunks() {
    let tokens = [
        format!(
            "{}{}",
            concat!("k8sa_", "11111111-1111-4111-8111-111111111111_"),
            "secret9988"
        ),
        format!("{}{}", concat!("glpat", "-"), "9876543210abcdefABCD"),
        format!("{}{}", concat!("sk", "-"), "proj_1234567890abcdef123456"),
        format!("{}{}", concat!("gho", "_"), "1234567890ABCDEFghij"),
        format!("{}{}", concat!("ghs", "_"), "1234567890ABCDEFghij"),
        format!("{}{}", concat!("ghu", "_"), "1234567890ABCDEFghij"),
    ];
    for tok in &tokens {
        let line = format!("log prefix {tok} suffix\n");
        let redacted = InStreamRedactor::redact_str(&line);
        assert!(!redacted.contains(tok), "inline leak for {tok}: {redacted}");
        assert!(
            redacted.contains("[REDACTED]"),
            "missing [REDACTED]: {redacted}"
        );

        // Split right inside the prefix (2 bytes in) to prove cross-chunk holdback works!
        let split_at = line.find(tok.as_str()).unwrap() + 2;
        let mut r = InStreamRedactor::new();
        let mut out = r.redact_chunk(&line.as_bytes()[..split_at]);
        out.extend_from_slice(&r.redact_chunk(&line.as_bytes()[split_at..]));
        out.extend_from_slice(&r.finish());
        let streamed = String::from_utf8_lossy(&out);
        assert!(
            !streamed.contains(tok),
            "cross-chunk leak for {tok}: {streamed}"
        );
        assert!(streamed.contains("[REDACTED]"));
    }
}
