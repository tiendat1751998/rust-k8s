#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use common::{
    AgentCommand, AgentResponse, ComposeActionKind, ComposeDeployStatus, ComposeEnvUpdateMode,
    ComposeServiceStatus, ComposeStackActionRequest, ComposeStackActionResult, ContainerEnvSecret,
    ContainerMountSpec, ContainerPortBinding, ContainerShellPreset, CreateContainerRequest,
    CreateContainerResult, DOCKER_COMPOSE_PROJECT_DIR_MODE, DOCKER_COMPOSE_SECRET_FILE_MODE,
    DOCKER_RECREATE_BACKUP_SUFFIX, DockerMountKind, DockerPortProtocol, DockerPullPolicy,
    DockerRestartPolicy, DockerStackKind, EXEC_SHELL_PROBE_TIMEOUT_SECS, EphemeralRegistryAuth,
    MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_COMPOSE_ENV_BYTES, MAX_COMPOSE_YAML_BYTES,
    MAX_CONTAINER_ENV_VARS, MAX_CONTAINER_MOUNTS, MAX_CONTAINER_PORTS, MAX_TUNNEL_FRAME_BYTES,
    RecreateContainerRequest, RecreateContainerResult, RpcRequest, RpcResponse, TunnelFrame,
    validate_compose_yaml_security,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::Zeroizing;

fn synth_env_secret() -> String {
    format!("{}{}", concat!("env_val_", "super_"), "s3cr3t_994411")
}

fn synth_registry_secret() -> String {
    format!("{}{}", concat!("reg_tok_", "alpha_"), "8877665544")
}

fn synth_dotenv_body() -> (String, String) {
    let val = format!("{}{}", concat!("dot_val_", "db_"), "7766554433");
    let body = format!("APP_ENV=staging\nDB_TOKEN={val}\n");
    (body, val)
}

#[test]
fn tier1_constants_and_enums_serialize_and_deserialize_cleanly() {
    assert_eq!(MAX_COMPOSE_YAML_BYTES, 262_144);
    assert_eq!(MAX_COMPOSE_ENV_BYTES, 65_536);
    assert_eq!(MAX_COMPOSE_DEPLOY_LOG_BYTES, 262_144);
    assert_eq!(MAX_CONTAINER_ENV_VARS, 128);
    assert_eq!(MAX_CONTAINER_PORTS, 64);
    assert_eq!(MAX_CONTAINER_MOUNTS, 32);
    assert_eq!(DOCKER_RECREATE_BACKUP_SUFFIX, "-recreate-bak-");
    assert_eq!(EXEC_SHELL_PROBE_TIMEOUT_SECS, 2);
    assert_eq!(DOCKER_COMPOSE_PROJECT_DIR_MODE, 0o700);
    assert_eq!(DOCKER_COMPOSE_SECRET_FILE_MODE, 0o600);

    assert_eq!(
        serde_json::to_string(&DockerPullPolicy::Missing).unwrap(),
        "\"missing\""
    );
    assert_eq!(
        serde_json::to_string(&DockerRestartPolicy::UnlessStopped).unwrap(),
        "\"unless_stopped\""
    );
    assert_eq!(
        serde_json::from_str::<DockerRestartPolicy>("\"unless-stopped\"").unwrap(),
        DockerRestartPolicy::UnlessStopped
    );
    assert_eq!(
        serde_json::from_str::<DockerRestartPolicy>("\"on-failure\"").unwrap(),
        DockerRestartPolicy::OnFailure
    );
    assert_eq!(
        serde_json::to_string(&DockerPortProtocol::Udp).unwrap(),
        "\"udp\""
    );
    assert_eq!(
        serde_json::to_string(&DockerStackKind::ComposeYaml).unwrap(),
        "\"compose_yaml\""
    );
    assert_eq!(
        serde_json::to_string(&ComposeActionKind::Up).unwrap(),
        "\"up\""
    );
    assert_eq!(
        serde_json::to_string(&ComposeDeployStatus::Succeeded).unwrap(),
        "\"succeeded\""
    );
    assert_eq!(
        serde_json::to_string(&ComposeEnvUpdateMode::Replace).unwrap(),
        "\"replace\""
    );
    assert_eq!(
        serde_json::to_string(&ContainerShellPreset::Auto).unwrap(),
        "\"auto\""
    );
}

#[test]
fn wire_cmd_redacts_create_container_secrets_in_debug_and_json_yet_roundtrips_tunnel_frame() {
    let env_secret = synth_env_secret();
    let reg_secret = synth_registry_secret();
    let req = CreateContainerRequest {
        name: "web-api-01".to_owned(),
        image: "ghcr.io/acme/web:1.4.0".to_owned(),
        pull_policy: DockerPullPolicy::Always,
        restart_policy: DockerRestartPolicy::UnlessStopped,
        restart_max_retries: None,
        env: vec![ContainerEnvSecret {
            key: "API_TOKEN".to_owned(),
            value: SecretString::from(env_secret.clone()),
        }],
        ports: vec![ContainerPortBinding {
            host_ip: Some("127.0.0.1".to_owned()),
            host_port: Some(8080),
            container_port: 80,
            protocol: DockerPortProtocol::Tcp,
        }],
        mounts: vec![ContainerMountSpec {
            kind: DockerMountKind::Volume,
            source: "app_data".to_owned(),
            target: "/var/lib/app".to_owned(),
            read_only: false,
        }],
        allow_bind_mounts: false,
        allow_existing_volumes: false,
        allow_privileged_ports: false,
        network: Some("backend".to_owned()),
        extra_networks: vec!["metrics".to_owned()],
        cmd: vec!["serve".to_owned()],
        entrypoint: vec!["/usr/local/bin/app".to_owned()],
        working_dir: Some("/app".to_owned()),
        hostname: Some("web-api".to_owned()),
        labels: BTreeMap::from([("tier".to_owned(), "frontend".to_owned())]),
        memory_limit_bytes: Some(512 * 1024 * 1024),
        nano_cpus: Some(1_000_000_000),
        start: true,
        registry: Some(EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("ci-bot".to_owned()),
            secret: Zeroizing::new(reg_secret.clone()),
            tls_verify: true,
        }),
    };

    let cmd = AgentCommand::CreateContainer(Box::new(req));

    // Debug & plain serde_json::to_string MUST redact env secret & registry secret.
    let dbg = format!("{cmd:?}");
    assert!(dbg.contains("[REDACTED]"), "debug missing redaction: {dbg}");
    assert!(!dbg.contains(&env_secret), "env secret leaked in debug");
    assert!(
        !dbg.contains(&reg_secret),
        "registry secret leaked in debug"
    );

    let plain_json = serde_json::to_string(&cmd).unwrap();
    assert!(
        plain_json.contains("[REDACTED]"),
        "plain JSON missing redaction: {plain_json}"
    );
    assert!(
        !plain_json.contains(&env_secret),
        "env secret leaked in plain JSON"
    );
    assert!(
        !plain_json.contains(&reg_secret),
        "registry secret leaked in plain JSON"
    );

    // Encrypted WSS TunnelFrame::encode_rpc_request / decode_rpc_request MUST round-trip secrets intact.
    let rpc = RpcRequest {
        id: Uuid::new_v4(),
        cmd,
        auth: None,
    };
    let frame = TunnelFrame::encode_rpc_request(&rpc).unwrap();
    let wire_bytes = frame.encode().unwrap();
    let decoded_frame = TunnelFrame::decode(&wire_bytes).unwrap();
    let decoded_rpc = decoded_frame.decode_rpc_request().unwrap();

    match decoded_rpc.cmd {
        AgentCommand::CreateContainer(got) => {
            assert_eq!(got.name, "web-api-01");
            assert_eq!(got.env.len(), 1);
            assert_eq!(got.env[0].key, "API_TOKEN");
            assert_eq!(got.env[0].value.expose_secret(), env_secret);
            let reg = got.registry.expect("registry auth must survive wire frame");
            assert_eq!(reg.secret.as_str(), reg_secret);
        }
        other => panic!("expected CreateContainer, got {other:?}"),
    }
}

#[test]
fn wire_cmd_redacts_compose_and_recreate_secrets_yet_roundtrips_tunnel_frame() {
    let (dotenv, dot_val) = synth_dotenv_body();
    let reg_secret = synth_registry_secret();
    let compose_yaml = r#"
services:
  web:
    image: ghcr.io/acme/web:1.4
    ports:
      - "8080:80"
    volumes:
      - web_data:/var/www
volumes:
  web_data:
"#;

    let compose_cmd = AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
        stack_name: "demo-stack".to_owned(),
        action: ComposeActionKind::Up,
        compose_yaml: Some(compose_yaml.to_owned()),
        env_dotenv: Some(SecretString::from(dotenv.clone())),
        clear_env: false,
        remove_volumes: false,
        remove_files: false,
        allow_existing_volumes: false,
        service: None,
        tail_lines: None,
        registries: vec![EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("ci-bot".to_owned()),
            secret: Zeroizing::new(reg_secret.clone()),
            tls_verify: true,
        }],
    }));

    let dbg = format!("{compose_cmd:?}");
    let plain = serde_json::to_string(&compose_cmd).unwrap();
    assert!(!dbg.contains(&dot_val), "dotenv leaked in Debug");
    assert!(!dbg.contains(&reg_secret), "registry leaked in Debug");
    assert!(!plain.contains(&dot_val), "dotenv leaked in plain JSON");
    assert!(
        !plain.contains(&reg_secret),
        "registry leaked in plain JSON"
    );

    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: compose_cmd,
        auth: None,
    })
    .unwrap();
    let decoded = frame.decode_rpc_request().unwrap();
    match decoded.cmd {
        AgentCommand::ComposeStackAction(got) => {
            assert_eq!(got.stack_name, "demo-stack");
            assert_eq!(
                got.env_dotenv.as_ref().map(ExposeSecret::expose_secret),
                Some(dotenv.as_str())
            );
            assert_eq!(got.registries.len(), 1);
            assert_eq!(got.registries[0].secret.as_str(), reg_secret);
        }
        other => panic!("expected ComposeStackAction, got {other:?}"),
    }

    let recreate_cmd = AgentCommand::RecreateContainer(RecreateContainerRequest {
        container_id: "cid-123456".to_owned(),
        new_image: Some("ghcr.io/acme/web:1.5".to_owned()),
        pull_image: true,
        stop_timeout_secs: 15,
        allow_bind_mounts: true,
        allow_existing_volumes: false,
        env_overrides: Vec::new(),
        port_bindings: None,
        allow_privileged_ports: false,
        restart_policy: None,
        memory_mb: None,
        cpu_millicores: None,
        registry: Some(EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("ci-bot".to_owned()),
            secret: Zeroizing::new(reg_secret.clone()),
            tls_verify: true,
        }),
    });
    let rec_plain = serde_json::to_string(&recreate_cmd).unwrap();
    assert!(!rec_plain.contains(&reg_secret));
    let rec_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: recreate_cmd,
        auth: None,
    })
    .unwrap();
    match rec_frame.decode_rpc_request().unwrap().cmd {
        AgentCommand::RecreateContainer(got) => {
            assert!(got.allow_bind_mounts);
            assert_eq!(got.registry.unwrap().secret.as_str(), reg_secret);
        }
        other => panic!("expected RecreateContainer, got {other:?}"),
    }
}

#[test]
fn exec_container_fallback_to_sh_defaults_false_for_backwards_compat() {
    let legacy_json = r#"{"kind":"exec_container","container_id":"cid-1","cmd":["/bin/bash","-i"],"cols":80,"rows":24}"#;
    let parsed: AgentCommand = serde_json::from_str(legacy_json).unwrap();
    match parsed {
        AgentCommand::ExecContainer {
            container_id,
            fallback_to_sh,
            ..
        } => {
            assert_eq!(container_id, "cid-1");
            assert!(!fallback_to_sh);
        }
        other => panic!("unexpected: {other:?}"),
    }
}

#[test]
fn compose_guard_accepts_valid_compose_v2_and_extracts_services_and_bind_sources() {
    let yaml = r#"
name: blog-stack
services:
  web:
    image: nginx:1.27-alpine
    restart: unless-stopped
    ports:
      - "8080:80"
    environment:
      - APP_MODE=prod
      - PUBLIC_URL=https://example.com/a?x=1&y=2
    volumes:
      - /srv/apps/blog/html:/usr/share/nginx/html:ro
      - type: bind
        source: /srv/apps/blog/conf
        target: /etc/nginx/conf.d
        read_only: true
      - app_cache:/var/cache/nginx
    networks:
      - frontend
  worker:
    image: redis:7-alpine
    privileged: false
    cap_add: []
    devices: []
    volumes:
      - type: tmpfs
        target: /tmp
volumes:
  app_cache:
    driver: local
networks:
  frontend:
    driver: bridge
"#;

    let report = validate_compose_yaml_security(yaml).unwrap();
    assert_eq!(
        report.service_names,
        vec!["web".to_owned(), "worker".to_owned()]
    );
    assert_eq!(
        report.images,
        vec!["nginx:1.27-alpine".to_owned(), "redis:7-alpine".to_owned()]
    );
    assert_eq!(
        report.bind_sources,
        vec![
            "/srv/apps/blog/conf".to_owned(),
            "/srv/apps/blog/html".to_owned()
        ]
    );

    // Tag interpolation (e.g. nginx:${TAG} / ghcr.io/acme/app:${VER:-1.0}) and benign security_opt remain allowed.
    let tag_interp_yaml = r#"
services:
  api:
    image: nginx:${TAG:-1.27}
    security_opt:
      - no-new-privileges:true
      - label=level:s0:c100,c200
      - seccomp=default
      - apparmor=docker-default
  worker:
    image: ghcr.io/acme/worker:${WORKER_TAG}
"#;
    let tag_report = validate_compose_yaml_security(tag_interp_yaml).unwrap();
    assert_eq!(
        tag_report.images,
        vec![
            "ghcr.io/acme/worker:${WORKER_TAG}".to_owned(),
            "nginx:${TAG:-1.27}".to_owned(),
        ]
    );
}

#[test]
fn compose_guard_blocks_all_adversarial_escape_vectors_fail_closed() {
    let cases: &[(&str, &str)] = &[
        (
            "top-level include",
            "include:\n  - ./other.yml\nservices:\n  web:\n    image: nginx:1.27\n",
        ),
        (
            "service build",
            "services:\n  web:\n    image: nginx:1.27\n    build: .\n",
        ),
        (
            "service extends",
            "services:\n  web:\n    image: nginx:1.27\n    extends:\n      file: base.yml\n      service: base\n",
        ),
        (
            "privileged bool true",
            "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n",
        ),
        (
            "privileged string yes",
            "services:\n  web:\n    image: nginx:1.27\n    privileged: \"yes\"\n",
        ),
        (
            "privileged interpolation",
            "services:\n  web:\n    image: nginx:1.27\n    privileged: ${PRIV}\n",
        ),
        (
            "network_mode host",
            "services:\n  web:\n    image: nginx:1.27\n    network_mode: host\n",
        ),
        (
            "network_mode interpolation",
            "services:\n  web:\n    image: nginx:1.27\n    network_mode: ${NET_MODE}\n",
        ),
        (
            "pid host",
            "services:\n  web:\n    image: nginx:1.27\n    pid: host\n",
        ),
        (
            "ipc host",
            "services:\n  web:\n    image: nginx:1.27\n    ipc: host\n",
        ),
        (
            "uts host",
            "services:\n  web:\n    image: nginx:1.27\n    uts: host\n",
        ),
        (
            "userns_mode host",
            "services:\n  web:\n    image: nginx:1.27\n    userns_mode: host\n",
        ),
        (
            "cap_add non-empty",
            "services:\n  web:\n    image: nginx:1.27\n    cap_add:\n      - SYS_ADMIN\n",
        ),
        (
            "cap_add interpolation",
            "services:\n  web:\n    image: nginx:1.27\n    cap_add: ${CAPS}\n",
        ),
        (
            "devices non-empty",
            "services:\n  web:\n    image: nginx:1.27\n    devices:\n      - /dev/sda:/dev/sda\n",
        ),
        (
            "unconfined security_opt",
            "services:\n  web:\n    image: nginx:1.27\n    security_opt:\n      - seccomp:unconfined\n",
        ),
        (
            "apparmor unconfined",
            "services:\n  web:\n    image: nginx:1.27\n    security_opt:\n      - apparmor=unconfined\n",
        ),
        (
            "env_file host read",
            "services:\n  web:\n    image: nginx:1.27\n    env_file:\n      - /etc/shadow\n",
        ),
        (
            "top-level secrets file",
            "services:\n  web:\n    image: nginx:1.27\nsecrets:\n  my_sec:\n    file: /etc/passwd\n",
        ),
        (
            "top-level configs file",
            "services:\n  web:\n    image: nginx:1.27\nconfigs:\n  my_cfg:\n    file: /etc/hosts\n",
        ),
        (
            "docker.sock short bind",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
        ),
        (
            "docker.sock flow-map bind",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - { type: bind, source: /var/run/docker.sock, target: /sock }\n",
        ),
        (
            "relative dot-slash bind",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ./.env:/app/.env\n",
        ),
        (
            "relative parent bind",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ../secret:/app/secret\n",
        ),
        (
            "tilde bind",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ~/.ssh:/root/.ssh\n",
        ),
        (
            "etc forbidden prefix",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /etc/nginx:/mnt/nginx\n",
        ),
        (
            "volume interpolation smuggling",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - ${HOST_DIR}:/etc\n",
        ),
        (
            "bare var interpolation smuggling",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - $HOST_DIR:/mnt\n",
        ),
        (
            "long-syntax source interpolation",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - type: bind\n        source: ${DATA_ROOT}\n        target: /data\n",
        ),
        (
            "volume driver_opts bind smuggling",
            "services:\n  web:\n    image: nginx:1.27\nvolumes:\n  sneaky:\n    driver: local\n    driver_opts:\n      type: none\n      o: bind\n      device: /etc\n",
        ),
        (
            "duplicate key smuggling",
            "services:\n  web:\n    image: nginx:1.27\n    privileged: true\n    privileged: false\n",
        ),
        (
            "yaml anchor merge smuggling",
            "x-bad: &bad\n  privileged: true\nservices:\n  web:\n    <<: *bad\n    image: nginx:1.27\n",
        ),
        (
            "P0 label_file host file read",
            "services:\n  web:\n    image: nginx:1.27\n    label_file:\n      - /etc/shadow\n",
        ),
        (
            "P0 gpus device passthrough",
            "services:\n  web:\n    image: nginx:1.27\n    gpus: all\n",
        ),
        (
            "P0 deploy.resources.reservations.devices",
            "services:\n  web:\n    image: nginx:1.27\n    deploy:\n      resources:\n        reservations:\n          devices:\n            - driver: nvidia\n              count: all\n              capabilities: [gpu]\n",
        ),
        (
            "P0 credential_spec",
            "services:\n  web:\n    image: nginx:1.27\n    credential_spec:\n      file: /etc/passwd\n",
        ),
        (
            "P0 group_add host docker gid",
            "services:\n  web:\n    image: nginx:1.27\n    group_add:\n      - docker\n",
        ),
        (
            "P0 custom runtime escape",
            "services:\n  web:\n    image: nginx:1.27\n    runtime: nvidia\n",
        ),
        (
            "P0 seccomp custom host profile path",
            "services:\n  web:\n    image: nginx:1.27\n    security_opt:\n      - seccomp=/etc/seccomp/allow-all.json\n",
        ),
        (
            "P0 apparmor custom profile",
            "services:\n  web:\n    image: nginx:1.27\n    security_opt:\n      - apparmor=custom-weak\n",
        ),
        (
            "P0 selinux spc_t super privileged",
            "services:\n  web:\n    image: nginx:1.27\n    security_opt:\n      - label=type:spc_t\n",
        ),
        (
            "P0 selinux tab-obfuscated label disable",
            "services:\n  web:\n    image: nginx:1.27\n    security_opt:\n      - \"label:\tdisable\"\n",
        ),
        (
            "P1 double-dollar in short bind mount",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /srv/$$app:/mnt\n",
        ),
        (
            "P1 double-dollar in long bind source",
            "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - type: bind\n        source: /srv/$$app\n        target: /mnt\n",
        ),
        (
            "P1 double-dollar in network_mode",
            "services:\n  web:\n    image: nginx:1.27\n    network_mode: $$NET\n",
        ),
        (
            "P1 image host interpolation smuggling",
            "services:\n  web:\n    image: ${EVIL_REG}/repo:latest\n",
        ),
        (
            "P1 bare image interpolation smuggling",
            "services:\n  web:\n    image: ${EVIL_IMAGE}:latest\n",
        ),
        (
            "P1 image with scheme",
            "services:\n  web:\n    image: http://169.254.169.254/repo:latest\n",
        ),
    ];

    for (label, yaml) in cases {
        assert!(
            validate_compose_yaml_security(yaml).is_err(),
            "expected compose_guard to reject '{label}'"
        );
    }
}

#[test]
fn response_validators_enforce_nul_free_and_frame_size_bounds() {
    let ok_created = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::ContainerCreated(CreateContainerResult {
            id: "cid-123456".to_owned(),
            name: "api-1".to_owned(),
            image: "nginx:1.27".to_owned(),
            started: true,
            state: "running".to_owned(),
            warnings: Vec::new(),
        }),
    };
    let frame = TunnelFrame::encode_rpc_response(&ok_created).unwrap();
    assert!(frame.decode_rpc_response().is_ok());

    let nul_recreate = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::ContainerRecreated(RecreateContainerResult {
            old_container_id: "cid-1".to_owned(),
            new_container_id: None,
            name: "api-1".to_owned(),
            image: "nginx:1.27".to_owned(),
            recreated: false,
            rolled_back: true,
            was_running: true,
            failure_reason: Some("bad\0nul".to_owned()),
            rollback_error: None,
            warnings: Vec::new(),
        }),
    };
    let nul_frame = TunnelFrame::encode_rpc_response(&nul_recreate).unwrap();
    assert!(nul_frame.decode_rpc_response().is_err());

    let oversize_compose = RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::ComposeStackResult(ComposeStackActionResult {
            stack_name: "demo".to_owned(),
            action: ComposeActionKind::Logs,
            status: ComposeDeployStatus::Succeeded,
            exit_code: 0,
            output: "x".repeat(MAX_COMPOSE_DEPLOY_LOG_BYTES + 1),
            truncated: true,
            services: vec![ComposeServiceStatus {
                service: "web".to_owned(),
                container_name: "demo-web-1".to_owned(),
                container_id: Some("cid-1".to_owned()),
                image: "nginx:1.27".to_owned(),
                state: "running".to_owned(),
                status: "Up 1m".to_owned(),
                ports: vec!["8080:80/tcp".to_owned()],
                health: Some("healthy".to_owned()),
            }],
            compose_sha256: None,
            duration_ms: 42,
        }),
    };
    let over_frame = TunnelFrame::encode_rpc_response(&oversize_compose).unwrap();
    assert!(over_frame.decode_rpc_response().is_err());
    const {
        assert!(MAX_TUNNEL_FRAME_BYTES - 2048 > MAX_COMPOSE_DEPLOY_LOG_BYTES);
    }
}
