#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod docker_ops_support;

#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "test-support")]
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "test-support")]
use common::{
    AgentCommand, AgentResponse, ComposeActionKind, ComposeDeployStatus, ComposeServiceStatus,
    ComposeStackActionRequest, ComposeStackActionResult, EphemeralRegistryAuth, ErrorCode,
    MAX_COMPOSE_DEPLOY_LOG_BYTES, MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES, MAX_TUNNEL_FRAME_BYTES,
    RpcResponse, TunnelFrame,
};
use docker_ops_support::synthetic_agent_token;
#[cfg(feature = "test-support")]
use docker_ops_support::{
    TempDirGuard, agent_cfg_for_dir, compile_rust_shim, synthetic_custom_dotenv_val,
    synthetic_reg_secret,
};
use k8s_agent::config::{
    AgentConfig, DEFAULT_COMPOSE_MAX_CONCURRENCY, DEFAULT_COMPOSE_STACKS_DIR,
    DEFAULT_COMPOSE_TIMEOUT_SECS,
};
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler, StreamRegistry};
#[cfg(feature = "test-support")]
use k8s_agent::docker_compose_cli::{
    collect_dotenv_secret_values, enforce_compose_response_frame_cap,
};
#[cfg(feature = "test-support")]
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use uuid::Uuid;
#[cfg(feature = "test-support")]
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Config Tests (always run, with or without test-support)
// ---------------------------------------------------------------------------

#[test]
fn docker_compose_config_parses_defaults_clamps_bounds_and_rejects_bad_paths() {
    let token = synthetic_agent_token();
    let base = vec![
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", "edge-cfg-01"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ];

    let def_cfg = AgentConfig::from_vars(base.clone()).unwrap();
    assert_eq!(
        def_cfg.docker_compose.stacks_dir,
        PathBuf::from(DEFAULT_COMPOSE_STACKS_DIR)
    );
    assert_eq!(
        def_cfg.docker_compose.timeout,
        Duration::from_secs(DEFAULT_COMPOSE_TIMEOUT_SECS)
    );
    assert_eq!(
        def_cfg.docker_compose.max_concurrency,
        DEFAULT_COMPOSE_MAX_CONCURRENCY
    );

    // Clamping checks: timeout clamped 15..=270, max_concurrency clamped 1..=4
    let mut low = base.clone();
    low.extend([
        ("AGENT_COMPOSE_TIMEOUT_SECS", "5"),
        ("AGENT_COMPOSE_MAX_CONCURRENCY", "0"),
    ]);
    let low_cfg = AgentConfig::from_vars(low).unwrap();
    assert_eq!(low_cfg.docker_compose.timeout, Duration::from_secs(15));
    assert_eq!(low_cfg.docker_compose.max_concurrency, 1);

    let mut high = base.clone();
    high.extend([
        ("AGENT_COMPOSE_TIMEOUT_SECS", "999"),
        ("AGENT_COMPOSE_MAX_CONCURRENCY", "16"),
    ]);
    let high_cfg = AgentConfig::from_vars(high).unwrap();
    assert_eq!(high_cfg.docker_compose.timeout, Duration::from_secs(270));
    assert_eq!(high_cfg.docker_compose.max_concurrency, 4);

    // Bad paths & non-integers fail fast
    for (k, v) in [
        ("AGENT_COMPOSE_STACKS_DIR", "/"),
        ("AGENT_COMPOSE_STACKS_DIR", "relative/stacks"),
        ("AGENT_COMPOSE_STACKS_DIR", "/var/lib/../etc/stacks"),
        ("AGENT_COMPOSE_STACKS_DIR", "/etc/stacks"),
        ("AGENT_COMPOSE_TIMEOUT_SECS", "not-a-number"),
        ("AGENT_COMPOSE_MAX_CONCURRENCY", "abc"),
    ] {
        let mut bad = base.clone();
        bad.push((k, v));
        assert!(
            AgentConfig::from_vars(bad).is_err(),
            "expected {k}='{v}' to fail config validation"
        );
    }
}

// ---------------------------------------------------------------------------
// Shell-Free docker compose v2 CLI Runner Tests (Class 1, Class 2, Class 3)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_2_3_docker_compose_cli_atomic_files_raii_auth_redaction_concurrency_and_frame_cap()
{
    let tmp = TempDirGuard::new("m3_compose_cli");
    let stacks_dir = tmp.path().join("stacks");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    let marker_file = tmp.path().join("docker_config_seen.txt");
    let lock_overlap_file = tmp.path().join("overlap.lock");

    let custom_secret = synthetic_custom_dotenv_val();
    let reg_secret = synthetic_reg_secret();

    // Native compiled Rust fake `docker` binary — works identically on Windows & Linux under `.env_clear()`!
    let shim_src = format!(
        r##"
use std::env;
use std::fs;
use std::io::{{self, Write}};
use std::path::Path;
use std::thread;
use std::time::Duration;

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let marker = Path::new({marker:?});
    let overlap = Path::new({overlap:?});
    let mut subcmd = String::new();
    let mut proj_dir = String::new();
    let mut i = 0;
    while i < args.len() {{
        if args[i] == "--project-directory" && i + 1 < args.len() {{
            proj_dir = args[i + 1].clone();
            i += 2;
            continue;
        }}
        if matches!(args[i].as_str(), "up" | "pull" | "down" | "logs" | "ps") {{
            subcmd = args[i].clone();
        }}
        i += 1;
    }}

    if let Ok(dc) = env::var("DOCKER_CONFIG") {{
        let cfg_path = Path::new(&dc).join("config.json");
        if let Ok(body) = fs::read_to_string(&cfg_path) {{
            let _ = fs::write(marker, format!("{{dc}}\n{{body}}"));
        }}
    }}

    match subcmd.as_str() {{
        "up" => {{
            // Concurrency test: fail loudly if two `up` runs overlap on the same stack!
            if fs::OpenOptions::new().write(true).create_new(true).open(overlap).is_err() {{
                eprintln!("CONCURRENT_OVERLAP_DETECTED");
                std::process::exit(99);
            }}
            thread::sleep(Duration::from_millis(120));
            let _ = fs::remove_file(overlap);

            // Echo `.env` contents to prove literal-value redaction scrubs arbitrary secrets!
            let env_path = Path::new(&proj_dir).join(".env");
            if let Ok(env_body) = fs::read_to_string(&env_path) {{
                println!("started stack with env: {{env_body}}");
            }} else {{
                println!("started stack without env");
            }}
        }}
        "ps" => {{
            println!("{{}}", r#"{{"Service":"web","Name":"demo-web-1","ID":"cid-abc123","Image":"nginx:1.27","State":"running","Status":"Up 2m","Health":"healthy","Publishers":[{{"PublishedPort":8080,"TargetPort":80,"Protocol":"tcp"}}]}}"#);
        }}
        "logs" => {{
            // Emit >300 KiB + embedded NUL bytes to verify bounded pipe + NUL strip + frame cap!
            let mut out = io::stdout().lock();
            let chunk = "log-line-payload-0123456789abcdef\0\n";
            for _ in 0..10_000 {{
                let _ = out.write_all(chunk.as_bytes());
            }}
        }}
        "down" => {{
            println!("down ok args={{}}", args.join(" "));
        }}
        _ => {{
            eprintln!("unexpected subcmd: {{args:?}}");
            std::process::exit(2);
        }}
    }}
}}
"##,
        marker = marker_file.to_string_lossy(),
        overlap = lock_overlap_file.to_string_lossy(),
    );
    let fake_docker = compile_rust_shim(&bin_dir, "fake_docker", &shim_src);

    let cfg = agent_cfg_for_dir(&stacks_dir, &[]);
    let dispatcher = Arc::new(
        AgentDispatcher::from_config(&cfg)
            .with_docker_compose_bin_override(fake_docker.to_string_lossy().into_owned()),
    );
    let (tx, _rx) = mpsc::channel(16);
    let streams = StreamRegistry::standalone();

    let valid_yaml = "services:\n  web:\n    image: nginx:1.27\n    ports:\n      - \"8080:80\"\n";

    // Class 1 + Class 2: `Up` with `.env` + `registries` -> atomic files, RAII DOCKER_CONFIG cleanup, literal redaction!
    let dotenv = format!("APP_ENV=prod\nCUSTOM_LICENSE={custom_secret}\n");
    let up_resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(valid_yaml.to_owned()),
                env_dotenv: Some(SecretString::from(dotenv)),
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: vec![EphemeralRegistryAuth {
                    server_address: "ghcr.io".to_owned(),
                    username: Some("ci".to_owned()),
                    secret: Zeroizing::new(reg_secret.clone()),
                    tls_verify: true,
                }],
            })),
            tx.clone(),
            &streams,
        )
        .await;

    match up_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.status, ComposeDeployStatus::Succeeded);
            assert_eq!(res.exit_code, 0);
            assert!(
                res.output.contains("[REDACTED]"),
                "expected redacted marker in output: {}",
                res.output
            );
            assert!(
                !res.output.contains(&custom_secret),
                "custom .env secret value leaked in output: {}",
                res.output
            );
            assert!(res.compose_sha256.is_some());
        }
        other => panic!("expected ComposeStackResult, got {other:?}"),
    }

    // Verify `compose.yml` & `.env` were written and `DOCKER_CONFIG` temp dir was cleaned up on Drop!
    let stack_dir = stacks_dir.join("demo-stack");
    assert!(stack_dir.join("compose.yml").is_file());
    assert!(stack_dir.join(".env").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&stack_dir).unwrap().permissions().mode() & 0o777;
        let env_mode = fs::metadata(stack_dir.join(".env"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(env_mode, 0o600);
    }
    let marker_contents = fs::read_to_string(&marker_file).unwrap();
    let seen_docker_cfg_dir = marker_contents.lines().next().unwrap();
    assert!(
        !Path::new(seen_docker_cfg_dir).exists(),
        "RAII DOCKER_CONFIG dir '{seen_docker_cfg_dir}' must be deleted on Drop!"
    );

    // Class 1: `Ps` parses NDJSON service list.
    let ps_resp = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Ps,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    match ps_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.status, ComposeDeployStatus::Succeeded);
            assert_eq!(res.services.len(), 1);
            assert_eq!(res.services[0].service, "web");
            assert_eq!(res.services[0].state, "running");
            assert_eq!(res.services[0].health.as_deref(), Some("healthy"));
        }
        other => panic!("expected Ps result, got {other:?}"),
    }

    // Class 3: `Logs` oversize >300 KiB + NUL bytes -> bounded, NUL-stripped, fits MAX_TUNNEL_FRAME_BYTES - 2048!
    let logs_resp = dispatcher
        .handle_command_with_context(
            3,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Logs,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: Some(500),
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    match &logs_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert!(res.truncated);
            assert!(res.output.len() <= MAX_COMPOSE_DEPLOY_LOG_BYTES);
            assert!(!res.output.contains('\0'));
        }
        other => panic!("expected Logs result, got {other:?}"),
    }
    let rpc_frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: logs_resp,
    })
    .unwrap();
    assert!(rpc_frame.payload.len() <= MAX_TUNNEL_FRAME_BYTES - 2048);
    assert!(rpc_frame.decode_rpc_response().is_ok());

    // Class 3: Concurrent `Up` calls on the SAME stack must serialize via per-stack mutex (no overlap!).
    let d1 = Arc::clone(&dispatcher);
    let d2 = Arc::clone(&dispatcher);
    let tx1 = tx.clone();
    let tx2 = tx.clone();
    let s1 = streams.clone();
    let s2 = streams.clone();
    let make_up = || {
        AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
            stack_name: "demo-stack".to_owned(),
            action: ComposeActionKind::Up,
            compose_yaml: Some(valid_yaml.to_owned()),
            env_dotenv: None,
            clear_env: false,
            remove_volumes: false,
            remove_files: false,
            allow_existing_volumes: false,
            service: None,
            tail_lines: None,
            registries: Vec::new(),
        }))
    };
    let (r1, r2) = tokio::join!(
        d1.handle_command_with_context(10, make_up(), tx1, &s1),
        d2.handle_command_with_context(11, make_up(), tx2, &s2),
    );
    for r in [r1, r2] {
        match r {
            AgentResponse::ComposeStackResult(res) => {
                assert_eq!(
                    res.exit_code, 0,
                    "concurrent stack overlap detected: {res:?}"
                );
            }
            other => panic!("expected serialized Up success, got {other:?}"),
        }
    }

    // Class 1: `Down` with `clear_env: true` unlinks stale `.env` and passes `--volumes`.
    let down_resp = dispatcher
        .handle_command_with_context(
            4,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "demo-stack".to_owned(),
                action: ComposeActionKind::Down,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: true,
                remove_volumes: true,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    match down_resp {
        AgentResponse::ComposeStackResult(res) => {
            assert_eq!(res.status, ComposeDeployStatus::Succeeded);
            assert!(res.output.contains("--volumes"));
        }
        other => panic!("expected Down result, got {other:?}"),
    }
    assert!(
        !stack_dir.join(".env").exists(),
        "stale .env must be unlinked"
    );

    // Class 2: Compose bind mount outside empty AGENT_ALLOWED_VOLUME_ROOTS rejected fail-closed!
    let bad_bind_yaml =
        "services:\n  web:\n    image: nginx:1.27\n    volumes:\n      - /srv/apps/data:/data\n";
    let rejected = dispatcher
        .handle_command_with_context(
            5,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "blocked-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(bad_bind_yaml.to_owned()),
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx,
            &streams,
        )
        .await;
    assert!(matches!(
        rejected,
        AgentResponse::Error {
            code: ErrorCode::Forbidden | ErrorCode::InvalidInput,
            ..
        }
    ));
    assert!(!stacks_dir.join("blocked-stack").exists());
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn review_regressions_compose_ssrf_dotenv_comments_symlink_and_6x_escaped_frame_cap() {
    use std::collections::BTreeSet;

    let tmp = TempDirGuard::new("m3_review_compose_reg");
    let stacks_dir = tmp.path().join("stacks");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();

    // P2 #2: `.env` inline `# comment` stripping for both unquoted and quoted lines.
    let unquoted_sec = format!("{}{}", concat!("unq_", "sec_"), "11223344");
    let quoted_sec = format!("{}{}", concat!("qtd_", "sec_"), "55667788");
    let single_sec = format!("{}{}", concat!("sng_", "sec_"), "99001122");
    let dotenv_with_comments = format!(
        "PLAIN_KEY={unquoted_sec} # prod comment\nQUOTED_KEY=\"{quoted_sec}\" # trailing\nSINGLE_KEY='{single_sec}' # single\n"
    );
    let mut extracted = BTreeSet::new();
    collect_dotenv_secret_values(&dotenv_with_comments, &mut extracted);
    assert!(extracted.contains(&unquoted_sec), "got {extracted:?}");
    assert!(extracted.contains(&quoted_sec), "got {extracted:?}");
    assert!(extracted.contains(&single_sec), "got {extracted:?}");

    // P1 #7: 6x JSON-escaped output + large services list must iteratively fit MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES!
    let mut escaped_res = ComposeStackActionResult {
        stack_name: "demo-stack".to_owned(),
        action: ComposeActionKind::Logs,
        status: ComposeDeployStatus::Succeeded,
        exit_code: 0,
        output: "\x01".repeat(MAX_COMPOSE_DEPLOY_LOG_BYTES),
        truncated: false,
        services: (0..40)
            .map(|i| ComposeServiceStatus {
                service: format!("svc-{i}"),
                container_name: format!("demo-svc-{i}-1"),
                container_id: Some(format!("cid-{i:04}")),
                image: "nginx:1.27".to_owned(),
                state: "running".to_owned(),
                status: "Up 10m".to_owned(),
                ports: vec!["8080:80/tcp".to_owned()],
                health: None,
            })
            .collect(),
        compose_sha256: None,
        duration_ms: 10,
    };
    enforce_compose_response_frame_cap(&mut escaped_res);
    assert!(escaped_res.truncated);
    let encoded_len = serde_json::to_vec(&escaped_res).unwrap().len();
    assert!(
        encoded_len <= MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES,
        "encoded {encoded_len} exceeded {MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES}"
    );
    let frame = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: AgentResponse::ComposeStackResult(escaped_res),
    })
    .unwrap();
    assert!(frame.decode_rpc_response().is_ok());

    // P1 #7b: Oversized services/ports list even with empty output must also iteratively fit frame cap.
    let mut huge_svcs_res = ComposeStackActionResult {
        stack_name: "demo-stack".to_owned(),
        action: ComposeActionKind::Ps,
        status: ComposeDeployStatus::Succeeded,
        exit_code: 0,
        output: String::new(),
        truncated: false,
        services: (0..64)
            .map(|i| ComposeServiceStatus {
                service: format!("svc-{i}"),
                container_name: format!("demo-svc-{i}-1"),
                container_id: Some(format!("cid-{i:04}")),
                image: "nginx:1.27".to_owned(),
                state: "running".to_owned(),
                status: "Up 10m".to_owned(),
                ports: vec!["\x01".repeat(120); 64],
                health: None,
            })
            .collect(),
        compose_sha256: None,
        duration_ms: 10,
    };
    enforce_compose_response_frame_cap(&mut huge_svcs_res);
    assert!(huge_svcs_res.truncated);
    assert!(
        serde_json::to_vec(&huge_svcs_res).unwrap().len() <= MAX_DOCKER_OPS_RESPONSE_FRAME_BYTES
    );

    // P1 #4: Compose image SSRF (IMDS IP 169.254.169.254) rejected BEFORE writing stack dir or invoking docker!
    let cfg = agent_cfg_for_dir(&stacks_dir, &[]);
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(8);
    let streams = StreamRegistry::standalone();

    let ssrf_yaml = "services:\n  web:\n    image: 169.254.169.254/latest/meta-data:latest\n";
    let ssrf_resp = dispatcher
        .handle_command_with_context(
            1,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "ssrf-stack".to_owned(),
                action: ComposeActionKind::Up,
                compose_yaml: Some(ssrf_yaml.to_owned()),
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: None,
                registries: Vec::new(),
            })),
            tx.clone(),
            &streams,
        )
        .await;
    assert!(
        matches!(
            ssrf_resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                ..
            }
        ),
        "expected SSRF image rejected, got {ssrf_resp:?}"
    );
    assert!(!stacks_dir.join("ssrf-stack").exists());

    // P1 #5: Non-regular `.env` (directory or symlink) on `Logs` must FAIL CLOSED (Forbidden), never silently ignored!
    let logs_stack_dir = stacks_dir.join("logs-bad-env");
    fs::create_dir_all(&logs_stack_dir).unwrap();
    fs::write(
        logs_stack_dir.join("compose.yml"),
        "services:\n  web:\n    image: nginx:1.27\n",
    )
    .unwrap();
    // On Unix create an actual symlink `.env -> /etc/hosts`; on Windows create a directory `.env` (both fail `is_file() && !is_symlink()`!).
    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc/hosts", logs_stack_dir.join(".env")).unwrap();
    #[cfg(not(unix))]
    fs::create_dir(logs_stack_dir.join(".env")).unwrap();

    let bad_env_logs = dispatcher
        .handle_command_with_context(
            2,
            AgentCommand::ComposeStackAction(Box::new(ComposeStackActionRequest {
                stack_name: "logs-bad-env".to_owned(),
                action: ComposeActionKind::Logs,
                compose_yaml: None,
                env_dotenv: None,
                clear_env: false,
                remove_volumes: false,
                remove_files: false,
                allow_existing_volumes: false,
                service: None,
                tail_lines: Some(50),
                registries: Vec::new(),
            })),
            tx,
            &streams,
        )
        .await;
    assert!(
        matches!(
            bad_env_logs,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ),
        "expected Forbidden on non-regular/symlink .env during Logs, got {bad_env_logs:?}"
    );
}
