#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

const VALID_WS: &str = "11111111-2222-4333-8444-555555555555";
const VALID_TOKEN: &str = "k8sa_11111111-2222-4333-8444-555555555555_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn valid_vars() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", VALID_TOKEN),
        ("AGENT_HOSTNAME", "edge-unit-01"),
    ]
}

fn temp_test_dir(prefix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{nanos}-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn encode_auxv_entries(pairs: &[(usize, usize)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pairs.len() * std::mem::size_of::<usize>() * 2);
    for &(k, v) in pairs {
        out.extend_from_slice(&k.to_ne_bytes());
        out.extend_from_slice(&v.to_ne_bytes());
    }
    out
}

#[test]
fn defaults_loopback_9100_host_shell_false_and_redacts_debug() {
    let cfg = AgentConfig::from_vars(valid_vars()).unwrap();
    assert_eq!(cfg.health_bind.to_string(), "127.0.0.1:9100");
    assert!(!cfg.enable_host_shell);
    assert_eq!(cfg.workspace_id.to_string(), VALID_WS);
    assert_eq!(cfg.hostname, "edge-unit-01");
    assert_eq!(cfg.log_filter, DEFAULT_LOG_FILTER);
    assert!(!cfg.log_paths_explicit);
    assert_eq!(
        cfg.log_paths,
        vec![
            LogSourceSpec {
                source: "host:/var/log/syslog".to_owned(),
                path: PathBuf::from("/var/log/syslog"),
            },
            LogSourceSpec {
                source: "host:/var/log/messages".to_owned(),
                path: PathBuf::from("/var/log/messages"),
            },
        ]
    );
    assert_eq!(
        cfg.resolve_log_sources().len(),
        cfg.log_paths.iter().filter(|s| s.path.exists()).count()
    );
    assert_eq!(cfg.docker_sock_path, PathBuf::from("/var/run/docker.sock"));
    assert_eq!(cfg.proc_root, PathBuf::from("/proc"));
    assert_eq!(cfg.root_mount, PathBuf::from("/"));
    assert_eq!(cfg.os_release_path, PathBuf::from("/etc/os-release"));
    assert_eq!(cfg.metrics_interval, Duration::from_secs(15));
    assert_eq!(
        cfg.tunnel_config.heartbeat_interval,
        Duration::from_secs(15)
    );
    assert_eq!(cfg.tunnel_config.silence_timeout, Duration::from_secs(45));
    assert_eq!(cfg.tunnel_config.connect_timeout, Duration::from_secs(10));
    assert_eq!(cfg.tunnel_config.max_backoff, Duration::from_secs(30));
    assert!(cfg.os_page_size >= 4096 && cfg.os_page_size.is_power_of_two());

    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"));
    assert!(!dbg.contains("0123456789abcdef"));
}

#[test]
fn rejects_non_loopback_binds_and_invalid_urls() {
    for bad_bind in [
        "0.0.0.0:9100",
        "[::]:9100",
        "192.168.1.10:9100",
        "10.0.0.5:9100",
    ] {
        let mut vars = valid_vars();
        vars.push(("AGENT_HEALTH_BIND", bad_bind));
        let err = AgentConfig::from_vars(vars).unwrap_err();
        assert!(
            err.to_string().contains("loopback"),
            "expected loopback error for {bad_bind}, got {err}"
        );
    }

    for good_bind in ["127.0.0.1:9100", "127.0.0.1:0", "[::1]:9100"] {
        let mut vars = valid_vars();
        vars.push(("AGENT_HEALTH_BIND", good_bind));
        assert!(AgentConfig::from_vars(vars).is_ok());
    }

    for bad_url in [
        "https://cp.internal:8080/api/v1/agents/tunnel",
        "ws://cp.internal:8080/api/v1/agents/tunnel",
        "ws://10.0.0.5:8080/api/v1/agents/tunnel",
        "wss://user:pass@cp.internal/api/v1/agents/tunnel",
        "wss://cp.internal/api/v1/agents/tunnel?tok=secret",
        "WS://127.0.0.1:8080/api/v1/agents/tunnel",
    ] {
        let mut vars = valid_vars();
        vars[0].1 = bad_url;
        assert!(AgentConfig::from_vars(vars).is_err(), "bad URL: {bad_url}");
    }

    for good_url in [
        "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        "ws://[::1]:8080/api/v1/agents/tunnel",
        "ws://localhost:8080/api/v1/agents/tunnel",
        "wss://cp.internal:8080/api/v1/agents/tunnel",
    ] {
        let mut vars = valid_vars();
        vars[0].1 = good_url;
        assert!(AgentConfig::from_vars(vars).is_ok(), "good URL: {good_url}");
    }

    let missing_tok = [
        (
            "CONTROL_PLANE_URL",
            "ws://127.0.0.1:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_HOSTNAME", "edge-unit-01"),
    ];
    assert!(AgentConfig::from_vars(missing_tok).is_err());
}

#[test]
fn parse_workspace_from_token_rejects_malformed_tokens_without_default_fallback() {
    assert_eq!(
        parse_workspace_from_token(VALID_TOKEN).unwrap().to_string(),
        VALID_WS
    );
    for bad in [
        "",
        "tok",
        "k8sa_",
        "k8sa_not-a-uuid_secret",
        "k8sa_11111111-2222-4333-8444-555555555555_",
        "k8sa_11111111-2222-4333-8444-555555555555_   ",
        "prefix_11111111-2222-4333-8444-555555555555_secret",
    ] {
        assert!(parse_workspace_from_token(bad).is_err(), "bad token: {bad}");
        let mut vars = valid_vars();
        vars[1].1 = bad;
        assert!(AgentConfig::from_vars(vars).is_err());
    }
}

#[test]
fn detect_hostname_follows_priority_chain_and_fails_fast_when_missing() {
    let dir = temp_test_dir("agent-hostname-test");
    let proc_dir = dir.join("proc");
    fs::create_dir_all(proc_dir.join("sys/kernel")).unwrap();
    let proc_hostname = proc_dir.join("sys/kernel/hostname");
    let etc_hostname = dir.join("etc-hostname");
    fs::write(&proc_hostname, "proc-host.local\n").unwrap();
    fs::write(&etc_hostname, "etc-host.local\n").unwrap();

    assert_eq!(
        detect_hostname_from_paths(
            Some(" agent-host ".into()),
            Some("env-host".into()),
            Some("win-host".into()),
            &proc_hostname,
            &etc_hostname
        )
        .unwrap(),
        "agent-host"
    );
    assert_eq!(
        detect_hostname_from_paths(
            Some("  ".into()),
            Some("env-host".into()),
            Some("win-host".into()),
            &proc_hostname,
            &etc_hostname
        )
        .unwrap(),
        "env-host"
    );
    assert_eq!(
        detect_hostname_from_paths(
            None,
            None,
            Some("win-host".into()),
            &proc_hostname,
            &etc_hostname
        )
        .unwrap(),
        "win-host"
    );
    assert_eq!(
        detect_hostname_from_paths(None, None, None, &proc_hostname, &etc_hostname).unwrap(),
        "proc-host.local"
    );

    fs::write(&proc_hostname, "   \n").unwrap();
    assert_eq!(
        detect_hostname_from_paths(None, None, None, &proc_hostname, &etc_hostname).unwrap(),
        "etc-host.local"
    );

    fs::remove_file(&proc_hostname).unwrap();
    fs::write(&etc_hostname, "\n").unwrap();
    assert!(detect_hostname_from_paths(None, None, None, &proc_hostname, &etc_hostname).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_auxv_page_size_decodes_4k_16k_64k_and_rejects_invalid() {
    const AT_NULL: usize = 0;
    const AT_UID: usize = 11;
    const AT_PAGESZ: usize = 6;

    for expected in [4096_usize, 16384_usize, 65536_usize] {
        let raw = encode_auxv_entries(&[(AT_UID, 1000), (AT_PAGESZ, expected), (AT_NULL, 0)]);
        assert_eq!(parse_auxv_page_size(&raw), Some(expected as u64));
    }

    let after_null = encode_auxv_entries(&[(AT_NULL, 0), (AT_PAGESZ, 4096)]);
    assert_eq!(parse_auxv_page_size(&after_null), None);

    let missing = encode_auxv_entries(&[(AT_UID, 0), (AT_NULL, 0)]);
    assert_eq!(parse_auxv_page_size(&missing), None);

    for bad_sz in [0_usize, 2048_usize, 12288_usize] {
        let raw = encode_auxv_entries(&[(AT_PAGESZ, bad_sz), (AT_NULL, 0)]);
        assert_eq!(parse_auxv_page_size(&raw), None);
    }
}

#[test]
fn s3_writer_requires_aws_region_when_credentials_are_configured() {
    let mut missing_region = valid_vars();
    missing_region.push(("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"));
    missing_region.push(("AWS_SECRET_ACCESS_KEY", "secret-val"));
    assert!(AgentConfig::from_vars(missing_region).is_err());

    let mut blank_region = valid_vars();
    blank_region.push(("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"));
    blank_region.push(("AWS_SECRET_ACCESS_KEY", "secret-val"));
    blank_region.push(("AWS_REGION", "   "));
    assert!(AgentConfig::from_vars(blank_region).is_err());

    let mut complete = valid_vars();
    complete.push(("AWS_ACCESS_KEY_ID", "AKIAWRITEONLYAGENT01"));
    complete.push(("AWS_SECRET_ACCESS_KEY", "secret-val"));
    complete.push(("AWS_REGION", "eu-west-1"));
    complete.push(("AWS_ENDPOINT_URL", "https://minio.internal:9000"));
    let cfg = AgentConfig::from_vars(complete).unwrap();
    let s3 = cfg.s3_writer.unwrap();
    assert_eq!(s3.region, "eu-west-1");
    assert_eq!(
        s3.endpoint_url.as_deref(),
        Some("https://minio.internal:9000")
    );
}

#[test]
fn externalized_overrides_and_numeric_bounds_are_enforced() {
    let mut vars = valid_vars();
    vars.extend([
        ("RUST_LOG", "warn,k8s_agent=debug"),
        ("AGENT_LOG_PATHS", "api=/var/log/a.log, /var/log/b.log"),
        ("AGENT_DOCKER_SOCK", "/run/user/1000/docker.sock"),
        ("AGENT_PROC_ROOT", "/host/proc"),
        ("AGENT_ROOT_MOUNT", "/host"),
        ("AGENT_OS_RELEASE_PATH", "/host/etc/os-release"),
        ("AGENT_METRICS_INTERVAL_SECS", "30"),
        ("AGENT_HEARTBEAT_INTERVAL_SECS", "20"),
        ("AGENT_SERVER_SILENCE_TIMEOUT_SECS", "90"),
        ("AGENT_CONNECT_TIMEOUT_SECS", "12"),
        ("AGENT_MAX_BACKOFF_SECS", "120"),
        ("AGENT_OS_PAGE_SIZE", "65536"),
    ]);
    let cfg = AgentConfig::from_vars(vars).unwrap();
    let expected_logs = vec![
        LogSourceSpec {
            source: "api".to_owned(),
            path: PathBuf::from("/var/log/a.log"),
        },
        LogSourceSpec {
            source: "host:/var/log/b.log".to_owned(),
            path: PathBuf::from("/var/log/b.log"),
        },
    ];
    assert_eq!(cfg.log_filter, "warn,k8s_agent=debug");
    assert!(cfg.log_paths_explicit);
    assert_eq!(cfg.log_paths, expected_logs);
    assert_eq!(cfg.resolve_log_sources(), expected_logs);
    assert_eq!(
        cfg.docker_sock_path,
        PathBuf::from("/run/user/1000/docker.sock")
    );
    assert_eq!(cfg.proc_root, PathBuf::from("/host/proc"));
    assert_eq!(cfg.root_mount, PathBuf::from("/host"));
    assert_eq!(cfg.os_release_path, PathBuf::from("/host/etc/os-release"));
    assert_eq!(cfg.metrics_interval, Duration::from_secs(30));
    assert_eq!(
        cfg.tunnel_config.heartbeat_interval,
        Duration::from_secs(20)
    );
    assert_eq!(cfg.tunnel_config.silence_timeout, Duration::from_secs(90));
    assert_eq!(cfg.tunnel_config.connect_timeout, Duration::from_secs(12));
    assert_eq!(cfg.tunnel_config.max_backoff, Duration::from_secs(120));
    assert_eq!(cfg.os_page_size, 65536);

    for (k, v) in [
        ("AGENT_LOG_PATHS", "/var/log/a.log, , /var/log/b.log"),
        ("AGENT_LOG_PATHS", "=/var/log/a.log"),
        ("AGENT_LOG_PATHS", "api="),
        ("AGENT_LOG_PATHS", "api=/var/log/a\0.log"),
        ("AGENT_SECRETS_ENV_PATH", "/tmp/sec\0.env"),
        ("AGENT_METRICS_INTERVAL_SECS", "0"),
        ("AGENT_HEARTBEAT_INTERVAL_SECS", "0"),
        ("AGENT_SERVER_SILENCE_TIMEOUT_SECS", "abc"),
        ("AGENT_CONNECT_TIMEOUT_SECS", "0"),
        ("AGENT_MAX_BACKOFF_SECS", "0"),
        ("AGENT_OS_PAGE_SIZE", "2048"),
        ("AGENT_OS_PAGE_SIZE", "12288"),
        ("RUST_LOG", "invalid[[directive"),
    ] {
        let mut bad = valid_vars();
        bad.push((k, v));
        assert!(
            AgentConfig::from_vars(bad).is_err(),
            "expected {k}='{v}' to fail validation"
        );
    }
}

#[test]
fn parse_healthcheck_bind_defaults_without_tunnel_url_or_tokens() {
    let addr = parse_healthcheck_bind_from_env().unwrap();
    assert_eq!(addr.to_string(), "127.0.0.1:9100");
    assert_eq!(
        parsers::parse_loopback_bind(Some("  ".into()))
            .unwrap()
            .to_string(),
        "127.0.0.1:9100"
    );
    assert_eq!(
        parsers::parse_loopback_bind(Some("[::1]:9191".into()))
            .unwrap()
            .to_string(),
        "[::1]:9191"
    );
    assert!(parsers::parse_loopback_bind(Some("0.0.0.0:9100".into())).is_err());
}
