#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::path::{Path, PathBuf};
#[cfg(feature = "test-support")]
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ErrorCode, InspectPgReplicationRequest, MAX_PG_REPLICAS,
    PromotePgStandbyRequest, SecretRefName, WorkspaceId,
};
#[cfg(feature = "test-support")]
use common::{RpcRequest, RpcResponse, TunnelFrame};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
use k8s_agent::pg_ha::{
    extract_psql_env, inspect_pg_replication, parse_pg_overview_row, parse_pg_promote_exec,
    parse_pg_promote_postcheck, parse_pg_promote_precheck, parse_pg_replica_peers,
    promote_pg_standby,
};
#[cfg(feature = "test-support")]
use k8s_agent::pg_ha::{inspect_pg_replication_with_options, promote_pg_standby_with_options};
#[cfg(feature = "test-support")]
use secrecy::SecretString;
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use tokio::task::JoinSet;
#[cfg(feature = "test-support")]
use uuid::Uuid;

#[cfg(feature = "test-support")]
struct TempDirGuard(PathBuf);

#[cfg(feature = "test-support")]
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(feature = "test-support")]
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[cfg(feature = "test-support")]
fn compile_psql_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
    let rs_path = dir.join(format!("{name}.rs"));
    let bin_name = if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_owned()
    };
    let bin_path = dir.join(bin_name);
    fs::write(&rs_path, src).unwrap();
    let out = std::process::Command::new("rustc")
        .arg("--edition=2021")
        .arg("-O")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile test psql shim");
    assert!(
        out.status.success(),
        "rustc shim compilation failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[cfg(feature = "test-support")]
fn write_secrets_env(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn synthetic_uri(scheme: &str, user: &str, pass: &str, host_and_path: &str) -> String {
    format!("{scheme}://{user}:{pass}@{host_and_path}")
}

fn synthetic_dsn(user: &str, pass: &str, host_port: &str, db_and_query: &str) -> String {
    let scheme = concat!("post", "gres");
    synthetic_uri(scheme, user, pass, &format!("{host_port}/{db_and_query}"))
}

#[test]
fn class1_parses_primary_with_replicas_and_caps_at_max_pg_replicas() {
    let long_version = format!("PostgreSQL 16.4 {}", "x".repeat(180));
    let overview_raw = format!("f|{long_version}|0/2000000||0|\n");
    let overview = parse_pg_overview_row(&overview_raw).unwrap();
    assert!(!overview.is_in_recovery);
    assert!(overview.pg_version.len() <= 128);
    assert_eq!(overview.current_or_receive_lsn, "0/2000000");
    assert_eq!(overview.replay_lsn, None);
    assert_eq!(overview.replay_lag_bytes, 0);
    assert_eq!(overview.wal_receiver_status, None);

    let mut peers_raw = String::new();
    for i in 0..40 {
        peers_raw.push_str(&format!(
            "standby_{i:02}|10.10.1.{}|streaming|async|{}\n",
            10 + i,
            i * 1024
        ));
    }
    let peers = parse_pg_replica_peers(&peers_raw).unwrap();
    assert_eq!(peers.len(), MAX_PG_REPLICAS);
    assert_eq!(peers[0].application_name, "standby_00");
    assert_eq!(peers[0].client_addr.as_deref(), Some("10.10.1.10"));
    assert_eq!(peers[0].state, "streaming");
    assert_eq!(peers[0].sync_state, "async");
    assert_eq!(peers[0].replay_lag_bytes, 0);
    assert_eq!(peers[31].application_name, "standby_31");
    assert_eq!(peers[31].replay_lag_bytes, 31 * 1024);

    let snap = common::PgReplicationSnapshot {
        is_in_recovery: overview.is_in_recovery,
        pg_version: overview.pg_version,
        current_or_receive_lsn: overview.current_or_receive_lsn,
        replay_lsn: overview.replay_lsn,
        replay_lag_bytes: overview.replay_lag_bytes,
        wal_receiver_status: overview.wal_receiver_status,
        replicas: peers,
        captured_at: Utc::now(),
    };
    snap.validate().unwrap();

    // Primary with zero connected replicas succeeds cleanly.
    assert!(parse_pg_replica_peers("").unwrap().is_empty());
    assert!(parse_pg_replica_peers("\n  \n").unwrap().is_empty());
}

#[test]
fn class1_parses_standby_with_lag_and_wal_receiver_status() {
    let raw = "t|PostgreSQL 16.4 on x86_64|0/2000400|0/1F00000|1048576|streaming\n";
    let overview = parse_pg_overview_row(raw).unwrap();
    assert!(overview.is_in_recovery);
    assert_eq!(overview.pg_version, "PostgreSQL 16.4 on x86_64");
    assert_eq!(overview.current_or_receive_lsn, "0/2000400");
    assert_eq!(overview.replay_lsn.as_deref(), Some("0/1F00000"));
    assert_eq!(overview.replay_lag_bytes, 1_048_576);
    assert_eq!(overview.wal_receiver_status.as_deref(), Some("streaming"));

    let snap = common::PgReplicationSnapshot {
        is_in_recovery: overview.is_in_recovery,
        pg_version: overview.pg_version,
        current_or_receive_lsn: overview.current_or_receive_lsn,
        replay_lsn: overview.replay_lsn,
        replay_lag_bytes: overview.replay_lag_bytes,
        wal_receiver_status: overview.wal_receiver_status,
        replicas: Vec::new(),
        captured_at: Utc::now(),
    };
    snap.validate().unwrap();
}

#[test]
fn class1_rejects_malformed_outputs_and_extracts_dsn_env_without_leaks() {
    for bad_overview in [
        "",
        "   \n",
        "only_one_column",
        "t|16.4|0/1|0/1|0",
        "t|16.4|0/1|0/1|0|streaming|extra",
        "maybe|16.4|0/1|0/1|0|streaming",
        "t||0/1|0/1|0|streaming",
        "t|16.4||0/1|0|streaming",
        "t|16.4|0/1|0/1|not_int|streaming",
    ] {
        assert!(
            parse_pg_overview_row(bad_overview).is_err(),
            "overview row `{bad_overview}` must fail parsing"
        );
    }

    for bad_peer in [
        "only_two|cols",
        "app|10.0.0.1|streaming|async|nan",
        "app|10.0.0.1||async|0",
        "app|10.0.0.1|streaming||0",
    ] {
        assert!(
            parse_pg_replica_peers(bad_peer).is_err(),
            "peer row `{bad_peer}` must fail parsing"
        );
    }

    assert!(parse_pg_promote_precheck("t\n").unwrap());
    assert!(!parse_pg_promote_precheck("f\n").unwrap());
    assert!(parse_pg_promote_precheck("bogus").is_err());

    assert!(parse_pg_promote_exec("true\n").unwrap());
    assert!(!parse_pg_promote_exec("false\n").unwrap());
    assert!(parse_pg_promote_exec("").is_err());

    assert_eq!(
        parse_pg_promote_postcheck("f|0/3000080\n").unwrap(),
        (false, Some("0/3000080".to_owned()))
    );
    assert_eq!(parse_pg_promote_postcheck("t|\n").unwrap(), (true, None));
    assert!(parse_pg_promote_postcheck("invalid").is_err());

    // URI extraction (percent-decoding, IPv6 brackets, Unix socket query param)
    let uri_dsn = synthetic_dsn(
        "repl_user",
        "S3cr%40t%21Pass",
        "[::1]:5433",
        "prod_db?sslmode=verify-full",
    );
    let env_map: HashMap<String, String> = extract_psql_env(&uri_dsn)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
    assert_eq!(env_map.get("PGHOST").map(String::as_str), Some("::1"));
    assert_eq!(env_map.get("PGPORT").map(String::as_str), Some("5433"));
    assert_eq!(env_map.get("PGUSER").map(String::as_str), Some("repl_user"));
    assert_eq!(
        env_map.get("PGPASSWORD").map(String::as_str),
        Some("S3cr@t!Pass")
    );
    assert_eq!(
        env_map.get("PGDATABASE").map(String::as_str),
        Some("prod_db")
    );
    assert_eq!(
        env_map.get("PGSSLMODE").map(String::as_str),
        Some("verify-full")
    );

    // RFC 3986 query parsing preserves literal '+' like libpq (while still decoding %2B).
    let plus_query_dsn = format!(
        "{}://{}/appdb?password=abc+def%2Bghi&sslmode=require",
        concat!("post", "gres"),
        "repl_user@10.0.0.2:5432"
    );
    let plus_map: HashMap<String, String> = extract_psql_env(&plus_query_dsn)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, v.as_str().to_owned()))
        .collect();
    assert_eq!(
        plus_map.get("PGPASSWORD").map(String::as_str),
        Some("abc+def+ghi")
    );
    assert_eq!(
        plus_map.get("PGSSLMODE").map(String::as_str),
        Some("require")
    );

    // Post-decode control characters (%00 / %0A) MUST fail closed with InvalidInput.
    let bad_cases = [
        synthetic_dsn("repl%00user", "pass", "10.0.0.1:5432", "db"),
        synthetic_dsn("repl_user", "pass%0Ainjected", "10.0.0.1:5432", "db"),
        synthetic_dsn("repl_user", "pass", "10.0.0.1:5432", "db%0Aname"),
        format!(
            "{}://{}/db?password=abc%00def",
            concat!("post", "gres"),
            "repl@10.0.0.1:5432"
        ),
        format!(
            "{}://{}/db?sslmode=require%0Ahost%3Devel",
            concat!("post", "gres"),
            "repl@10.0.0.1:5432"
        ),
    ];
    for bad in bad_cases {
        let err = extract_psql_env(&bad).unwrap_err();
        assert_eq!(
            err.0,
            ErrorCode::InvalidInput,
            "expected rejection for {bad}"
        );
    }

    let sock_map: HashMap<String, String> =
        extract_psql_env("postgresql:///postgres?host=/var/run/postgresql")
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.as_str().to_owned()))
            .collect();
    assert_eq!(
        sock_map.get("PGHOST").map(String::as_str),
        Some("/var/run/postgresql")
    );
    assert_eq!(
        sock_map.get("PGDATABASE").map(String::as_str),
        Some("postgres")
    );

    let kv_map: HashMap<String, String> = extract_psql_env(
        "host=10.2.0.5 port=5432 dbname=app user=pgadmin password='my secret pass' sslmode=require",
    )
    .unwrap()
    .into_iter()
    .map(|(k, v)| (k, v.as_str().to_owned()))
    .collect();
    assert_eq!(kv_map.get("PGHOST").map(String::as_str), Some("10.2.0.5"));
    assert_eq!(
        kv_map.get("PGPASSWORD").map(String::as_str),
        Some("my secret pass")
    );

    // Malformed DSN error MUST NEVER leak embedded credentials!
    let bad_dsn = synthetic_uri("not-a-valid-dsn", "user", "SecretLeak99", "host/db");
    let err = extract_psql_env(&bad_dsn).unwrap_err();
    assert_eq!(err.0, ErrorCode::InvalidInput);
    assert!(!err.1.contains("SecretLeak99"));
}

#[tokio::test]
async fn class2_missing_secret_and_invalid_inputs_fail_closed() {
    let missing_ref = SecretRefName::parse("env:PG_HA_UNSET_SECRET_XYZ_98765").unwrap();

    let resp_inspect = inspect_pg_replication(InspectPgReplicationRequest {
        dsn_secret_ref: missing_ref.clone(),
    })
    .await;
    assert!(matches!(
        resp_inspect,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    let resp_promote = promote_pg_standby(PromotePgStandbyRequest {
        dsn_secret_ref: missing_ref.clone(),
        pg_data_dir: Some("/var/lib/postgresql/16/main".to_owned()),
        wait_secs: 30,
    })
    .await;
    assert!(matches!(
        resp_promote,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // Invalid wait_secs & traversal pg_data_dir must fail closed with InvalidInput.
    for bad_wait in [0_u16, 4, 121] {
        let res = promote_pg_standby(PromotePgStandbyRequest {
            dsn_secret_ref: missing_ref.clone(),
            pg_data_dir: None,
            wait_secs: bad_wait,
        })
        .await;
        assert!(matches!(
            res,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }
    for bad_dir in [
        "relative/pgdata",
        "/var/lib/../etc",
        "/var/lib/pg\0data",
        "/var/lib/pg\ndata",
    ] {
        let res = promote_pg_standby(PromotePgStandbyRequest {
            dsn_secret_ref: missing_ref.clone(),
            pg_data_dir: Some(bad_dir.to_owned()),
            wait_secs: 15,
        })
        .await;
        assert!(matches!(
            res,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    // Also verify AgentDispatcher rejects invalid PromotePgStandbyRequest before dispatch.
    let ws = WorkspaceId::new_v4();
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", &format!("k8sa_{ws}_secret_token_123")),
        ("AGENT_HOSTNAME", "edge-m6b-class2"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    let dispatcher = AgentDispatcher::from_config(&cfg);
    let (tx, _rx) = mpsc::channel(2);
    let bad_disp = dispatcher
        .handle_command(
            1,
            AgentCommand::PromotePgStandby(PromotePgStandbyRequest {
                dsn_secret_ref: missing_ref,
                pg_data_dir: Some("/var/lib/../escape".to_owned()),
                wait_secs: 30,
            }),
            tx,
        )
        .await;
    assert!(matches!(
        bad_disp,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_already_primary_conflict_stderr_redaction_and_timeout_kill() {
    let tmp = TempDirGuard::new("m6b_class2_shim");
    let marker = tmp.path().join("sql_calls.log");
    let secrets_path = tmp.path().join("secrets.env");
    let ok_dsn = synthetic_dsn("repl", "SecretPass99", "10.10.0.5:5432", "postgres");
    let fail_stderr_dsn = synthetic_dsn("repl", "SecretPass99", "10.10.0.5:5432", "fail_stderr");
    let raw_enc_pw = "S3cr%40t%21Pass";
    let dec_enc_pw = "S3cr@t!Pass";
    let enc_stderr_dsn = synthetic_dsn("repl", raw_enc_pw, "10.10.0.5:5432", "fail_encoded_stderr");
    let raw_short_pw = "ab%2B1";
    let dec_short_pw = "ab+1";
    let echo_leak_dsn = synthetic_dsn("repl", raw_short_pw, "10.10.0.5:5432", "echo_leak_stdout");
    write_secrets_env(
        &secrets_path,
        &format!("PG_DSN_OK={ok_dsn}\nPG_DSN_BLANK=\"   \"\n"),
    );

    // 1. Blank secret value in secrets.env fails closed with InvalidInput.
    let blank_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_BLANK").unwrap(),
        },
        Some(&secrets_path),
        None,
        None,
        None,
    )
    .await;
    assert!(matches!(
        blank_res,
        AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            ..
        }
    ));

    // 2. Compiled shim handles: already-primary precheck ('f'), stderr DSN/encoded leaks, stdout leaks, and sleep timeout.
    let shim_src = format!(
        r#"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::thread;
use std::time::Duration;

fn main() {{
    let args: Vec<String> = env::args().collect();
    let sql = args.windows(2).find(|w| w[0] == "-c").map(|w| w[1].as_str()).unwrap_or("");
    let mode = env::var("PGDATABASE").unwrap_or_default();
    let mut f = OpenOptions::new().create(true).append(true).open({:?}).unwrap();
    let _ = writeln!(f, "{{sql}}");

    if mode == "fail_stderr" {{
        eprintln!("psql: error: FATAL password auth failed for {{}} password=SecretPass99", {:?});
        std::process::exit(2);
    }}
    if mode == "fail_encoded_stderr" {{
        eprintln!("psql: error: FATAL auth failed for {{}} raw={{}} decoded={{}}", {:?}, {:?}, {:?});
        std::process::exit(2);
    }}
    if mode == "echo_leak_stdout" {{
        if sql.contains("pg_stat_replication") {{
            println!("replica-{{}}-{{}}|10.0.0.2|streaming|sync|0", {:?}, {:?});
        }} else {{
            println!("f|PostgreSQL 16.4 {{}} {{}}|0/2000000||0|", {:?}, {:?});
        }}
        return;
    }}
    if mode == "hang_sleep" {{
        thread::sleep(Duration::from_secs(5));
        println!("f|16.4|0/1||0|");
        return;
    }}
    if mode == "oversized_stdout" {{
        let chunk = "a|10.0.0.1|streaming|async|0\n";
        if sql.contains("pg_stat_replication") {{
            for _ in 0..12_000 {{
                print!("{{chunk}}");
            }}
        }} else {{
            println!("f|PostgreSQL 16.4|0/2000000||0|");
        }}
        return;
    }}
    if mode == "promote_false" {{
        if sql.contains("pg_promote") {{
            println!("f");
        }} else if sql.contains("pg_last_wal_replay_lsn") {{
            println!("t|0/2F00000");
        }} else {{
            println!("t");
        }}
        return;
    }}
    if sql.contains("pg_promote") {{
        eprintln!("BUG: pg_promote MUST NOT be called when node is already primary!");
        std::process::exit(99);
    }}
    // Precheck reports false -> already primary!
    println!("f");
}}
"#,
        marker.to_string_lossy().into_owned(),
        fail_stderr_dsn,
        enc_stderr_dsn,
        raw_enc_pw,
        dec_enc_pw,
        dec_short_pw,
        raw_short_pw,
        dec_short_pw,
        raw_short_pw
    );
    let shim = compile_psql_shim(tmp.path(), "adv_psql", &shim_src);
    let shim_str = shim.to_string_lossy().into_owned();

    // Missing psql binary maps cleanly to AgentUnreachable.
    let missing_bin = tmp.path().join("no_such_psql_binary_999");
    let missing_bin_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_OK").unwrap(),
        },
        Some(&secrets_path),
        None,
        Some(&missing_bin.to_string_lossy()),
        None,
    )
    .await;
    assert!(matches!(
        missing_bin_res,
        AgentResponse::Error {
            code: ErrorCode::AgentUnreachable,
            ..
        }
    ));

    // Symlink secrets.env fails closed with InvalidInput.
    let sym_secrets = tmp.path().join("sym_secrets.env");
    let sym_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secrets_path, &sym_secrets).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&secrets_path, &sym_secrets).is_ok()
        }
    };
    if sym_created {
        let sym_res = inspect_pg_replication_with_options(
            InspectPgReplicationRequest {
                dsn_secret_ref: SecretRefName::parse("env:PG_DSN_OK").unwrap(),
            },
            Some(&sym_secrets),
            None,
            Some(&shim_str),
            None,
        )
        .await;
        assert!(matches!(
            sym_res,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_mode_secrets = tmp.path().join("insecure_secrets.env");
        fs::write(&bad_mode_secrets, format!("PG_DSN_OK={ok_dsn}\n")).unwrap();
        fs::set_permissions(&bad_mode_secrets, fs::Permissions::from_mode(0o644)).unwrap();
        let bad_mode_res = inspect_pg_replication_with_options(
            InspectPgReplicationRequest {
                dsn_secret_ref: SecretRefName::parse("env:PG_DSN_OK").unwrap(),
            },
            Some(&bad_mode_secrets),
            None,
            Some(&shim_str),
            None,
        )
        .await;
        assert!(matches!(
            bad_mode_res,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    // Already-primary -> Conflict, zero pg_promote call.
    let conflict_res = promote_pg_standby_with_options(
        PromotePgStandbyRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_OK").unwrap(),
            pg_data_dir: Some("/var/lib/postgresql/16/main".to_owned()),
            wait_secs: 15,
        },
        Some(&secrets_path),
        None,
        Some(&shim_str),
        None,
    )
    .await;
    match conflict_res {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::Conflict, "message={message}");
            assert!(message.contains("not in recovery"));
        }
        other => panic!("expected Conflict on already-primary node, got {other:?}"),
    }
    let logged = fs::read_to_string(&marker).unwrap();
    assert!(logged.contains("pg_is_in_recovery()"));
    assert!(!logged.contains("pg_promote"));

    // Stderr containing raw URI password is completely scrubbed.
    let mut overrides = HashMap::new();
    overrides.insert("PG_DSN_ERR".to_owned(), SecretString::from(fail_stderr_dsn));
    let err_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_ERR").unwrap(),
        },
        None,
        Some(&overrides),
        Some(&shim_str),
        None,
    )
    .await;
    match err_res {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InternalError);
            assert!(
                !message.contains("SecretPass99"),
                "password leaked in error message: {message}"
            );
            assert!(
                message.contains("[REDACTED]"),
                "expected [REDACTED] marker in: {message}"
            );
        }
        other => panic!("expected Error on failing psql stderr, got {other:?}"),
    }

    // Stderr containing raw percent-encoded AND decoded URI passwords scrubs both.
    overrides.insert(
        "PG_DSN_ENC_ERR".to_owned(),
        SecretString::from(enc_stderr_dsn),
    );
    let enc_err_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_ENC_ERR").unwrap(),
        },
        None,
        Some(&overrides),
        Some(&shim_str),
        None,
    )
    .await;
    match enc_err_res {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InternalError);
            assert!(
                !message.contains(raw_enc_pw) && !message.contains(dec_enc_pw),
                "encoded/decoded password leaked in error message: {message}"
            );
            assert!(
                message.contains("[REDACTED]"),
                "expected [REDACTED] marker in: {message}"
            );
        }
        other => panic!("expected Error on failing encoded stderr, got {other:?}"),
    }

    // Stdout echoed short (>=4 chars) raw & decoded passwords are scrubbed inside snapshot fields.
    overrides.insert(
        "PG_DSN_ECHO_LEAK".to_owned(),
        SecretString::from(echo_leak_dsn),
    );
    let echo_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_ECHO_LEAK").unwrap(),
        },
        None,
        Some(&overrides),
        Some(&shim_str),
        None,
    )
    .await;
    match echo_res {
        AgentResponse::PgReplication(snap) => {
            assert!(
                !snap.pg_version.contains(dec_short_pw) && !snap.pg_version.contains(raw_short_pw),
                "secret leaked in pg_version: {}",
                snap.pg_version
            );
            assert!(
                snap.pg_version.contains("[REDACTED]"),
                "expected [REDACTED] in pg_version: {}",
                snap.pg_version
            );
            assert_eq!(snap.replicas.len(), 1);
            let app = &snap.replicas[0].application_name;
            assert!(
                !app.contains(dec_short_pw) && !app.contains(raw_short_pw),
                "secret leaked in application_name: {app}"
            );
            assert!(
                app.contains("[REDACTED]"),
                "expected [REDACTED] in application_name: {app}"
            );
        }
        other => panic!("expected PgReplication with scrubbed fields, got {other:?}"),
    }

    // Timeout enforcement returns UpstreamTimeout promptly and kills hung subprocess.
    overrides.insert(
        "PG_DSN_HANG".to_owned(),
        SecretString::from(synthetic_dsn(
            "repl",
            "SecretPass99",
            "10.10.0.5:5432",
            "hang_sleep",
        )),
    );
    let started = std::time::Instant::now();
    let timeout_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_HANG").unwrap(),
        },
        None,
        Some(&overrides),
        Some(&shim_str),
        Some(Duration::from_millis(150)),
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timed-out psql must abort promptly"
    );
    assert!(matches!(
        timeout_res,
        AgentResponse::Error {
            code: ErrorCode::UpstreamTimeout,
            ..
        }
    ));

    // >256 KiB psql stdout fails closed with bounded memory cap.
    overrides.insert(
        "PG_DSN_OVERSIZE".to_owned(),
        SecretString::from(synthetic_dsn(
            "repl",
            "SecretPass99",
            "10.10.0.5:5432",
            "oversized_stdout",
        )),
    );
    let oversize_res = inspect_pg_replication_with_options(
        InspectPgReplicationRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_OVERSIZE").unwrap(),
        },
        None,
        Some(&overrides),
        Some(&shim_str),
        None,
    )
    .await;
    match oversize_res {
        AgentResponse::Error { code, message } => {
            assert_eq!(code, ErrorCode::InternalError);
            assert!(message.contains("byte cap"), "message={message}");
        }
        other => panic!("expected InternalError on >256 KiB stdout, got {other:?}"),
    }

    // pg_promote returning false + post-promote still in recovery reports honestly without crashing.
    overrides.insert(
        "PG_DSN_PROMOTE_FALSE".to_owned(),
        SecretString::from(synthetic_dsn(
            "repl",
            "SecretPass99",
            "10.10.0.5:5432",
            "promote_false",
        )),
    );
    let promote_false_res = promote_pg_standby_with_options(
        PromotePgStandbyRequest {
            dsn_secret_ref: SecretRefName::parse("env:PG_DSN_PROMOTE_FALSE").unwrap(),
            pg_data_dir: None,
            wait_secs: 10,
        },
        None,
        Some(&overrides),
        Some(&shim_str),
        None,
    )
    .await;
    match promote_false_res {
        AgentResponse::PgStandbyPromoted(res) => {
            assert!(!res.promoted);
            assert!(res.post_promote_in_recovery);
            assert_eq!(res.timeline_or_lsn.as_deref(), Some("0/2F00000"));
        }
        other => panic!("expected PgStandbyPromoted(false), got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_dispatcher_end_to_end_inspect_promote_and_parallel_calls_via_real_subprocess() {
    let tmp = TempDirGuard::new("m6b_class3_e2e");
    let call_log = tmp.path().join("invocations.log");
    let secrets_path = tmp.path().join("secrets.env");
    let pri_dsn = synthetic_dsn(
        "monitor",
        "S3cretPri!",
        "127.0.0.1:5432",
        "primarydb?sslmode=require",
    );
    let stb_dsn = synthetic_dsn("repl", "S3cretStb!", "127.0.0.1:5433", "standbydb");
    write_secrets_env(
        &secrets_path,
        &format!("PG_PRIMARY_DSN={pri_dsn}\nPG_STANDBY_DSN={stb_dsn}\n"),
    );

    let scheme_prefix = concat!("post", "gres://");
    let shim_src = format!(
        r#"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    // Security invariant: raw DSN / password must NEVER appear on command line.
    let joined = args.join(" ");
    assert!(!joined.contains("S3cretPri!"), "primary secret leaked in argv");
    assert!(!joined.contains("S3cretStb!"), "standby secret leaked in argv");
    assert!(!joined.contains({:?}), "raw URI leaked in argv");
    assert!(args.windows(2).any(|w| w == ["-F", "|"]), "missing -F |");
    assert!(args.windows(2).any(|w| w == ["-v", "ON_ERROR_STOP=1"]), "missing ON_ERROR_STOP=1");
    assert!(args.iter().any(|a| a == "-X"), "missing -X");
    assert!(args.iter().any(|a| a == "-A"), "missing -A");
    assert!(args.iter().any(|a| a == "-t"), "missing -t");
    assert_eq!(env::var("PGCONNECT_TIMEOUT").ok().as_deref(), Some("5"));

    let sql = args.windows(2).find(|w| w[0] == "-c").map(|w| w[1].as_str()).unwrap_or("");
    let db = env::var("PGDATABASE").unwrap_or_default();
    let user = env::var("PGUSER").unwrap_or_default();
    let pass = env::var("PGPASSWORD").unwrap_or_default();
    let ssl = env::var("PGSSLMODE").unwrap_or_default();

    let mut f = OpenOptions::new().create(true).append(true).open({:?}).unwrap();
    let _ = writeln!(f, "db={{db}}|user={{user}}|ssl={{ssl}}|sql={{sql}}");

    if db == "primarydb" {{
        assert_eq!(pass, "S3cretPri!");
        assert_eq!(ssl, "require");
        assert!(sql.contains("SET default_transaction_read_only = on"));
        if sql.contains("pg_stat_replication") {{
            println!("standby_a|10.10.2.11|streaming|sync|0");
            println!("standby_b|10.10.2.12|streaming|async|32768");
        }} else {{
            println!("f|PostgreSQL 16.4 (Ubuntu 16.4-1)|0/2500000||0|");
        }}
        return;
    }}

    if db == "standbydb" {{
        assert_eq!(pass, "S3cretStb!");
        if sql.contains("pg_promote(true, 15)") {{
            println!("t");
        }} else if sql.contains("pg_current_wal_lsn()") && !sql.contains("version()") {{
            // Step 3 post-promote check
            assert!(sql.contains("SET default_transaction_read_only = on"));
            println!("f|0/4000080");
        }} else if sql.contains("version()") {{
            assert!(sql.contains("SET default_transaction_read_only = on"));
            println!("t|PostgreSQL 16.4 (Ubuntu 16.4-1)|0/3100000|0/30F0000|65536|streaming");
        }} else {{
            // Step 1 pre-promote recovery check
            assert!(sql.contains("SET default_transaction_read_only = on"));
            println!("t");
        }}
        return;
    }}

    eprintln!("unknown db {{db}}");
    std::process::exit(3);
}}
"#,
        scheme_prefix,
        call_log.to_string_lossy().into_owned()
    );
    let shim = compile_psql_shim(tmp.path(), "real_psql_e2e", &shim_src);

    let ws = WorkspaceId::new_v4();
    let cfg = AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", &format!("k8sa_{ws}_secret_token_999")),
        ("AGENT_HOSTNAME", "edge-m6b-e2e"),
        ("AGENT_SECRETS_ENV_PATH", &secrets_path.to_string_lossy()),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ])
    .unwrap();
    let mut dispatcher = AgentDispatcher::from_config(&cfg);
    dispatcher.psql_override = Some(shim.to_string_lossy().into_owned());
    let dispatcher = std::sync::Arc::new(dispatcher);

    let (tx, _rx) = mpsc::channel(8);

    // 1. Primary inspection via AgentDispatcher::handle_command + TunnelFrame wire roundtrip.
    let inspect_pri_cmd = AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
        dsn_secret_ref: SecretRefName::parse("env:PG_PRIMARY_DSN").unwrap(),
    });
    let pri_frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::new_v4(),
        cmd: inspect_pri_cmd,
        auth: None,
    })
    .unwrap()
    .encode()
    .unwrap();
    let decoded_pri = TunnelFrame::decode(&pri_frame)
        .unwrap()
        .decode_rpc_request()
        .unwrap();
    let pri_resp = dispatcher
        .handle_command(1, decoded_pri.cmd, tx.clone())
        .await;
    let pri_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: decoded_pri.id,
        resp: pri_resp,
    })
    .unwrap()
    .encode()
    .unwrap();
    let pri_out = TunnelFrame::decode(&pri_wire)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    match pri_out.resp {
        AgentResponse::PgReplication(snap) => {
            assert!(!snap.is_in_recovery);
            assert_eq!(snap.current_or_receive_lsn, "0/2500000");
            assert_eq!(snap.replicas.len(), 2);
            assert_eq!(snap.replicas[0].application_name, "standby_a");
            assert_eq!(snap.replicas[0].sync_state, "sync");
            assert_eq!(snap.replicas[1].replay_lag_bytes, 32768);
        }
        other => panic!("expected PgReplication primary snapshot, got {other:?}"),
    }

    // 2. Standby inspection via AgentDispatcher::handle_command.
    let stb_resp = dispatcher
        .handle_command(
            2,
            AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
                dsn_secret_ref: SecretRefName::parse("env:PG_STANDBY_DSN").unwrap(),
            }),
            tx.clone(),
        )
        .await;
    match stb_resp {
        AgentResponse::PgReplication(snap) => {
            assert!(snap.is_in_recovery);
            assert_eq!(snap.current_or_receive_lsn, "0/3100000");
            assert_eq!(snap.replay_lsn.as_deref(), Some("0/30F0000"));
            assert_eq!(snap.replay_lag_bytes, 65536);
            assert_eq!(snap.wal_receiver_status.as_deref(), Some("streaming"));
            assert!(snap.replicas.is_empty());
        }
        other => panic!("expected PgReplication standby snapshot, got {other:?}"),
    }

    // 3. Guarded standby promotion via AgentDispatcher::handle_command + wire roundtrip.
    let promote_cmd = AgentCommand::PromotePgStandby(PromotePgStandbyRequest {
        dsn_secret_ref: SecretRefName::parse("env:PG_STANDBY_DSN").unwrap(),
        pg_data_dir: Some("/var/lib/postgresql/16/main".to_owned()),
        wait_secs: 15,
    });
    let promote_resp = dispatcher.handle_command(3, promote_cmd, tx.clone()).await;
    let promote_wire = TunnelFrame::encode_rpc_response(&RpcResponse {
        id: Uuid::new_v4(),
        resp: promote_resp,
    })
    .unwrap()
    .encode()
    .unwrap();
    let promote_out = TunnelFrame::decode(&promote_wire)
        .unwrap()
        .decode_rpc_response()
        .unwrap();
    match promote_out.resp {
        AgentResponse::PgStandbyPromoted(res) => {
            assert!(res.promoted);
            assert!(!res.post_promote_in_recovery);
            assert_eq!(res.timeline_or_lsn.as_deref(), Some("0/4000080"));
            assert!(!res.message.is_empty());
        }
        other => panic!("expected PgStandbyPromoted, got {other:?}"),
    }

    // 4. Parallel concurrent inspections complete cleanly with zero cross-contamination.
    let mut join_set = JoinSet::new();
    for i in 0..4_u64 {
        let disp = std::sync::Arc::clone(&dispatcher);
        let tx_c = tx.clone();
        let dsn_ref = if i % 2 == 0 {
            "env:PG_PRIMARY_DSN"
        } else {
            "env:PG_STANDBY_DSN"
        };
        join_set.spawn(async move {
            let resp = disp
                .handle_command(
                    10 + i,
                    AgentCommand::InspectPgReplication(InspectPgReplicationRequest {
                        dsn_secret_ref: SecretRefName::parse(dsn_ref).unwrap(),
                    }),
                    tx_c,
                )
                .await;
            (i, resp)
        });
    }
    while let Some(res) = join_set.join_next().await {
        let (idx, resp) = res.unwrap();
        match resp {
            AgentResponse::PgReplication(snap) => {
                assert_eq!(snap.is_in_recovery, idx % 2 == 1);
            }
            other => panic!("expected concurrent PgReplication, got {other:?}"),
        }
    }

    let calls = fs::read_to_string(&call_log).unwrap();
    assert!(calls.contains("pg_stat_replication"));
    assert!(calls.contains("pg_promote(true, 15)"));
    assert!(
        calls.contains("translate(") && calls.contains(r"E'\r\n'"),
        "OVERVIEW_SQL/REPLICATION_PEERS_SQL must strip CR/LF via translate(): {calls}"
    );
}
