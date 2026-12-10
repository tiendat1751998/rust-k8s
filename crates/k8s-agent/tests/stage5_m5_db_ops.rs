#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(feature = "test-support")]
use std::collections::HashMap;
#[cfg(feature = "test-support")]
use std::fs;
#[cfg(feature = "test-support")]
use std::io::Read;
#[cfg(feature = "test-support")]
use std::net::SocketAddr;
#[cfg(feature = "test-support")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "test-support")]
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "test-support")]
use base64::Engine as _;
#[cfg(feature = "test-support")]
use base64::engine::general_purpose::STANDARD as B64;
#[cfg(feature = "test-support")]
use common::{
    AgentCommand, AgentResponse, DB_DUMP_CHUNK_BYTES, DbAccessMode, DbConnectionCredentials,
    DbConnectionStatus, DbDumpDestination, DbDumpPrepareRequest, DbDumpReadChunkRequest, DbEngine,
    DbInspectRequest, DbQueryRequest, DbTargetSpec, DbTlsMode, ErrorCode, MAX_DB_QUERY_ROWS,
    RedisReadOnlyCommand, sha256_hex,
};
#[cfg(feature = "test-support")]
use flate2::read::GzDecoder;
#[cfg(feature = "test-support")]
use k8s_agent::backup::s3_writer::{DEFAULT_S3_PART_SIZE_BYTES, S3WriterConfig};
use k8s_agent::config::{
    AgentConfig, DEFAULT_DB_OPS_DUMP_DIR, DEFAULT_DB_OPS_DUMP_TIMEOUT_SECS,
    DEFAULT_DB_OPS_MAX_CONCURRENCY, DEFAULT_ENABLE_DB_OPS,
};
#[cfg(feature = "test-support")]
use k8s_agent::dispatcher::{AgentDispatcher, CommandHandler};
#[cfg(feature = "test-support")]
use k8s_agent::docker_ops::DockerOps;
#[cfg(feature = "test-support")]
use secrecy::SecretString;
#[cfg(feature = "test-support")]
use serde_json::{Value, json};
#[cfg(feature = "test-support")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "test-support")]
use tokio::net::TcpListener;
#[cfg(feature = "test-support")]
use tokio::sync::mpsc;
#[cfg(feature = "test-support")]
use uuid::Uuid;

fn synthetic_agent_token() -> String {
    format!(
        "{}{}",
        concat!("k8sa_", "11111111-2222-4333-8444-555555555555_"),
        "stage5_m5_db_ops_tok_99"
    )
}

#[cfg(feature = "test-support")]
fn synthetic_db_pass() -> String {
    format!("{}{}", concat!("db_m5_", "pass_"), "4433221100aa")
}

#[cfg(feature = "test-support")]
fn synthetic_s3_key() -> String {
    format!("{}{}", concat!("TESTKEY", "M5DB"), "00112233")
}

#[cfg(feature = "test-support")]
fn synthetic_s3_secret() -> String {
    format!("{}{}", concat!("test_s3_", "secret_m5_"), "998877665544")
}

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
fn compile_rust_shim(dir: &Path, name: &str, src: &str) -> PathBuf {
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
        .expect("rustc must compile db ops test shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

#[cfg(feature = "test-support")]
fn agent_cfg_db_ops(dump_dir: &Path, enabled: bool, allow_cidrs: &str) -> AgentConfig {
    let token = synthetic_agent_token();
    AgentConfig::from_vars([
        (
            "CONTROL_PLANE_URL".to_owned(),
            "wss://cp.internal:8080/api/v1/agents/tunnel".to_owned(),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), token),
        ("AGENT_HOSTNAME".to_owned(), "edge-m5-db-01".to_owned()),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
        ("AGENT_ENABLE_DB_OPS".to_owned(), enabled.to_string()),
        (
            "AGENT_DB_OPS_DUMP_DIR".to_owned(),
            dump_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_DB_OPS_ALLOW_CIDRS".to_owned(),
            allow_cidrs.to_owned(),
        ),
    ])
    .unwrap()
}

#[cfg(feature = "test-support")]
fn pg_host_target(host: &str) -> DbTargetSpec {
    DbTargetSpec {
        engine: DbEngine::Postgres,
        access_mode: DbAccessMode::HostTcp,
        container_name: None,
        host: Some(host.to_owned()),
        port: Some(5432),
        database: Some("appdb".to_owned()),
        redis_db: None,
        tls_mode: DbTlsMode::Prefer,
    }
}

#[cfg(feature = "test-support")]
fn redis_host_target(host: &str) -> DbTargetSpec {
    DbTargetSpec {
        engine: DbEngine::Redis,
        access_mode: DbAccessMode::HostTcp,
        container_name: None,
        host: Some(host.to_owned()),
        port: Some(6379),
        database: None,
        redis_db: Some(0),
        tls_mode: DbTlsMode::Disable,
    }
}

#[cfg(feature = "test-support")]
fn pg_creds(pass: &str) -> DbConnectionCredentials {
    DbConnectionCredentials {
        username: Some("readonly_user".to_owned()),
        password: Some(SecretString::from(pass.to_owned())),
    }
}

#[cfg(feature = "test-support")]
fn count_dir_files(dir: &Path) -> usize {
    fs::read_dir(dir)
        .map(|it| it.filter_map(Result::ok).count())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Config Tests (always run, with or without test-support)
// ---------------------------------------------------------------------------

#[test]
fn db_ops_config_is_fail_closed_clamps_bounds_and_rejects_imds_or_bad_dirs() {
    let token = synthetic_agent_token();
    let base = vec![
        (
            "CONTROL_PLANE_URL",
            "wss://cp.internal:8080/api/v1/agents/tunnel",
        ),
        ("AGENT_AUTH_TOKEN", token.as_str()),
        ("AGENT_HOSTNAME", "edge-db-cfg"),
        ("AGENT_OS_PAGE_SIZE", "4096"),
    ];

    let def = AgentConfig::from_vars(base.clone()).unwrap();
    assert_eq!(def.db_ops.enabled, DEFAULT_ENABLE_DB_OPS);
    assert!(!def.db_ops.enabled);
    assert_eq!(def.db_ops.dump_dir, PathBuf::from(DEFAULT_DB_OPS_DUMP_DIR));
    assert_eq!(def.db_ops.max_concurrency, DEFAULT_DB_OPS_MAX_CONCURRENCY);
    assert_eq!(
        def.db_ops.dump_timeout,
        Duration::from_secs(DEFAULT_DB_OPS_DUMP_TIMEOUT_SECS)
    );
    assert!(def.db_ops.allow_cidrs.is_empty());

    let mut low = base.clone();
    low.extend([
        ("AGENT_ENABLE_DB_OPS", "true"),
        ("AGENT_DB_OPS_MAX_CONCURRENCY", "0"),
        ("AGENT_DB_OPS_DUMP_TIMEOUT_SECS", "1"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "127.0.0.1/32,10.20.0.0/16"),
    ]);
    let low_cfg = AgentConfig::from_vars(low).unwrap();
    assert!(low_cfg.db_ops.enabled);
    assert_eq!(low_cfg.db_ops.max_concurrency, 1);
    assert_eq!(low_cfg.db_ops.dump_timeout, Duration::from_secs(15));
    assert_eq!(low_cfg.db_ops.allow_cidrs.len(), 2);

    let mut high = base.clone();
    high.extend([
        ("AGENT_DB_OPS_MAX_CONCURRENCY", "99"),
        ("AGENT_DB_OPS_DUMP_TIMEOUT_SECS", "9999"),
    ]);
    let high_cfg = AgentConfig::from_vars(high).unwrap();
    assert_eq!(high_cfg.db_ops.max_concurrency, 4);
    assert_eq!(high_cfg.db_ops.dump_timeout, Duration::from_secs(260));

    for (k, v) in [
        ("AGENT_ENABLE_DB_OPS", "maybe"),
        ("AGENT_DB_OPS_DUMP_DIR", "/"),
        ("AGENT_DB_OPS_DUMP_DIR", "relative/dumps"),
        ("AGENT_DB_OPS_DUMP_DIR", "/var/lib/../etc/dumps"),
        ("AGENT_DB_OPS_DUMP_DIR", "/etc/dumps"),
        ("AGENT_DB_OPS_MAX_CONCURRENCY", "abc"),
        ("AGENT_DB_OPS_DUMP_TIMEOUT_SECS", "abc"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "169.254.169.254/32"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "169.254.0.0/16"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "64:ff9b::/96"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "64:ff9b:1::/48"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "2001::/32"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "2002::/16"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "::/96"),
        ("AGENT_DB_OPS_ALLOW_CIDRS", "::ffff:0:0:0/96"),
    ] {
        let mut bad = base.clone();
        bad.push((k, v));
        assert!(
            AgentConfig::from_vars(bad).is_err(),
            "expected {k}='{v}' to fail DB ops config validation"
        );
    }
}

// ---------------------------------------------------------------------------
// Loopback HTTP S3 Server & Loopback HTTP Docker Exec Server (Class 1)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
struct FakeS3Upload {
    path: String,
    has_sigv4: bool,
    body: Vec<u8>,
}

#[cfg(feature = "test-support")]
async fn spawn_loopback_s3() -> (SocketAddr, Arc<Mutex<Vec<FakeS3Upload>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let srv_uploads = Arc::clone(&uploads);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let store = Arc::clone(&srv_uploads);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let mut content_len = 0usize;
                let mut has_sigv4 = false;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.trim().eq_ignore_ascii_case("authorization")
                            && v.contains("AWS4-HMAC-SHA256")
                        {
                            has_sigv4 = true;
                        }
                    }
                }
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let first = head.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("").to_owned();
                let body = buf[hdr_end..(hdr_end + content_len).min(buf.len())].to_vec();
                store.lock().unwrap().push(FakeS3Upload {
                    path,
                    has_sigv4,
                    body,
                });
                let resp = "HTTP/1.1 200 OK\r\nETag: \"abc123\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    (addr, uploads)
}

#[cfg(feature = "test-support")]
struct FakeExecRecord {
    cmd: Vec<String>,
    env: Vec<String>,
}

#[cfg(feature = "test-support")]
struct FakeDockerExecState {
    seq: AtomicUsize,
    records: Vec<FakeExecRecord>,
    outputs: HashMap<String, Vec<u8>>,
}

#[cfg(feature = "test-support")]
fn docker_multiplex_stdout(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.push(1u8); // stdout stream type
    frame.extend_from_slice(&[0u8; 3]);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[cfg(feature = "test-support")]
async fn spawn_loopback_docker_exec(
    canned_stdout: Vec<u8>,
) -> (SocketAddr, Arc<Mutex<FakeDockerExecState>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = Arc::new(Mutex::new(FakeDockerExecState {
        seq: AtomicUsize::new(1),
        records: Vec::new(),
        outputs: HashMap::new(),
    }));
    let srv_state = Arc::clone(&state);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&srv_state);
            let out_bytes = canned_stdout.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let hdr_end = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..hdr_end]).into_owned();
                let mut content_len = 0usize;
                for line in head.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                while buf.len() < hdr_end + content_len {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let body = &buf[hdr_end..(hdr_end + content_len).min(buf.len())];
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let route_raw = raw_target.split('?').next().unwrap_or(raw_target);
                let endpoint = if let Some(rest) = route_raw.strip_prefix("/v1.")
                    && let Some((_, tail)) = rest.split_once('/')
                {
                    tail
                } else {
                    route_raw.trim_start_matches('/')
                };

                if method == "POST" && endpoint.starts_with("exec/") && endpoint.ends_with("/start")
                {
                    let exec_id = endpoint
                        .strip_prefix("exec/")
                        .and_then(|s| s.strip_suffix("/start"))
                        .unwrap_or("");
                    let payload = st
                        .lock()
                        .unwrap()
                        .outputs
                        .get(exec_id)
                        .cloned()
                        .unwrap_or_default();
                    let framed = docker_multiplex_stdout(&payload);
                    let mut resp = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n".to_vec();
                    resp.extend_from_slice(&framed);
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.flush().await;
                    let _ = sock.shutdown().await;
                    return;
                }

                let (status, resp_body) = match (method, endpoint) {
                    ("POST", path)
                        if path.starts_with("containers/") && path.ends_with("/exec") =>
                    {
                        let payload: Value = serde_json::from_slice(body).unwrap_or_default();
                        let cmd = payload
                            .get("Cmd")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let env = payload
                            .get("Env")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(ToOwned::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut guard = st.lock().unwrap();
                        let id = format!("exec_{}", guard.seq.fetch_add(1, Ordering::SeqCst));
                        guard.records.push(FakeExecRecord { cmd, env });
                        guard.outputs.insert(id.clone(), out_bytes);
                        ("201 Created", json!({"Id": id}).to_string())
                    }
                    ("GET", path) if path.starts_with("exec/") && path.ends_with("/json") => {
                        let id = path
                            .strip_prefix("exec/")
                            .and_then(|s| s.strip_suffix("/json"))
                            .unwrap_or("");
                        (
                            "200 OK",
                            json!({"ID": id, "Running": false, "ExitCode": 0}).to_string(),
                        )
                    }
                    _ => (
                        "404 Not Found",
                        json!({"message": format!("unhandled {method} {endpoint}")}).to_string(),
                    ),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    (addr, state)
}

// ---------------------------------------------------------------------------
// Class 1: PG Inspect, Query (CSV + LIMIT 201 Truncation + Env-Only Pass), Streaming Gzip Dump & S3
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_postgres_inspect_query_csv_truncation_and_env_only_password() {
    let tmp = TempDirGuard::new("m5_db_pg_query");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let audit_file = tmp.path().join("psql_audit.txt");
    let shim_src = format!(
        r##"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let sql = args.last().cloned().unwrap_or_default();
    let pgopt = env::var("PGOPTIONS").unwrap_or_default();
    let pgpass = env::var("PGPASSWORD").unwrap_or_default();
    let pghost = env::var("PGHOST").unwrap_or_default();
    let pghostaddr = env::var("PGHOSTADDR").unwrap_or_default();
    let mut f = OpenOptions::new().create(true).append(true).open(r"{}").unwrap();
    writeln!(f, "ARGS={{}} || PGOPTIONS={{}} || PGHOST={{}} || PGHOSTADDR={{}} || HAS_PASS={{}}", args.join(" "), pgopt, pghost, pghostaddr, !pgpass.is_empty()).unwrap();
    if sql.contains("pg_database_size") {{
        println!("PostgreSQL 16.6 (Debian)|1048576|3|7");
    }} else if sql.contains("information_schema.schemata") {{
        println!("public\nanalytics");
    }} else if sql.contains("pg_stat_user_tables") {{
        println!("public|users|420|65536\nanalytics|events|9000|524288");
    }} else if sql.contains("pg_stat_activity") {{
        println!("1234|app_user|active|42|SELECT * FROM users WHERE token='secret'");
    }} else if sql.contains("FROM big_table") {{
        println!("id,note");
        for i in 1..=201 {{
            println!("{{}},\"row, \"\"#{{}}\"\"\"", i, i);
        }}
    }} else {{
        println!("id,name\n1,\"Alice, Inc.\"");
    }}
}}
"##,
        audit_file.display()
    );
    let psql_shim = compile_rust_shim(&bin_dir, "fake_psql", &shim_src);

    let pass = synthetic_db_pass();
    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let dispatcher = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        Some(psql_shim.to_string_lossy().into_owned()),
        None,
        None,
        None,
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    // 1. Inspect
    let insp = dispatcher
        .handle_command(
            1,
            AgentCommand::DbInspect(Box::new(DbInspectRequest {
                target: pg_host_target("127.0.0.1"),
                credentials: pg_creds(&pass),
            })),
            tx.clone(),
        )
        .await;
    match insp {
        AgentResponse::DbInspectResult(snap) => {
            assert_eq!(snap.engine, DbEngine::Postgres);
            assert_eq!(snap.status, DbConnectionStatus::Healthy);
            assert_eq!(snap.db_size_bytes, Some(1_048_576));
            assert_eq!(snap.active_connections, Some(3));
            assert_eq!(snap.idle_connections, Some(7));
            assert_eq!(snap.pg_schemas, vec!["public", "analytics"]);
            assert_eq!(snap.pg_tables.len(), 2);
            assert_eq!(snap.pg_active_queries.len(), 1);
        }
        other => panic!("expected DbInspectResult, got {other:?}"),
    }

    // 2. Query returning 201 rows -> capped at MAX_DB_QUERY_ROWS (200) with truncated = true & RFC 4180 CSV parsed!
    let qry = dispatcher
        .handle_command(
            2,
            AgentCommand::DbQuery(Box::new(DbQueryRequest {
                target: pg_host_target("127.0.0.1"),
                credentials: pg_creds(&pass),
                sql: Some("SELECT id, note FROM big_table".to_owned()),
                redis_command: None,
                redis_args: Vec::new(),
            })),
            tx.clone(),
        )
        .await;
    match qry {
        AgentResponse::DbQueryResult(out) => {
            assert_eq!(out.columns, vec!["id", "note"]);
            assert_eq!(out.row_count, MAX_DB_QUERY_ROWS);
            assert_eq!(out.rows.len(), MAX_DB_QUERY_ROWS);
            assert!(out.truncated, "201st row must set truncated = true");
            assert_eq!(
                out.rows[0],
                vec![Some("1".to_owned()), Some("row, \"#1\"".to_owned())]
            );
        }
        other => panic!("expected DbQueryResult, got {other:?}"),
    }

    let audit = fs::read_to_string(&audit_file).unwrap();
    assert!(
        !audit.contains(&pass),
        "PGPASSWORD must NEVER appear in argv"
    );
    assert!(audit.contains("default_transaction_read_only=on"));
    assert!(audit.contains("standard_conforming_strings=on"));
    assert!(audit.contains("statement_timeout=5000"));
    assert!(audit.contains("lock_timeout=2000"));
    assert!(audit.contains("LIMIT 201"));
    assert!(audit.contains("HAS_PASS=true"));

    // 3. Trailing `--` comment inside wrappable SELECT must not comment out closing `)` and pins PGHOSTADDR!
    let comment_qry = dispatcher
        .handle_command(
            200,
            AgentCommand::DbQuery(Box::new(DbQueryRequest {
                target: pg_host_target("localhost"),
                credentials: pg_creds(&pass),
                sql: Some("SELECT id, name FROM users -- trailing comment".to_owned()),
                redis_command: None,
                redis_args: Vec::new(),
            })),
            tx,
        )
        .await;
    assert!(matches!(comment_qry, AgentResponse::DbQueryResult(_)));
    let audit_after = fs::read_to_string(&audit_file).unwrap();
    assert!(
        audit_after.contains(
            "SELECT * FROM (\nSELECT id, name FROM users -- trailing comment\n) AS _k8sa_q LIMIT 201"
        ),
        "subquery wrap must use newlines around cleaned_sql: {audit_after}"
    );
    assert!(
        audit_after.contains("PGHOST=localhost || PGHOSTADDR=127.0.0.1"),
        "HostTcp must set PGHOST + pinned PGHOSTADDR: {audit_after}"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_postgres_streaming_gzip_dump_download_chunks_sha256_and_s3_upload() {
    let tmp = TempDirGuard::new("m5_db_pg_dump");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // Generate deterministic ~100 KiB SQL dump so multi-chunk read works cleanly.
    let pg_dump_src = r#"
use std::io::{self, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    writeln!(out, "-- k8sagents pg_dump test").unwrap();
    for i in 0..1500 {
        writeln!(out, "INSERT INTO items (id, payload) VALUES ({i}, 'val_{i}_abcdef0123456789');").unwrap();
    }
    out.flush().unwrap();
}
"#;
    let pg_dump_shim = compile_rust_shim(&bin_dir, "fake_pg_dump", pg_dump_src);

    let (s3_addr, s3_uploads) = spawn_loopback_s3().await;
    let s3_cfg = S3WriterConfig {
        endpoint_url: Some(format!("http://{s3_addr}")),
        region: "us-east-1".to_owned(),
        access_key_id: SecretString::from(synthetic_s3_key()),
        secret_access_key: SecretString::from(synthetic_s3_secret()),
        part_size_bytes: DEFAULT_S3_PART_SIZE_BYTES,
        allow_insecure_http_for_tests: true,
    };

    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let dispatcher = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        Some(pg_dump_shim.to_string_lossy().into_owned()),
        None,
        None,
        Some(s3_cfg),
    );
    let (tx, _rx) = mpsc::channel(4);
    let pass = synthetic_db_pass();

    // 1. Download destination: prepare -> multi-chunk read -> verify SHA-256 + GzDecoder -> auto-unlink on EOF!
    let dump_id = Uuid::new_v4();
    let prep = dispatcher
        .handle_command(
            3,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id,
                target: pg_host_target("127.0.0.1"),
                credentials: pg_creds(&pass),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(60),
            })),
            tx.clone(),
        )
        .await;
    let (expected_bytes, expected_sha) = match prep {
        AgentResponse::DbDumpPrepared(res) => {
            assert_eq!(res.dump_id, dump_id);
            assert_eq!(res.destination, DbDumpDestination::Download);
            assert!(res.filename.ends_with(".sql.gz"));
            assert!(res.compressed_bytes > 4096);
            assert!(res.expires_at.is_some());
            assert_eq!(count_dir_files(&dump_dir), 1);
            (res.compressed_bytes, res.sha256_hex)
        }
        other => panic!("expected DbDumpPrepared Download, got {other:?}"),
    };

    let mut reassembled = Vec::new();
    let mut offset = 0u64;
    let mut chunks_read = 0usize;
    loop {
        let ch = dispatcher
            .handle_command(
                4,
                AgentCommand::DbDumpReadChunk(DbDumpReadChunkRequest {
                    dump_id,
                    offset,
                    max_bytes: Some(4096.min(DB_DUMP_CHUNK_BYTES as u32)),
                }),
                tx.clone(),
            )
            .await;
        match ch {
            AgentResponse::DbDumpChunk(c) => {
                let raw = B64.decode(&c.data_b64).unwrap();
                reassembled.extend_from_slice(&raw);
                offset = c.offset + c.chunk_bytes as u64;
                chunks_read += 1;
                if c.eof {
                    break;
                }
            }
            other => panic!("expected DbDumpChunk, got {other:?}"),
        }
    }
    assert!(chunks_read >= 2, "must exercise multi-chunk reading");
    assert_eq!(reassembled.len() as u64, expected_bytes);
    assert_eq!(sha256_hex(&reassembled), expected_sha);

    let mut inflated = String::new();
    GzDecoder::new(reassembled.as_slice())
        .read_to_string(&mut inflated)
        .unwrap();
    assert!(inflated.contains("-- k8sagents pg_dump test"));
    assert!(inflated.contains("VALUES (1499,"));
    assert_eq!(
        count_dir_files(&dump_dir),
        0,
        "staged .gz file MUST auto-unlink on eof == true"
    );

    // Reading again after EOF returns NotFound
    let after_eof = dispatcher
        .handle_command(
            5,
            AgentCommand::DbDumpReadChunk(DbDumpReadChunkRequest {
                dump_id,
                offset: 0,
                max_bytes: Some(4096),
            }),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        after_eof,
        AgentResponse::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));

    // 2. S3 destination: uploads via SigV4 PUT to loopback S3 and unlinks local file immediately!
    let s3_dump_id = Uuid::new_v4();
    let s3_prep = dispatcher
        .handle_command(
            6,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id: s3_dump_id,
                target: pg_host_target("127.0.0.1"),
                credentials: pg_creds(&pass),
                destination: DbDumpDestination::S3,
                s3_uri: Some("s3://db-dumps-bucket/nightly".to_owned()),
                timeout_secs: Some(60),
            })),
            tx,
        )
        .await;
    match s3_prep {
        AgentResponse::DbDumpPrepared(res) => {
            assert_eq!(res.destination, DbDumpDestination::S3);
            assert!(res.expires_at.is_none());
            assert!(res.s3_uri.as_deref().is_some_and(|u| {
                u.starts_with("s3://db-dumps-bucket/nightly/") && u.ends_with(".sql.gz")
            }));
            assert_eq!(
                count_dir_files(&dump_dir),
                0,
                "local file unlinked after S3 upload"
            );
            let ups = s3_uploads.lock().unwrap();
            assert_eq!(ups.len(), 1);
            assert!(ups[0].path.contains("/db-dumps-bucket/nightly/"));
            assert!(ups[0].has_sigv4);
            assert_eq!(sha256_hex(&ups[0].body), res.sha256_hex);
        }
        other => panic!("expected DbDumpPrepared S3, got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_redis_inspect_query_dump_and_docker_container_exec() {
    let tmp = TempDirGuard::new("m5_db_redis");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let redis_audit = tmp.path().join("redis_audit.txt");
    let redis_src = format!(
        r##"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let has_auth = env::var("REDISCLI_AUTH").map(|v| !v.is_empty()).unwrap_or(false);
    let mut f = OpenOptions::new().create(true).append(true).open(r"{}").unwrap();
    writeln!(f, "ARGS={{}} || HAS_AUTH={{}}", args.join(" "), has_auth).unwrap();
    if args.iter().any(|a| a.eq_ignore_ascii_case("INFO")) {{
        println!("# Server\r\nredis_version:7.2.5\r\n# Clients\r\nconnected_clients:12\r\n# Memory\r\nused_memory:2097152\r\n# Stats\r\nkeyspace_hits:80\r\nkeyspace_misses:20\r\n# Keyspace\r\ndb0:keys=2,expires=1,avg_ttl=5000");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("SCAN")) {{
        println!("0\nsession:1\ncounter:2");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("TYPE")) {{
        println!("string");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("TTL")) {{
        println!("120");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("GET")) {{
        println!("hello_redis_val");
    }} else {{
        println!("PONG");
    }}
}}
"##,
        redis_audit.display()
    );
    let redis_shim = compile_rust_shim(&bin_dir, "fake_redis_cli", &redis_src);
    let pass = synthetic_db_pass();

    let (docker_addr, docker_exec_state) =
        spawn_loopback_docker_exec(b"id,label\n1,from_docker_exec\n".to_vec()).await;
    let docker_ops = DockerOps::connect_http_for_tests(
        &format!("http://{docker_addr}"),
        Duration::from_secs(10),
    )
    .unwrap();

    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let dispatcher = AgentDispatcher::from_config_with_docker(&cfg, docker_ops)
        .with_db_ops_overrides(
            None,
            None,
            Some(redis_shim.to_string_lossy().into_owned()),
            None,
            None,
        );
    let (tx, _rx) = mpsc::channel(4);

    // 1. Redis Inspect
    let r_insp = dispatcher
        .handle_command(
            7,
            AgentCommand::DbInspect(Box::new(DbInspectRequest {
                target: redis_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials {
                    username: None,
                    password: Some(SecretString::from(pass.clone())),
                },
            })),
            tx.clone(),
        )
        .await;
    match r_insp {
        AgentResponse::DbInspectResult(snap) => {
            assert_eq!(snap.engine, DbEngine::Redis);
            assert_eq!(snap.server_version, "7.2.5");
            assert_eq!(snap.redis_used_memory_bytes, Some(2_097_152));
            assert_eq!(snap.redis_connected_clients, Some(12));
            assert_eq!(snap.redis_total_keys, Some(2));
            assert_eq!(snap.redis_key_preview.len(), 2);
        }
        other => panic!("expected Redis DbInspectResult, got {other:?}"),
    }

    // 2. Redis Query
    let r_qry = dispatcher
        .handle_command(
            8,
            AgentCommand::DbQuery(Box::new(DbQueryRequest {
                target: redis_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials {
                    username: None,
                    password: Some(SecretString::from(pass.clone())),
                },
                sql: None,
                redis_command: Some(RedisReadOnlyCommand::Get),
                redis_args: vec!["session:1".to_owned()],
            })),
            tx.clone(),
        )
        .await;
    match r_qry {
        AgentResponse::DbQueryResult(out) => {
            assert_eq!(out.row_count, 1);
            assert_eq!(out.rows[0][0].as_deref(), Some("hello_redis_val"));
        }
        other => panic!("expected Redis DbQueryResult, got {other:?}"),
    }

    // 3. Redis Dump -> .json.gz -> read -> verify -> auto-unlink
    let r_dump_id = Uuid::new_v4();
    let r_prep = dispatcher
        .handle_command(
            9,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id: r_dump_id,
                target: redis_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials {
                    username: None,
                    password: Some(SecretString::from(pass.clone())),
                },
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(60),
            })),
            tx.clone(),
        )
        .await;
    let r_sha = match r_prep {
        AgentResponse::DbDumpPrepared(res) => {
            assert!(res.filename.ends_with(".json.gz"));
            res.sha256_hex
        }
        other => panic!("expected Redis DbDumpPrepared, got {other:?}"),
    };
    let ch = dispatcher
        .handle_command(
            10,
            AgentCommand::DbDumpReadChunk(DbDumpReadChunkRequest {
                dump_id: r_dump_id,
                offset: 0,
                max_bytes: Some(DB_DUMP_CHUNK_BYTES as u32),
            }),
            tx.clone(),
        )
        .await;
    match ch {
        AgentResponse::DbDumpChunk(c) => {
            assert!(c.eof);
            let bytes = B64.decode(&c.data_b64).unwrap();
            assert_eq!(sha256_hex(&bytes), r_sha);
            let mut txt = String::new();
            GzDecoder::new(bytes.as_slice())
                .read_to_string(&mut txt)
                .unwrap();
            assert!(txt.contains("session:1"));
            assert!(txt.contains("hello_redis_val"));
        }
        other => panic!("expected Redis DbDumpChunk, got {other:?}"),
    }
    assert_eq!(count_dir_files(&dump_dir), 0);

    let r_audit = fs::read_to_string(&redis_audit).unwrap();
    assert!(
        !r_audit.contains(&pass),
        "REDISCLI_AUTH must never appear in argv"
    );
    assert!(
        !r_audit.contains(" -a "),
        "must never pass -a password flag"
    );
    assert!(!r_audit.contains(" KEYS "), "must NEVER execute KEYS *");
    assert!(r_audit.contains("HAS_AUTH=true"));

    // 4. DockerContainer access_mode over real loopback Docker Engine exec
    let docker_qry = dispatcher
        .handle_command(
            11,
            AgentCommand::DbQuery(Box::new(DbQueryRequest {
                target: DbTargetSpec {
                    engine: DbEngine::Postgres,
                    access_mode: DbAccessMode::DockerContainer,
                    container_name: Some("prod-postgres".to_owned()),
                    host: Some("127.0.0.1".to_owned()),
                    port: Some(5432),
                    database: Some("appdb".to_owned()),
                    redis_db: None,
                    tls_mode: DbTlsMode::Disable,
                },
                credentials: pg_creds(&pass),
                sql: Some("SELECT id, label FROM t".to_owned()),
                redis_command: None,
                redis_args: Vec::new(),
            })),
            tx,
        )
        .await;
    match docker_qry {
        AgentResponse::DbQueryResult(out) => {
            assert_eq!(out.columns, vec!["id", "label"]);
            assert_eq!(
                out.rows,
                vec![vec![
                    Some("1".to_owned()),
                    Some("from_docker_exec".to_owned())
                ]]
            );
        }
        other => panic!("expected DockerContainer DbQueryResult, got {other:?}"),
    }
    let st = docker_exec_state.lock().unwrap();
    assert_eq!(st.records.len(), 1);
    assert!(
        st.records[0]
            .env
            .iter()
            .any(|e| e == &format!("PGPASSWORD={pass}"))
    );
    assert!(
        st.records[0]
            .env
            .iter()
            .any(|e| e == "PGPASSFILE=/dev/null")
    );
    assert!(st.records[0].env.iter().any(|e| e == "PSQLRC=/dev/null"));
    assert!(
        st.records[0]
            .env
            .iter()
            .any(|e| e == "PSQL_HISTORY=/dev/null")
    );
    assert!(st.records[0].env.iter().any(|e| e == "PGHOSTADDR="));
    assert!(!st.records[0].cmd.iter().any(|a| a.contains(&pass)));
}

// ---------------------------------------------------------------------------
// Class 2: Adversarial (Fail-Closed, Network/IMDS, SQLi, Redis Injection, 16 MiB Cap, Max Staged)
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_fail_closed_network_isolation_sqli_redis_bounds_and_password_scrub() {
    let tmp = TempDirGuard::new("m5_db_adv");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // 1. Fail-closed when AGENT_ENABLE_DB_OPS=false
    let dis_cfg = agent_cfg_db_ops(&dump_dir, false, "");
    let dis_disp = AgentDispatcher::from_config(&dis_cfg);
    let (tx, _rx) = mpsc::channel(4);
    let pass = synthetic_db_pass();

    for cmd in [
        AgentCommand::DbInspect(Box::new(DbInspectRequest {
            target: pg_host_target("127.0.0.1"),
            credentials: pg_creds(&pass),
        })),
        AgentCommand::DbQuery(Box::new(DbQueryRequest {
            target: pg_host_target("127.0.0.1"),
            credentials: pg_creds(&pass),
            sql: Some("SELECT 1".to_owned()),
            redis_command: None,
            redis_args: Vec::new(),
        })),
        AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
            dump_id: Uuid::new_v4(),
            target: pg_host_target("127.0.0.1"),
            credentials: pg_creds(&pass),
            destination: DbDumpDestination::Download,
            s3_uri: None,
            timeout_secs: None,
        })),
        AgentCommand::DbDumpReadChunk(DbDumpReadChunkRequest {
            dump_id: Uuid::new_v4(),
            offset: 0,
            max_bytes: Some(1024),
        }),
        AgentCommand::DbDumpAbort {
            dump_id: Uuid::new_v4(),
        },
    ] {
        let resp = dis_disp.handle_command(20, cmd, tx.clone()).await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::Forbidden,
                ..
            }
        ));
    }

    // 2. Enabled agent: test network isolation, SQLi, Redis bounds, and error scrubbing.
    let err_shim_src = format!(
        "fn main() {{ eprintln!(\"psql: FATAL password auth failed for secret={}\"); std::process::exit(2); }}",
        pass
    );
    let err_shim = compile_rust_shim(&bin_dir, "fake_psql_err", &err_shim_src);

    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        Some(err_shim.to_string_lossy().into_owned()),
        None,
        None,
        None,
        None,
    );

    // Non-loopback host_tcp blocked when allow_cidrs is empty; IMDS always blocked!
    for bad_host in [
        "10.10.10.5",
        "169.254.169.254",
        "64:ff9b::169.254.169.254",
        "::ffff:0:0:169.254.169.254",
        "2002:a9fe:a9fe::1",
    ] {
        let resp = disp
            .handle_command(
                21,
                AgentCommand::DbInspect(Box::new(DbInspectRequest {
                    target: pg_host_target(bad_host),
                    credentials: pg_creds(&pass),
                })),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected Forbidden for host {bad_host}, got {resp:?}"
        );
    }

    // Non-loopback host in docker_container mode rejected!
    let bad_docker_host = disp
        .handle_command(
            22,
            AgentCommand::DbInspect(Box::new(DbInspectRequest {
                target: DbTargetSpec {
                    engine: DbEngine::Postgres,
                    access_mode: DbAccessMode::DockerContainer,
                    container_name: Some("pg-box".to_owned()),
                    host: Some("10.0.0.5".to_owned()),
                    port: Some(5432),
                    database: Some("appdb".to_owned()),
                    redis_db: None,
                    tls_mode: DbTlsMode::Disable,
                },
                credentials: pg_creds(&pass),
            })),
            tx.clone(),
        )
        .await;
    assert!(matches!(
        bad_docker_host,
        AgentResponse::Error {
            code: ErrorCode::Forbidden,
            ..
        }
    ));

    // SQL injection & forbidden statement rejections
    for evil_sql in [
        "SELECT 1; DROP TABLE users",
        "\\! id",
        "\\copy users FROM '/etc/passwd'",
        "COPY users TO PROGRAM 'id'",
        "SELECT pg_read_file('/etc/passwd')",
        "INSERT INTO t VALUES (1)",
        "SELECT * FROM t FOR UPDATE",
        "EXPLAIN ANALYZE SELECT 1",
        "EXPLAIN (\"analyze\") SELECT 1",
        "EXPLAIN SELECT $é$'$é$; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; -- '",
        "SELECT U&\"pg_read_\\0066ile\"('/etc/passwd')",
        "SELECT query_to_xml_and_xmlschema('SELECT 1', true, false, '')",
    ] {
        let resp = disp
            .handle_command(
                23,
                AgentCommand::DbQuery(Box::new(DbQueryRequest {
                    target: pg_host_target("127.0.0.1"),
                    credentials: pg_creds(&pass),
                    sql: Some(evil_sql.to_owned()),
                    redis_command: None,
                    redis_args: Vec::new(),
                })),
                tx.clone(),
            )
            .await;
        assert!(
            matches!(
                resp,
                AgentResponse::Error {
                    code: ErrorCode::InvalidInput | ErrorCode::Forbidden,
                    ..
                }
            ),
            "expected SQL rejection for `{evil_sql}`, got {resp:?}"
        );
    }

    // Redis bounds & RESP smuggling rejections
    for (cmd, args) in [
        (
            RedisReadOnlyCommand::Scan,
            vec!["0".to_owned(), "COUNT".to_owned(), "101".to_owned()],
        ),
        (
            RedisReadOnlyCommand::LRange,
            vec!["mylist".to_owned(), "0".to_owned(), "-1".to_owned()],
        ),
        (RedisReadOnlyCommand::SlowlogGet, vec!["51".to_owned()]),
        (
            RedisReadOnlyCommand::Get,
            vec!["key\r\nFLUSHALL\r\n".to_owned()],
        ),
    ] {
        let resp = disp
            .handle_command(
                24,
                AgentCommand::DbQuery(Box::new(DbQueryRequest {
                    target: redis_host_target("127.0.0.1"),
                    credentials: DbConnectionCredentials::default(),
                    sql: None,
                    redis_command: Some(cmd),
                    redis_args: args,
                })),
                tx.clone(),
            )
            .await;
        assert!(matches!(
            resp,
            AgentResponse::Error {
                code: ErrorCode::InvalidInput,
                ..
            }
        ));
    }

    // Password scrubbing on subprocess failure
    let fail_resp = disp
        .handle_command(
            25,
            AgentCommand::DbQuery(Box::new(DbQueryRequest {
                target: pg_host_target("127.0.0.1"),
                credentials: pg_creds(&pass),
                sql: Some("SELECT 1".to_owned()),
                redis_command: None,
                redis_args: Vec::new(),
            })),
            tx,
        )
        .await;
    match fail_resp {
        AgentResponse::Error { message, .. } => {
            assert!(
                !message.contains(&pass),
                "password leaked in error: {message}"
            );
            assert!(message.contains("[REDACTED]"));
        }
        other => panic!("expected scrubbed error, got {other:?}"),
    }
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class2_enforces_16mib_dump_cap_and_max_staged_dumps_limit() {
    let tmp = TempDirGuard::new("m5_db_caps");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    // 1. Incompressible > 16 MiB stream must fail closed & unlink temp .gz file!
    let huge_src = r#"
use std::io::{self, Write};
fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut buf = [0u8; 65536];
    for _ in 0..270 {
        for chunk in buf.chunks_exact_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            chunk.copy_from_slice(&state.to_le_bytes());
        }
        if out.write_all(&buf).is_err() {
            break;
        }
    }
}
"#;
    let huge_shim = compile_rust_shim(&bin_dir, "fake_pg_dump_huge", huge_src);
    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let huge_disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        Some(huge_shim.to_string_lossy().into_owned()),
        None,
        None,
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    let started = std::time::Instant::now();
    let huge_resp = huge_disp
        .handle_command(
            26,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id: Uuid::new_v4(),
                target: pg_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials::default(),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(60),
            })),
            tx.clone(),
        )
        .await;
    assert!(
        matches!(
            huge_resp,
            AgentResponse::Error {
                code: ErrorCode::UnprocessableEntity,
                ref message,
            } if message.contains("16 MiB")
        ),
        "expected 16 MiB cap UnprocessableEntity rejection, got {huge_resp:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "16 MiB cap must terminate pg_dump promptly without waiting for timeout, elapsed={:?}",
        started.elapsed()
    );
    assert_eq!(
        count_dir_files(&dump_dir),
        0,
        "oversized temp .gz dump must be unlinked immediately"
    );

    // 2. MAX_DB_STAGED_DUMPS (2) rejects 3rd concurrent staged dump with RateLimited!
    let small_shim = compile_rust_shim(
        &bin_dir,
        "fake_pg_dump_small",
        "fn main() { println!(\"SELECT 1;\"); }",
    );
    let small_disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        Some(small_shim.to_string_lossy().into_owned()),
        None,
        None,
        None,
    );

    for i in 0..2 {
        let r = small_disp
            .handle_command(
                27 + i,
                AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                    dump_id: Uuid::new_v4(),
                    target: pg_host_target("127.0.0.1"),
                    credentials: DbConnectionCredentials::default(),
                    destination: DbDumpDestination::Download,
                    s3_uri: None,
                    timeout_secs: Some(30),
                })),
                tx.clone(),
            )
            .await;
        assert!(matches!(r, AgentResponse::DbDumpPrepared(_)));
    }
    assert_eq!(count_dir_files(&dump_dir), 2);

    let third = small_disp
        .handle_command(
            29,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id: Uuid::new_v4(),
                target: pg_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials::default(),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(30),
            })),
            tx,
        )
        .await;
    assert!(
        matches!(
            third,
            AgentResponse::Error {
                code: ErrorCode::RateLimited,
                ..
            }
        ),
        "3rd concurrent staged dump must return RateLimited, got {third:?}"
    );
}

// ---------------------------------------------------------------------------
// Class 3: DbDumpAbort, Tunnel Disconnect Cleanup & Staged TTL Eviction
// ---------------------------------------------------------------------------

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class3_dump_abort_tunnel_disconnect_and_ttl_expiry_unlink_staged_files() {
    let tmp = TempDirGuard::new("m5_db_cleanup");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let small_shim = compile_rust_shim(
        &bin_dir,
        "fake_pg_dump_clean",
        "fn main() { println!(\"-- ok\"); }",
    );
    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        Some(small_shim.to_string_lossy().into_owned()),
        None,
        None,
        None,
    );
    let (tx, _rx) = mpsc::channel(4);

    // 1. Explicit DbDumpAbort unlinks staged file immediately
    let id_abort = Uuid::new_v4();
    let p1 = disp
        .handle_command(
            30,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id: id_abort,
                target: pg_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials::default(),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(30),
            })),
            tx.clone(),
        )
        .await;
    assert!(matches!(p1, AgentResponse::DbDumpPrepared(_)));
    assert_eq!(count_dir_files(&dump_dir), 1);

    let aborted = disp
        .handle_command(
            31,
            AgentCommand::DbDumpAbort { dump_id: id_abort },
            tx.clone(),
        )
        .await;
    assert!(matches!(aborted, AgentResponse::CommandOk { .. }));
    assert_eq!(count_dir_files(&dump_dir), 0);

    // 2. on_tunnel_disconnected sweeps and unlinks all active staged dumps
    for i in 0..2 {
        let p = disp
            .handle_command(
                32 + i,
                AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                    dump_id: Uuid::new_v4(),
                    target: pg_host_target("127.0.0.1"),
                    credentials: DbConnectionCredentials::default(),
                    destination: DbDumpDestination::Download,
                    s3_uri: None,
                    timeout_secs: Some(30),
                })),
                tx.clone(),
            )
            .await;
        assert!(matches!(p, AgentResponse::DbDumpPrepared(_)));
    }
    assert_eq!(count_dir_files(&dump_dir), 2);
    disp.on_tunnel_disconnected();
    assert_eq!(
        count_dir_files(&dump_dir),
        0,
        "on_tunnel_disconnected must unlink every staged .gz dump"
    );

    // 3. Active delayed TTL sweep unlinks expired staged dump automatically (no manual evict call needed!)
    let ttl_disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        Some(small_shim.to_string_lossy().into_owned()),
        None,
        Some(Duration::from_millis(70)),
        None,
    );
    let id_ttl = Uuid::new_v4();
    let p_ttl = ttl_disp
        .handle_command(
            34,
            AgentCommand::DbDumpPrepare(Box::new(DbDumpPrepareRequest {
                dump_id: id_ttl,
                target: pg_host_target("127.0.0.1"),
                credentials: DbConnectionCredentials::default(),
                destination: DbDumpDestination::Download,
                s3_uri: None,
                timeout_secs: Some(30),
            })),
            tx.clone(),
        )
        .await;
    assert!(matches!(p_ttl, AgentResponse::DbDumpPrepared(_)));
    assert_eq!(count_dir_files(&dump_dir), 1);

    tokio::time::sleep(Duration::from_millis(220)).await;
    assert_eq!(
        count_dir_files(&dump_dir),
        0,
        "expired staged dump must be unlinked actively by background TTL task"
    );
    let read_expired = ttl_disp
        .handle_command(
            35,
            AgentCommand::DbDumpReadChunk(DbDumpReadChunkRequest {
                dump_id: id_ttl,
                offset: 0,
                max_bytes: Some(1024),
            }),
            tx,
        )
        .await;
    assert!(matches!(
        read_expired,
        AgentResponse::Error {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}

#[cfg(feature = "test-support")]
#[tokio::test]
async fn class1_redis_sni_dns_pin_and_200_line_truncation() {
    let tmp = TempDirGuard::new("m5_db_redis_remed");
    let dump_dir = tmp.path().join("dumps");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&dump_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    let audit = tmp.path().join("redis_sni.txt");
    let shim = compile_rust_shim(
        &bin_dir,
        "fake_redis_sni",
        &format!(
            r#"
use std::env;
use std::fs;
fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    fs::write(r"{}", args.join(" ")).unwrap();
    for i in 0..205 {{
        println!("item_{{i}}");
    }}
}}
"#,
            audit.display()
        ),
    );
    let cfg = agent_cfg_db_ops(&dump_dir, true, "");
    let disp = AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        None,
        None,
        Some(shim.to_string_lossy().into_owned()),
        None,
        None,
    );
    let (tx, _rx) = mpsc::channel(4);
    let resp = disp
        .handle_command(
            40,
            AgentCommand::DbQuery(Box::new(DbQueryRequest {
                target: DbTargetSpec {
                    engine: DbEngine::Redis,
                    access_mode: DbAccessMode::HostTcp,
                    container_name: None,
                    host: Some("localhost".to_owned()),
                    port: Some(6379),
                    database: None,
                    redis_db: Some(0),
                    tls_mode: DbTlsMode::Tls,
                },
                credentials: DbConnectionCredentials::default(),
                sql: None,
                redis_command: Some(RedisReadOnlyCommand::SMembers),
                redis_args: vec!["bigset".to_owned()],
            })),
            tx,
        )
        .await;
    match resp {
        AgentResponse::DbQueryResult(out) => {
            assert_eq!(out.row_count, 200);
            assert!(
                out.truncated,
                "exceeding 200 Redis lines must set truncated = true"
            );
        }
        other => panic!("expected truncated Redis DbQueryResult, got {other:?}"),
    }
    let seen = fs::read_to_string(&audit).unwrap();
    assert!(
        seen.contains("-h 127.0.0.1"),
        "HostTcp must pin resolved IP: {seen}"
    );
    assert!(
        seen.contains("--tls --sni localhost"),
        "TLS HostTcp must preserve SNI: {seen}"
    );
}
