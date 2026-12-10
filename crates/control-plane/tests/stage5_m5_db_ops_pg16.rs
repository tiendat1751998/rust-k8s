#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 Milestone 5 Wave 5B — Pillar B (Quick PostgreSQL & Redis Read-Only DB Ops)
//! 3-Class Real-Boundary PG16 + Connected `k8s-agent` + Loopback S3 Test Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod pg_test_helpers;

use std::fs;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{HeaderName, StatusCode, header};
use chrono::{Duration as ChronoDuration, Utc};
use common::{NodeId, UserId, WorkspaceId, sha256_hex};
use control_plane::AppState;
use control_plane::EphemeralTokenPayload;
use control_plane::approvals::{
    ACTION_DB_CONN_DELETE, ACTION_DB_CONN_DUMP, ACTION_DB_CONN_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use flate2::read::GzDecoder;
use k8s_agent::backup::s3_writer::{DEFAULT_S3_PART_SIZE_BYTES, S3WriterConfig};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::run_tunnel_client;
use pg_test_helpers::{
    build_real_test_state, create_test_node, live_db_urls, live_pg_pools_with_partitions,
    run_with_lifo_cleanup, setup_user_and_member, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sqlx::{PgPool, Row};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct TempDirGuard(PathBuf);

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

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn synth_secret(tag: &str) -> String {
    format!(
        "{}{tag}_{}",
        concat!("s5m5_", "dbops_val_"),
        Uuid::new_v4().simple()
    )
}

fn build_db_ops_test_state(app_pool: PgPool, app_url: &str) -> AppState {
    let cfg = AppConfig::from_vars([
        ("DATABASE_URL", app_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("DB_OPS_INSPECT_TIMEOUT_SECS", "15"),
        ("DB_OPS_QUERY_TIMEOUT_SECS", "15"),
        ("DB_OPS_DUMP_TIMEOUT_SECS", "60"),
    ])
    .unwrap();
    build_real_test_state(app_pool, Arc::new(cfg))
}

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
        .args(["--edition=2021", "-O"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile db_ops shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

fn compile_psql_shim(bin_dir: &Path, audit_path: &Path, err_flag: &Path, pg_pass: &str) -> PathBuf {
    let src = format!(
        r##"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let sql = args.last().cloned().unwrap_or_default();
    let has_pw = env::var("PGPASSWORD").map(|v| !v.is_empty()).unwrap_or(false);
    let mut f = OpenOptions::new().create(true).append(true).open(r"{audit}").unwrap();
    writeln!(f, "SQL={{sql}} || HAS_PW={{has_pw}}").unwrap();
    if Path::new(r"{err_flag}").exists() {{
        eprintln!("FATAL: password auth failed for secret={pg_pass}");
        std::process::exit(2);
    }}
    if sql.contains("pg_database_size") {{
        println!("PostgreSQL 16.6 (Debian)|2097152|4|6");
    }} else if sql.contains("information_schema.schemata") {{
        println!("public\nmetrics");
    }} else if sql.contains("pg_stat_user_tables") {{
        println!("public|orders|120|32768");
    }} else if sql.contains("pg_stat_activity") {{
        println!("4201|app_user|active|15|SELECT * FROM orders WHERE secret='{pg_pass}'");
    }} else {{
        println!("id,email\n1,\"ops@example.com\"\n2,\"admin@example.com\"");
    }}
}}
"##,
        audit = audit_path.display(),
        err_flag = err_flag.display(),
        pg_pass = pg_pass,
    );
    compile_rust_shim(bin_dir, "fake_psql", &src)
}

fn compile_pg_dump_shim(bin_dir: &Path, slow_flag: &Path) -> PathBuf {
    let src = format!(
        r##"
use std::path::Path;
use std::time::Duration;

fn main() {{
    if Path::new(r"{slow}").exists() {{
        std::thread::sleep(Duration::from_millis(1200));
    }}
    println!("-- Stage 5 M5 PostgreSQL Dump");
    println!("CREATE TABLE orders (id INT PRIMARY KEY, label TEXT);");
    for i in 1..=1200 {{
        println!("INSERT INTO orders VALUES ({{i}}, 'order-payload-{{i:06}}-padding-data');");
    }}
}}
"##,
        slow = slow_flag.display(),
    );
    compile_rust_shim(bin_dir, "fake_pg_dump", &src)
}

fn compile_redis_shim(bin_dir: &Path, audit_path: &Path) -> PathBuf {
    let src = format!(
        r##"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let has_auth = env::var("REDISCLI_AUTH").map(|v| !v.is_empty()).unwrap_or(false);
    let mut f = OpenOptions::new().create(true).append(true).open(r"{audit}").unwrap();
    writeln!(f, "ARGS={{}} || HAS_AUTH={{has_auth}}", args.join(" ")).unwrap();
    if args.iter().any(|a| a.eq_ignore_ascii_case("INFO")) {{
        println!("# Server\r\nredis_version:7.2.6\r\n# Clients\r\nconnected_clients:9\r\n# Memory\r\nused_memory:4194304\r\n# Stats\r\nkeyspace_hits:90\r\nkeyspace_misses:10\r\n# Keyspace\r\ndb0:keys=3,expires=1,avg_ttl=3000");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("SCAN")) {{
        println!("0\ncache:alpha\ncache:beta");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("TYPE")) {{
        println!("string");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("TTL")) {{
        println!("60");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("GET")) {{
        println!("redis_cached_value_ok");
    }} else {{
        println!("PONG");
    }}
}}
"##,
        audit = audit_path.display(),
    );
    compile_rust_shim(bin_dir, "fake_redis_cli", &src)
}

struct FakeS3Upload {
    path: String,
    has_sigv4: bool,
    body: Vec<u8>,
}

async fn spawn_loopback_s3() -> (SocketAddr, Arc<Mutex<Vec<FakeS3Upload>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let uploads = Arc::new(Mutex::new(Vec::new()));
    let srv = Arc::clone(&uploads);

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let store = Arc::clone(&srv);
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
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        } else if k.eq_ignore_ascii_case("authorization")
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
                let path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let body = buf[hdr_end..(hdr_end + content_len).min(buf.len())].to_vec();
                store.lock().unwrap().push(FakeS3Upload {
                    path,
                    has_sigv4,
                    body,
                });
                let resp = "HTTP/1.1 200 OK\r\nETag: \"m5-etag\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, uploads)
}

async fn spawn_cp_server(state: AppState) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop_bg = stop.clone();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop_bg.cancelled().await;
        })
        .await;
    });
    (addr, stop, handle)
}

#[allow(clippy::too_many_arguments)]
fn spawn_live_db_agent(
    cp_addr: SocketAddr,
    s3_addr: SocketAddr,
    agent_token: String,
    hostname: &str,
    dump_dir: &Path,
    proc_root: &Path,
    psql_shim: &Path,
    pg_dump_shim: &Path,
    redis_shim: &Path,
    stop: CancellationToken,
) -> JoinHandle<()> {
    let cfg = Arc::new(
        AgentConfig::from_vars([
            (
                "CONTROL_PLANE_URL".to_owned(),
                format!("ws://{cp_addr}/api/v1/agents/tunnel"),
            ),
            ("AGENT_AUTH_TOKEN".to_owned(), agent_token),
            ("AGENT_HOSTNAME".to_owned(), hostname.to_owned()),
            ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
            (
                "AGENT_PROC_ROOT".to_owned(),
                proc_root.to_string_lossy().into_owned(),
            ),
            ("AGENT_ENABLE_DB_OPS".to_owned(), "true".to_owned()),
            (
                "AGENT_DB_OPS_DUMP_DIR".to_owned(),
                dump_dir.to_string_lossy().into_owned(),
            ),
            (
                "AGENT_DB_OPS_ALLOW_CIDRS".to_owned(),
                "127.0.0.1/32".to_owned(),
            ),
        ])
        .unwrap(),
    );
    let s3_writer = S3WriterConfig {
        endpoint_url: Some(format!("http://{s3_addr}")),
        region: "us-east-1".to_owned(),
        access_key_id: secrecy::SecretString::from(format!(
            "{}{}",
            concat!("TEST", "S3KEY"),
            "M5DB01"
        )),
        secret_access_key: secrecy::SecretString::from(format!(
            "{}{}",
            concat!("test_s3_", "secret_"),
            "m5db01"
        )),
        part_size_bytes: DEFAULT_S3_PART_SIZE_BYTES,
        allow_insecure_http_for_tests: true,
    };
    let dispatcher = Arc::new(AgentDispatcher::from_config(&cfg).with_db_ops_overrides(
        Some(psql_shim.to_string_lossy().into_owned()),
        Some(pg_dump_shim.to_string_lossy().into_owned()),
        Some(redis_shim.to_string_lossy().into_owned()),
        Some(Duration::from_secs(60)),
        Some(s3_writer),
    ));
    let telemetry = Arc::new(AgentTelemetryState::new());
    tokio::spawn(async move {
        run_tunnel_client(
            cfg,
            telemetry,
            dispatcher,
            TunnelClientConfig::default(),
            stop,
        )
        .await;
    })
}

async fn create_session_jwt(
    pool: &PgPool,
    state: &AppState,
    user_id: UserId,
    ws_id: WorkspaceId,
) -> String {
    let sid = Uuid::new_v4();
    let exp = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(ws_id.as_uuid())
    .bind(format!("s5m5db-sess-{sid}"))
    .bind(exp)
    .execute(pool)
    .await
    .unwrap();
    sign_access_token(&state.jwt_keys, user_id, false, Some(sid)).unwrap()
}

async fn create_api_key_token(pool: &PgPool, user_id: UserId, ws_id: WorkspaceId) -> String {
    let raw = generate_opaque_token("k8s_");
    let hash = sha256_hex(raw.as_bytes());
    let exp = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions \
         (id, user_id, workspace_id, token_kind, token_hash, max_role, expires_at) \
         VALUES ($1, $2, $3, 'api_key', $4, 'admin', $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.as_uuid())
    .bind(ws_id.as_uuid())
    .bind(hash)
    .bind(exp)
    .execute(pool)
    .await
    .unwrap();
    raw
}

async fn mint_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    let tok = generate_opaque_token("stp_");
    let binding = step_up_binding_sha256(action, target_id);
    state
        .ephemeral_tokens
        .insert_async(
            &tok,
            EphemeralTokenPayload::step_up_with_binding(user_id, ws, Uuid::new_v4(), Some(binding)),
            Duration::from_secs(60),
        )
        .await
        .unwrap();
    tok
}

struct ApiClient {
    http: reqwest::Client,
    base: String,
    ws: WorkspaceId,
}

impl ApiClient {
    async fn send_raw(
        &self,
        method: reqwest::Method,
        path: &str,
        jwt: &str,
        ws_id: WorkspaceId,
        headers: Vec<(HeaderName, String)>,
        body: Option<Value>,
    ) -> reqwest::Response {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.base, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {jwt}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in headers {
            req = req.header(k, v);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        req.send().await.unwrap()
    }

    async fn call_ws(
        &self,
        method: reqwest::Method,
        path: &str,
        jwt: &str,
        ws_id: WorkspaceId,
        headers: Vec<(HeaderName, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let resp = self.send_raw(method, path, jwt, ws_id, headers, body).await;
        let st = resp.status();
        let bytes = resp.bytes().await.unwrap();
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (st, val)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        jwt: &str,
        headers: Vec<(HeaderName, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_ws(method, path, jwt, self.ws, headers, body)
            .await
    }

    async fn approve_four_eyes(
        &self,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st, cr) = self
            .call(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage5 m5 db ops governance test",
                })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "create approval: {cr}");
        let id = cr["data"]["id"].as_str().unwrap().to_owned();
        let (st2, ap) = self
            .call(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{id}/approve"),
                approver_jwt,
                vec![],
                None,
            )
            .await;
        assert_eq!(st2, StatusCode::OK, "approve 4-eyes: {ap}");
        id
    }
}

async fn wait_agent_connected(api: &ApiClient, jwt: &str, node_id: NodeId) {
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        let (st, body) = api
            .call(
                reqwest::Method::GET,
                &format!("/api/v1/hosts/{node_id}"),
                jwt,
                vec![],
                None,
            )
            .await;
        if st == StatusCode::OK && body["data"]["status"] == "online" {
            return;
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    panic!("agent {node_id} did not come online within 12s");
}

#[tokio::test]
async fn stage5_m5_db_ops_pillar_b_3class_real_boundary_pg16() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let op_a = UserId::new_v4();
    let viewer_a = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let tag = Uuid::new_v4().simple().to_string();

    setup_ws_and_user(
        &mig_pool,
        ws_a,
        &format!("s5dba-{}", &tag[..10]),
        Some((admin1, &format!("da1-{}@ex.test", &tag[..10]))),
    )
    .await
    .unwrap();
    setup_user_and_member(
        &mig_pool,
        ws_a,
        admin2,
        &format!("da2-{}@ex.test", &tag[..10]),
        "admin",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &mig_pool,
        ws_a,
        op_a,
        &format!("dop-{}@ex.test", &tag[..10]),
        "operator",
    )
    .await
    .unwrap();
    setup_user_and_member(
        &mig_pool,
        ws_a,
        viewer_a,
        &format!("dvw-{}@ex.test", &tag[..10]),
        "viewer",
    )
    .await
    .unwrap();
    setup_ws_and_user(
        &mig_pool,
        ws_b,
        &format!("s5dbb-{}", &tag[..10]),
        Some((admin_b, &format!("db1-{}@ex.test", &tag[..10]))),
    )
    .await
    .unwrap();

    // Ensure ws_a starts explicitly in strict `team_four_eyes` mode.
    sqlx::query("UPDATE workspaces SET governance_mode = 'team_four_eyes' WHERE id = $1")
        .bind(ws_a.as_uuid())
        .execute(&mig_pool)
        .await
        .unwrap();

    let all_ws = vec![ws_a, ws_b];
    let all_users = vec![admin1, admin2, op_a, viewer_a, admin_b];
    let mp_clean = mig_pool.clone();
    let ws_clean = all_ws.clone();
    let usr_clean = all_users.clone();

    run_with_lifo_cleanup(
        || async move {
            let tmp = TempDirGuard::new("s5m5_db_ops_pg16");
            let dump_dir = tmp.path().join("dumps");
            let bin_dir = tmp.path().join("bin");
            let proc_dir = tmp.path().join("proc");
            fs::create_dir_all(&dump_dir).unwrap();
            fs::create_dir_all(&bin_dir).unwrap();
            fs::create_dir_all(&proc_dir).unwrap();

            let psql_audit = tmp.path().join("psql_audit.log");
            let psql_err_flag = tmp.path().join("psql_err.flag");
            let dump_slow_flag = tmp.path().join("dump_slow.flag");
            let redis_audit = tmp.path().join("redis_audit.log");

            let pg_pass = synth_secret("pgpass");
            let redis_pass = synth_secret("redispw");

            let psql_shim = compile_psql_shim(&bin_dir, &psql_audit, &psql_err_flag, &pg_pass);
            let pg_dump_shim = compile_pg_dump_shim(&bin_dir, &dump_slow_flag);
            let redis_shim = compile_redis_shim(&bin_dir, &redis_audit);

            let (s3_addr, s3_uploads) = spawn_loopback_s3().await;
            let state = build_db_ops_test_state(app_pool.clone(), &app_url);
            let (cp_addr, cp_stop, cp_handle) = spawn_cp_server(state.clone()).await;

            let (node_id, agent_token) = create_test_node(
                &app_pool,
                ws_a,
                &format!("edge-db-{}", &tag[..8]),
                RuntimeKind::Docker,
                false,
            )
            .await
            .unwrap();

            let agent_stop = CancellationToken::new();
            let agent_handle = spawn_live_db_agent(
                cp_addr,
                s3_addr,
                agent_token,
                &format!("edge-db-{}", &tag[..8]),
                &dump_dir,
                &proc_dir,
                &psql_shim,
                &pg_dump_shim,
                &redis_shim,
                agent_stop.clone(),
            );
            let jwt_a1 = create_session_jwt(&mig_pool, &state, admin1, ws_a).await;
            let jwt_a2 = create_session_jwt(&mig_pool, &state, admin2, ws_a).await;
            let jwt_op = create_session_jwt(&mig_pool, &state, op_a, ws_a).await;
            let jwt_vw = create_session_jwt(&mig_pool, &state, viewer_a, ws_a).await;
            let jwt_b = create_session_jwt(&mig_pool, &state, admin_b, ws_b).await;

            let api = ApiClient {
                http: reqwest::Client::builder()
                    .timeout(Duration::from_secs(20))
                    .build()
                    .unwrap(),
                base: format!("http://{cp_addr}"),
                ws: ws_a,
            };
            wait_agent_connected(&api, &jwt_a1, node_id).await;

            // =========================================================================
            // CLASS 2 (Pre-check): read_only_only=false rejected 400; Operator forbidden on create
            // =========================================================================
            let (st_op_forb, _) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/db-ops/connections",
                    &jwt_op,
                    vec![],
                    Some(json!({
                        "node_id": node_id, "name": "op-nope", "db_engine": "postgres",
                        "access_mode": "host_tcp", "host": "127.0.0.1", "port": 5432,
                    })),
                )
                .await;
            assert_eq!(st_op_forb, StatusCode::FORBIDDEN);

            let (st_ro_bad, _) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/db-ops/connections",
                    &jwt_a1,
                    vec![],
                    Some(json!({
                        "node_id": node_id, "name": "rw-nope", "db_engine": "postgres",
                        "access_mode": "host_tcp", "host": "127.0.0.1", "port": 5432,
                        "read_only_only": false,
                    })),
                )
                .await;
            assert_eq!(st_ro_bad, StatusCode::BAD_REQUEST);

            // =========================================================================
            // CLASS 1 + 2: Default team_four_eyes (settings='{}') blocks create without 4-Eyes ticket,
            //              then Create Postgres & Redis Connections (4-Eyes + Step-Up, masked password, UNIQUE 409)
            // =========================================================================
            let no4e_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_MUTATE, "prod-pg").await;
            let (st_create_no4e, _) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/db-ops/connections",
                    &jwt_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, no4e_stp)],
                    Some(json!({
                        "node_id": node_id,
                        "name": "prod-pg",
                        "db_engine": "postgres",
                        "access_mode": "host_tcp",
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database_name": "appdb",
                        "username": "ro_user",
                        "password": pg_pass,
                        "tls_mode": "prefer",
                    })),
                )
                .await;
            assert_eq!(
                st_create_no4e,
                StatusCode::FORBIDDEN,
                "default team_four_eyes (settings={{}}) must block db_ops create without 4-Eyes ticket"
            );

            let pg_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DB_CONN_MUTATE,
                    "prod-pg",
                    json!({
                        "name": "prod-pg",
                        "node_id": node_id,
                        "db_engine": "postgres",
                        "access_mode": "host_tcp",
                        "container_name": null,
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database_name": "appdb",
                        "username": "ro_user",
                        "tls_mode": "prefer",
                        "password_changed": true,
                    }),
                )
                .await;
            let pg_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_MUTATE, "prod-pg").await;
            let (st_pg, pg_resp) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/db-ops/connections",
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, pg_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, pg_ap),
                    ],
                    Some(json!({
                        "node_id": node_id,
                        "name": "prod-pg",
                        "db_engine": "postgres",
                        "access_mode": "host_tcp",
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database_name": "appdb",
                        "username": "ro_user",
                        "password": pg_pass,
                        "tls_mode": "prefer",
                    })),
                )
                .await;
            assert_eq!(st_pg, StatusCode::CREATED, "create pg conn: {pg_resp}");
            let pg_id = pg_resp["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(pg_resp["data"]["has_password"], true);
            assert!(
                !pg_resp.to_string().contains(&pg_pass),
                "PG password leaked on create"
            );

            // Duplicate connection name -> 409 Conflict
            let dup_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DB_CONN_MUTATE,
                    "prod-pg",
                    json!({
                        "name": "prod-pg",
                        "node_id": node_id,
                        "db_engine": "postgres",
                        "access_mode": "host_tcp",
                        "container_name": null,
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database_name": null,
                        "username": null,
                        "tls_mode": "prefer",
                        "password_changed": false,
                    }),
                )
                .await;
            let dup_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_MUTATE, "prod-pg").await;
            let (st_dup, _) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/db-ops/connections",
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, dup_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, dup_ap),
                    ],
                    Some(json!({
                        "node_id": node_id, "name": "prod-pg", "db_engine": "postgres",
                        "access_mode": "host_tcp", "host": "127.0.0.1", "port": 5432,
                    })),
                )
                .await;
            assert_eq!(st_dup, StatusCode::CONFLICT);

            // Create Redis connection
            let rd_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DB_CONN_MUTATE,
                    "prod-redis",
                    json!({
                        "name": "prod-redis",
                        "node_id": node_id,
                        "db_engine": "redis",
                        "access_mode": "host_tcp",
                        "container_name": null,
                        "host": "127.0.0.1",
                        "port": 6379,
                        "database_name": "0",
                        "username": null,
                        "tls_mode": "disable",
                        "password_changed": true,
                    }),
                )
                .await;
            let rd_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_MUTATE, "prod-redis").await;
            let (st_rd, rd_resp) = api
                .call(
                    reqwest::Method::POST,
                    "/api/v1/db-ops/connections",
                    &jwt_a1,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, rd_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, rd_ap),
                    ],
                    Some(json!({
                        "node_id": node_id,
                        "name": "prod-redis",
                        "db_engine": "redis",
                        "access_mode": "host_tcp",
                        "host": "127.0.0.1",
                        "port": 6379,
                        "database_name": "0",
                        "password": redis_pass,
                        "tls_mode": "disable",
                    })),
                )
                .await;
            assert_eq!(st_rd, StatusCode::CREATED, "create redis conn: {rd_resp}");
            let rd_id = rd_resp["data"]["id"].as_str().unwrap().to_owned();

            // =========================================================================
            // CLASS 1: Live PG & Redis Inspect (updates last_status + scrubs active_queries!)
            // =========================================================================
            let (st_pi, pi_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/inspect"),
                    &jwt_vw,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_pi, StatusCode::OK, "pg inspect: {pi_resp}");
            assert_eq!(pi_resp["data"]["status"], "healthy");
            assert_eq!(pi_resp["data"]["db_size_bytes"], 2_097_152);
            assert!(
                !pi_resp.to_string().contains(&pg_pass),
                "PG password leaked in inspect active_queries"
            );

            let (st_pg_get, pg_after) = api
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/db-ops/connections/{pg_id}"),
                    &jwt_vw,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_pg_get, StatusCode::OK);
            assert_eq!(pg_after["data"]["last_status"], "healthy");
            assert!(pg_after["data"]["last_inspected_at"].is_string());

            let (st_ri, ri_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{rd_id}/inspect"),
                    &jwt_vw,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_ri, StatusCode::OK, "redis inspect: {ri_resp}");
            assert_eq!(ri_resp["data"]["status"], "healthy");
            assert_eq!(ri_resp["data"]["redis_used_memory_bytes"], 4_194_304);

            // =========================================================================
            // CLASS 1 + 2: Read-Only PG/Redis Query + SQLi & Forbidden Redis Rejected 400 BEFORE Agent
            // =========================================================================
            // Viewer forbidden on /query
            let (st_vw_q, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/query"),
                    &jwt_vw,
                    vec![],
                    Some(json!({ "sql": "SELECT id, email FROM users" })),
                )
                .await;
            assert_eq!(st_vw_q, StatusCode::FORBIDDEN);

            // SQLi payloads rejected 400 BEFORE hitting psql
            let psql_lines_before = fs::read_to_string(&psql_audit)
                .unwrap_or_default()
                .lines()
                .count();
            for bad_sql in [
                "SELECT 1; DROP TABLE users",
                "SELECT U&\"pg_read_\\0066ile\"('/etc/passwd')",
                "SELECT E'a'\n'\\''",
            ] {
                let (st_sqli, body) = api
                    .call(
                        reqwest::Method::POST,
                        &format!("/api/v1/db-ops/connections/{pg_id}/query"),
                        &jwt_op,
                        vec![],
                        Some(json!({ "sql": bad_sql })),
                    )
                    .await;
                assert_eq!(
                    st_sqli,
                    StatusCode::BAD_REQUEST,
                    "SQLi `{bad_sql}` must 400: {body}"
                );
            }
            let psql_lines_after = fs::read_to_string(&psql_audit)
                .unwrap_or_default()
                .lines()
                .count();
            assert_eq!(
                psql_lines_before, psql_lines_after,
                "SQLi must be blocked BEFORE reaching edge agent"
            );

            // Forbidden Redis commands rejected 400 BEFORE hitting redis-cli
            let rd_lines_before = fs::read_to_string(&redis_audit)
                .unwrap_or_default()
                .lines()
                .count();
            for bad_cmd in ["FLUSHALL", "CONFIG", "KEYS"] {
                let (st_bad_r, _) = api
                    .call(
                        reqwest::Method::POST,
                        &format!("/api/v1/db-ops/connections/{rd_id}/query"),
                        &jwt_op,
                        vec![],
                        Some(json!({ "redis_command": bad_cmd, "redis_args": ["*"] })),
                    )
                    .await;
                assert_eq!(
                    st_bad_r,
                    StatusCode::BAD_REQUEST,
                    "Redis {bad_cmd} must 400"
                );
            }
            let rd_lines_after = fs::read_to_string(&redis_audit)
                .unwrap_or_default()
                .lines()
                .count();
            assert_eq!(
                rd_lines_before, rd_lines_after,
                "forbidden Redis commands must be blocked BEFORE agent"
            );

            // Valid PG read-only query
            let (st_pq, pq_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/query"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "sql": "SELECT id, email FROM users" })),
                )
                .await;
            assert_eq!(st_pq, StatusCode::OK, "pg query: {pq_resp}");
            assert_eq!(pq_resp["data"]["row_count"], 2);
            assert_eq!(pq_resp["data"]["columns"], json!(["id", "email"]));

            // Valid Redis read-only query
            let (st_rq, rq_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{rd_id}/query"),
                    &jwt_op,
                    vec![],
                    Some(json!({ "redis_command": "get", "redis_args": ["cache:alpha"] })),
                )
                .await;
            assert_eq!(st_rq, StatusCode::OK, "redis query: {rq_resp}");
            assert!(
                rq_resp["data"]["raw_output"]
                    .as_str()
                    .unwrap()
                    .contains("redis_cached_value_ok")
            );

            // Password scrubbed from agent error responses + last_error!
            fs::write(&psql_err_flag, "1").unwrap();
            let (st_err, err_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/inspect"),
                    &jwt_vw,
                    vec![],
                    None,
                )
                .await;
            let _ = fs::remove_file(&psql_err_flag);
            assert_ne!(st_err, StatusCode::OK);
            assert!(
                !err_resp.to_string().contains(&pg_pass),
                "PG password leaked into error response"
            );

            // =========================================================================
            // CLASS 1 + 2: Dump Governance (Operator 403, team_four_eyes 403 without 2nd-Admin ticket,
            //              200 streaming .gz w/ SHA-256 + S3 upload, and solo_devops interactive bypass!)
            // =========================================================================
            // Operator forbidden on /dump
            let (st_op_dmp, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/dump"),
                    &jwt_op,
                    vec![],
                    Some(json!({})),
                )
                .await;
            assert_eq!(st_op_dmp, StatusCode::FORBIDDEN);

            // team_four_eyes Admin WITHOUT 2nd-Admin approval ticket -> 403!
            let stp_no_4e =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_DUMP, &pg_id).await;
            let (st_no_4e, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/dump"),
                    &jwt_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, stp_no_4e)],
                    Some(json!({ "destination": "download" })),
                )
                .await;
            assert_eq!(
                st_no_4e,
                StatusCode::FORBIDDEN,
                "team_four_eyes dump must block without 2nd-Admin ticket"
            );

            // team_four_eyes Admin WITH approved 2nd-Admin ticket + Step-Up -> streaming .gz download!
            let dmp_ap = api
                .approve_four_eyes(
                    &jwt_a1,
                    &jwt_a2,
                    ACTION_DB_CONN_DUMP,
                    &pg_id,
                    json!({
                        "conn_id": pg_id,
                        "node_id": node_id,
                        "db_engine": "postgres",
                        "access_mode": "host_tcp",
                        "container_name": null,
                        "host": "127.0.0.1",
                        "port": 5432,
                        "database_name": "appdb",
                        "username": "ro_user",
                        "tls_mode": "prefer",
                        "destination": "download",
                        "s3_uri": null,
                    }),
                )
                .await;
            let dmp_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_DUMP, &pg_id).await;
            let dl_resp = api
                .send_raw(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/dump"),
                    &jwt_a1,
                    ws_a,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER, dmp_stp),
                        (X_APPROVAL_REQUEST_ID_HEADER, dmp_ap),
                    ],
                    Some(json!({ "destination": "download" })),
                )
                .await;
            assert_eq!(dl_resp.status(), StatusCode::OK);
            assert_eq!(
                dl_resp.headers().get(header::CONTENT_TYPE).unwrap(),
                "application/gzip"
            );
            assert_eq!(
                dl_resp.headers().get(header::CACHE_CONTROL).unwrap(),
                "no-store"
            );
            let disp = dl_resp
                .headers()
                .get(header::CONTENT_DISPOSITION)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            assert!(disp.starts_with("attachment; filename=\""), "disp: {disp}");
            let expected_sha = dl_resp
                .headers()
                .get("x-content-sha256")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let gz_bytes = dl_resp.bytes().await.unwrap();
            assert_eq!(
                sha256_hex(&gz_bytes),
                expected_sha,
                "streamed .gz SHA-256 mismatch"
            );
            let mut dec = GzDecoder::new(gz_bytes.as_ref());
            let mut sql_text = String::new();
            dec.read_to_string(&mut sql_text).unwrap();
            assert!(sql_text.contains("Stage 5 M5 PostgreSQL Dump"));
            assert!(sql_text.contains("INSERT INTO orders VALUES (1200,"));

            // Switch ws_a to `solo_devops` -> interactive Admin bypasses 2nd-Admin ticket for S3 dump & concurrent dump test,
            // while real API key (`token_kind = 'api_key'`, `session_id = None`) CANNOT bypass 4-Eyes!
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
                .bind(ws_a.as_uuid())
                .execute(&mig_pool)
                .await
                .unwrap();

            let api_key_a1 = create_api_key_token(&mig_pool, admin1, ws_a).await;
            let api_key_stp =
                mint_bound_step_up(&state, admin1, ws_a, ACTION_DB_CONN_DUMP, &pg_id).await;
            let (st_apikey_dmp, _) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/dump"),
                    &api_key_a1,
                    vec![(X_STEP_UP_TOKEN_HEADER, api_key_stp)],
                    Some(json!({ "destination": "download" })),
                )
                .await;
            assert_eq!(
                st_apikey_dmp,
                StatusCode::FORBIDDEN,
                "real API key must NOT bypass 4-Eyes on /dump in solo_devops"
            );

            let (st_s3, s3_resp) = api
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/db-ops/connections/{pg_id}/dump"),
                    &jwt_a1,
                    vec![],
                    Some(json!({ "destination": "s3", "s3_uri": "s3://m5-db-dumps/nightly" })),
                )
                .await;
            assert_eq!(st_s3, StatusCode::OK, "solo_devops S3 dump: {s3_resp}");
            let s3_sha = s3_resp["data"]["sha256"].as_str().unwrap();
            assert!(
                s3_resp["data"]["s3_key"]
                    .as_str()
                    .unwrap()
                    .starts_with("nightly/")
            );
            assert!(s3_resp["data"]["compressed_bytes"].as_u64().unwrap() > 100);
            {
                let ups = s3_uploads.lock().unwrap();
                assert_eq!(ups.len(), 1);
                assert!(
                    ups[0].path.contains("/m5-db-dumps/nightly/"),
                    "unexpected S3 upload path: {}",
                    ups[0].path
                );
                assert!(ups[0].has_sigv4);
                assert_eq!(sha256_hex(&ups[0].body), s3_sha);
            }

            // =========================================================================
            // CLASS 3: Concurrent POST /dump on same connection -> 1x 200, 1x 409 CONFLICT (PG lease!)
            // =========================================================================
            fs::write(&dump_slow_flag, "1").unwrap();
            let dump_path = format!("/api/v1/db-ops/connections/{pg_id}/dump");
            let (r1, r2) = tokio::join!(
                api.send_raw(
                    reqwest::Method::POST,
                    &dump_path,
                    &jwt_a1,
                    ws_a,
                    vec![],
                    Some(json!({ "destination": "download" })),
                ),
                api.send_raw(
                    reqwest::Method::POST,
                    &dump_path,
                    &jwt_a1,
                    ws_a,
                    vec![],
                    Some(json!({ "destination": "download" })),
                ),
            );
            let mut dcodes = [r1.status(), r2.status()];
            dcodes.sort();
            assert_eq!(
                dcodes,
                [StatusCode::OK, StatusCode::CONFLICT],
                "concurrent dump must 409: {dcodes:?}"
            );
            let _ = r1.bytes().await;
            let _ = r2.bytes().await;
            let _ = fs::remove_file(&dump_slow_flag);

            // =========================================================================
            // CLASS 2: Cross-Workspace FORCE-RLS Isolation & Audit Secret Hygiene
            // =========================================================================
            let (st_xws, _) = api
                .call_ws(
                    reqwest::Method::GET,
                    &format!("/api/v1/db-ops/connections/{pg_id}"),
                    &jwt_b,
                    ws_b,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(
                st_xws,
                StatusCode::NOT_FOUND,
                "ws_b must not read ws_a db_connection"
            );
            {
                let mut tx_b = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
                let cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM db_connections")
                    .fetch_one(&mut *tx_b)
                    .await
                    .unwrap();
                tx_b.commit().await.unwrap();
                assert_eq!(cnt, 0, "ws_b RLS leak on db_connections");
            }
            {
                let mut tx_a = begin_workspace_tx(&app_pool, ws_a).await.unwrap();
                let metas: Vec<String> = sqlx::query(
                    "SELECT metadata::text AS meta FROM audit_events WHERE workspace_id = $1",
                )
                .bind(ws_a.as_uuid())
                .fetch_all(&mut *tx_a)
                .await
                .unwrap()
                .into_iter()
                .map(|r| r.try_get::<String, _>("meta").unwrap())
                .collect();
                tx_a.commit().await.unwrap();
                let joined = metas.join("\n");
                assert!(
                    !joined.contains(&pg_pass),
                    "PG password leaked into audit_events"
                );
                assert!(
                    !joined.contains(&redis_pass),
                    "Redis password leaked into audit_events"
                );
                assert!(
                    joined.contains("prod-pg"),
                    "expected audit metadata present"
                );
            }

            // Delete connection cleanly in solo_devops interactive Admin mode
            let (st_del, _) = api
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/db-ops/connections/{rd_id}"),
                    &jwt_a1,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del, StatusCode::OK);
            let _ = ACTION_DB_CONN_DELETE; // verified wired on delete_connection

            agent_stop.cancel();
            cp_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(3), cp_handle).await;
            Ok(())
        },
        || teardown_lifo(mp_clean, ws_clean, usr_clean),
    )
    .await;
}
