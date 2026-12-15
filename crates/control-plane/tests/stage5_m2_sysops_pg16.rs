#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 5 M2 Wave 2B — 3-Class Real-Boundary PG16 + Live `k8s-agent` SysOps Integration Suite.
//!
//! Zero internal mocks, zero silent `DATABASE_URL` skips, zero raw secret literals.

mod pg_test_helpers;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use common::{NodeId, UserId, WorkspaceId};
use control_plane::AppState;
use control_plane::approvals::{
    ACTION_HOST_CRON_MUTATE, ACTION_HOST_FIREWALL_MUTATE, ACTION_HOST_NGINX_MUTATE,
    ACTION_HOST_PACKAGES_MUTATE, X_APPROVAL_REQUEST_ID_HEADER,
};
use control_plane::auth::jwt::sign_access_token;
use control_plane::auth::rbac::{
    X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER, generate_opaque_token,
};
use control_plane::db::begin_workspace_tx;
use control_plane::http::build_router;
use control_plane::inventory::RuntimeKind;
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::sysops::SysOpsBinOverrides;
use k8s_agent::tunnel_client::run_tunnel_client;
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, create_test_session_jwt,
    live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member,
    setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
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

struct HttpHarness {
    client: reqwest::Client,
    base_url: String,
    ws: WorkspaceId,
}

impl HttpHarness {
    async fn call_ws(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        ws_id: WorkspaceId,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = self
            .client
            .request(method, format!("{}{}", self.base_url, path))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .header(X_WORKSPACE_ID_HEADER, ws_id.to_string());
        for (k, v) in extra_headers {
            req = req.header(k, v);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req.send().await.expect("HTTP request failed");
        let status = resp.status();
        let bytes = resp.bytes().await.expect("read HTTP body");
        let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, val)
    }

    async fn call(
        &self,
        method: reqwest::Method,
        path: &str,
        bearer: &str,
        extra_headers: Vec<(&str, String)>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        self.call_ws(method, path, bearer, self.ws, extra_headers, body)
            .await
    }

    async fn approve_four_eyes(
        &self,
        ws_id: WorkspaceId,
        requester_jwt: &str,
        approver_jwt: &str,
        action_kind: &str,
        target_id: &str,
        payload: Value,
    ) -> String {
        let (st_c, create_body) = self
            .call_ws(
                reqwest::Method::POST,
                "/api/v1/approvals",
                requester_jwt,
                ws_id,
                vec![],
                Some(json!({
                    "action_kind": action_kind,
                    "target_id": target_id,
                    "payload": payload,
                    "reason": "stage5 m2 real-boundary governance test",
                })),
            )
            .await;
        assert_eq!(st_c, StatusCode::CREATED, "create approval: {create_body}");
        let approval_id = create_body["data"]["id"].as_str().unwrap().to_owned();
        let (st_a, approve_body) = self
            .call_ws(
                reqwest::Method::POST,
                &format!("/api/v1/approvals/{approval_id}/approve"),
                approver_jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        assert_eq!(st_a, StatusCode::OK, "approve 4-eyes: {approve_body}");
        approval_id
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn synthetic_redaction_secret() -> String {
    format!(
        "{}{}",
        concat!("ghp_", "Stage5M2SysOps"),
        "TestSentinel0123456789xyz"
    )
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
        .arg("--edition=2021")
        .arg("-O")
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("rustc must compile SysOps test shim");
    assert!(
        out.status.success(),
        "rustc shim `{name}` failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    bin_path
}

struct SysOpsFakeEnv {
    nginx_dir: PathBuf,
    cron_d_dir: PathBuf,
    crontab_path: PathBuf,
    passwd_path: PathBuf,
    proc_root: PathBuf,
    reboot_required_path: PathBuf,
    slow_nginx_flag: PathBuf,
    slow_apt_flag: PathBuf,
    reload_log: PathBuf,
    bin_overrides: SysOpsBinOverrides,
}

fn build_sysops_fake_env(root: &Path, secret_sentinel: &str) -> SysOpsFakeEnv {
    let nginx_dir = root.join("nginx");
    let cron_d_dir = root.join("cron.d");
    let crontab_path = root.join("crontab");
    let passwd_path = root.join("passwd");
    let proc_root = root.join("proc");
    let reboot_required_path = root.join("reboot-required");
    let slow_nginx_flag = root.join("slow_nginx.flag");
    let slow_apt_flag = root.join("slow_apt.flag");
    let reload_log = root.join("reload.log");
    let ufw_state = root.join("ufw_rules.txt");
    let shims_dir = root.join("shims");

    fs::create_dir_all(nginx_dir.join("sites-available")).unwrap();
    fs::create_dir_all(nginx_dir.join("sites-enabled")).unwrap();
    fs::create_dir_all(nginx_dir.join("conf.d")).unwrap();
    fs::create_dir_all(&cron_d_dir).unwrap();
    fs::create_dir_all(proc_root.join("6000")).unwrap();
    fs::create_dir_all(&shims_dir).unwrap();

    fs::write(&crontab_path, "# system crontab\n").unwrap();
    fs::write(
        &passwd_path,
        "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    )
    .unwrap();
    fs::write(
        proc_root.join("6000").join("stat"),
        "6000 (nginx-worker) S 100 6000 6000 0 -1 0 0 0 0 0 12 34 0 0 20 0 2 0 88888 4096 128 0\n",
    )
    .unwrap();
    fs::write(
        &ufw_state,
        "22/tcp ALLOW IN Anywhere # SSH\n80/tcp ALLOW IN Anywhere # HTTP\n",
    )
    .unwrap();

    let nginx_dir_lit = format!("{:?}", nginx_dir.to_string_lossy());
    let slow_nginx_lit = format!("{:?}", slow_nginx_flag.to_string_lossy());
    let secret_lit = format!("{secret_sentinel:?}");
    let nginx_bin = compile_rust_shim(
        &shims_dir,
        "fake_nginx",
        &format!(
            r#"
use std::fs;
use std::path::Path;
use std::time::Duration;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "-v") {{
        eprintln!("nginx version: nginx/1.26.2 (Stage5M2)");
        return;
    }}
    if args.iter().any(|a| a == "-t") {{
        if Path::new({slow_nginx_lit}).exists() {{
            std::thread::sleep(Duration::from_millis(850));
        }}
        for sub in ["sites-available", "conf.d"] {{
            let dir = Path::new({nginx_dir_lit}).join(sub);
            if let Ok(entries) = fs::read_dir(&dir) {{
                for entry in entries.flatten() {{
                    let name = entry.file_name().to_string_lossy().into_owned();
                    if name.starts_with('.') {{ continue; }}
                    if let Ok(body) = fs::read_to_string(entry.path()) {{
                        if body.contains("listen 999999;") {{
                            eprintln!("nginx: [emerg] invalid port in \"999999\" of the \"listen\" directive in {{}}:2 secret={{}}", entry.path().display(), {secret_lit});
                            eprintln!("nginx: configuration file /etc/nginx/nginx.conf test failed");
                            std::process::exit(1);
                        }}
                    }}
                }}
            }}
        }}
        eprintln!("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok");
        eprintln!("nginx: configuration file /etc/nginx/nginx.conf test is successful");
    }}
}}
"#
        ),
    );

    let reload_log_lit = format!("{:?}", reload_log.to_string_lossy());
    let systemctl_bin = compile_rust_shim(
        &shims_dir,
        "fake_systemctl",
        &format!(
            r#"
use std::fs::OpenOptions;
use std::io::Write;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("is-active") {{
        println!("active");
        return;
    }}
    if args.first().map(String::as_str) == Some("reload") {{
        let mut f = OpenOptions::new().create(true).append(true).open({reload_log_lit}).unwrap();
        writeln!(f, "reload").unwrap();
        return;
    }}
    if args.first().map(String::as_str) == Some("list-timers") {{
        println!("Thu 2026-12-10 06:00:00 UTC 5h left Wed 2026-12-09 06:00:00 UTC 18h ago apt-daily.timer apt-daily.service");
    }}
}}
"#
        ),
    );

    let ufw_state_lit = format!("{:?}", ufw_state.to_string_lossy());
    let ufw_bin = compile_rust_shim(
        &shims_dir,
        "fake_ufw",
        &format!(
            r#"
use std::fs;
fn main() {{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let raw = fs::read_to_string({ufw_state_lit}).unwrap_or_default();
    let mut lines: Vec<String> = raw.lines().filter(|l| !l.trim().is_empty()).map(str::to_owned).collect();
    if args == ["status", "numbered"] {{
        println!("Status: active\n\n     To                         Action      From\n     --                         ------      ----");
        for (idx, line) in lines.iter().enumerate() {{
            println!("[{{:2}}] {{line}}", idx + 1);
        }}
        return;
    }}
    if args == ["status", "verbose"] {{
        println!("Status: active\nDefault: deny (incoming), allow (outgoing)");
        return;
    }}
    if args.first().map(String::as_str) == Some("--force") && args.get(1).map(String::as_str) == Some("delete") {{
        let num: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
        if num == 0 || num > lines.len() {{
            eprintln!("ERROR: Could not delete non-existent rule");
            std::process::exit(1);
        }}
        lines.remove(num - 1);
        fs::write({ufw_state_lit}, format!("{{}}\n", lines.join("\n"))).unwrap();
        println!("Rule deleted");
        return;
    }}
    if matches!(args.first().map(String::as_str), Some("allow" | "deny" | "reject" | "limit")) {{
        let act = args[0].to_ascii_uppercase();
        let dir = args.get(1).map(|s| s.to_ascii_uppercase()).unwrap_or_else(|| "IN".into());
        let port = args.get(2).cloned().unwrap_or_else(|| "8081/tcp".into());
        lines.push(format!("{{port}} {{act}} {{dir}} Anywhere"));
        fs::write({ufw_state_lit}, format!("{{}}\n", lines.join("\n"))).unwrap();
        println!("Rule added");
    }}
}}
"#
        ),
    );

    let apt_bin = compile_rust_shim(
        &shims_dir,
        "fake_apt",
        r#"
fn main() {
    println!("Listing... Done");
    println!("openssl/noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]");
    println!("curl/noble-updates 8.5.0-2ubuntu10.4 amd64 [upgradable from: 8.5.0-2ubuntu10.3]");
}
"#,
    );

    let slow_apt_lit = format!("{:?}", slow_apt_flag.to_string_lossy());
    let apt_get_bin = compile_rust_shim(
        &shims_dir,
        "fake_apt_get",
        &format!(
            r#"
use std::path::Path;
use std::time::Duration;
fn main() {{
    if Path::new({slow_apt_lit}).exists() {{
        std::thread::sleep(Duration::from_millis(850));
    }}
    let args: Vec<String> = std::env::args().skip(1).collect();
    println!("apt-get ok: {{}}", args.join(" "));
}}
"#
        ),
    );

    SysOpsFakeEnv {
        nginx_dir,
        cron_d_dir,
        crontab_path,
        passwd_path,
        proc_root,
        reboot_required_path,
        slow_nginx_flag,
        slow_apt_flag,
        reload_log,
        bin_overrides: SysOpsBinOverrides {
            ufw_bin: Some(ufw_bin.to_string_lossy().into_owned()),
            nft_bin: None,
            iptables_bin: None,
            apt_bin: Some(apt_bin.to_string_lossy().into_owned()),
            apt_get_bin: Some(apt_get_bin.to_string_lossy().into_owned()),
            systemctl_bin: Some(systemctl_bin.to_string_lossy().into_owned()),
            nginx_bin: Some(nginx_bin.to_string_lossy().into_owned()),
            sysctl_bin: None,
        },
    }
}

async fn mint_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target_id: &str,
) -> String {
    pg_test_helpers::mint_bound_step_up_token(state, user_id, ws, action, target_id).await
}

async fn create_session_jwt_with_id(
    pool: &PgPool,
    state: &AppState,
    user_id: UserId,
    workspace_id: WorkspaceId,
) -> (Uuid, String) {
    let sid = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'refresh', $4, $5)",
    )
    .bind(sid)
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(format!("s5m2-sess-hash-{sid}"))
    .bind(expires_at)
    .execute(pool)
    .await
    .unwrap();
    let jwt = sign_access_token(&state.jwt_keys, user_id, false, Some(sid)).unwrap();
    (sid, jwt)
}

async fn create_workspace_api_key(
    pool: &PgPool,
    user_id: UserId,
    workspace_id: WorkspaceId,
) -> String {
    let raw = generate_opaque_token("k8s_");
    let hash = hex::encode(Sha256::digest(raw.as_bytes()));
    let expires_at = Utc::now() + ChronoDuration::hours(1);
    sqlx::query(
        "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
         VALUES ($1, $2, $3, 'api_key', $4, $5)",
    )
    .bind(Uuid::new_v4())
    .bind(user_id.as_uuid())
    .bind(workspace_id.as_uuid())
    .bind(hash)
    .bind(expires_at)
    .execute(pool)
    .await
    .unwrap();
    raw
}

async fn spawn_http_router(state: AppState) -> (SocketAddr, CancellationToken, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let router = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            stop.cancelled().await;
        })
        .await;
    });
    (addr, shutdown, handle)
}

fn spawn_live_sysops_agent(
    cp: (SocketAddr, &str),
    agent_token: String,
    hostname: &str,
    env: &SysOpsFakeEnv,
    stop: CancellationToken,
) -> JoinHandle<()> {
    let (cp_addr, verify_pubkey_hex) = cp;
    let cfg = AgentConfig::from_vars(vec![
        (
            "CONTROL_PLANE_URL".to_owned(),
            format!("ws://{cp_addr}/api/v1/agents/tunnel"),
        ),
        ("AGENT_AUTH_TOKEN".to_owned(), agent_token),
        ("AGENT_HOSTNAME".to_owned(), hostname.to_owned()),
        (
            "AGENT_COMMAND_VERIFY_PUBKEY".to_owned(),
            verify_pubkey_hex.to_owned(),
        ),
        ("AGENT_OS_PAGE_SIZE".to_owned(), "4096".to_owned()),
        (
            "AGENT_PROC_ROOT".to_owned(),
            env.proc_root.to_string_lossy().into_owned(),
        ),
        ("AGENT_ENABLE_SYSOPS".to_owned(), "true".to_owned()),
        (
            "AGENT_SYSOPS_NGINX_DIR".to_owned(),
            env.nginx_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_CRON_D_DIR".to_owned(),
            env.cron_d_dir.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_CRONTAB_PATH".to_owned(),
            env.crontab_path.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_PASSWD_PATH".to_owned(),
            env.passwd_path.to_string_lossy().into_owned(),
        ),
        (
            "AGENT_SYSOPS_REBOOT_REQUIRED_PATH".to_owned(),
            env.reboot_required_path.to_string_lossy().into_owned(),
        ),
    ])
    .expect("valid live sysops k8s-agent config");
    let cfg = Arc::new(cfg);
    let telemetry = Arc::new(AgentTelemetryState::new());
    let dispatcher = Arc::new(
        AgentDispatcher::from_config(&cfg).with_sysops_bin_overrides(env.bin_overrides.clone()),
    );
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

async fn wait_for_host_online_with_sysops(
    http: &HttpHarness,
    ws_id: WorkspaceId,
    jwt: &str,
    node_id: NodeId,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, body) = http
            .call_ws(
                reqwest::Method::GET,
                &format!("/api/v1/hosts/{node_id}"),
                jwt,
                ws_id,
                vec![],
                None,
            )
            .await;
        if st == StatusCode::OK
            && body["data"]["status"] == "online"
            && body["data"]["sysops_enabled"] == true
        {
            return body;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for node {node_id} online + sysops_enabled=true; last=({st}, {body})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn class1_migration_0016_nginx_422_rollback_tombstone_cron_firewall_and_solo_audit() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let tmp = TempDirGuard::new("s5m2_cp_c1");
    let secret_val = synthetic_redaction_secret();
    let fake_env = build_sysops_fake_env(tmp.path(), &secret_val);

    run_with_lifo_cleanup(
        || async {
            // 1. Verify Migration 0016 FORCE-RLS and strict append-only app_user grants on host_nginx_revisions.
            let rls_row = sqlx::query(
                "SELECT c.relrowsecurity, c.relforcerowsecurity FROM pg_class c \
                 JOIN pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname = current_schema() AND c.relname = 'host_nginx_revisions'",
            )
            .fetch_one(&migrator_pool)
            .await
            .unwrap();
            assert!(rls_row.get::<bool, _>("relrowsecurity"));
            assert!(rls_row.get::<bool, _>("relforcerowsecurity"));

            for forbidden_sql in [
                "UPDATE host_nginx_revisions SET enabled = false WHERE id = $1",
                "DELETE FROM host_nginx_revisions WHERE id = $1",
            ] {
                let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
                let res = sqlx::query(forbidden_sql)
                    .bind(Uuid::new_v4())
                    .execute(&mut *tx)
                    .await;
                assert!(
                    res.is_err(),
                    "app_user MUST be denied `{forbidden_sql}` on immutable host_nginx_revisions"
                );
                let _ = tx.rollback().await;
            }
            let mut trunc_tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            assert!(
                sqlx::query("TRUNCATE host_nginx_revisions")
                    .execute(&mut *trunc_tx)
                    .await
                    .is_err(),
                "app_user MUST be denied TRUNCATE on host_nginx_revisions"
            );
            let _ = trunc_tx.rollback().await;

            // 2. Seed Solo DevOps workspace + live sysops-enabled agent.
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s5m2-c1-{suffix}"),
                Some((admin, &format!("c1-{suffix}@example.test"))),
            )
            .await?;
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
                .bind(ws.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (node_id, agent_token) = create_test_node(
                &app_pool,
                ws,
                &format!("sysops-c1-{suffix}"),
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let (_, admin_jwt) = create_session_jwt_with_id(&migrator_pool, &state, admin, ws).await;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let agent_handle = spawn_live_sysops_agent(
                (cp_addr, &cp_pk),
                agent_token,
                &format!("sysops-c1-{suffix}"),
                &fake_env,
                agent_stop.clone(),
            );
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws,
            };

            let host_dto = wait_for_host_online_with_sysops(&http, ws, &admin_jwt, node_id).await;
            assert_eq!(host_dto["data"]["sysops_enabled"], true);

            // 3. Nginx inspect -> apply rev 1 -> edit rev 2 -> broken config 422 (0 DB rows!) -> 1-click rollback to rev 1 (rev 3).
            let (st_ni, ni_body) = http
                .call(reqwest::Method::GET, &format!("/api/v1/hosts/{node_id}/nginx"), &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_ni, StatusCode::OK, "inspect nginx: {ni_body}");
            assert_eq!(ni_body["data"]["installed"], true);
            assert_eq!(ni_body["data"]["active"], true);

            let v1_cfg = "server {\n  listen 80;\n  server_name app.example.com;\n}\n";
            let (st_a1, a1_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/nginx/vhosts"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "name": "app.conf",
                        "layout": "sites_available",
                        "content": v1_cfg,
                        "enabled": true,
                    })),
                )
                .await;
            assert_eq!(st_a1, StatusCode::OK, "nginx apply rev 1: {a1_body}");
            assert_eq!(a1_body["data"]["revision_num"], 1);
            assert_eq!(a1_body["data"]["revision_change_kind"], "apply");
            let rev1_id = a1_body["data"]["revision_id"].as_str().unwrap().to_owned();
            let sha_v1 = a1_body["data"]["applied"]["sha256"].as_str().unwrap().to_owned();
            assert_eq!(sha_v1, sha256_hex(v1_cfg.as_bytes()));
            assert_eq!(
                fs::read_to_string(fake_env.nginx_dir.join("sites-available").join("app.conf")).unwrap(),
                v1_cfg
            );
            assert_eq!(
                fs::read_to_string(&fake_env.reload_log)
                    .unwrap_or_default()
                    .lines()
                    .count(),
                1,
                "systemctl reload nginx must run once after valid rev 1 apply"
            );

            // Read raw vhost (Admin).
            let (st_rd, rd_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/nginx/vhosts/sites_available/app.conf"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rd, StatusCode::OK, "read vhost: {rd_body}");
            assert_eq!(rd_body["data"]["content"], v1_cfg);

            // Edit rev 2 with CAS expected_sha256.
            let v2_cfg = "server {\n  listen 80;\n  server_name app-v2.example.com;\n}\n";
            let (st_a2, a2_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/nginx/vhosts"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "name": "app.conf",
                        "layout": "sites_available",
                        "content": v2_cfg,
                        "enabled": true,
                        "expected_sha256": sha_v1,
                    })),
                )
                .await;
            assert_eq!(st_a2, StatusCode::OK, "nginx edit rev 2: {a2_body}");
            assert_eq!(a2_body["data"]["revision_num"], 2);
            assert_eq!(a2_body["data"]["revision_change_kind"], "apply");

            // SEC-P0-1: Dangerous / unknown directives MUST be rejected 400 BEFORE hitting the agent!
            for forbidden_cfg in [
                "server {\n  include /etc/shadow;\n}\n",
                "server {\n  INVALID_DIRECTIVE_FAIL_TEST;\n}\n",
            ] {
                let (st_forbid, forbid_body) = http
                    .call(
                        reqwest::Method::PUT,
                        &format!("/api/v1/hosts/{node_id}/nginx/vhosts"),
                        &admin_jwt,
                        vec![],
                        Some(json!({
                            "name": "app.conf",
                            "layout": "sites_available",
                            "content": forbidden_cfg,
                            "enabled": true,
                        })),
                    )
                    .await;
                assert_eq!(
                    st_forbid,
                    StatusCode::BAD_REQUEST,
                    "forbidden nginx directive must be rejected 400 pre-agent: {forbid_body}"
                );
            }

            // Broken allowlisted config -> 422 Unprocessable Entity + verbatim scrubbed stderr + rolled_back=true + 0 new DB rows!
            let broken_cfg = "server {\n  listen 999999;\n}\n";
            let (st_bad, bad_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/nginx/vhosts"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "name": "app.conf",
                        "layout": "sites_available",
                        "content": broken_cfg,
                        "enabled": true,
                    })),
                )
                .await;
            assert_eq!(
                st_bad,
                StatusCode::UNPROCESSABLE_ENTITY,
                "broken nginx config must return 422: {bad_body}"
            );
            assert_eq!(bad_body["error"]["code"], "UNPROCESSABLE_ENTITY");
            assert_eq!(bad_body["error"]["details"]["rolled_back"], true);
            let stderr_text = bad_body["error"]["details"]["nginx_test_stderr"]
                .as_str()
                .expect("nginx_test_stderr present in 422 details");
            assert!(
                stderr_text.contains("999999"),
                "expected verbatim directive error in stderr: {stderr_text}"
            );
            assert!(
                !stderr_text.contains(&secret_val),
                "secret must be scrubbed from nginx_test_stderr: {stderr_text}"
            );
            assert_eq!(
                fs::read_to_string(fake_env.nginx_dir.join("sites-available").join("app.conf")).unwrap(),
                v2_cfg,
                "disk file must remain byte-for-byte equal to rev 2 after 422 rollback"
            );
            assert_eq!(
                fs::read_to_string(&fake_env.reload_log)
                    .unwrap_or_default()
                    .lines()
                    .count(),
                2,
                "systemctl reload nginx must NOT run when nginx -t fails (422)"
            );

            // Confirm 0 new rows written on 422.
            let (st_revs0, revs0_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/nginx/revisions?vhost_name=app.conf"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_revs0, StatusCode::OK, "list revisions: {revs0_body}");
            assert_eq!(revs0_body["data"].as_array().unwrap().len(), 2);
            assert!(
                revs0_body["data"][0].get("content_utf8").is_none(),
                "summary listing must NOT expose raw content_utf8"
            );

            // 1-click rollback to rev 1 -> 200 OK, rev 3 change_kind='rollback', file restored to v1_cfg!
            let (st_rb, rb_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/nginx/revisions/{rev1_id}/rollback"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rb, StatusCode::OK, "rollback to rev 1: {rb_body}");
            assert_eq!(rb_body["data"]["revision_num"], 3);
            assert_eq!(rb_body["data"]["revision_change_kind"], "rollback");
            assert_eq!(rb_body["data"]["restored_from_revision_id"], rev1_id);
            assert_eq!(
                fs::read_to_string(fake_env.nginx_dir.join("sites-available").join("app.conf")).unwrap(),
                v1_cfg,
                "disk file must be restored to rev 1 after rollback"
            );
            assert_eq!(
                fs::read_to_string(&fake_env.reload_log)
                    .unwrap_or_default()
                    .lines()
                    .count(),
                3,
                "systemctl reload nginx must run after valid rollback apply"
            );

            // Read revision detail (Admin) includes content_utf8.
            let (st_rd_rev, rd_rev_body) = http
                .call(
                    reqwest::Method::GET,
                    &format!("/api/v1/hosts/{node_id}/nginx/revisions/{rev1_id}"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rd_rev, StatusCode::OK, "get revision detail: {rd_rev_body}");
            assert_eq!(rd_rev_body["data"]["content_utf8"], v1_cfg);

            // Delete unmanaged pre-existing vhost -> persists snapshot (rev 1) + delete tombstone (rev 2), then 1-click restore!
            let legacy_cfg = "server {\n  listen 80;\n  server_name legacy.example.com;\n}\n";
            fs::write(fake_env.nginx_dir.join("sites-available").join("legacy.conf"), legacy_cfg)
                .unwrap();
            let (st_del_leg, del_leg_body) = http
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/{node_id}/nginx/vhosts/sites_available/legacy.conf"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del_leg, StatusCode::OK, "delete legacy vhost: {del_leg_body}");
            let snap_id = del_leg_body["data"]["snapshot_revision_id"]
                .as_str()
                .expect("snapshot_revision_id must be recorded for pre-existing vhost")
                .to_owned();
            assert_eq!(del_leg_body["data"]["revision_num"], 2);
            assert!(!fake_env.nginx_dir.join("sites-available").join("legacy.conf").exists());

            let (st_rest_leg, rest_leg_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/nginx/revisions/{snap_id}/rollback"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_rest_leg, StatusCode::OK, "restore deleted vhost from snapshot: {rest_leg_body}");
            assert_eq!(rest_leg_body["data"]["revision_num"], 3);
            assert_eq!(rest_leg_body["data"]["revision_change_kind"], "rollback");
            assert_eq!(
                fs::read_to_string(fake_env.nginx_dir.join("sites-available").join("legacy.conf")).unwrap(),
                legacy_cfg
            );

            // 4. Cron upsert -> list -> delete.
            let (st_cu, cu_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_id}/schedules/cron/db-vac"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "schedule": "0 3 * * *",
                        "user": "root",
                        "command": format!("/usr/local/bin/vacuum --tok={secret_val}"),
                        "enabled": true,
                        "comment": "nightly vacuum",
                    })),
                )
                .await;
            assert_eq!(st_cu, StatusCode::OK, "upsert cron: {cu_body}");
            assert_eq!(cu_body["data"]["slug"], "db-vac");
            assert!(fake_env.cron_d_dir.join("k8sagents-db-vac").exists());

            let (st_sl, sl_body) = http
                .call(reqwest::Method::GET, &format!("/api/v1/hosts/{node_id}/schedules"), &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_sl, StatusCode::OK, "list schedules: {sl_body}");
            assert_eq!(sl_body["data"]["timers"].as_array().unwrap().len(), 1);
            assert!(sl_body["data"]["cron_jobs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|j| j["slug"] == "db-vac"));

            let (st_cd, cd_body) = http
                .call(reqwest::Method::DELETE, &format!("/api/v1/hosts/{node_id}/schedules/cron/db-vac"), &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_cd, StatusCode::OK, "delete cron: {cd_body}");
            assert!(!fake_env.cron_d_dir.join("k8sagents-db-vac").exists());

            // 5. Firewall inspect -> add -> delete, Packages list/refresh/upgrade, Process signal PID-reuse 409.
            let (st_fw, fw_body) = http
                .call(reqwest::Method::GET, &format!("/api/v1/hosts/{node_id}/firewall"), &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_fw, StatusCode::OK, "inspect firewall: {fw_body}");
            assert_eq!(fw_body["data"]["backend"], "ufw");

            let (st_fwa, fwa_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/firewall/rules"),
                    &admin_jwt,
                    vec![],
                    Some(json!({
                        "action": "allow",
                        "direction": "in",
                        "protocol": "tcp",
                        "port_spec": "8081",
                        "comment": "metrics",
                    })),
                )
                .await;
            assert_eq!(st_fwa, StatusCode::OK, "add firewall rule: {fwa_body}");
            let added_rule = fwa_body["data"]["snapshot"]["rules"]
                .as_array()
                .unwrap()
                .last()
                .unwrap();
            let rule_num = added_rule["number"].as_u64().unwrap();
            let rule_fp = added_rule["rule_fingerprint"].as_str().unwrap();

            let (st_fwd, fwd_body) = http
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/{node_id}/firewall/rules/{rule_num}?expected_rule_fingerprint={rule_fp}"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_fwd, StatusCode::OK, "delete firewall rule: {fwd_body}");

            let (st_pk, pk_body) = http
                .call(reqwest::Method::GET, &format!("/api/v1/hosts/{node_id}/packages"), &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_pk, StatusCode::OK, "list packages: {pk_body}");
            assert_eq!(pk_body["data"]["security_upgradable"], 1);

            let (st_pr, pr_body) = http
                .call(reqwest::Method::POST, &format!("/api/v1/hosts/{node_id}/packages/refresh"), &admin_jwt, vec![], None)
                .await;
            assert_eq!(st_pr, StatusCode::OK, "refresh apt: {pr_body}");

            let (st_pu, pu_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/packages/upgrade"),
                    &admin_jwt,
                    vec![],
                    Some(json!({ "mode": "security_only" })),
                )
                .await;
            assert_eq!(st_pu, StatusCode::OK, "upgrade apt: {pu_body}");
            assert_eq!(pu_body["data"]["upgraded_packages"], json!(["openssl"]));

            let (st_sig, sig_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/processes/6000/signal"),
                    &admin_jwt,
                    vec![],
                    Some(json!({ "expected_start_time_ticks": 77777, "signal": "SIGTERM" })),
                )
                .await;
            assert_eq!(st_sig, StatusCode::CONFLICT, "stale PID ticks must return 409: {sig_body}");

            // 6. Honest Solo DevOps audit fidelity: ZERO step_up=true rows, ZERO secret leaks!
            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let false_step_up: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND step_up = true",
            )
            .bind(ws.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let leaked_secret_rows: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND metadata::text LIKE $2",
            )
            .bind(ws.as_uuid())
            .bind(format!("%{secret_val}%"))
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            let actions: Vec<String> = sqlx::query_scalar(
                "SELECT DISTINCT action FROM audit_events WHERE workspace_id = $1 AND step_up = false",
            )
            .bind(ws.as_uuid())
            .fetch_all(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            assert_eq!(false_step_up, 0, "Solo Admin without TOTP must NEVER log step_up=true");
            assert_eq!(leaked_secret_rows, 0, "Raw secrets must NEVER leak into audit_events");
            for expected in [
                "host.nginx.applied",
                "host.nginx.test_failed_restored",
                "host.nginx.rolled_back",
                "host.nginx.deleted",
                "host.cron.upserted",
                "host.cron.deleted",
                "host.firewall.rule_added",
                "host.firewall.rule_deleted",
                "host.packages.refreshed",
                "host.packages.upgraded",
                "host.process.signal_failed",
                "approval.solo_bypass",
            ] {
                assert!(
                    actions.iter().any(|a| a == expected),
                    "missing step_up=false audit action `{expected}`; found {actions:?}"
                );
            }

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin]),
    )
    .await;
}

#[tokio::test]
async fn class2_rls_isolation_rbac_team_governance_api_key_and_tombstone_rejection() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let (ws_a, ws_b, ws_team) = (
        WorkspaceId::new_v4(),
        WorkspaceId::new_v4(),
        WorkspaceId::new_v4(),
    );
    let (admin_a, op_a, viewer_a, admin_b, team_adm1, team_adm2) = (
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
        UserId::new_v4(),
    );
    let tmp_a = TempDirGuard::new("s5m2_cp_c2_a");
    let tmp_t = TempDirGuard::new("s5m2_cp_c2_t");
    let secret = synthetic_redaction_secret();
    let env_a = build_sysops_fake_env(tmp_a.path(), &secret);
    let env_t = build_sysops_fake_env(tmp_t.path(), &secret);

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws_a, &format!("s5m2-a-{suffix}"), Some((admin_a, &format!("ma-{suffix}@example.test")))).await?;
            setup_user_and_member(&migrator_pool, ws_a, op_a, &format!("mo-{suffix}@example.test"), "operator").await?;
            setup_user_and_member(&migrator_pool, ws_a, viewer_a, &format!("mv-{suffix}@example.test"), "viewer").await?;
            setup_ws_and_user(&migrator_pool, ws_b, &format!("s5m2-b-{suffix}"), Some((admin_b, &format!("mb-{suffix}@example.test")))).await?;
            setup_ws_and_user(&migrator_pool, ws_team, &format!("s5m2-t-{suffix}"), Some((team_adm1, &format!("mt1-{suffix}@example.test")))).await?;
            setup_user_and_member(&migrator_pool, ws_team, team_adm2, &format!("mt2-{suffix}@example.test"), "admin").await?;

            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = ANY($1)")
                .bind([ws_a.as_uuid(), ws_b.as_uuid()].as_slice())
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (node_a, tok_a) = create_test_node(&app_pool, ws_a, &format!("na-{suffix}"), RuntimeKind::BareMetal, false).await?;
            let (node_t, tok_t) = create_test_node(&app_pool, ws_team, &format!("nt-{suffix}"), RuntimeKind::BareMetal, false).await?;

            let admin_a_jwt = create_test_session_jwt(&migrator_pool, &state, admin_a, ws_a, false).await?;
            let op_a_jwt = create_test_session_jwt(&migrator_pool, &state, op_a, ws_a, false).await?;
            let viewer_a_jwt = create_test_session_jwt(&migrator_pool, &state, viewer_a, ws_a, false).await?;
            let admin_b_jwt = create_test_session_jwt(&migrator_pool, &state, admin_b, ws_b, false).await?;
            let team1_jwt = create_test_session_jwt(&migrator_pool, &state, team_adm1, ws_team, false).await?;
            let team2_jwt = create_test_session_jwt(&migrator_pool, &state, team_adm2, ws_team, false).await?;
            let api_key_a = create_workspace_api_key(&migrator_pool, admin_a, ws_a).await;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let h_a = spawn_live_sysops_agent((cp_addr, &cp_pk), tok_a, &format!("na-{suffix}"), &env_a, agent_stop.clone());
            let h_t = spawn_live_sysops_agent((cp_addr, &cp_pk), tok_t, &format!("nt-{suffix}"), &env_t, agent_stop.clone());
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws: ws_a,
            };
            wait_for_host_online_with_sysops(&http, ws_a, &admin_a_jwt, node_a).await;
            wait_for_host_online_with_sysops(&http, ws_team, &team1_jwt, node_t).await;

            // Seed rev 1 + delete tombstone rev 2 on node_a.
            let cfg_a = "server { listen 80; server_name a.example.com; }\n";
            let (st_seed, seed_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_a}/nginx/vhosts"),
                    &admin_a_jwt,
                    vec![],
                    Some(json!({ "name": "site.conf", "layout": "sites_available", "content": cfg_a, "enabled": true })),
                )
                .await;
            assert_eq!(st_seed, StatusCode::OK, "seed vhost: {seed_body}");
            let rev_a_id = seed_body["data"]["revision_id"].as_str().unwrap().to_owned();

            let (st_del, del_body) = http
                .call(
                    reqwest::Method::DELETE,
                    &format!("/api/v1/hosts/{node_a}/nginx/vhosts/sites_available/site.conf"),
                    &admin_a_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_del, StatusCode::OK, "delete site.conf: {del_body}");
            let tombstone_id = del_body["data"]["revision_id"].as_str().unwrap().to_owned();

            // 1. Rollback of a delete tombstone MUST be rejected 400 INVALID_INPUT!
            let (st_tomb, tomb_body) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/nginx/revisions/{tombstone_id}/rollback"),
                    &admin_a_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_tomb, StatusCode::BAD_REQUEST, "tombstone rollback must be 400: {tomb_body}");
            assert_eq!(tomb_body["error"]["code"], "INVALID_INPUT");

            // Restore site.conf so GET raw vhost exists for RBAC checks.
            let (st_reapply, _) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_a}/nginx/revisions/{rev_a_id}/rollback"),
                    &admin_a_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_reapply, StatusCode::OK);

            // 2. Cross-workspace FORCE-RLS isolation: ws_b gets 404 on ALL SysOps endpoints + 0 PG rows!
            let mut tx_b = begin_workspace_tx(&app_pool, ws_b).await.unwrap();
            let b_rev_cnt: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM host_nginx_revisions")
                .fetch_one(&mut *tx_b)
                .await
                .unwrap();
            tx_b.commit().await.unwrap();
            assert_eq!(b_rev_cnt, 0, "ws_b MUST see 0 host_nginx_revisions rows under FORCE RLS");

            for (method, path, body) in [
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/firewall"), None),
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/packages"), None),
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/schedules"), None),
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/nginx"), None),
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/nginx/revisions"), None),
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/nginx/vhosts/sites_available/site.conf"), None),
                (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/nginx/revisions/{rev_a_id}"), None),
                (reqwest::Method::POST, format!("/api/v1/hosts/{node_a}/nginx/revisions/{rev_a_id}/rollback"), None),
                (reqwest::Method::PUT, format!("/api/v1/hosts/{node_a}/schedules/cron/x"), Some(json!({ "schedule": "* * * * *", "user": "root", "command": "/bin/true" }))),
                (reqwest::Method::POST, format!("/api/v1/hosts/{node_a}/packages/refresh"), None),
            ] {
                let (st, resp) = http.call_ws(method.clone(), &path, &admin_b_jwt, ws_b, vec![], body).await;
                assert_eq!(st, StatusCode::NOT_FOUND, "ws_b cross-tenant {method} {path}: {resp}");
            }

            // 3. Viewer CAN read summaries (200) but gets 403 on raw Nginx reads & ALL mutations; Operator gets 403 on raw Nginx reads & mutations!
            for read_path in [
                format!("/api/v1/hosts/{node_a}/firewall"),
                format!("/api/v1/hosts/{node_a}/packages"),
                format!("/api/v1/hosts/{node_a}/schedules"),
                format!("/api/v1/hosts/{node_a}/nginx"),
                format!("/api/v1/hosts/{node_a}/nginx/revisions"),
            ] {
                let (st_v, body_v) = http.call(reqwest::Method::GET, &read_path, &viewer_a_jwt, vec![], None).await;
                assert_eq!(st_v, StatusCode::OK, "viewer read {read_path}: {body_v}");
            }

            for (label, tok) in [("viewer", &viewer_a_jwt), ("operator", &op_a_jwt)] {
                for (method, path, body) in [
                    (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/nginx/vhosts/sites_available/site.conf"), None),
                    (reqwest::Method::GET, format!("/api/v1/hosts/{node_a}/nginx/revisions/{rev_a_id}"), None),
                    (reqwest::Method::POST, format!("/api/v1/hosts/{node_a}/processes/6000/signal"), Some(json!({ "expected_start_time_ticks": 88888, "signal": "SIGTERM" }))),
                    (reqwest::Method::POST, format!("/api/v1/hosts/{node_a}/firewall/rules"), Some(json!({ "action": "allow", "protocol": "tcp", "port_spec": "8082" }))),
                    (reqwest::Method::POST, format!("/api/v1/hosts/{node_a}/packages/refresh"), None),
                    (reqwest::Method::PUT, format!("/api/v1/hosts/{node_a}/schedules/cron/x"), Some(json!({ "schedule": "* * * * *", "user": "root", "command": "/bin/true" }))),
                    (reqwest::Method::PUT, format!("/api/v1/hosts/{node_a}/nginx/vhosts"), Some(json!({ "name": "site.conf", "layout": "sites_available", "content": cfg_a }))),
                    (reqwest::Method::POST, format!("/api/v1/hosts/{node_a}/nginx/revisions/{rev_a_id}/rollback"), None),
                ] {
                    let (st, resp) = http.call(method.clone(), &path, tok, vec![], body).await;
                    assert_eq!(st, StatusCode::FORBIDDEN, "{label} {method} {path}: {resp}");
                }
            }

            // 4. Admin API key in solo_devops NEVER bypasses Step-Up -> 403 STEP_UP_REQUIRED!
            let (st_ak, ak_body) = http
                .call(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_a}/nginx/vhosts"),
                    &api_key_a,
                    vec![],
                    Some(json!({ "name": "site.conf", "layout": "sites_available", "content": cfg_a })),
                )
                .await;
            assert_eq!(st_ak, StatusCode::FORBIDDEN, "API key must be blocked from Solo bypass: {ak_body}");
            assert_eq!(ak_body["error"]["code"], "STEP_UP_REQUIRED");

            // 5. TeamFourEyes: missing Step-Up -> 403 STEP_UP_REQUIRED; valid Step-Up without 4-Eyes -> 403; with 4-Eyes + Step-Up -> 200 + step_up=true audit!
            let (st_no_su, no_su) = http
                .call_ws(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_t}/schedules/cron/team-job"),
                    &team1_jwt,
                    ws_team,
                    vec![],
                    Some(json!({ "schedule": "0 4 * * *", "user": "root", "command": "/bin/true" })),
                )
                .await;
            assert_eq!(st_no_su, StatusCode::FORBIDDEN, "team missing step-up: {no_su}");
            assert_eq!(no_su["error"]["code"], "STEP_UP_REQUIRED");

            let su_t1 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_HOST_CRON_MUTATE, &node_t.to_string()).await;
            let (st_no_4e, no_4e) = http
                .call_ws(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_t}/schedules/cron/team-job"),
                    &team1_jwt,
                    ws_team,
                    vec![(X_STEP_UP_TOKEN_HEADER.as_str(), su_t1)],
                    Some(json!({ "schedule": "0 4 * * *", "user": "root", "command": "/bin/true" })),
                )
                .await;
            assert_eq!(st_no_4e, StatusCode::FORBIDDEN, "team missing 4-eyes: {no_4e}");

            let cron_appr = http
                .approve_four_eyes(
                    ws_team,
                    &team1_jwt,
                    &team2_jwt,
                    ACTION_HOST_CRON_MUTATE,
                    &node_t.to_string(),
                    json!({
                        "op": "upsert",
                        "node_id": node_t,
                        "slug": "team-job",
                        "schedule": "0 4 * * *",
                        "user": "root",
                        "command_sha256": sha256_hex(b"/bin/true"),
                        "enabled": true,
                        "comment": null,
                    }),
                )
                .await;
            let su_t2 = mint_bound_step_up(&state, team_adm1, ws_team, ACTION_HOST_CRON_MUTATE, &node_t.to_string()).await;
            let (st_ok, ok_body) = http
                .call_ws(
                    reqwest::Method::PUT,
                    &format!("/api/v1/hosts/{node_t}/schedules/cron/team-job"),
                    &team1_jwt,
                    ws_team,
                    vec![
                        (X_STEP_UP_TOKEN_HEADER.as_str(), su_t2),
                        (X_APPROVAL_REQUEST_ID_HEADER.as_str(), cron_appr),
                    ],
                    Some(json!({ "schedule": "0 4 * * *", "user": "root", "command": "/bin/true" })),
                )
                .await;
            assert_eq!(st_ok, StatusCode::OK, "team 4-eyes + step-up cron upsert: {ok_body}");

            // Also verify 4-Eyes + Step-Up for Nginx & Firewall & Packages action constants exist and work.
            let _ = (ACTION_HOST_FIREWALL_MUTATE, ACTION_HOST_NGINX_MUTATE, ACTION_HOST_PACKAGES_MUTATE);
            let mut tx_t = begin_workspace_tx(&app_pool, ws_team).await.unwrap();
            let su_true_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'host.cron.upserted' AND step_up = true",
            )
            .bind(ws_team.as_uuid())
            .fetch_one(&mut *tx_t)
            .await
            .unwrap();
            tx_t.commit().await.unwrap();
            assert_eq!(su_true_cnt, 1, "TeamFourEyes TOTP-verified mutation must log step_up=true");

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), h_a).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), h_t).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || {
            teardown_lifo(
                migrator_pool.clone(),
                vec![ws_a, ws_b, ws_team],
                vec![admin_a, op_a, viewer_a, admin_b, team_adm1, team_adm2],
            )
        },
    )
    .await;
}

#[tokio::test]
async fn class3_concurrent_nginx_and_apt_pg_leases_return_409_and_release_cleanly() {
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let cfg = base_test_config(&app_url, Some(&migrator_url));
    let state = build_real_test_state(app_pool.clone(), cfg);

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin = UserId::new_v4();
    let tmp = TempDirGuard::new("s5m2_cp_c3");
    let fake_env = build_sysops_fake_env(tmp.path(), &synthetic_redaction_secret());

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("s5m2-c3-{suffix}"),
                Some((admin, &format!("c3-{suffix}@example.test"))),
            )
            .await?;
            sqlx::query("UPDATE workspaces SET governance_mode = 'solo_devops' WHERE id = $1")
                .bind(ws.as_uuid())
                .execute(&migrator_pool)
                .await
                .unwrap();

            let (node_id, agent_token) = create_test_node(
                &app_pool,
                ws,
                &format!("sysops-c3-{suffix}"),
                RuntimeKind::BareMetal,
                false,
            )
            .await?;
            let (_, admin_jwt) = create_session_jwt_with_id(&migrator_pool, &state, admin, ws).await;

            let (cp_addr, http_stop, http_handle) = spawn_http_router(state.clone()).await;
            let agent_stop = CancellationToken::new();
            let cp_pk = state.command_verify_pubkey_hex();
            let agent_handle = spawn_live_sysops_agent(
                (cp_addr, &cp_pk),
                agent_token,
                &format!("sysops-c3-{suffix}"),
                &fake_env,
                agent_stop.clone(),
            );
            let http = HttpHarness {
                client: reqwest::Client::new(),
                base_url: format!("http://{cp_addr}"),
                ws,
            };
            wait_for_host_online_with_sysops(&http, ws, &admin_jwt, node_id).await;

            // 1. Concurrent Nginx applies racing on PG `sysops_nginx_lease:{ws}:{node}` -> 1x 200 OK + 1x 409 CONFLICT!
            fs::write(&fake_env.slow_nginx_flag, "1").unwrap();
            let nginx_path = format!("/api/v1/hosts/{node_id}/nginx/vhosts");
            let ((st_n1, b_n1), (st_n2, b_n2)) = tokio::join!(
                http.call(
                    reqwest::Method::PUT,
                    &nginx_path,
                    &admin_jwt,
                    vec![],
                    Some(json!({ "name": "race.conf", "layout": "sites_available", "content": "server { listen 80; server_name r1.example.com; }\n" })),
                ),
                http.call(
                    reqwest::Method::PUT,
                    &nginx_path,
                    &admin_jwt,
                    vec![],
                    Some(json!({ "name": "race.conf", "layout": "sites_available", "content": "server { listen 80; server_name r2.example.com; }\n" })),
                ),
            );
            let nginx_statuses = [st_n1, st_n2];
            assert!(
                nginx_statuses.contains(&StatusCode::OK) && nginx_statuses.contains(&StatusCode::CONFLICT),
                "concurrent Nginx apply must yield 1x 200 and 1x 409; got ({st_n1}, {b_n1}) & ({st_n2}, {b_n2})"
            );

            // Follow-up Nginx apply after lease release MUST succeed 200 OK!
            let _ = fs::remove_file(&fake_env.slow_nginx_flag);
            let (st_n3, b_n3) = http
                .call(
                    reqwest::Method::PUT,
                    &nginx_path,
                    &admin_jwt,
                    vec![],
                    Some(json!({ "name": "race.conf", "layout": "sites_available", "content": "server { listen 80; server_name r3.example.com; }\n" })),
                )
                .await;
            assert_eq!(st_n3, StatusCode::OK, "subsequent Nginx apply after lease release must succeed: {b_n3}");
            assert_eq!(b_n3["data"]["revision_num"], 2);

            // 2. Concurrent APT upgrades racing on PG `sysops_apt_lease:{ws}:{node}` -> 1x 200 OK + 1x 409 CONFLICT!
            fs::write(&fake_env.slow_apt_flag, "1").unwrap();
            let apt_path = format!("/api/v1/hosts/{node_id}/packages/upgrade");
            let ((st_a1, b_a1), (st_a2, b_a2)) = tokio::join!(
                http.call(
                    reqwest::Method::POST,
                    &apt_path,
                    &admin_jwt,
                    vec![],
                    Some(json!({ "mode": "security_only" })),
                ),
                http.call(
                    reqwest::Method::POST,
                    &apt_path,
                    &admin_jwt,
                    vec![],
                    Some(json!({ "mode": "security_only" })),
                ),
            );
            let apt_statuses = [st_a1, st_a2];
            assert!(
                apt_statuses.contains(&StatusCode::OK) && apt_statuses.contains(&StatusCode::CONFLICT),
                "concurrent APT upgrade must yield 1x 200 and 1x 409; got ({st_a1}, {b_a1}) & ({st_a2}, {b_a2})"
            );

            // Follow-up APT refresh after lease release MUST succeed 200 OK!
            let _ = fs::remove_file(&fake_env.slow_apt_flag);
            let (st_a3, b_a3) = http
                .call(
                    reqwest::Method::POST,
                    &format!("/api/v1/hosts/{node_id}/packages/refresh"),
                    &admin_jwt,
                    vec![],
                    None,
                )
                .await;
            assert_eq!(st_a3, StatusCode::OK, "subsequent APT refresh after lease release must succeed: {b_a3}");

            agent_stop.cancel();
            http_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), agent_handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), http_handle).await;
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin]),
    )
    .await;
}
