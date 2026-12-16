#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 10 Wave 10.2 — Control-Plane Zero-Trust Auth Hardening, Signed RPC/Leases/Vault Sealing,
//! Auto-Discovery/1-Click Onboarding, Alert Pack, and 4-Persona Isolation PG16 Suite.
//!
//! 3-Class Real-Boundary Verification (`k8sagents_test`, `app_user` `NOBYPASSRLS`, zero internal mocks):
//! - Class 1: Deterministic HKDF-SHA256 Ed25519 command signer parity across replicas, explicit
//!   `CP_COMMAND_SIGNING_KEY` override & uppercase rejection, masked `secret_hint` hygiene,
//!   and `FourEyesGate` canonical SHA-256 tamper-sensitivity.
//! - Class 2: Live PG16 RLS + `ON DELETE CASCADE` on `node_capability_leases` & `vault_secrets`,
//!   zombie logout fix (expired/missing Bearer + cookie + `X-CSRF-Protection: 1` vs `403` without header),
//!   `/auth/refresh` CSRF header `403` vs `200`, `/auth/totp/enroll` password verification + audit,
//!   login lockout non-enumeration (`401` normalized), `GET /api/v1/agents/command-verify-key`,
//!   Vault CRUD, Capability Lease CRUD (monotonic `lease_seq` + 4-Eyes), Discoveries & 1-Click
//!   Onboarding (`k8s_host_local` + worker auto-bind & `docker_swarm`), Alert Pack idempotency,
//!   governed ReadWrite `db_connections`, and `custom_policy_only` GitHub-only user `403` isolation.
//! - Class 3: Real loopback Control-Plane <-> real `k8s-agent` (`AGENT_ALLOW_DB_MUTATIONS=false`,
//!   `AGENT_COMMAND_VERIFY_PUBKEY` pinned) verifying live X25519 heartbeat persistence, unleased
//!   mutation `403`, PG16 signed lease unlocking `db_mutations`, ephemeral X25519 `vault:<uuid>`
//!   sealing + in-RAM agent unsealing, and cross-node `scoped_node_id` fail-closed `403`.

mod k8s_test_helpers;
mod pg_test_helpers;
mod stage10_wave10_6_pg16;
mod stage6_t3b_support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::http::{StatusCode, header};
use common::{
    AgentCommand, DbAccessMode, DbConnectionCredentials, DbEngine, DbTargetSpec, DbTlsMode,
    NodeDiscoveredCapabilities, NodeLeaseCapability, NodeLeaseMode, RedisMutateAction, UserId,
    WorkspaceId,
};
use control_plane::approvals::{
    ACTION_CLUSTER_MUTATE, ACTION_DB_CONN_DUMP, ACTION_DB_CONN_MUTATE,
    ACTION_HOST_CAPABILITY_LEASE_GRANT, ACTION_HOST_SECURITY_HARDENING, ACTION_REDIS_MUTATE,
    FourEyesGate, X_APPROVAL_REQUEST_ID_HEADER, build_node_capability_lease_grant_approval_payload,
};
use control_plane::auth::password::hash_password;
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::config::AppConfig;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::tunnel_rpc_auth::TunnelRpcSigner;
use control_plane::vault::{VaultSecretKind, compute_secret_hint};
use k8s_agent::config::AgentConfig;
use k8s_agent::dispatcher::{AgentDispatcher, TunnelClientConfig};
use k8s_agent::health::AgentTelemetryState;
use k8s_agent::tunnel_client::run_tunnel_client;
use pg_test_helpers::{
    create_test_node, live_db_urls, live_pg_pools_with_partitions, run_with_lifo_cleanup,
    setup_user_and_member, teardown_lifo,
};
use reqwest::{Client, Method};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use stage6_t3b_support::{
    build_s6b_test_state, create_and_approve_four_eyes, create_test_session_jwt,
    mint_bound_step_up_token, setup_ws_and_user, spawn_http_server, wait_node_online,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn synthetic_pw(suffix: &str) -> String {
    format!("{}{suffix}!", concat!("Stage10", "_ZeroTrust_"))
}

fn synthetic_db_url() -> String {
    format!(
        "postgres://app_user:{}@127.0.0.1:5432/k8sagents_test",
        concat!("unit_", "test_placeholder")
    )
}

fn synthetic_jwt_secret() -> String {
    format!(
        "{}{}",
        concat!("stage10-jwt-", "test-key-"),
        "0123456789abcdef"
    )
}

fn synthetic_master_key() -> String {
    format!(
        "{}{}",
        concat!("0123456789abcdef", "0123456789abcdef"),
        concat!("fedcba9876543210", "fedcba9876543210")
    )
}

async fn send_req(
    client: &Client,
    method: Method,
    url: &str,
    bearer: Option<&str>,
    ws: Option<WorkspaceId>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, reqwest::header::HeaderMap, Value) {
    let mut builder = client.request(method, url);
    if let Some(tok) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    if let Some(ws_id) = ws {
        builder = builder.header(X_WORKSPACE_ID_HEADER.as_str(), ws_id.to_string());
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    if let Some(b) = body {
        builder = builder.json(&b);
    }
    let resp = builder.send().await.expect("HTTP request failed");
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.bytes().await.expect("read response body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, hdrs, parsed)
}

fn extract_set_cookie_pair(hdrs: &reqwest::header::HeaderMap) -> Option<String> {
    hdrs.get_all(header::SET_COOKIE).iter().find_map(|v| {
        let raw = v.to_str().ok()?;
        let first = raw.split(';').next()?.trim();
        first
            .starts_with("k8sagents_refresh=")
            .then(|| first.to_owned())
    })
}

fn compile_vault_redis_shim(bin_dir: &Path, audit_path: &Path) -> PathBuf {
    let src = format!(
        r##"
use std::env;
use std::fs::OpenOptions;
use std::io::Write;

fn main() {{
    let args: Vec<String> = env::args().skip(1).collect();
    let auth = env::var("REDISCLI_AUTH").unwrap_or_default();
    let mut f = OpenOptions::new().create(true).append(true).open(r"{audit}").unwrap();
    writeln!(f, "AUTH_LEN={{}}||AUTH_EXACT={{}}||ARGS={{}}", auth.len(), auth, args.join(" ")).unwrap();
    if args.iter().any(|a| a.eq_ignore_ascii_case("TYPE")) {{
        println!("string");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("TTL")) {{
        println!("-1");
    }} else if args.iter().any(|a| a.eq_ignore_ascii_case("SET")) {{
        println!("OK");
    }} else {{
        println!("PONG");
    }}
}}
"##,
        audit = audit_path.display()
    );
    let src_path = bin_dir.join("stage10_redis_shim.rs");
    let exe_name = if cfg!(windows) {
        "stage10_redis_shim.exe"
    } else {
        "stage10_redis_shim"
    };
    let bin_path = bin_dir.join(exe_name);
    fs::write(&src_path, src).expect("write redis shim source");
    let status = Command::new("rustc")
        .arg("-C")
        .arg("opt-level=0")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("invoke rustc for redis shim");
    assert!(status.success(), "rustc failed compiling redis shim");
    bin_path
}

// ============================================================================
// CLASS 1: Deterministic HA Ed25519 HKDF, Secret Hint Hygiene, Governed Gate
// ============================================================================

#[test]
fn class1_deterministic_ed25519_hkdf_secret_hint_and_governed_tx() {
    let db = synthetic_db_url();
    let jwt = synthetic_jwt_secret();
    let mk = synthetic_master_key();

    let cfg_a = AppConfig::from_vars([
        ("DATABASE_URL", db.as_str()),
        ("JWT_SECRET", jwt.as_str()),
        ("MASTER_ENCRYPTION_KEY", mk.as_str()),
    ])
    .unwrap();
    let cfg_b = AppConfig::from_vars([
        ("DATABASE_URL", db.as_str()),
        ("JWT_SECRET", jwt.as_str()),
        ("MASTER_ENCRYPTION_KEY", mk.as_str()),
    ])
    .unwrap();
    let key_a = cfg_a.derive_command_signing_key().unwrap();
    let key_b = cfg_b.derive_command_signing_key().unwrap();
    assert_eq!(
        key_a.verifying_key().to_bytes(),
        key_b.verifying_key().to_bytes(),
        "HA replicas with identical MASTER_ENCRYPTION_KEY MUST derive identical Ed25519 command keys"
    );

    let explicit_hex = format!(
        "{}{}",
        concat!("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"),
        concat!("cccccccccccccccc", "dddddddddddddddd")
    );
    let cfg_explicit = AppConfig::from_vars([
        ("DATABASE_URL", db.as_str()),
        ("JWT_SECRET", jwt.as_str()),
        ("MASTER_ENCRYPTION_KEY", mk.as_str()),
        ("CP_COMMAND_SIGNING_KEY", explicit_hex.as_str()),
    ])
    .unwrap();
    let explicit_key = cfg_explicit.derive_command_signing_key().unwrap();
    assert_ne!(
        explicit_key.verifying_key().to_bytes(),
        key_a.verifying_key().to_bytes(),
        "explicit CP_COMMAND_SIGNING_KEY must override HKDF-derived key"
    );

    let upper_hex = explicit_hex.to_ascii_uppercase();
    let err = AppConfig::from_vars([
        ("DATABASE_URL", db.as_str()),
        ("JWT_SECRET", jwt.as_str()),
        ("MASTER_ENCRYPTION_KEY", mk.as_str()),
        ("CP_COMMAND_SIGNING_KEY", upper_hex.as_str()),
    ])
    .unwrap_err();
    assert!(
        err.to_string().contains("lowercase hex"),
        "expected lowercase hex rejection, got: {err}"
    );

    let secret_dsn = format!(
        "{}://{}:{}@10.10.10.133:5432/k8sagents",
        "postgres",
        "vault_user",
        concat!("Mega", "Hidden", "Pw99!")
    );
    let hint = compute_secret_hint(VaultSecretKind::PostgresDsn, &secret_dsn);
    assert_eq!(hint, "postgres://***@10.10.10.133:5432/k8sagents");
    assert!(!hint.contains("vault_user"));
    assert!(!hint.contains(concat!("Mega", "Hidden")));

    let g1 = FourEyesGate::mandatory_json(&json!({ "z": 1, "a": 2 }));
    let g2 = FourEyesGate::mandatory_json(&json!({ "a": 2, "z": 1 }));
    let g3 = FourEyesGate::mandatory_json(&json!({ "a": 3, "z": 1 }));
    assert_eq!(g1.payload_sha256(), g2.payload_sha256());
    assert_ne!(g1.payload_sha256(), g3.payload_sha256());
}

// ============================================================================
// CLASS 2: Real PG16 (`app_user` `NOBYPASSRLS`) RLS, Auth Hardening, Stage 10 APIs & IAM
// ============================================================================

#[tokio::test]
async fn class2_pg16_rls_auth_hardening_vault_leases_onboarding_discoveries_alerts_and_iam() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let ws_a = WorkspaceId::new_v4();
    let ws_b = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let admin_b = UserId::new_v4();
    let gh_only = UserId::new_v4();
    let node_scoped_user = UserId::new_v4();
    let cluster_scoped_admin = UserId::new_v4();
    let deny_settings_user = UserId::new_v4();
    let ws_ids = vec![ws_a, ws_b];
    let user_ids = vec![
        admin1,
        admin2,
        admin_b,
        gh_only,
        node_scoped_user,
        cluster_scoped_admin,
        deny_settings_user,
    ];

    let mp = migrator_pool.clone();
    let ap = app_pool.clone();
    let cleanup_ws = ws_ids.clone();
    let cleanup_users = user_ids.clone();

    run_with_lifo_cleanup(
        || async move {
            let state = build_s6b_test_state(ap.clone(), &app_url, false);
            let admin1_email = format!("s10-a1-{ws_a}@example.test");
            let admin1_pw = synthetic_pw("Admin1");
            setup_ws_and_user(&mp, ws_a, admin1, &admin1_email, "admin")
                .await
                .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                admin2,
                &format!("s10-a2-{ws_a}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_ws_and_user(
                &mp,
                ws_b,
                admin_b,
                &format!("s10-b-{ws_b}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                gh_only,
                &format!("s10-gh-{ws_a}@example.test"),
                "operator",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                node_scoped_user,
                &format!("s10-scoped-{ws_a}@example.test"),
                "viewer",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                cluster_scoped_admin,
                &format!("s10-cadmin-{ws_a}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                deny_settings_user,
                &format!("s10-denyset-{ws_a}@example.test"),
                "viewer",
            )
            .await
            .unwrap();

            let admin1_hash = hash_password(&admin1_pw).await.unwrap();
            sqlx::query("UPDATE users SET password_hash = $2, totp_enabled = false WHERE id = $1")
                .bind(admin1.as_uuid())
                .bind(&admin1_hash)
                .execute(&mp)
                .await
                .unwrap();

            // Configure `gh_only`, `node_scoped_user`, and `deny_settings_user` as `custom_policy_only = true`!
            sqlx::query(
                "UPDATE workspace_members SET custom_policy_only = true \
                 WHERE workspace_id = $1 AND user_id = ANY($2)",
            )
            .bind(ws_a.as_uuid())
            .bind(&[
                gh_only.as_uuid(),
                node_scoped_user.as_uuid(),
                deny_settings_user.as_uuid(),
            ][..])
            .execute(&mp)
            .await
            .unwrap();

            let (node_master, _) =
                create_test_node(&ap, ws_a, "s10-k8s-master", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();
            let (node_worker, _) =
                create_test_node(&ap, ws_a, "s10-k8s-worker", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();
            let (node_rogue_worker, _) =
                create_test_node(&ap, ws_a, "s10-k8s-rogue-worker", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();
            let (node_swarm, _) =
                create_test_node(&ap, ws_a, "s10-swarm-mgr", RuntimeKind::Docker, false)
                    .await
                    .unwrap();
            let (node_temp, _) =
                create_test_node(&ap, ws_a, "s10-cascade-node", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();

            // Grant `node_scoped_user` `backups:write` ONLY on `node_master`, and grant
            // `deny_settings_user` wildcard `settings:manage` PLUS explicit Deny on `node_swarm`!
            {
                let mut tx_g = begin_workspace_tx(&ap, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO iam_resource_grants \
                     (workspace_id, user_id, effect, capability, resource_kind, resource_id, granted_by) \
                     VALUES \
                       ($1, $2, 'allow', 'backups:write', 'node', $3, $4), \
                       ($1, $5, 'allow', 'settings:manage', '*', NULL, $4), \
                       ($1, $5, 'deny',  'settings:manage', 'node', $6, $4)",
                )
                .bind(ws_a.as_uuid())
                .bind(node_scoped_user.as_uuid())
                .bind(node_master.to_string())
                .bind(admin1.as_uuid())
                .bind(deny_settings_user.as_uuid())
                .bind(node_swarm.to_string())
                .execute(&mut *tx_g)
                .await
                .unwrap();
                tx_g.commit().await.unwrap();
            }

            let (addr, _srv_handle) =
                spawn_http_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let client = Client::new();

            let jwt_a1 = create_test_session_jwt(&mp, &state, ws_a, admin1).await;
            let jwt_a2 = create_test_session_jwt(&mp, &state, ws_a, admin2).await;
            let jwt_b = create_test_session_jwt(&mp, &state, ws_b, admin_b).await;
            let jwt_gh = create_test_session_jwt(&mp, &state, ws_a, gh_only).await;
            let jwt_scoped = create_test_session_jwt(&mp, &state, ws_a, node_scoped_user).await;
            let jwt_cadmin = create_test_session_jwt(&mp, &state, ws_a, cluster_scoped_admin).await;
            let jwt_denyset = create_test_session_jwt(&mp, &state, ws_a, deny_settings_user).await;

            // ---------------------------------------------------------------
            // 1. Auth Hardening: Login, Refresh CSRF, Zombie Logout, TOTP Enroll, Lockout
            // ---------------------------------------------------------------
            let (st_login, hdrs_login, body_login) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_a),
                &[],
                Some(json!({ "email": admin1_email, "password": admin1_pw })),
            )
            .await;
            assert_eq!(st_login, StatusCode::OK, "login failed: {body_login}");
            let login_jwt = body_login["data"]["access_token"]
                .as_str()
                .unwrap()
                .to_owned();
            let cookie1 = extract_set_cookie_pair(&hdrs_login).expect("refresh cookie");

            // /auth/refresh WITHOUT X-CSRF-Protection: 1 MUST fail 403!
            let (st_ref_no_csrf, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[("cookie", &cookie1)],
                None,
            )
            .await;
            assert_eq!(st_ref_no_csrf, StatusCode::FORBIDDEN);

            // /auth/refresh WITH X-CSRF-Protection: 1 MUST rotate cleanly!
            let (st_ref_ok, hdrs_ref_ok, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[("cookie", &cookie1), ("x-csrf-protection", "1")],
                None,
            )
            .await;
            assert_eq!(st_ref_ok, StatusCode::OK);
            let cookie2 = extract_set_cookie_pair(&hdrs_ref_ok).expect("rotated refresh cookie");

            // Zombie logout WITHOUT Bearer AND WITHOUT X-CSRF-Protection: 1 MUST return 403!
            let (st_lo_no_csrf, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/logout"),
                None,
                None,
                &[("cookie", &cookie2)],
                None,
            )
            .await;
            assert_eq!(st_lo_no_csrf, StatusCode::FORBIDDEN);

            // Zombie logout WITH expired/invalid Bearer + cookie2 + X-CSRF-Protection: 1 MUST return 200,
            // revoke DB session, and send Max-Age=0 clear cookie!
            let (st_lo_zombie, hdrs_lo_zombie, body_lo_zombie) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/logout"),
                Some("eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.invalid_expired_sig"),
                None,
                &[("cookie", &cookie2), ("x-csrf-protection", "1")],
                None,
            )
            .await;
            assert_eq!(
                st_lo_zombie,
                StatusCode::OK,
                "zombie logout failed: {body_lo_zombie}"
            );
            let cleared_hdr = hdrs_lo_zombie
                .get(header::SET_COOKIE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                cleared_hdr.contains("k8sagents_refresh=;") && cleared_hdr.contains("Max-Age=0"),
                "expected clear cookie header, got: {cleared_hdr}"
            );
            // Revoked cookie2 can no longer refresh — and replaying a revoked refresh token
            // triggers family-wide reuse detection revoking admin1's other sessions!
            let (st_ref_revoked, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[("cookie", &cookie2), ("x-csrf-protection", "1")],
                None,
            )
            .await;
            assert_eq!(st_ref_revoked, StatusCode::UNAUTHORIZED);
            let (st_old_jwt_revoked, _, _) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/me"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_old_jwt_revoked, StatusCode::UNAUTHORIZED);

            // Re-mint an active interactive session for admin1 after the reuse-detection test.
            let jwt_a1 = create_test_session_jwt(&mp, &state, ws_a, admin1).await;

            // /auth/totp/enroll regular session: missing password -> 400; wrong password -> 401; valid -> 200 + audit!
            let (st_enr_missing, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/totp/enroll"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_enr_missing, StatusCode::BAD_REQUEST);

            let (st_enr_wrong, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/totp/enroll"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                Some(json!({ "password": synthetic_pw("WrongTotp") })),
            )
            .await;
            assert_eq!(st_enr_wrong, StatusCode::UNAUTHORIZED);

            let (st_enr_ok, _, body_enr_ok) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/totp/enroll"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                Some(json!({ "password": admin1_pw })),
            )
            .await;
            assert_eq!(st_enr_ok, StatusCode::OK, "totp enroll failed: {body_enr_ok}");
            assert!(body_enr_ok["data"]["secret_base32"].as_str().is_some());

            let mut tx = begin_workspace_tx(&ap, ws_a).await.unwrap();
            let enroll_audit_cnt: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM audit_events \
                 WHERE workspace_id = $1 AND action = 'auth.totp.enroll_started'",
            )
            .bind(ws_a.as_uuid())
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            assert!(enroll_audit_cnt >= 1, "expected auth.totp.enroll_started audit row");

            // Login lockout non-enumeration: 5 bad passwords lock account; 6th attempt even with valid pw returns 401!
            let _ = login_jwt;
            for i in 1..=5 {
                let (st_bad, _, _) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/auth/login"),
                    None,
                    Some(ws_a),
                    &[],
                    Some(json!({ "email": admin1_email, "password": synthetic_pw(&format!("Bad{i}")) })),
                )
                .await;
                assert_eq!(st_bad, StatusCode::UNAUTHORIZED);
            }
            let (st_locked_valid_pw, _, body_locked) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_a),
                &[],
                Some(json!({ "email": admin1_email, "password": admin1_pw })),
            )
            .await;
            assert_eq!(
                st_locked_valid_pw,
                StatusCode::UNAUTHORIZED,
                "account lockout must normalize to 401 (no 429 enumeration): {body_locked}"
            );
            let (st_unknown_email, _, body_unknown) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_a),
                &[],
                Some(json!({ "email": format!("nonexistent-{ws_a}@example.test"), "password": admin1_pw })),
            )
            .await;
            assert_eq!(st_unknown_email, StatusCode::UNAUTHORIZED);
            assert_eq!(
                body_locked["error"]["message"],
                body_unknown["error"]["message"],
                "locked account and unknown email must return identical error message"
            );

            // ---------------------------------------------------------------
            // 2. Command Verify Key Endpoint
            // ---------------------------------------------------------------
            let (st_vk, _, body_vk) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/agents/command-verify-key"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_vk, StatusCode::OK);
            assert_eq!(
                body_vk["data"]["command_verify_pubkey_hex"].as_str(),
                Some(state.command_verify_pubkey_hex().as_str())
            );

            // ---------------------------------------------------------------
            // 3. Vault Secrets CRUD + RLS Isolation + ON DELETE CASCADE
            // ---------------------------------------------------------------
            let vault_pw_val = format!("{}{}", concat!("Vault_", "SuperSecret_"), "8899!");
            let su_v1 =
                mint_bound_step_up_token(&state, ws_a, admin1, "vault.secret.create", "prod-pg-dsn")
                    .await;
            let (st_vc, _, body_vc) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_v1)],
                Some(json!({
                    "name": "prod-pg-dsn",
                    "secret_kind": "generic_secret",
                    "secret_value": vault_pw_val,
                    "scoped_node_id": node_temp,
                })),
            )
            .await;
            assert_eq!(st_vc, StatusCode::CREATED, "create vault secret failed: {body_vc}");
            let secret_id = Uuid::parse_str(body_vc["data"]["id"].as_str().unwrap()).unwrap();
            assert_eq!(body_vc["data"]["secret_ref"], format!("vault:{secret_id}"));
            assert!(
                !body_vc.to_string().contains(&vault_pw_val),
                "vault response must NEVER contain plaintext secret"
            );

            // Cross-workspace RLS: ws_b MUST see 0 vault secrets from ws_a!
            let (st_vl_b, _, body_vl_b) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_b),
                Some(ws_b),
                &[],
                None,
            )
            .await;
            assert_eq!(st_vl_b, StatusCode::OK);
            assert_eq!(body_vl_b["data"].as_array().unwrap().len(), 0);

            // ---------------------------------------------------------------
            // 4. Node Capability Leases: 4-Eyes, Monotonic lease_seq, RLS & CASCADE
            // ---------------------------------------------------------------
            let lease_caps = vec![
                NodeLeaseCapability::SysctlWrite,
                NodeLeaseCapability::DbMutations,
            ];
            let lease_payload_1 = build_node_capability_lease_grant_approval_payload(
                node_temp,
                &lease_caps,
                NodeLeaseMode::Jit,
                900,
                "incident triage",
            );
            let appr_l1 = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node_temp.to_string(),
                lease_payload_1,
            )
            .await;
            let su_l1 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node_temp.to_string(),
            )
            .await;
            let (st_l1, _, body_l1) = send_req(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_temp}/capability-leases"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_l1),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_l1.to_string()),
                ],
                Some(json!({
                    "capabilities": ["sysctl_write", "db_mutations"],
                    "lease_mode": "jit",
                    "ttl_secs": 900,
                    "reason": "incident triage",
                })),
            )
            .await;
            assert_eq!(st_l1, StatusCode::OK, "grant lease #1 failed: {body_l1}");
            assert_eq!(body_l1["data"]["lease_seq"], 1);
            assert_eq!(body_l1["data"]["active"], true);

            // Grant lease #2 -> monotonic lease_seq=2 & prior lease revoked!
            let lease_payload_2 = build_node_capability_lease_grant_approval_payload(
                node_temp,
                &[NodeLeaseCapability::FirewallAndHardening],
                NodeLeaseMode::WorkspaceManaged,
                86_400,
                "managed firewall",
            );
            let appr_l2 = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node_temp.to_string(),
                lease_payload_2,
            )
            .await;
            let su_l2 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node_temp.to_string(),
            )
            .await;
            let (st_l2, _, body_l2) = send_req(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_temp}/capability-leases"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_l2),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_l2.to_string()),
                ],
                Some(json!({
                    "capabilities": ["firewall_and_hardening"],
                    "lease_mode": "workspace_managed",
                    "ttl_secs": 86_400,
                    "reason": "managed firewall",
                })),
            )
            .await;
            assert_eq!(st_l2, StatusCode::OK, "grant lease #2 failed: {body_l2}");
            assert_eq!(body_l2["data"]["lease_seq"], 2);

            // Host detail includes active_capability_lease!
            let (st_host_det, _, body_host_det) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_temp}"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_host_det, StatusCode::OK);
            assert_eq!(body_host_det["data"]["active_capability_lease"]["lease_seq"], 2);

            // Cross-workspace RLS on node_capability_leases (`app_user` `NOBYPASSRLS`)!
            let mut tx_b = begin_workspace_tx(&ap, ws_b).await.unwrap();
            let b_leases: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM node_capability_leases")
                    .fetch_one(&mut *tx_b)
                    .await
                    .unwrap();
            let b_vaults: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vault_secrets")
                .fetch_one(&mut *tx_b)
                .await
                .unwrap();
            tx_b.commit().await.unwrap();
            assert_eq!(b_leases, 0, "ws_b RLS leak on node_capability_leases");
            assert_eq!(b_vaults, 0, "ws_b RLS leak on vault_secrets");

            // Deleting node_temp MUST CASCADE-delete both its capability leases AND its scoped vault secret!
            let su_del_node = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                "host.delete",
                &node_temp.to_string(),
            )
            .await;
            let (st_del_node, _, _) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/hosts/{node_temp}"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_del_node)],
                None,
            )
            .await;
            assert_eq!(st_del_node, StatusCode::OK);

            let mut tx_a = begin_workspace_tx(&ap, ws_a).await.unwrap();
            let rem_leases: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM node_capability_leases WHERE node_id = $1",
            )
            .bind(node_temp.as_uuid())
            .fetch_one(&mut *tx_a)
            .await
            .unwrap();
            let rem_vaults: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM vault_secrets WHERE id = $1")
                    .bind(secret_id)
                    .fetch_one(&mut *tx_a)
                    .await
                    .unwrap();
            tx_a.commit().await.unwrap();
            assert_eq!(rem_leases, 0, "ON DELETE CASCADE failed for node_capability_leases");
            assert_eq!(rem_vaults, 0, "ON DELETE CASCADE failed for scoped vault_secrets");

            // ---------------------------------------------------------------
            // 5. Discoveries, 4-Eyes Onboarding & Explicit `worker_node_ids`
            // ---------------------------------------------------------------
            let master_caps = NodeDiscoveredCapabilities {
                k8s_control_plane: true,
                kubeconfig_present: true,
                etcd_corrupt_detected: true,
                unauth_docker_tcp_2375: true,
                postgres_listening: true,
                ..Default::default()
            };
            let worker_caps = NodeDiscoveredCapabilities {
                k8s_worker: true,
                ..Default::default()
            };
            let swarm_caps = NodeDiscoveredCapabilities {
                docker_available: true,
                docker_swarm_manager: true,
                unprotected_redis_6379: true,
                redis_listening: true,
                ..Default::default()
            };
            let mut tx_d = begin_workspace_tx(&ap, ws_a).await.unwrap();
            for (nid, cap) in [
                (node_master, &master_caps),
                (node_worker, &worker_caps),
                (node_rogue_worker, &worker_caps),
                (node_swarm, &swarm_caps),
            ] {
                sqlx::query("UPDATE nodes SET discovered_capabilities = $2 WHERE id = $1")
                    .bind(nid.as_uuid())
                    .bind(sqlx::types::Json(serde_json::to_value(cap).unwrap()))
                    .execute(&mut *tx_d)
                    .await
                    .unwrap();
            }
            tx_d.commit().await.unwrap();

            let (st_disc, _, body_disc) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/discoveries"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_disc, StatusCode::OK);
            let disc_items = body_disc["data"].as_array().unwrap();
            assert!(disc_items.iter().any(|d| d["kind"] == "k8s_etcd_corrupt"));
            assert!(disc_items.iter().any(|d| d["kind"] == "unauth_docker_tcp_2375"));
            assert!(disc_items.iter().any(|d| d["kind"] == "unprotected_redis_6379"));
            assert!(
                disc_items
                    .iter()
                    .any(|d| d["kind"] == "k8s_cluster_ready_to_onboard" && d["already_onboarded"] == false)
            );

            // Enforce 4-Eyes on onboarding in `team_four_eyes` mode AND verify explicit `worker_node_ids`
            // (rogue agent self-reporting `k8s_worker = true` MUST NOT be auto-bound!).
            sqlx::query(
                "UPDATE workspaces \
                 SET governance_mode = 'team_four_eyes', \
                     settings = jsonb_set(settings, '{require_four_eyes}', 'true'::jsonb) \
                 WHERE id = $1",
            )
            .bind(ws_a.as_uuid())
            .execute(&mp)
            .await
            .unwrap();
            let su_ob_no4e = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_CLUSTER_MUTATE,
                &node_master.to_string(),
            )
            .await;
            let (st_ob_no4e, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/onboard-discovered"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_ob_no4e)],
                Some(json!({ "target": "k8s_host_local", "worker_node_ids": [node_worker] })),
            )
            .await;
            assert_eq!(
                st_ob_no4e,
                StatusCode::FORBIDDEN,
                "team_four_eyes MUST require 4-Eyes approval for onboard-discovered"
            );

            let ob_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_CLUSTER_MUTATE,
                &node_master.to_string(),
                json!({
                    "node_id": node_master,
                    "target": "k8s_host_local",
                    "cluster_name": Value::Null,
                    "worker_node_ids": [node_worker],
                }),
            )
            .await;
            let su_ob1 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_CLUSTER_MUTATE,
                &node_master.to_string(),
            )
            .await;
            let (st_ob1, _, body_ob1) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/onboard-discovered"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_ob1),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &ob_appr),
                ],
                Some(json!({ "target": "k8s_host_local", "worker_node_ids": [node_worker] })),
            )
            .await;
            assert_eq!(st_ob1, StatusCode::OK, "k8s onboard failed: {body_ob1}");
            assert_eq!(body_ob1["data"]["created"], true);
            assert_eq!(body_ob1["data"]["auth_mode"], "host_local_kubeconfig");
            assert_eq!(body_ob1["data"]["connection_mode"], "agent_tunnel");
            let bound_ids: Vec<String> = body_ob1["data"]["bound_node_ids"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().to_owned())
                .collect();
            assert!(bound_ids.contains(&node_master.to_string()));
            assert!(bound_ids.contains(&node_worker.to_string()));
            assert!(
                !bound_ids.contains(&node_rogue_worker.to_string()),
                "unlisted k8s_worker MUST NOT be blindly auto-bound"
            );
            {
                let mut tx_rw = begin_workspace_tx(&ap, ws_a).await.unwrap();
                let rogue_cid: Option<Uuid> =
                    sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE id = $1")
                        .bind(node_rogue_worker.as_uuid())
                        .fetch_one(&mut *tx_rw)
                        .await
                        .unwrap();
                tx_rw.commit().await.unwrap();
                assert!(rogue_cid.is_none(), "unlisted worker must stay unbound");
            }

            // Switch back to `solo_devops` for 1-click idempotent replay + Swarm onboarding!
            sqlx::query(
                "UPDATE workspaces \
                 SET governance_mode = 'solo_devops', \
                     settings = jsonb_set(settings, '{require_four_eyes}', 'false'::jsonb) \
                 WHERE id = $1",
            )
            .bind(ws_a.as_uuid())
            .execute(&mp)
            .await
            .unwrap();

            // Idempotent replay returns created=false with same cluster_id!
            let su_ob2 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_CLUSTER_MUTATE,
                &node_master.to_string(),
            )
            .await;
            let (st_ob2, _, body_ob2) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/onboard-discovered"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_ob2)],
                Some(json!({ "target": "k8s_host_local" })),
            )
            .await;
            assert_eq!(st_ob2, StatusCode::OK);
            assert_eq!(body_ob2["data"]["created"], false);
            assert_eq!(body_ob2["data"]["cluster_id"], body_ob1["data"]["cluster_id"]);

            // Onboard Swarm manager
            let su_sw = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_CLUSTER_MUTATE,
                &node_swarm.to_string(),
            )
            .await;
            let (st_sw, _, body_sw) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_swarm}/onboard-discovered"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_sw)],
                Some(json!({ "target": "docker_swarm" })),
            )
            .await;
            assert_eq!(st_sw, StatusCode::OK, "swarm onboard failed: {body_sw}");
            assert_eq!(body_sw["data"]["kind"], "docker_swarm");
            assert_eq!(body_sw["data"]["created"], true);

            // ---------------------------------------------------------------
            // 6. 1-Click Core Fleet Alert Pack Idempotency + Concurrent Advisory Lock
            // ---------------------------------------------------------------
            let (st_ap1, _, body_ap1) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/presets/apply-pack"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_ap1, StatusCode::OK, "apply-pack #1 failed: {body_ap1}");
            assert_eq!(body_ap1["data"]["created_count"], 5);
            assert_eq!(body_ap1["data"]["skipped_count"], 0);

            let (st_ap2, _, body_ap2) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/alerts/presets/apply-pack"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_ap2, StatusCode::OK);
            assert_eq!(body_ap2["data"]["created_count"], 0);
            assert_eq!(body_ap2["data"]["skipped_count"], 5);

            // Parallel apply-pack race on fresh `ws_b` serialized by `pg_advisory_xact_lock`!
            let apply_pack_url = format!("{base}/api/v1/alerts/presets/apply-pack");
            let (res_b1, res_b2) = tokio::join!(
                send_req(
                    &client,
                    Method::POST,
                    &apply_pack_url,
                    Some(&jwt_b),
                    Some(ws_b),
                    &[],
                    None,
                ),
                send_req(
                    &client,
                    Method::POST,
                    &apply_pack_url,
                    Some(&jwt_b),
                    Some(ws_b),
                    &[],
                    None,
                ),
            );
            assert_eq!(res_b1.0, StatusCode::OK);
            assert_eq!(res_b2.0, StatusCode::OK);
            let created_sum = res_b1.2["data"]["created_count"].as_u64().unwrap()
                + res_b2.2["data"]["created_count"].as_u64().unwrap();
            let skipped_sum = res_b1.2["data"]["skipped_count"].as_u64().unwrap()
                + res_b2.2["data"]["skipped_count"].as_u64().unwrap();
            assert_eq!(created_sum, 5, "concurrent apply-pack must create exactly 5 rules");
            assert_eq!(skipped_sum, 5, "concurrent apply-pack must skip exactly 5 rules");
            {
                let mut tx_b = begin_workspace_tx(&ap, ws_b).await.unwrap();
                let b_cnt: i64 =
                    sqlx::query_scalar("SELECT COUNT(*) FROM alert_rules WHERE workspace_id = $1")
                        .bind(ws_b.as_uuid())
                        .fetch_one(&mut *tx_b)
                        .await
                        .unwrap();
                tx_b.commit().await.unwrap();
                assert_eq!(b_cnt, 5, "ws_b must have exact total 5 alert rules");
            }

            // ---------------------------------------------------------------
            // 6b. P1 #1 HA Shared `rpc_auth_seq` Monotonicity Across Replicas
            // ---------------------------------------------------------------
            let signer_rep_a = TunnelRpcSigner::new_for_test(
                ap.clone(),
                state.crypto.clone(),
                state.command_signing_key.clone(),
            );
            let signer_rep_b = TunnelRpcSigner::new_for_test(
                ap.clone(),
                state.crypto.clone(),
                state.command_signing_key.clone(),
            );
            let ping = AgentCommand::InspectHost {};
            let s_a1 = signer_rep_a
                .sign_command_for_test(ws_a, node_master, &ping)
                .await
                .unwrap()
                .rpc_seq;
            let s_b1 = signer_rep_b
                .sign_command_for_test(ws_a, node_master, &ping)
                .await
                .unwrap()
                .rpc_seq;
            let s_a2 = signer_rep_a
                .sign_command_for_test(ws_a, node_master, &ping)
                .await
                .unwrap()
                .rpc_seq;
            let s_b2 = signer_rep_b
                .sign_command_for_test(ws_a, node_master, &ping)
                .await
                .unwrap()
                .rpc_seq;
            assert!(
                s_a1 < s_b1 && s_b1 < s_a2 && s_a2 < s_b2,
                "shared PG16 rpc_auth_seq must strictly increase across replicas: {s_a1}, {s_b1}, {s_a2}, {s_b2}"
            );

            // ---------------------------------------------------------------
            // 6c. P1 #4 Vault Horizontal IAM Isolation (Node-Scoped Persona)
            // ---------------------------------------------------------------
            let mut seeded_vault_ids = std::collections::HashMap::new();
            for (vname, scoped_nid) in [
                ("sec-node-master", Some(node_master)),
                ("sec-node-swarm", Some(node_swarm)),
                ("sec-ws-wide", None),
            ] {
                let su_v = mint_bound_step_up_token(
                    &state,
                    ws_a,
                    admin1,
                    "vault.secret.create",
                    vname,
                )
                .await;
                let (st_v, _, b_v) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/vault/secrets"),
                    Some(&jwt_a1),
                    Some(ws_a),
                    &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_v)],
                    Some(json!({
                        "name": vname,
                        "secret_kind": "generic_secret",
                        "scoped_node_id": scoped_nid,
                        "secret_value": synthetic_pw(vname),
                    })),
                )
                .await;
                assert_eq!(st_v, StatusCode::CREATED, "seed vault {vname}: {b_v}");
                seeded_vault_ids.insert(vname, b_v["data"]["id"].as_str().unwrap().to_owned());
            }
            let (st_sc_list, _, body_sc_list) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_scoped),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(
                st_sc_list,
                StatusCode::OK,
                "node-scoped backups:write user should list allowed vault metadata: {body_sc_list}"
            );
            let sc_names: Vec<&str> = body_sc_list["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                sc_names,
                vec!["sec-node-master"],
                "node-scoped persona must ONLY see node_master secrets, never other nodes or ws-wide secrets"
            );

            // Scope `cluster_scoped_admin` strictly to the newly onboarded K8s cluster (`cluster_a`):
            // - MUST be rejected 403 trying to bind unbound `node_rogue_worker` via `onboard-discovered`!
            // - MUST see ONLY `sec-node-master` (inside `cluster_a`) in `GET /api/v1/vault/secrets`
            //   (NEVER `sec-node-swarm` in `cluster_b` or workspace-wide `sec-ws-wide`)!
            let k8s_cluster_uuid =
                Uuid::parse_str(body_ob1["data"]["cluster_id"].as_str().unwrap()).unwrap();
            sqlx::query(
                "UPDATE workspace_members SET allowed_cluster_ids = $3 \
                 WHERE workspace_id = $1 AND user_id = $2",
            )
            .bind(ws_a.as_uuid())
            .bind(cluster_scoped_admin.as_uuid())
            .bind(&[k8s_cluster_uuid][..])
            .execute(&mp)
            .await
            .unwrap();

            let (st_ca_ob, _, body_ca_ob) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/onboard-discovered"),
                Some(&jwt_cadmin),
                Some(ws_a),
                &[],
                Some(json!({
                    "target": "k8s_host_local",
                    "worker_node_ids": [node_rogue_worker],
                })),
            )
            .await;
            assert_eq!(
                st_ca_ob,
                StatusCode::FORBIDDEN,
                "cluster-scoped admin MUST get 403 trying to bind unbound worker: {body_ca_ob}"
            );

            let (st_ca_v, _, body_ca_v) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_cadmin),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_ca_v, StatusCode::OK, "cluster-scoped admin vault list: {body_ca_v}");
            let ca_v_names: Vec<&str> = body_ca_v["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["name"].as_str().unwrap())
                .collect();
            assert_eq!(
                ca_v_names,
                vec!["sec-node-master"],
                "cluster-scoped admin MUST NOT see cluster_b or workspace-wide vault secrets"
            );

            // R/W parity: cluster-scoped admin MUST also get 403 creating/deleting ws-wide or cluster_b secrets!
            for (cname, scoped_nid) in [
                ("ca-ws-wide-blocked", None),
                ("ca-swarm-blocked", Some(node_swarm)),
            ] {
                let (st_c_deny, _, b_c_deny) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/vault/secrets"),
                    Some(&jwt_cadmin),
                    Some(ws_a),
                    &[],
                    Some(json!({
                        "name": cname,
                        "secret_kind": "generic_secret",
                        "scoped_node_id": scoped_nid,
                        "secret_value": synthetic_pw(cname),
                    })),
                )
                .await;
                assert_eq!(
                    st_c_deny,
                    StatusCode::FORBIDDEN,
                    "cluster-scoped admin MUST be blocked 403 creating {cname}: {b_c_deny}"
                );
            }
            for target_name in ["sec-ws-wide", "sec-node-swarm"] {
                let target_vid = &seeded_vault_ids[target_name];
                let (st_d_deny, _, b_d_deny) = send_req(
                    &client,
                    Method::DELETE,
                    &format!("{base}/api/v1/vault/secrets/{target_vid}"),
                    Some(&jwt_cadmin),
                    Some(ws_a),
                    &[],
                    None,
                )
                .await;
                assert_eq!(
                    st_d_deny,
                    StatusCode::FORBIDDEN,
                    "cluster-scoped admin MUST be blocked 403 deleting {target_name}: {b_d_deny}"
                );
            }

            // Explicit `Deny(settings:manage, node, node_swarm)` MUST hide `sec-node-swarm` even
            // when caller holds wildcard `Allow(settings:manage, *)`!
            let (st_ds_v, _, body_ds_v) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_denyset),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_ds_v, StatusCode::OK, "deny-settings vault list: {body_ds_v}");
            let ds_v_names: Vec<&str> = body_ds_v["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|r| r["name"].as_str().unwrap())
                .collect();
            assert!(
                ds_v_names.contains(&"sec-node-master") && ds_v_names.contains(&"sec-ws-wide"),
                "wildcard settings:manage user should still see non-denied secrets: {ds_v_names:?}"
            );
            assert!(
                !ds_v_names.contains(&"sec-node-swarm"),
                "explicit Deny(settings:manage, node, node_swarm) MUST hide sec-node-swarm: {ds_v_names:?}"
            );

            // ---------------------------------------------------------------
            // 7. Governed ReadWrite db_connections + ReadOnly Write Guard (P1 #2 + P2 #9)
            // ---------------------------------------------------------------
            let rw_appr = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_DB_CONN_MUTATE,
                "rw-pg-s10",
                json!({
                    "name": "rw-pg-s10",
                    "node_id": node_master,
                    "db_engine": "postgres",
                    "access_mode": "host_tcp",
                    "container_name": Value::Null,
                    "host": "127.0.0.1",
                    "port": 5432,
                    "database_name": "appdb",
                    "username": "app_rw",
                    "tls_mode": "prefer",
                    "password_changed": false,
                    "read_only_only": false,
                }),
            )
            .await;
            let su_rw = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_DB_CONN_MUTATE,
                "rw-pg-s10",
            )
            .await;
            let (st_rw, _, body_rw) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/db-ops/connections"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_rw),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &rw_appr.to_string()),
                ],
                Some(json!({
                    "node_id": node_master,
                    "name": "rw-pg-s10",
                    "db_engine": "postgres",
                    "access_mode": "host_tcp",
                    "host": "127.0.0.1",
                    "port": 5432,
                    "database_name": "appdb",
                    "username": "app_rw",
                    "tls_mode": "prefer",
                    "read_only_only": false,
                })),
            )
            .await;
            assert_eq!(st_rw, StatusCode::CREATED, "RW db_connection create failed: {body_rw}");
            assert_eq!(body_rw["data"]["read_only_only"], false);
            {
                let mut tx_aud = begin_workspace_tx(&ap, ws_a).await.unwrap();
                let ro_meta: Option<bool> = sqlx::query_scalar(
                    "SELECT (metadata->>'read_only_only')::boolean \
                     FROM audit_events \
                     WHERE workspace_id = $1 AND action = 'db_ops.connection.created' \
                       AND metadata->>'name' = 'rw-pg-s10' \
                     ORDER BY occurred_at DESC LIMIT 1",
                )
                .bind(ws_a.as_uuid())
                .fetch_optional(&mut *tx_aud)
                .await
                .unwrap();
                tx_aud.commit().await.unwrap();
                assert_eq!(
                    ro_meta,
                    Some(false),
                    "db_ops.connection.created audit metadata must record read_only_only"
                );
            }

            // Saved `read_only_only = true` connections MUST fail closed 403 on redis/mutate & activity/signal!
            let ro_pg_id = Uuid::new_v4();
            let ro_redis_id = Uuid::new_v4();
            {
                let mut tx_ro = begin_workspace_tx(&ap, ws_a).await.unwrap();
                sqlx::query(
                    "INSERT INTO db_connections \
                     (id, workspace_id, node_id, name, db_engine, access_mode, host, port, database_name, tls_mode, read_only_only, created_by) \
                     VALUES ($1, $2, $3, 'ro-pg-guard', 'postgres', 'host_tcp', '127.0.0.1', 5432, 'appdb', 'disable', true, $4)",
                )
                .bind(ro_pg_id)
                .bind(ws_a.as_uuid())
                .bind(node_master.as_uuid())
                .bind(admin1.as_uuid())
                .execute(&mut *tx_ro)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO db_connections \
                     (id, workspace_id, node_id, name, db_engine, access_mode, host, port, database_name, tls_mode, read_only_only, created_by) \
                     VALUES ($1, $2, $3, 'ro-redis-guard', 'redis', 'host_tcp', '127.0.0.1', 6379, '0', 'disable', true, $4)",
                )
                .bind(ro_redis_id)
                .bind(ws_a.as_uuid())
                .bind(node_master.as_uuid())
                .bind(admin1.as_uuid())
                .execute(&mut *tx_ro)
                .await
                .unwrap();
                tx_ro.commit().await.unwrap();
            }
            let (st_ro_redis, _, body_ro_redis) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/db/redis/mutate"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                Some(json!({
                    "connection_id": ro_redis_id,
                    "key": "blocked:ro",
                    "action": "set",
                    "value": "denied",
                })),
            )
            .await;
            assert_eq!(
                st_ro_redis,
                StatusCode::FORBIDDEN,
                "read_only_only=true Redis connection must reject mutate 403: {body_ro_redis}"
            );
            assert!(
                body_ro_redis["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("read-only"),
                "expected read-only error message, got: {body_ro_redis}"
            );

            let (st_ro_pg, _, body_ro_pg) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/db/activity/signal"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                Some(json!({
                    "connection_id": ro_pg_id,
                    "pid": 1234,
                    "signal": "cancel",
                })),
            )
            .await;
            assert_eq!(
                st_ro_pg,
                StatusCode::FORBIDDEN,
                "read_only_only=true Postgres connection must reject activity/signal 403: {body_ro_pg}"
            );
            assert!(
                body_ro_pg["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("read-only"),
                "expected read-only error message, got: {body_ro_pg}"
            );

            // Saved `read_only_only = true` PG connection MUST ALSO reject `/db/restore/begin` 403!
            let (st_ro_rst, _, body_ro_rst) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/db/restore/begin"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                Some(json!({
                    "connection_id": ro_pg_id,
                    "total_compressed_bytes": 128,
                    "expected_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                })),
            )
            .await;
            assert_eq!(
                st_ro_rst,
                StatusCode::FORBIDDEN,
                "read_only_only=true Postgres connection must reject restore/begin 403: {body_ro_rst}"
            );
            assert!(
                body_ro_rst["error"]["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("read-only"),
                "expected read-only error message on restore/begin, got: {body_ro_rst}"
            );

            // Saved `read_only_only = true` PG connection MUST BE ALLOWED through read-only guard on
            // `/db/dump/stream` (`DbConnWritePolicy::ReadOnlyAllowed` -> reaches offline-agent 502, NOT 403 read-only)!
            let su_dump = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_DB_CONN_DUMP,
                &ro_pg_id.to_string(),
            )
            .await;
            let (st_ro_dump, _, body_ro_dump) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_master}/db/dump/stream"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_dump)],
                Some(json!({ "connection_id": ro_pg_id })),
            )
            .await;
            assert_eq!(
                st_ro_dump,
                StatusCode::BAD_GATEWAY,
                "read_only_only=true PG connection must pass read-only guard on dump/stream and reach offline-agent 502: {body_ro_dump}"
            );
            assert_eq!(body_ro_dump["error"]["code"], "AGENT_UNREACHABLE");

            // ---------------------------------------------------------------
            // 8. Cross-Persona 403 Isolation (`custom_policy_only` GitHub-only user)
            // ---------------------------------------------------------------
            for (method, path, body) in [
                (Method::GET, "/api/v1/vault/secrets".to_owned(), None),
                (
                    Method::POST,
                    "/api/v1/vault/secrets".to_owned(),
                    Some(json!({
                        "name": "deny-secret",
                        "secret_kind": "generic_secret",
                        "secret_value": "blocked_val_1234",
                    })),
                ),
                (
                    Method::GET,
                    format!("/api/v1/hosts/{node_master}/capability-leases"),
                    None,
                ),
                (
                    Method::PUT,
                    format!("/api/v1/hosts/{node_master}/capability-leases"),
                    Some(json!({
                        "capabilities": ["sysctl_write"],
                        "lease_mode": "jit",
                        "ttl_secs": 300,
                    })),
                ),
                (
                    Method::POST,
                    format!("/api/v1/hosts/{node_master}/security-hardening"),
                    Some(json!({
                        "dry_run": true,
                        "close_docker_tcp_2375": true,
                        "restrict_redis_6379_to_local_and_lan": false,
                        "ensure_lan_safe_host_firewall": false,
                    })),
                ),
                (
                    Method::POST,
                    format!("/api/v1/hosts/{node_master}/onboard-discovered"),
                    Some(json!({ "target": "k8s_host_local" })),
                ),
                (Method::POST, "/api/v1/alerts/presets/apply-pack".to_owned(), None),
            ] {
                let (st_deny, _, b_deny) = send_req(
                    &client,
                    method.clone(),
                    &format!("{base}{path}"),
                    Some(&jwt_gh),
                    Some(ws_a),
                    &[],
                    body,
                )
                .await;
                assert_eq!(
                    st_deny,
                    StatusCode::FORBIDDEN,
                    "custom_policy_only user MUST be blocked 403 on {method} {path}, got {st_deny}: {b_deny}"
                );
            }

            let _ = ACTION_HOST_SECURITY_HARDENING;
            state.shutdown.cancel();
            Ok(())
        },
        move || async move {
            teardown_lifo(migrator_pool, cleanup_ws, cleanup_users).await;
        },
    )
    .await;
}

// ============================================================================
// CLASS 3: Live Loopback Control-Plane <-> Real `k8s-agent`
//          Signed RPC + Active PG16 Lease + Ephemeral X25519 `vault:<uuid>` Sealing
// ============================================================================

#[tokio::test]
async fn class3_live_loopback_cp_to_real_k8s_agent_signed_rpc_lease_and_vault_unseal() {
    let (migrator_pool, app_pool) = live_pg_pools_with_partitions().await;
    let (_, app_url) = live_db_urls();

    let ws_a = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();
    let ws_ids = vec![ws_a];
    let user_ids = vec![admin1, admin2];

    let mp = migrator_pool.clone();
    let ap = app_pool.clone();
    let cleanup_ws = ws_ids.clone();
    let cleanup_users = user_ids.clone();

    run_with_lifo_cleanup(
        || async move {
            let state = build_s6b_test_state(ap.clone(), &app_url, false);
            setup_ws_and_user(
                &mp,
                ws_a,
                admin1,
                &format!("s10-c3-a1-{ws_a}@example.test"),
                "admin",
            )
            .await
            .unwrap();
            setup_user_and_member(
                &mp,
                ws_a,
                admin2,
                &format!("s10-c3-a2-{ws_a}@example.test"),
                "admin",
            )
            .await
            .unwrap();

            let (node_live, agent_token) =
                create_test_node(&ap, ws_a, "s10-live-agent", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();
            let (node_other, _) =
                create_test_node(&ap, ws_a, "s10-other-node", RuntimeKind::BareMetal, false)
                    .await
                    .unwrap();

            let tmp_dir = std::env::temp_dir().join(format!("s10-c3-{}", Uuid::new_v4()));
            fs::create_dir_all(&tmp_dir).unwrap();
            let audit_file = tmp_dir.join("redis_shim_audit.log");
            let state_dir = tmp_dir.join("agent_state");
            fs::create_dir_all(&state_dir).unwrap();
            let redis_shim = compile_vault_redis_shim(&tmp_dir, &audit_file);

            let (addr, _srv_handle) =
                spawn_http_server(build_router(state.clone()), state.shutdown.child_token()).await;
            let base = format!("http://{addr}");
            let client = Client::new();
            let jwt_a1 = create_test_session_jwt(&mp, &state, ws_a, admin1).await;
            let jwt_a2 = create_test_session_jwt(&mp, &state, ws_a, admin2).await;

            // Boot REAL k8s-agent with ALL static privileges FALSE and AGENT_COMMAND_VERIFY_PUBKEY pinned!
            let verify_hex = state.command_verify_pubkey_hex();
            let ws_str = ws_a.to_string();
            let ws_url = format!("ws://{addr}/api/v1/agents/tunnel");
            let state_dir_str = state_dir.to_string_lossy().into_owned();
            let agent_cfg = Arc::new(
                AgentConfig::from_vars([
                    ("CONTROL_PLANE_URL", ws_url.as_str()),
                    ("AGENT_AUTH_TOKEN", agent_token.as_str()),
                    ("AGENT_WORKSPACE_ID", ws_str.as_str()),
                    ("AGENT_HOSTNAME", "s10-live-agent"),
                    ("AGENT_COMMAND_VERIFY_PUBKEY", verify_hex.as_str()),
                    ("AGENT_STATE_DIR", state_dir_str.as_str()),
                    ("AGENT_ALLOW_DB_MUTATIONS", "false"),
                    ("AGENT_ALLOW_SYSCTL_WRITE", "false"),
                    ("AGENT_ENABLE_HOST_SHELL", "false"),
                ])
                .unwrap(),
            );
            let dispatcher = Arc::new(AgentDispatcher::from_config(&agent_cfg).with_db_ops_overrides(
                None,
                None,
                Some(redis_shim.to_string_lossy().into_owned()),
                Some(Duration::from_secs(30)),
                None,
            ));
            let agent_pub_hex = dispatcher.x25519_pubkey_hex();
            let agent_stop = CancellationToken::new();
            let agent_handle = tokio::spawn(run_tunnel_client(
                agent_cfg,
                Arc::new(AgentTelemetryState::new()),
                dispatcher,
                TunnelClientConfig::default(),
                agent_stop.clone(),
            ));

            wait_node_online(&client, &base, &jwt_a1, ws_a, node_live).await;

            // Wait until agent heartbeat persists `agent_x25519_pubkey_hex` in PG16!
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let mut tx = begin_workspace_tx(&ap, ws_a).await.unwrap();
                    let persisted: Option<String> = sqlx::query_scalar(
                        "SELECT agent_x25519_pubkey_hex FROM nodes WHERE id = $1",
                    )
                    .bind(node_live.as_uuid())
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap();
                    tx.commit().await.unwrap();
                    if persisted.as_deref() == Some(agent_pub_hex.as_str()) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
            })
            .await
            .expect("agent heartbeat must persist agent_x25519_pubkey_hex");

            // Verify GET /api/v1/hosts/{id} reports vault_ready=true and exact X25519 pubkey!
            let (st_h, _, body_h) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/{node_live}"),
                Some(&jwt_a1),
                Some(ws_a),
                &[],
                None,
            )
            .await;
            assert_eq!(st_h, StatusCode::OK);
            assert_eq!(body_h["data"]["vault_ready"], true);
            assert_eq!(body_h["data"]["agent_x25519_pubkey_hex"], agent_pub_hex);

            // Create PG16 vault secret scoped to `node_live` AND another scoped to `node_other`!
            let live_redis_pw = format!("{}{}", concat!("Redis_", "Ephemeral_Vault_"), "Pass91!");
            let su_v_live = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                "vault.secret.create",
                "live-redis-auth",
            )
            .await;
            let (st_vl, _, body_vl) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_v_live)],
                Some(json!({
                    "name": "live-redis-auth",
                    "secret_kind": "generic_secret",
                    "secret_value": live_redis_pw,
                    "scoped_node_id": node_live,
                })),
            )
            .await;
            assert_eq!(st_vl, StatusCode::CREATED);
            let live_secret_ref = body_vl["data"]["secret_ref"].as_str().unwrap().to_owned();

            let su_v_other = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                "vault.secret.create",
                "other-node-secret",
            )
            .await;
            let (st_vo, _, body_vo) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_a1),
                Some(ws_a),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &su_v_other)],
                Some(json!({
                    "name": "other-node-secret",
                    "secret_kind": "generic_secret",
                    "secret_value": format!("{}{}", concat!("Other_", "Node_Secret_"), "77!"),
                    "scoped_node_id": node_other,
                })),
            )
            .await;
            assert_eq!(st_vo, StatusCode::CREATED);
            let other_secret_ref = body_vo["data"]["secret_ref"].as_str().unwrap().to_owned();

            let redis_target = DbTargetSpec {
                engine: DbEngine::Redis,
                access_mode: DbAccessMode::HostTcp,
                container_name: None,
                host: Some("127.0.0.1".to_owned()),
                port: Some(6379),
                database: None,
                redis_db: Some(0),
                tls_mode: DbTlsMode::Disable,
            };
            let target_sha =
                control_plane::db_ops::compute_db_target_sha256(node_live, &redis_target);
            let mut val_hasher = Sha256::new();
            val_hasher.update(b"hello-zero-ssh");
            let value_sha = hex::encode(val_hasher.finalize());
            let redis_target_binding = format!("{node_live}:zero_ssh:test");

            let build_redis_mutate_appr = || {
                control_plane::db_ops::redis_browser::build_redis_mutate_approval_payload(
                    node_live,
                    Some(0),
                    "zero_ssh:test",
                    RedisMutateAction::Set,
                    Some(&value_sha),
                    Some(120),
                    &target_sha,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
            };

            // Step A: WITHOUT any capability lease, real k8s-agent (AGENT_ALLOW_DB_MUTATIONS=false)
            // MUST verify Ed25519 signature and reject unleased Redis mutation with 403 FORBIDDEN!
            let appr_m1 = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_REDIS_MUTATE,
                &redis_target_binding,
                build_redis_mutate_appr(),
            )
            .await;
            let su_m1 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_REDIS_MUTATE,
                &redis_target_binding,
            )
            .await;
            let (st_unleased, _, body_unleased) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_live}/db/redis/mutate"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_m1),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_m1.to_string()),
                ],
                Some(json!({
                    "target": redis_target,
                    "credentials": { "password": live_secret_ref },
                    "key": "zero_ssh:test",
                    "action": "set",
                    "value": "hello-zero-ssh",
                    "ttl_secs": 120,
                })),
            )
            .await;
            assert_eq!(
                st_unleased,
                StatusCode::FORBIDDEN,
                "unleased agent MUST reject RedisMutateKey 403: {body_unleased}"
            );

            // Step B: Grant PG16 signed capability lease [`db_mutations`] for `node_live`!
            let lease_payload = build_node_capability_lease_grant_approval_payload(
                node_live,
                &[NodeLeaseCapability::DbMutations],
                NodeLeaseMode::Jit,
                600,
                "live redis maintenance",
            );
            let appr_lease = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node_live.to_string(),
                lease_payload,
            )
            .await;
            let su_lease = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_HOST_CAPABILITY_LEASE_GRANT,
                &node_live.to_string(),
            )
            .await;
            let (st_grant, _, body_grant) = send_req(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/hosts/{node_live}/capability-leases"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_lease),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_lease.to_string()),
                ],
                Some(json!({
                    "capabilities": ["db_mutations"],
                    "lease_mode": "jit",
                    "ttl_secs": 600,
                    "reason": "live redis maintenance",
                })),
            )
            .await;
            assert_eq!(st_grant, StatusCode::OK, "grant db_mutations lease failed: {body_grant}");

            // Step C: Execute RedisMutateKey with `vault:<uuid>` password!
            // Control-Plane signs Ed25519 RpcRequest + attaches PG16 lease + seals vault secret to
            // agent's live X25519 pubkey -> real k8s-agent verifies sig, unlocks db_mutations,
            // unseals secret in RAM, and passes exact secret via REDISCLI_AUTH to local shim!
            let appr_m2 = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_REDIS_MUTATE,
                &redis_target_binding,
                build_redis_mutate_appr(),
            )
            .await;
            let su_m2 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_REDIS_MUTATE,
                &redis_target_binding,
            )
            .await;
            let (st_ok, _, body_ok) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_live}/db/redis/mutate"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_m2),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_m2.to_string()),
                ],
                Some(json!({
                    "target": redis_target,
                    "credentials": { "password": live_secret_ref },
                    "key": "zero_ssh:test",
                    "action": "set",
                    "value": "hello-zero-ssh",
                    "ttl_secs": 120,
                })),
            )
            .await;
            assert_eq!(st_ok, StatusCode::OK, "leased + vault-sealed RedisMutateKey failed: {body_ok}");

            let shim_log = fs::read_to_string(&audit_file).expect("read redis shim audit log");
            assert!(
                shim_log.contains(&format!("AUTH_EXACT={live_redis_pw}||")),
                "agent MUST unseal vault:<uuid> secret in RAM and supply exact value via REDISCLI_AUTH; got: {shim_log}"
            );

            // Step D: Negative scoping check — `vault:<uuid>` scoped to `node_other` MUST fail closed 403!
            let appr_m3 = create_and_approve_four_eyes(
                &client,
                &base,
                ws_a,
                (&jwt_a1, &jwt_a2),
                ACTION_REDIS_MUTATE,
                &redis_target_binding,
                build_redis_mutate_appr(),
            )
            .await;
            let su_m3 = mint_bound_step_up_token(
                &state,
                ws_a,
                admin1,
                ACTION_REDIS_MUTATE,
                &redis_target_binding,
            )
            .await;
            let (st_wrong_scope, _, body_wrong_scope) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/{node_live}/db/redis/mutate"),
                Some(&jwt_a1),
                Some(ws_a),
                &[
                    (X_STEP_UP_TOKEN_HEADER.as_str(), &su_m3),
                    (X_APPROVAL_REQUEST_ID_HEADER.as_str(), &appr_m3.to_string()),
                ],
                Some(json!({
                    "target": redis_target,
                    "credentials": { "password": other_secret_ref },
                    "key": "zero_ssh:test",
                    "action": "set",
                    "value": "hello-zero-ssh",
                    "ttl_secs": 120,
                })),
            )
            .await;
            assert_eq!(
                st_wrong_scope,
                StatusCode::FORBIDDEN,
                "vault secret scoped to a different node MUST fail closed 403: {body_wrong_scope}"
            );

            let _ = DbConnectionCredentials::default();
            agent_stop.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(3), agent_handle).await;
            state.shutdown.cancel();
            let _ = fs::remove_dir_all(&tmp_dir);
            Ok(())
        },
        move || async move {
            teardown_lifo(migrator_pool, cleanup_ws, cleanup_users).await;
        },
    )
    .await;
}
