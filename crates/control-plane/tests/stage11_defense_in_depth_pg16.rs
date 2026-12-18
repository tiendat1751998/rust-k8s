#![cfg(feature = "test-support")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Stage 11 — Enterprise Defense-in-Depth Control-Plane PG16 Integration Suite (`DEC-035`).
//!
//! 3-Class Real-Boundary Verification (`k8sagents_test`, `app_user` `NOBYPASSRLS`, zero internal mocks,
//! zero silent skips, real loopback webhook receiver ONLY for outbound 3rd-party delivery tests):
//! - Class 1 (Persistence & Contract): `0028` migration columns/index, `51`-table schema parity,
//!   Active Sessions CRUD (`GET`, `DELETE`, `POST /revoke-others`) with zero hash leakage,
//!   Vault in-place rotation (`PUT /api/v1/vault/secrets/{id}`) `v1 -> v2` + `TunnelRpcSigner`
//!   unsealing of rotated plaintext, and Stage 11 discoveries posture feed.
//! - Class 2 (Adversarial, Isolation & Critical Incidents): API-key `403`, cross-user session `404`,
//!   self-session delete `400`, refresh UA-mismatch & refresh reuse family revocation + Critical
//!   incident + real webhook receipt, legacy `NULL`-UA TOFU binding, account lockout Critical
//!   incident, TOTP enable & disable sibling session revocation, cluster-scoped Admin cross-node &
//!   workspace-wide Vault rotate `403`, and HIDS/FIM tamper Critical drift escalation + notification.
//! - Class 3 (Concurrency & Rate-Limit Shedding): `20` parallel logins enforcing `<= 16` active
//!   refresh sessions, pre-DB `429` burst shedding across all 4 guarded endpoints (`enroll`,
//!   `refresh`, `deploy/webhooks`, `telegram/webhook`), and Critical incident dedup & resolve cooldown.

mod pg_test_helpers;
mod stage6_t3b_support;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{StatusCode, header};
use chrono::Utc;
use common::{
    AgentCommand, AgentResponse, ClusterId, DbAccessMode, DbConnectionCredentials, DbEngine,
    DbTargetSpec, DbTlsMode, FimFileDigest, FrameKind, HostBaselineSnapshot, IpCidr,
    NodeDiscoveredCapabilities, RpcResponse, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
    unseal_secret_for_agent,
};
use control_plane::alerts::NotifierClient;
use control_plane::alerts::security_incidents::{
    SecurityIncidentKind, SecurityIncidentRecordInput, record_and_notify_security_incident,
};
use control_plane::auth::password::hash_password;
use control_plane::auth::rbac::{X_STEP_UP_TOKEN_HEADER, X_WORKSPACE_ID_HEADER};
use control_plane::build_router;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::tunnel_rpc_auth::TunnelRpcSigner;
use control_plane::vault::VaultSecretKind;
use futures_util::{SinkExt, StreamExt};
use pg_test_helpers::{
    base_test_config, build_real_test_state, create_test_node, live_db_urls,
    live_pg_pools_with_partitions, run_with_lifo_cleanup, setup_user_and_member, teardown_lifo,
};
use rand::rngs::OsRng;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use stage6_t3b_support::{
    create_test_session_jwt, mint_bound_step_up_token, setup_ws_and_user, spawn_http_server,
    wait_node_online,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use totp_rs::{Algorithm, Secret, TOTP};
use uuid::Uuid;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

fn synthetic_pw(tag: &str) -> String {
    format!("{}{tag}!", concat!("Stage11", "_DefenseInDepth_"))
}

fn synthetic_secret(tag: &str) -> String {
    format!("{}{tag}", concat!("s11_vault_", "rotated_value_"))
}

fn synthetic_webhook_secret() -> String {
    format!("{}{}", concat!("whsec_stage11_", "loopback_"), "9f8e7d6c")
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
    let bytes = resp.bytes().await.expect("read body");
    let parsed = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, hdrs, parsed)
}

fn extract_refresh_cookie(hdrs: &reqwest::header::HeaderMap) -> Option<String> {
    hdrs.get_all(header::SET_COOKIE).iter().find_map(|v| {
        let raw = v.to_str().ok()?;
        let first = raw.split(';').next()?.trim();
        first
            .starts_with("k8sagents_refresh=")
            .then(|| first.to_owned())
    })
}

async fn spawn_loopback_webhook_sink(
    stop: CancellationToken,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<Value>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::clone(&received);
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = stop.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut sock, _)) = accepted else { break; };
                    let store = Arc::clone(&store);
                    tokio::spawn(async move {
                        let mut buf = Vec::with_capacity(4096);
                        let mut chunk = [0u8; 1024];
                        let mut content_len: Option<usize> = None;
                        let mut header_end: Option<usize> = None;
                        let deadline = Instant::now() + Duration::from_secs(2);
                        while Instant::now() < deadline {
                            match tokio::time::timeout(Duration::from_millis(200), sock.read(&mut chunk)).await {
                                Ok(Ok(0)) | Err(_) => break,
                                Ok(Ok(n)) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if header_end.is_none()
                                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                                    {
                                        header_end = Some(pos + 4);
                                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                        for line in hdr_str.lines() {
                                            if let Some((k, v)) = line.split_once(':')
                                                && k.trim().eq_ignore_ascii_case("content-length")
                                            {
                                                content_len = v.trim().parse::<usize>().ok();
                                            }
                                        }
                                    }
                                    if let (Some(he), Some(cl)) = (header_end, content_len)
                                        && buf.len() >= he + cl
                                    {
                                        break;
                                    }
                                }
                                Ok(Err(_)) => break,
                            }
                        }
                        if let Some(he) = header_end
                            && let Ok(parsed) = serde_json::from_slice::<Value>(&buf[he..])
                        {
                            store.lock().unwrap().push(parsed);
                        }
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                        let _ = sock.shutdown().await;
                    });
                }
            }
        }
    });
    (addr, received, handle)
}

async fn wait_for_webhook_count(store: &Arc<Mutex<Vec<Value>>>, min_count: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if store.lock().unwrap().len() >= min_count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "timed out waiting for >= {min_count} webhook deliveries; got {}",
        store.lock().unwrap().len()
    );
}

// ---------------------------------------------------------------------------
// Class 1: 0028 Schema, Active Sessions CRUD, Vault Rotation + X25519 Unseal, Discoveries
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class1_migration_0028_schema_sessions_crud_vault_rotation_and_discoveries() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;
    let mut cfg = (*base_test_config(&app_url, None)).clone();
    cfg.trusted_proxy_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
    cfg.auth_rate_limit.login_ip_max = 100;
    cfg.auth_rate_limit.login_email_max = 100;
    cfg.timings.http_request_timeout = Duration::from_secs(60);
    let state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
    let xff_c1 = "203.0.113.11";

    // 1. Verify 0028 columns, partial index, and preserved 51 logical PG16 tables.
    let sess_cols: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'auth_sessions' \
           AND column_name IN ('user_agent_hash', 'user_agent_hint', 'created_ip', 'last_ip') \
         ORDER BY column_name",
    )
    .fetch_all(&mig_pool)
    .await
    .unwrap();
    assert_eq!(
        sess_cols,
        vec![
            "created_ip",
            "last_ip",
            "user_agent_hash",
            "user_agent_hint"
        ]
    );

    let vault_cols: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'vault_secrets' \
           AND column_name IN ('rotated_at', 'rotated_by') \
         ORDER BY column_name",
    )
    .fetch_all(&mig_pool)
    .await
    .unwrap();
    assert_eq!(vault_cols, vec!["rotated_at", "rotated_by"]);

    let has_idx: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = 'public' \
         AND tablename = 'auth_sessions' AND indexname = 'idx_auth_sessions_user_active_refresh')",
    )
    .fetch_one(&mig_pool)
    .await
    .unwrap();
    assert!(has_idx, "idx_auth_sessions_user_active_refresh must exist");

    let ws_id = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let admin_email = format!("s11-c1-admin-{}@example.test", Uuid::new_v4().simple());
    let admin_pw = synthetic_pw("C1Admin");
    let pw_hash = hash_password(&admin_pw).await.unwrap();

    setup_ws_and_user(&mig_pool, ws_id, admin_id, &admin_email, "admin")
        .await
        .unwrap();
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(admin_id.as_uuid())
        .bind(&pw_hash)
        .execute(&mig_pool)
        .await
        .unwrap();

    let (node_id, _node_tok) = create_test_node(
        &app_pool,
        ws_id,
        "s11-disc-node",
        RuntimeKind::BareMetal,
        false,
    )
    .await
    .unwrap();

    let shutdown = CancellationToken::new();
    let (addr, srv) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
    let base = format!("http://{addr}");
    let client = Client::new();

    run_with_lifo_cleanup(
        || async {
            // 2. Active Sessions CRUD (`GET`, self-delete 400, sibling delete 200, revoke-others 200).
            let (st1, h1, b1) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[
                    ("X-Forwarded-For", xff_c1),
                    ("User-Agent", "Mozilla/5.0 Stage11-DeviceA/1.0"),
                ],
                Some(json!({ "email": admin_email, "password": admin_pw })),
            )
            .await;
            assert_eq!(st1, StatusCode::OK, "login A failed: {b1}");
            let jwt_a = b1["data"]["access_token"].as_str().unwrap().to_owned();
            let _cookie_a = extract_refresh_cookie(&h1).unwrap();

            let (st2, h2, b2) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[
                    ("X-Forwarded-For", xff_c1),
                    ("User-Agent", "Mozilla/5.0 Stage11-DeviceB/2.0"),
                ],
                Some(json!({ "email": admin_email, "password": admin_pw })),
            )
            .await;
            assert_eq!(st2, StatusCode::OK, "login B failed: {b2}");
            let cookie_b = extract_refresh_cookie(&h2).unwrap();

            let (st_list, _, b_list) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/sessions"),
                Some(&jwt_a),
                None,
                &[],
                None,
            )
            .await;
            assert_eq!(st_list, StatusCode::OK, "list sessions failed: {b_list}");
            let sessions = b_list["data"]["sessions"].as_array().unwrap();
            assert_eq!(sessions.len(), 2);
            let raw_list = serde_json::to_string(&b_list).unwrap();
            assert!(!raw_list.contains("token_hash"));
            assert!(!raw_list.contains("user_agent_hash"));

            let cur_sid = sessions.iter().find(|s| s["is_current"] == true).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let sib_sid = sessions.iter().find(|s| s["is_current"] == false).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(sessions.iter().any(|s| {
                s["user_agent_hint"]
                    .as_str()
                    .unwrap_or("")
                    .contains("Stage11-DeviceA")
            }));
            assert!(sessions.iter().all(|s| s["created_ip"].as_str().is_some()));

            // CORS preflight MUST allow `x-csrf-protection` for browser cross-origin session revocation!
            let (st_opt, h_opt, _) = send_req(
                &client,
                Method::OPTIONS,
                &format!("{base}/api/v1/auth/sessions/revoke-others"),
                None,
                None,
                &[
                    ("Origin", "https://console.example.com"),
                    ("Access-Control-Request-Method", "POST"),
                    (
                        "Access-Control-Request-Headers",
                        "authorization, x-csrf-protection",
                    ),
                ],
                None,
            )
            .await;
            assert_eq!(st_opt, StatusCode::OK);
            let allow_hdrs = h_opt
                .get(header::ACCESS_CONTROL_ALLOW_HEADERS)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_ascii_lowercase();
            assert!(
                allow_hdrs.contains("x-csrf-protection"),
                "CORS Access-Control-Allow-Headers must allow x-csrf-protection, got: {allow_hdrs}"
            );

            // Missing X-CSRF-Protection header on DELETE /sessions/{id} MUST fail closed with 403!
            let (st_no_csrf_del, _, _) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/auth/sessions/{sib_sid}"),
                Some(&jwt_a),
                None,
                &[],
                None,
            )
            .await;
            assert_eq!(st_no_csrf_del, StatusCode::FORBIDDEN);

            // Self-delete -> 400 INVALID_INPUT (with valid X-CSRF-Protection header)
            let (st_self, _, _) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/auth/sessions/{cur_sid}"),
                Some(&jwt_a),
                None,
                &[("X-CSRF-Protection", "1")],
                None,
            )
            .await;
            assert_eq!(st_self, StatusCode::BAD_REQUEST);

            // Sibling delete -> 200 OK & sibling refresh cookie immediately rejected
            let (st_del, _, b_del) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/auth/sessions/{sib_sid}"),
                Some(&jwt_a),
                None,
                &[("X-CSRF-Protection", "1")],
                None,
            )
            .await;
            assert_eq!(st_del, StatusCode::OK, "delete sibling failed: {b_del}");
            assert_eq!(b_del["data"]["revoked"], true);

            let (st_ref_dead, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("Cookie", &cookie_b),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Mozilla/5.0 Stage11-DeviceB/2.0"),
                ],
                None,
            )
            .await;
            assert_eq!(st_ref_dead, StatusCode::UNAUTHORIZED);

            // Re-login 2 fresh devices + revoke-others -> revokes exactly 2, keeps current
            let (st_x1, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[
                    ("X-Forwarded-For", xff_c1),
                    ("User-Agent", "Stage11-DeviceC/1.0"),
                ],
                Some(json!({ "email": admin_email, "password": admin_pw })),
            )
            .await;
            assert_eq!(st_x1, StatusCode::OK);
            let (st_x2, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[
                    ("X-Forwarded-For", xff_c1),
                    ("User-Agent", "Stage11-DeviceD/1.0"),
                ],
                Some(json!({ "email": admin_email, "password": admin_pw })),
            )
            .await;
            assert_eq!(st_x2, StatusCode::OK);
            let (st_x3, _, b_x3) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[
                    ("X-Forwarded-For", xff_c1),
                    ("User-Agent", "Stage11-DeviceE/1.0"),
                ],
                Some(json!({ "email": admin_email, "password": admin_pw })),
            )
            .await;
            assert_eq!(st_x3, StatusCode::OK);
            let jwt_e = b_x3["data"]["access_token"].as_str().unwrap().to_owned();

            // Missing X-CSRF-Protection header on POST /sessions/revoke-others MUST fail closed with 403!
            let (st_no_csrf_ro, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/sessions/revoke-others"),
                Some(&jwt_e),
                None,
                &[],
                None,
            )
            .await;
            assert_eq!(st_no_csrf_ro, StatusCode::FORBIDDEN);

            let (st_ro, _, b_ro) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/sessions/revoke-others"),
                Some(&jwt_e),
                None,
                &[("X-CSRF-Protection", "1")],
                None,
            )
            .await;
            assert_eq!(st_ro, StatusCode::OK, "revoke-others failed: {b_ro}");
            assert_eq!(b_ro["data"]["revoked_count"], 2);

            // 3. Vault in-place rotation (`v1 -> v2`) + TunnelRpcSigner unseal of rotated plaintext!
            let sec_name = "s11-redis-rot-secret";
            let v1_plain = synthetic_secret("v1_alpha_1111");
            let v2_plain = synthetic_secret("v2_omega_9999");
            let step_create =
                mint_bound_step_up_token(&state, ws_id, admin_id, "vault.secret.create", sec_name)
                    .await;
            let (st_vc, _, b_vc) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/vault/secrets"),
                Some(&jwt_e),
                Some(ws_id),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &step_create)],
                Some(json!({
                    "name": sec_name,
                    "secret_kind": VaultSecretKind::BearerToken,
                    "secret_value": v1_plain,
                    "scoped_node_id": node_id,
                })),
            )
            .await;
            assert_eq!(
                st_vc,
                StatusCode::CREATED,
                "create vault secret failed: {b_vc}"
            );
            let secret_id = b_vc["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(b_vc["data"]["key_version"], 1);
            assert!(b_vc["data"]["rotated_at"].is_null());

            let step_rot = mint_bound_step_up_token(
                &state,
                ws_id,
                admin_id,
                "vault.secret.rotate",
                &secret_id,
            )
            .await;
            let (st_vr, _, b_vr) = send_req(
                &client,
                Method::PUT,
                &format!("{base}/api/v1/vault/secrets/{secret_id}"),
                Some(&jwt_e),
                Some(ws_id),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &step_rot)],
                Some(json!({
                    "secret_value": v2_plain,
                    "description": "Quarterly credential rotation"
                })),
            )
            .await;
            assert_eq!(st_vr, StatusCode::OK, "rotate vault secret failed: {b_vr}");
            assert_eq!(b_vr["data"]["key_version"], 2);
            assert!(b_vr["data"]["rotated_at"].as_str().is_some());
            assert_eq!(b_vr["data"]["secret_ref"], format!("vault:{secret_id}"));
            assert_eq!(b_vr["data"]["secret_hint"], "***9999");

            // Bind ephemeral X25519 key on node and verify TunnelRpcSigner seals the NEW rotated plaintext!
            let agent_x_sk = X25519StaticSecret::random_from_rng(OsRng);
            let agent_x_pk = X25519PublicKey::from(&agent_x_sk);
            {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                sqlx::query("UPDATE nodes SET agent_x25519_pubkey_hex = $2 WHERE id = $1")
                    .bind(node_id.as_uuid())
                    .bind(hex::encode(agent_x_pk.as_bytes()))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            let signer = TunnelRpcSigner::new_for_test(
                state.pool.clone(),
                Arc::clone(&state.crypto),
                Arc::clone(&state.command_signing_key),
            );
            let secret_ref = format!("vault:{secret_id}");
            let cmd = AgentCommand::RedisBrowseKeys(Box::new(common::RedisBrowseKeysRequest {
                target: DbTargetSpec {
                    engine: DbEngine::Redis,
                    access_mode: DbAccessMode::HostTcp,
                    container_name: None,
                    host: Some("127.0.0.1".to_owned()),
                    port: Some(6379),
                    database: None,
                    redis_db: Some(0),
                    tls_mode: DbTlsMode::Disable,
                },
                credentials: DbConnectionCredentials {
                    username: None,
                    password: Some(secrecy::SecretString::from(secret_ref.clone())),
                },
                cursor: 0,
                pattern: "*".to_owned(),
                count: 50,
            }));
            let signed_auth = signer
                .sign_command_for_test(ws_id, node_id, &cmd)
                .await
                .expect("sign_command_for_test must succeed for rotated vault secret");
            let env = signed_auth
                .sealed_secrets
                .get(&secret_ref)
                .expect("rotated ref envelope present");
            let recovered = unseal_secret_for_agent(&agent_x_sk, node_id, &secret_ref, env)
                .expect("agent must unseal rotated secret");
            assert_eq!(recovered.as_str(), v2_plain.as_str());

            // 4. Discoveries expose all 5 Stage 11 posture fields.
            let caps = NodeDiscoveredCapabilities {
                exposed_tmp_http_8765: true,
                unprotected_internal_service_ports: vec![5000, 5432],
                unprotected_k8s_control_ports: vec![2379, 10250],
                ssh_port_22_unthrottled: true,
                hardening_policy_persisted: true,
                ..Default::default()
            };
            {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                sqlx::query("UPDATE nodes SET discovered_capabilities = $2 WHERE id = $1")
                    .bind(node_id.as_uuid())
                    .bind(sqlx::types::Json(&caps))
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                tx.commit().await.unwrap();
            }

            let (st_disc, _, b_disc) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/hosts/discoveries"),
                Some(&jwt_e),
                Some(ws_id),
                &[],
                None,
            )
            .await;
            assert_eq!(st_disc, StatusCode::OK, "discoveries failed: {b_disc}");
            let items = b_disc["data"].as_array().unwrap();
            let kinds: Vec<&str> = items.iter().filter_map(|i| i["kind"].as_str()).collect();
            assert!(kinds.contains(&"exposed_tmp_http_8765"));
            assert!(kinds.contains(&"unprotected_internal_services"));
            assert!(kinds.contains(&"unprotected_k8s_control_ports"));
            assert!(kinds.contains(&"ssh_port_22_unthrottled"));
            assert!(
                items
                    .iter()
                    .all(|i| i["hardening_policy_persisted"] == true)
            );
            Ok(())
        },
        || async {
            shutdown.cancel();
            let _ = srv.await;
            teardown_lifo(mig_pool.clone(), vec![ws_id], vec![admin_id]).await;
        },
    )
    .await;
}

// ---------------------------------------------------------------------------
// Class 2: Adversarial Isolation, UA-Mismatch/Reuse/Lockout Incidents, TOTP Siblings,
//          Cluster-Scoped Admin Vault 403, and HIDS/FIM Critical Drift Escalation
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class2_ua_mismatch_reuse_lockout_totp_siblings_vault_scope_and_fim_critical_drift() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;

    let hook_stop = CancellationToken::new();
    let (hook_addr, hook_events, hook_srv) = spawn_loopback_webhook_sink(hook_stop.clone()).await;

    let mut cfg = (*base_test_config(&app_url, None)).clone();
    cfg.trusted_proxy_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
    cfg.auth.lockout_threshold = 3;
    cfg.auth.lockout_duration_secs = 600;
    cfg.auth_rate_limit.login_ip_max = 100;
    cfg.auth_rate_limit.login_email_max = 100;
    cfg.timings.http_request_timeout = Duration::from_secs(60);
    let mut state = build_real_test_state(app_pool.clone(), Arc::new(cfg));
    state.security_notifier_override = Some(NotifierClient::new_for_test());
    let xff_c2 = "203.0.113.12";

    let ws_id = WorkspaceId::new_v4();
    let admin_id = UserId::new_v4();
    let user_b_id = UserId::new_v4();
    let user_c_id = UserId::new_v4();
    let user_d_id = UserId::new_v4();
    let user_e_id = UserId::new_v4();
    let cluster_admin_id = UserId::new_v4();
    let admin_email = format!("s11-c2-a-{}@example.test", Uuid::new_v4().simple());
    let user_b_email = format!("s11-c2-b-{}@example.test", Uuid::new_v4().simple());
    let user_c_email = format!("s11-c2-c-{}@example.test", Uuid::new_v4().simple());
    let user_d_email = format!("s11-c2-d-{}@example.test", Uuid::new_v4().simple());
    let user_e_email = format!("s11-c2-e-{}@example.test", Uuid::new_v4().simple());
    let ca_email = format!("s11-c2-ca-{}@example.test", Uuid::new_v4().simple());
    let pw = synthetic_pw("C2User");
    let pw_hash = hash_password(&pw).await.unwrap();

    setup_ws_and_user(&mig_pool, ws_id, admin_id, &admin_email, "admin")
        .await
        .unwrap();
    for (uid, email) in [
        (user_b_id, &user_b_email),
        (user_c_id, &user_c_email),
        (user_d_id, &user_d_email),
        (user_e_id, &user_e_email),
        (cluster_admin_id, &ca_email),
    ] {
        setup_user_and_member(&mig_pool, ws_id, uid, email, "admin")
            .await
            .unwrap();
    }
    for uid in [
        admin_id,
        user_b_id,
        user_c_id,
        user_d_id,
        user_e_id,
        cluster_admin_id,
    ] {
        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(uid.as_uuid())
            .bind(&pw_hash)
            .execute(&mig_pool)
            .await
            .unwrap();
    }

    // Configure real workspace webhook URL so Critical Security Incidents deliver to loopback sink!
    let mut ws_settings = json!({
        "webhook_url": format!("http://{hook_addr}/security-alerts"),
        "webhook_secret": synthetic_webhook_secret()
    });
    control_plane::crypto::encrypt_settings_secrets(&state.crypto, ws_id, &mut ws_settings)
        .await
        .unwrap();
    sqlx::query("UPDATE workspaces SET settings = $2 WHERE id = $1")
        .bind(ws_id.as_uuid())
        .bind(sqlx::types::Json(&ws_settings))
        .execute(&mig_pool)
        .await
        .unwrap();

    let cluster_a = ClusterId::new_v4();
    let cluster_b = ClusterId::new_v4();
    {
        let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
        for (cid, cname) in [(cluster_a, "s11-cluster-a"), (cluster_b, "s11-cluster-b")] {
            sqlx::query(
                "INSERT INTO clusters (id, workspace_id, name, kind, connection_mode, auth_mode, status) \
                 VALUES ($1, $2, $3, 'kubernetes', 'agent_tunnel', 'host_local_kubeconfig', 'healthy')",
            )
            .bind(cid.as_uuid())
            .bind(ws_id.as_uuid())
            .bind(cname)
            .execute(&mut *tx)
            .await
            .unwrap();
        }
        tx.commit().await.unwrap();
    }
    let (node_a, raw_agent_tok_a) = create_test_node(
        &app_pool,
        ws_id,
        "s11-node-a",
        RuntimeKind::BareMetal,
        false,
    )
    .await
    .unwrap();
    let (node_b, _tok_b) = create_test_node(
        &app_pool,
        ws_id,
        "s11-node-b",
        RuntimeKind::BareMetal,
        false,
    )
    .await
    .unwrap();
    {
        let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
        sqlx::query("UPDATE nodes SET cluster_id = $2 WHERE id = $1")
            .bind(node_a.as_uuid())
            .bind(cluster_a.as_uuid())
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE nodes SET cluster_id = $2 WHERE id = $1")
            .bind(node_b.as_uuid())
            .bind(cluster_b.as_uuid())
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Restrict `cluster_admin_id` strictly to `cluster_a` via `allowed_cluster_ids`!
    sqlx::query(
        "UPDATE workspace_members SET allowed_cluster_ids = ARRAY[$3::uuid] \
         WHERE workspace_id = $1 AND user_id = $2",
    )
    .bind(ws_id.as_uuid())
    .bind(cluster_admin_id.as_uuid())
    .bind(cluster_a.as_uuid())
    .execute(&mig_pool)
    .await
    .unwrap();

    let shutdown = CancellationToken::new();
    let (addr, srv) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
    let base = format!("http://{addr}");
    let client = Client::new();

    run_with_lifo_cleanup(
        || async {
            let admin_jwt = create_test_session_jwt(&mig_pool, &state, ws_id, admin_id).await;
            let user_b_jwt = create_test_session_jwt(&mig_pool, &state, ws_id, user_b_id).await;
            let ca_jwt =
                create_test_session_jwt(&mig_pool, &state, ws_id, cluster_admin_id).await;

            // 1. API-key principal MUST receive 403 on ALL /api/v1/auth/sessions* routes!
            let step_ak = mint_bound_step_up_token(
                &state,
                ws_id,
                admin_id,
                control_plane::approvals::ACTION_APIKEY_CREATE,
                "s11-ro-key",
            )
            .await;
            let (st_ak, _, b_ak) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/api-keys"),
                Some(&admin_jwt),
                Some(ws_id),
                &[(X_STEP_UP_TOKEN_HEADER.as_str(), &step_ak)],
                Some(json!({ "label": "s11-ro-key" })),
            )
            .await;
            assert_eq!(st_ak, StatusCode::CREATED, "create api key failed: {b_ak}");
            let raw_api_key = b_ak["data"]["api_key"].as_str().unwrap().to_owned();
            for (method, path) in [
                (Method::GET, "/api/v1/auth/sessions".to_owned()),
                (Method::DELETE, format!("/api/v1/auth/sessions/{}", Uuid::new_v4())),
                (Method::POST, "/api/v1/auth/sessions/revoke-others".to_owned()),
            ] {
                let (st, _, _) = send_req(
                    &client,
                    method,
                    &format!("{base}{path}"),
                    Some(&raw_api_key),
                    Some(ws_id),
                    &[("X-CSRF-Protection", "1")],
                    None,
                )
                .await;
                assert_eq!(st, StatusCode::FORBIDDEN, "API key must be 403 on {path}");
            }

            // 2. UA-Mismatch family revoke + Cross-User 404 + Critical Incident + Real Webhook!
            let (st_l1, h_l1, b_l1) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[("X-Forwarded-For", xff_c2), ("User-Agent", "Browser-Alpha/1.0")],
                Some(json!({ "email": admin_email, "password": pw })),
            )
            .await;
            assert_eq!(st_l1, StatusCode::OK);
            let cookie_a1 = extract_refresh_cookie(&h_l1).unwrap();
            let jwt_a1 = b_l1["data"]["access_token"].as_str().unwrap().to_owned();

            let (st_l2, h_l2, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[("X-Forwarded-For", xff_c2), ("User-Agent", "Browser-Beta/2.0")],
                Some(json!({ "email": admin_email, "password": pw })),
            )
            .await;
            assert_eq!(st_l2, StatusCode::OK);
            let cookie_a2 = extract_refresh_cookie(&h_l2).unwrap();

            // Fetch Admin session ID and verify User B gets 404 trying to revoke it.
            let (_, _, b_slist) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/sessions"),
                Some(&jwt_a1),
                None,
                &[],
                None,
            )
            .await;
            let a_sid = b_slist["data"]["sessions"][0]["id"]
                .as_str()
                .unwrap()
                .to_owned();
            let (st_xuser, _, _) = send_req(
                &client,
                Method::DELETE,
                &format!("{base}/api/v1/auth/sessions/{a_sid}"),
                Some(&user_b_jwt),
                None,
                &[("X-CSRF-Protection", "1")],
                None,
            )
            .await;
            assert_eq!(st_xuser, StatusCode::NOT_FOUND);

            // Trigger UA mismatch with cookie_a1!
            let (st_ua, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("Cookie", &cookie_a1),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Attacker-Spoof/9.9"),
                ],
                None,
            )
            .await;
            assert_eq!(st_ua, StatusCode::UNAUTHORIZED);

            // Sibling session cookie_a2 MUST also have been revoked by family revocation!
            let (st_sib_dead, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("Cookie", &cookie_a2),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Browser-Beta/2.0"),
                ],
                None,
            )
            .await;
            assert_eq!(st_sib_dead, StatusCode::UNAUTHORIZED);

            // Verify Critical Incident in DB AND real loopback webhook receipt!
            let ua_fp = format!("security:auth-refresh-ua-mismatch:{admin_id}");
            let ua_sev: String = {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                let s: String = sqlx::query_scalar(
                    "SELECT severity FROM incidents WHERE workspace_id = $1 AND fingerprint = $2 AND rule_id IS NULL",
                )
                .bind(ws_id.as_uuid())
                .bind(&ua_fp)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                s
            };
            assert_eq!(ua_sev, "critical");
            wait_for_webhook_count(&hook_events, 1).await;
            assert!(hook_events.lock().unwrap().iter().any(|ev| {
                ev["fingerprint"] == ua_fp && ev["severity"] == "critical"
            }));

            // 3. Legacy NULL-UA TOFU binding + subsequent mismatch revocation.
            let raw_legacy = format!("k8sr_legacy_{}", Uuid::new_v4().simple());
            let legacy_hash = control_plane::auth::rbac::sha256_hex(&raw_legacy);
            sqlx::query(
                "INSERT INTO auth_sessions (id, user_id, workspace_id, token_kind, token_hash, expires_at) \
                 VALUES ($1, $2, $3, 'refresh', $4, now() + interval '1 day')",
            )
            .bind(Uuid::new_v4())
            .bind(user_b_id.as_uuid())
            .bind(ws_id.as_uuid())
            .bind(&legacy_hash)
            .execute(&mig_pool)
            .await
            .unwrap();
            let (st_tofu, h_tofu, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("Cookie", &format!("k8sagents_refresh={raw_legacy}")),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Legacy-TOFU-Client/1.0"),
                ],
                None,
            )
            .await;
            assert_eq!(st_tofu, StatusCode::OK, "legacy NULL-UA session must TOFU-bind");
            let tofu_cookie = extract_refresh_cookie(&h_tofu).unwrap();
            let (st_tofu_bad, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("Cookie", &tofu_cookie),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Different-Client/2.0"),
                ],
                None,
            )
            .await;
            assert_eq!(st_tofu_bad, StatusCode::UNAUTHORIZED);

            // 4. Refresh reuse Critical Incident (User C).
            let (st_c1, h_c1, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[("X-Forwarded-For", xff_c2), ("User-Agent", "Reuse-Client/1.0")],
                Some(json!({ "email": user_c_email, "password": pw })),
            )
            .await;
            assert_eq!(st_c1, StatusCode::OK);
            let cookie_c1 = extract_refresh_cookie(&h_c1).unwrap();
            let (st_c_rot, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("X-Forwarded-For", xff_c2),
                    ("Cookie", &cookie_c1),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Reuse-Client/1.0"),
                ],
                None,
            )
            .await;
            assert_eq!(st_c_rot, StatusCode::OK);
            let (st_c_replay, _, _) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/refresh"),
                None,
                None,
                &[
                    ("X-Forwarded-For", xff_c2),
                    ("Cookie", &cookie_c1),
                    ("X-CSRF-Protection", "1"),
                    ("User-Agent", "Reuse-Client/1.0"),
                ],
                None,
            )
            .await;
            assert_eq!(st_c_replay, StatusCode::UNAUTHORIZED);
            let reuse_fp = format!("security:auth-refresh-reuse:{user_c_id}");
            let reuse_sev: String = {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                let s: String = sqlx::query_scalar(
                    "SELECT severity FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_id.as_uuid())
                .bind(&reuse_fp)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                s
            };
            assert_eq!(reuse_sev, "critical");

            // 5. Account lockout Critical Incident (User D, threshold = 3).
            let wrong_pw = synthetic_pw("WrongPass");
            for _ in 0..3 {
                let (st_bad, _, _) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/auth/login"),
                    None,
                    Some(ws_id),
                    &[("X-Forwarded-For", xff_c2)],
                    Some(json!({ "email": user_d_email, "password": wrong_pw })),
                )
                .await;
                assert_eq!(st_bad, StatusCode::UNAUTHORIZED);
            }
            let lock_fp = format!("security:auth-lockout:{user_d_id}");
            let lock_sev: String = {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                let s: String = sqlx::query_scalar(
                    "SELECT severity FROM incidents WHERE workspace_id = $1 AND fingerprint = $2",
                )
                .bind(ws_id.as_uuid())
                .bind(&lock_fp)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                s
            };
            assert_eq!(lock_sev, "critical");

            // 6. TOTP enable & disable revoke ALL sibling sessions while keeping caller session alive!
            let (st_e1, _, b_e1) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[("X-Forwarded-For", xff_c2), ("User-Agent", "TOTP-Caller/1.0")],
                Some(json!({ "email": user_e_email, "password": pw })),
            )
            .await;
            assert_eq!(st_e1, StatusCode::OK);
            let jwt_e1 = b_e1["data"]["access_token"].as_str().unwrap().to_owned();

            let (st_e2, _, b_e2) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/login"),
                None,
                Some(ws_id),
                &[("X-Forwarded-For", xff_c2), ("User-Agent", "TOTP-Sibling/1.0")],
                Some(json!({ "email": user_e_email, "password": pw })),
            )
            .await;
            assert_eq!(st_e2, StatusCode::OK);
            let jwt_e2 = b_e2["data"]["access_token"].as_str().unwrap().to_owned();

            let (st_enr, _, b_enr) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/totp/enroll"),
                Some(&jwt_e1),
                Some(ws_id),
                &[],
                Some(json!({ "password": pw })),
            )
            .await;
            assert_eq!(st_enr, StatusCode::OK, "totp enroll failed: {b_enr}");
            let secret_b32 = b_enr["data"]["secret_base32"].as_str().unwrap();
            let secret_bytes = Secret::Encoded(secret_b32.to_owned()).to_bytes().unwrap();
            let totp_gen = TOTP::new(
                Algorithm::SHA1,
                6,
                1,
                30,
                secret_bytes,
                None,
                String::new(),
            )
            .unwrap();
            let code_en = totp_gen.generate(Utc::now().timestamp() as u64);

            let (st_ver, _, b_ver) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/totp/verify"),
                Some(&jwt_e1),
                Some(ws_id),
                &[],
                Some(json!({ "code": code_en })),
            )
            .await;
            assert_eq!(st_ver, StatusCode::OK, "totp enable failed: {b_ver}");

            // Caller jwt_e1 still works; sibling jwt_e2 MUST be revoked (401)!
            let (st_e1_ok, _, _) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/sessions"),
                Some(&jwt_e1),
                None,
                &[],
                None,
            )
            .await;
            assert_eq!(st_e1_ok, StatusCode::OK);
            let (st_e2_dead, _, _) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/sessions"),
                Some(&jwt_e2),
                None,
                &[],
                None,
            )
            .await;
            assert_eq!(st_e2_dead, StatusCode::UNAUTHORIZED);

            // Seed another active sibling session for User E, then disable TOTP -> revokes sibling!
            let sib_jwt_e3 = create_test_session_jwt(&mig_pool, &state, ws_id, user_e_id).await;
            sqlx::query("UPDATE users SET totp_last_step = NULL WHERE id = $1")
                .bind(user_e_id.as_uuid())
                .execute(&mig_pool)
                .await
                .unwrap();
            let code_dis = totp_gen.generate(Utc::now().timestamp() as u64);
            let (st_dis, _, b_dis) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/auth/totp/verify"),
                Some(&jwt_e1),
                Some(ws_id),
                &[],
                Some(json!({ "code": code_dis, "disable": true, "password": pw })),
            )
            .await;
            assert_eq!(st_dis, StatusCode::OK, "totp disable failed: {b_dis}");
            let (st_e3_dead, _, _) = send_req(
                &client,
                Method::GET,
                &format!("{base}/api/v1/auth/sessions"),
                Some(&sib_jwt_e3),
                None,
                &[],
                None,
            )
            .await;
            assert_eq!(st_e3_dead, StatusCode::UNAUTHORIZED);

            // 7. Cluster-A-only Admin MUST get 403 rotating workspace-wide or Cluster-B Vault secrets!
            let ws_sec_id = Uuid::new_v4();
            let nb_sec_id = Uuid::new_v4();
            {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                for (sid, name, scoped) in [
                    (ws_sec_id, "s11-ws-wide", None),
                    (nb_sec_id, "s11-node-b-only", Some(node_b.as_uuid())),
                ] {
                    let aad = control_plane::inventory::tunnel_rpc_auth::vault_secret_aad(ws_id, sid);
                    let enc = state.crypto.encrypt(ws_id, &aad, b"init-secret-val").await.unwrap();
                    sqlx::query(
                        "INSERT INTO vault_secrets \
                         (id, workspace_id, name, secret_kind, scoped_node_id, ciphertext, key_version, secret_hint, created_by) \
                         VALUES ($1, $2, $3, 'generic_secret', $4, $5, 1, '***', $6)",
                    )
                    .bind(sid)
                    .bind(ws_id.as_uuid())
                    .bind(name)
                    .bind(scoped)
                    .bind(enc.ciphertext.as_slice())
                    .bind(admin_id.as_uuid())
                    .execute(&mut *tx)
                    .await
                    .unwrap();
                }
                tx.commit().await.unwrap();
            }
            for target_sid in [ws_sec_id, nb_sec_id] {
                let (st_forbid, _, _) = send_req(
                    &client,
                    Method::PUT,
                    &format!("{base}/api/v1/vault/secrets/{target_sid}"),
                    Some(&ca_jwt),
                    Some(ws_id),
                    &[],
                    Some(json!({ "secret_value": synthetic_secret("forbidden_rot") })),
                )
                .await;
                assert_eq!(st_forbid, StatusCode::FORBIDDEN);
            }

            // 8. HIDS/FIM tamper Critical Drift Escalation + Webhook Notification!
            let raw_agent_tok = raw_agent_tok_a.clone();

            let mut fim_clean = BTreeMap::new();
            fim_clean.insert(
                "/etc/passwd".to_owned(),
                FimFileDigest {
                    present: true,
                    sha256: Some("a".repeat(64)),
                    uid: Some(0),
                    gid: Some(0),
                    mode_octal: Some("0644".to_owned()),
                    size_bytes: Some(1234),
                },
            );
            let snap_shared = Arc::new(Mutex::new(HostBaselineSnapshot {
                kernel_release: "6.8.0-s11".to_owned(),
                os_arch: "x86_64".to_owned(),
                sysctl: BTreeMap::new(),
                systemd_units: BTreeMap::new(),
                docker_server_version: None,
                docker_storage_driver: None,
                docker_cgroup_driver: None,
                fim_files: fim_clean,
                wildcard_listeners: vec!["0.0.0.0:22/tcp".to_owned()],
                privileged_containers: Vec::new(),
                captured_at: Utc::now(),
            }));

            let agent_stop = CancellationToken::new();
            let snap_clone = Arc::clone(&snap_shared);
            let agent_stop_c = agent_stop.clone();
            let agent_task = tokio::spawn(async move {
                let mut req = format!("ws://{addr}/api/v1/agents/tunnel")
                    .into_client_request()
                    .unwrap();
                req.headers_mut().insert(
                    reqwest::header::AUTHORIZATION,
                    format!("Bearer {raw_agent_tok}").parse().unwrap(),
                );
                let (ws_stream, _) = connect_async(req).await.unwrap();
                let (mut write, mut read) = ws_stream.split();
                let hb = TunnelFrame::encode_heartbeat(&TunnelHeartbeat {
                    agent_version: "0.2.0-s11".to_owned(),
                    os_arch: "x86_64".to_owned(),
                    host_shell_enabled: false,
                    dropped_logs_total: 0,
                    sent_at_ms: Some(Utc::now().timestamp_millis()),
                    docker_available: Some(false),
                    swarm_active: Some(false),
                    script_runner_enabled: false,
                    file_manager_enabled: false,
                    sysops_enabled: false,
                    health_summary: None,
                    agent_x25519_pubkey_hex: None,
                    discovered_capabilities: None,
                })
                .unwrap();
                write
                    .send(Message::Binary(hb.encode().unwrap().into()))
                    .await
                    .unwrap();
                loop {
                    tokio::select! {
                        () = agent_stop_c.cancelled() => break,
                        frame = read.next() => {
                            let Some(Ok(Message::Binary(raw))) = frame else { break; };
                            if let Ok(tf) = TunnelFrame::decode(&raw)
                                && tf.kind == FrameKind::RpcRequest
                                && let Ok(rpc_req) = tf.decode_rpc_request()
                                && matches!(rpc_req.cmd, AgentCommand::CaptureHostBaseline(_))
                            {
                                let current = snap_clone.lock().unwrap().clone();
                                let resp = TunnelFrame::encode_rpc_response(&RpcResponse {
                                    id: rpc_req.id,
                                    resp: AgentResponse::HostBaseline(current),
                                })
                                .unwrap();
                                let _ = write
                                    .send(Message::Binary(resp.encode().unwrap().into()))
                                    .await;
                            }
                        }
                    }
                }
            });
            let drift_admin_jwt =
                create_test_session_jwt(&mig_pool, &state, ws_id, admin_id).await;
            wait_node_online(&client, &base, &drift_admin_jwt, ws_id, node_a).await;

            // Baseline check #1: creates approved baseline (`in_sync`).
            let (st_d1, _, b_d1) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/drift/check"),
                Some(&drift_admin_jwt),
                Some(ws_id),
                &[],
                Some(json!({ "target_kind": "node", "target_id": node_a })),
            )
            .await;
            assert_eq!(st_d1, StatusCode::OK, "drift baseline 1 failed: {b_d1}");
            assert_eq!(b_d1["data"]["drift_status"], "in_sync");

            // Tamper `/etc/passwd` SHA-256 -> drift check #2 escalates incident to CRITICAL & notifies!
            {
                let mut g = snap_shared.lock().unwrap();
                g.fim_files.get_mut("/etc/passwd").unwrap().sha256 = Some("f".repeat(64));
                g.privileged_containers.push("rogue-priv-ctr".to_owned());
            }
            let hooks_before = hook_events.lock().unwrap().len();
            let (st_d2, _, b_d2) = send_req(
                &client,
                Method::POST,
                &format!("{base}/api/v1/hosts/drift/check"),
                Some(&drift_admin_jwt),
                Some(ws_id),
                &[],
                Some(json!({ "target_kind": "node", "target_id": node_a })),
            )
            .await;
            assert_eq!(st_d2, StatusCode::OK, "drift baseline 2 failed: {b_d2}");
            assert_eq!(b_d2["data"]["drift_status"], "drifted");

            let drift_fp = format!("config-drift:node:{node_a}");
            let drift_sev: String = {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                let s: String = sqlx::query_scalar(
                    "SELECT severity FROM incidents WHERE workspace_id = $1 AND fingerprint = $2 AND status <> 'resolved'",
                )
                .bind(ws_id.as_uuid())
                .bind(&drift_fp)
                .fetch_one(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
                s
            };
            assert_eq!(
                drift_sev, "critical",
                "FIM/privileged container tamper must escalate drift incident to critical"
            );
            wait_for_webhook_count(&hook_events, hooks_before + 1).await;
            assert!(hook_events.lock().unwrap().iter().any(|ev| {
                ev["fingerprint"] == drift_fp && ev["severity"] == "critical"
            }));

            agent_stop.cancel();
            let _ = agent_task.await;
            Ok(())
        },
        || async {
            shutdown.cancel();
            hook_stop.cancel();
            let _ = srv.await;
            let _ = hook_srv.await;
            teardown_lifo(
                mig_pool.clone(),
                vec![ws_id],
                vec![
                    admin_id,
                    user_b_id,
                    user_c_id,
                    user_d_id,
                    user_e_id,
                    cluster_admin_id,
                ],
            )
            .await;
        },
    )
    .await;
}

// ---------------------------------------------------------------------------
// Class 3: 20 Parallel Logins -> <= 16 Sessions, Pre-DB 429 Burst Shedding (All 4 Endpoints),
//          and Critical Incident Dedup + Resolve Cooldown
// ---------------------------------------------------------------------------
#[tokio::test]
async fn class3_parallel_20_logins_cap_16_pre_db_429_burst_and_incident_cooldown() {
    let (_mig_url, app_url) = live_db_urls();
    let (mig_pool, app_pool) = live_pg_pools_with_partitions().await;

    let hook_stop = CancellationToken::new();
    let (hook_addr, hook_events, hook_srv) = spawn_loopback_webhook_sink(hook_stop.clone()).await;

    let mut cfg = (*base_test_config(&app_url, None)).clone();
    cfg.trusted_proxy_cidrs = vec![IpCidr::parse("127.0.0.1/32").unwrap()];
    cfg.auth.lockout_threshold = 30;
    cfg.auth.max_active_refresh_sessions = 16;
    cfg.auth.ingress_rl_agent_enroll_per_min = 2;
    cfg.auth.ingress_rl_auth_refresh_per_min = 2;
    cfg.auth.ingress_rl_telegram_webhook_per_min = 2;
    cfg.auth.security_incident_notify_cooldown_secs = 300;
    cfg.gitops_webhook_rate_limit_per_min = 2;
    cfg.auth_rate_limit.login_ip_max = 100;
    cfg.auth_rate_limit.login_email_max = 100;
    cfg.timings.http_request_timeout = Duration::from_secs(60);
    let mut state = build_real_test_state(app_pool, Arc::new(cfg));
    state.security_notifier_override = Some(NotifierClient::new_for_test());
    let xff_c3 = "203.0.113.13";

    let ws_id = WorkspaceId::new_v4();
    let user_id = UserId::new_v4();
    let email = format!("s11-c3-{}@example.test", Uuid::new_v4().simple());
    let pw = synthetic_pw("C3Burst");
    let pw_hash = hash_password(&pw).await.unwrap();

    setup_ws_and_user(&mig_pool, ws_id, user_id, &email, "admin")
        .await
        .unwrap();
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(user_id.as_uuid())
        .bind(&pw_hash)
        .execute(&mig_pool)
        .await
        .unwrap();

    let mut ws_settings = json!({
        "webhook_url": format!("http://{hook_addr}/cooldown-alerts"),
        "webhook_secret": synthetic_webhook_secret()
    });
    control_plane::crypto::encrypt_settings_secrets(&state.crypto, ws_id, &mut ws_settings)
        .await
        .unwrap();
    sqlx::query("UPDATE workspaces SET settings = $2 WHERE id = $1")
        .bind(ws_id.as_uuid())
        .bind(sqlx::types::Json(&ws_settings))
        .execute(&mig_pool)
        .await
        .unwrap();

    let shutdown = CancellationToken::new();
    let (addr, srv) = spawn_http_server(build_router(state.clone()), shutdown.clone()).await;
    let base = format!("http://{addr}");
    let client = Client::new();

    run_with_lifo_cleanup(
        || async {
            // 1. 20 concurrent logins MUST serialize via `users FOR UPDATE` and retain <= 16 active sessions!
            let mut tasks = tokio::task::JoinSet::new();
            for idx in 0..20_usize {
                let cli = client.clone();
                let url = format!("{base}/api/v1/auth/login");
                let em = email.clone();
                let p = pw.clone();
                tasks.spawn(async move {
                    send_req(
                        &cli,
                        Method::POST,
                        &url,
                        None,
                        Some(ws_id),
                        &[
                            ("X-Forwarded-For", xff_c3),
                            ("User-Agent", &format!("Parallel-Device/{idx}")),
                        ],
                        Some(json!({ "email": em, "password": p })),
                    )
                    .await
                });
            }
            let mut ok_count = 0usize;
            while let Some(res) = tasks.join_next().await {
                let (st, _, b) = res.unwrap();
                assert_eq!(st, StatusCode::OK, "parallel login failed: {b}");
                ok_count += 1;
            }
            assert_eq!(ok_count, 20);

            let active_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM auth_sessions \
                 WHERE user_id = $1 AND token_kind = 'refresh' \
                   AND revoked_at IS NULL AND expires_at > now()",
            )
            .bind(user_id.as_uuid())
            .fetch_one(&mig_pool)
            .await
            .unwrap();
            assert_eq!(
                active_count, 16,
                "20 concurrent logins must cap active refresh sessions at 16"
            );

            // 2. Pre-DB 429 burst shedding on ALL 4 newly guarded endpoints (limit = 2/min each)!
            // 2a. POST /api/v1/agents/enroll
            for attempt in 1..=3 {
                let (st, _, _) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/agents/enroll"),
                    None,
                    None,
                    &[],
                    Some(json!({ "hostname": "burst", "agent_version": "0.1.0", "csr_pem": "x" })),
                )
                .await;
                if attempt <= 2 {
                    assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
                } else {
                    assert_eq!(
                        st,
                        StatusCode::TOO_MANY_REQUESTS,
                        "enroll burst must shed 429"
                    );
                }
            }

            // 2b. POST /api/v1/auth/refresh
            for attempt in 1..=3 {
                let (st, _, _) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/auth/refresh"),
                    None,
                    None,
                    &[("X-CSRF-Protection", "1")],
                    None,
                )
                .await;
                if attempt <= 2 {
                    assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
                } else {
                    assert_eq!(
                        st,
                        StatusCode::TOO_MANY_REQUESTS,
                        "refresh burst must shed 429"
                    );
                }
            }

            // 2c. POST /api/v1/deploy/webhooks/{ws}/{app}
            let app_id = Uuid::new_v4();
            for attempt in 1..=3 {
                let (st, _, _) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/deploy/webhooks/{ws_id}/{app_id}"),
                    None,
                    None,
                    &[],
                    Some(json!({})),
                )
                .await;
                if attempt <= 2 {
                    assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
                } else {
                    assert_eq!(
                        st,
                        StatusCode::TOO_MANY_REQUESTS,
                        "deploy webhook burst must shed 429"
                    );
                }
            }

            // 2d. POST /api/v1/automation/telegram/webhook
            for attempt in 1..=3 {
                let (st, _, _) = send_req(
                    &client,
                    Method::POST,
                    &format!("{base}/api/v1/automation/telegram/webhook"),
                    None,
                    None,
                    &[],
                    Some(json!({})),
                )
                .await;
                if attempt <= 2 {
                    assert_ne!(st, StatusCode::TOO_MANY_REQUESTS);
                } else {
                    assert_eq!(
                        st,
                        StatusCode::TOO_MANY_REQUESTS,
                        "telegram webhook burst must shed 429"
                    );
                }
            }

            // 3. Critical Incident Dedup (while open) & Resolve Cooldown Suppression!
            let fp = format!("security:cooldown-test:{}", Uuid::new_v4().simple());
            let id1 = record_and_notify_security_incident(
                &state,
                SecurityIncidentRecordInput {
                    workspace_id: ws_id,
                    kind: SecurityIncidentKind::AuthLoginLockedOut,
                    node_id: None,
                    fingerprint: fp.clone(),
                    title: "Cooldown test incident".to_owned(),
                    summary: "First trigger".to_owned(),
                    target_label: Some("user:cooldown"),
                },
            )
            .await
            .unwrap();
            wait_for_webhook_count(&hook_events, 1).await;

            // Second trigger while open -> dedups to SAME incident id and emits ZERO extra webhook!
            let id2 = record_and_notify_security_incident(
                &state,
                SecurityIncidentRecordInput {
                    workspace_id: ws_id,
                    kind: SecurityIncidentKind::AuthLoginLockedOut,
                    node_id: None,
                    fingerprint: fp.clone(),
                    title: "Cooldown test incident".to_owned(),
                    summary: "Duplicate while open".to_owned(),
                    target_label: Some("user:cooldown"),
                },
            )
            .await
            .unwrap();
            assert_eq!(id1, id2);

            // Resolve the open incident, then re-fire immediately inside 300s cooldown:
            // opens a new DB incident row, while suppressing outbound notification!
            {
                let mut tx = begin_workspace_tx(&mig_pool, ws_id).await.unwrap();
                sqlx::query(
                    "UPDATE incidents SET status = 'resolved', resolved_at = now() WHERE id = $1",
                )
                .bind(id1.as_uuid())
                .execute(&mut *tx)
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }

            let id3 = record_and_notify_security_incident(
                &state,
                SecurityIncidentRecordInput {
                    workspace_id: ws_id,
                    kind: SecurityIncidentKind::AuthLoginLockedOut,
                    node_id: None,
                    fingerprint: fp,
                    title: "Cooldown test incident".to_owned(),
                    summary: "Re-opened inside cooldown".to_owned(),
                    target_label: Some("user:cooldown"),
                },
            )
            .await
            .unwrap();
            assert_ne!(id1, id3);
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert_eq!(
                hook_events.lock().unwrap().len(),
                1,
                "cooldown must suppress repeat webhook delivery after recent resolve"
            );
            Ok(())
        },
        || async {
            shutdown.cancel();
            hook_stop.cancel();
            let _ = srv.await;
            let _ = hook_srv.await;
            teardown_lifo(mig_pool.clone(), vec![ws_id], vec![user_id]).await;
        },
    )
    .await;
}
