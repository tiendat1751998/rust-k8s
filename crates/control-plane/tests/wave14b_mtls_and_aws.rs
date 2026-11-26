#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod host_docker_helpers;
#[allow(dead_code)]
mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::pki::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, P256SigningKey,
    format_enroll_spiffe_uri, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
};
use common::{TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId};
use control_plane::approvals::{ACTION_HOST_SHELL_APPROVAL, canonical_payload_sha256};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::config::AppConfig;
use control_plane::db::{begin_workspace_tx, build_pg_pool, run_migrations};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::tokens::generate_agent_token;
use control_plane::{AppState, EphemeralTokenPayload, build_router};
use futures_util::SinkExt;
use host_docker_helpers::wait_agent_online;
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

fn m_config(
    migrator_url: &str,
    app_url: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    require_mtls: bool,
    trusted_proxy_cidrs: &str,
    proxy_header_mode: &str,
) -> Arc<AppConfig> {
    Arc::new(
        AppConfig::from_vars([
            ("DATABASE_URL", app_url),
            ("MIGRATOR_DATABASE_URL", migrator_url),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
            ("JWT_SECRET", "wave14b-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("AGENT_CA_CERT_PEM", ca_cert_pem),
            ("AGENT_CA_KEY_PEM", ca_key_pem),
            (
                "AGENT_REQUIRE_MTLS",
                if require_mtls { "true" } else { "false" },
            ),
            ("AGENT_CERT_TTL_DAYS", "7"),
            ("TRUSTED_PROXY_CIDRS", trusted_proxy_cidrs),
            ("AGENT_MTLS_PROXY_HEADER_MODE", proxy_header_mode),
        ])
        .unwrap(),
    )
}

fn build_state(pool: sqlx::PgPool, cfg: Arc<AppConfig>) -> AppState {
    let (_tx, readiness) = tokio::sync::watch::channel(ReadinessSnapshot::initial());
    AppState::try_new(
        pool,
        cfg,
        readiness,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap()
}

async fn insert_bound_step_up(
    state: &AppState,
    user_id: UserId,
    ws: WorkspaceId,
    action: &str,
    target: &str,
) -> String {
    let tok = format!("sup-{}", Uuid::new_v4());
    state
        .ephemeral_tokens
        .insert_async(
            &tok,
            EphemeralTokenPayload::step_up_with_binding(
                user_id,
                ws,
                Uuid::new_v4(),
                Some(step_up_binding_sha256(action, target)),
            ),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    tok
}

fn pct_encode_pem(pem: &str) -> String {
    let mut out = String::with_capacity(pem.len() * 2);
    for &b in pem.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn pg16_mtls_enroll_tunnel_renew_revoke_trusted_proxy_crl_and_shell_approval() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let ca = generate_ca_cert("wave14b-mtls-ca", 365).unwrap();
    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin1 = UserId::new_v4();
    let admin2 = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(&migrator_pool, ws, &format!("mtls-{suffix}"), Some((admin1, &format!("mtls1-{suffix}@ex.test")))).await?;
            sqlx::query("INSERT INTO users (id, email, display_name, password_hash) VALUES ($1, $2, 'A2', 'h')").bind(admin2.as_uuid()).bind(format!("mtls2-{suffix}@ex.test")).execute(&migrator_pool).await.unwrap();
            sqlx::query("INSERT INTO workspace_members (workspace_id, user_id, role) VALUES ($1, $2, 'admin')").bind(ws.as_uuid()).bind(admin2.as_uuid()).execute(&migrator_pool).await.unwrap();

            // 1) Untrusted proxy CIDRs MUST reject X-Client-Cert-Pem
            let untrusted_cfg = m_config(&migrator_url, &app_url, &ca.cert_pem, ca.key_pem.as_str(), true, "10.250.0.0/16", "custom_pem");
            let untrusted_state = build_state(app_pool.clone(), untrusted_cfg);
            let u_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let u_addr = u_listener.local_addr().unwrap();
            let u_stop = untrusted_state.shutdown.child_token();
            let u_app = build_router(untrusted_state.clone()).into_make_service_with_connect_info::<SocketAddr>();
            tokio::spawn(async move {
                let _ = axum::serve(u_listener, u_app).with_graceful_shutdown(u_stop.cancelled_owned()).await;
            });

            // 2) Trusted proxy CIDRs = 127.0.0.1/32 for enrollment, proxy tunnel, shell approval & revoke
            let trusted_cfg = m_config(&migrator_url, &app_url, &ca.cert_pem, ca.key_pem.as_str(), true, "127.0.0.1/32", "custom_pem");
            let state = build_state(app_pool.clone(), trusted_cfg);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let stop = state.shutdown.child_token();
            let app = build_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app).with_graceful_shutdown(stop.cancelled_owned()).await;
            });

            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let jwt1 = create_test_session_jwt(&migrator_pool, &state, admin1, ws, false).await?;
            let jwt2 = create_test_session_jwt(&migrator_pool, &state, admin2, ws, false).await?;
            let ws_s = ws.to_string();

            // Issue single-use enrollment token (admin + step-up host.enroll_token)
            let su_tok = insert_bound_step_up(&state, admin1, ws, "host.enroll_token", &ws_s).await;
            let tok_resp = http
                .post(format!("http://{addr}/api/v1/hosts/enroll-tokens"))
                .header("authorization", format!("Bearer {jwt1}"))
                .header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_tok)
                .json(&json!({ "node_name": "edge-mtls-01" }))
                .send().await.unwrap();
            assert_eq!(tok_resp.status(), StatusCode::CREATED);
            let tok_json: Value = tok_resp.json().await.unwrap();
            let enroll_token = tok_json["data"]["token"].as_str().unwrap().to_owned();
            assert!(enroll_token.starts_with("k8se_"));

            // Enroll via CSR
            let node_key = P256SigningKey::generate().unwrap();
            let spiffe_enroll = format_enroll_spiffe_uri(ws, "edge-mtls-01").unwrap();
            let csr_pem = generate_agent_csr(&node_key, "edge-mtls-01", &spiffe_enroll).unwrap();
            let enroll_req = AgentEnrollRequest { hostname: "edge-mtls-01".into(), csr_pem, agent_version: "0.2.0".into() };
            let enr_resp = http
                .post(format!("http://{addr}/api/v1/agents/enroll"))
                .header("authorization", format!("Bearer {enroll_token}"))
                .json(&enroll_req).send().await.unwrap();
            assert_eq!(enr_resp.status(), StatusCode::CREATED);
            let enr_body: Value = enr_resp.json().await.unwrap();
            let enrolled: AgentEnrollResponse = serde_json::from_value(enr_body["data"].clone()).unwrap();
            let node_id = enrolled.node_id;
            assert_eq!(enrolled.workspace_id, ws);
            assert!(enrolled.spiffe_id.contains(&node_id.to_string()));

            // Single-use enrollment replay rejected
            let replay = http
                .post(format!("http://{addr}/api/v1/agents/enroll"))
                .header("authorization", format!("Bearer {enroll_token}"))
                .json(&enroll_req).send().await.unwrap();
            assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);

            // Untrusted proxy rejected on /agents/renew even with valid cert
            let renew_csr = generate_agent_csr(&node_key, "edge-mtls-01", &format_node_spiffe_uri(ws, node_id)).unwrap();
            let untrusted_renew = http
                .post(format!("http://{u_addr}/api/v1/agents/renew"))
                .header("x-client-cert-pem", pct_encode_pem(&enrolled.cert_pem))
                .json(&AgentRenewRequest { csr_pem: renew_csr.clone() })
                .send().await.unwrap();
            assert_eq!(untrusted_renew.status(), StatusCode::UNAUTHORIZED);
            untrusted_state.shutdown.cancel();

            // AGENT_REQUIRE_MTLS=true rejects legacy k8sa_ bearer fallback on /agents/tunnel
            let legacy_tok = generate_agent_token(ws);
            let mut bad_ws_req = format!("ws://{addr}/api/v1/agents/tunnel").into_client_request().unwrap();
            bad_ws_req.headers_mut().insert("authorization", format!("Bearer {legacy_tok}").parse().unwrap());
            assert!(connect_async(bad_ws_req).await.is_err());

            // Connect /agents/tunnel via trusted proxy X-Client-Cert-Pem (base64 PEM) + send host_shell_enabled=true HB
            let mut ws_req = format!("ws://{addr}/api/v1/agents/tunnel").into_client_request().unwrap();
            ws_req.headers_mut().insert("x-client-cert-pem", B64.encode(enrolled.cert_pem.as_bytes()).parse().unwrap());
            let (mut tunnel_ws, _) = connect_async(ws_req).await.unwrap();
            let hb_wire = TunnelFrame::encode_heartbeat(&TunnelHeartbeat {
                agent_version: "0.2.0".into(), os_arch: "x86_64".into(), host_shell_enabled: true,
                dropped_logs_total: 0, sent_at_ms: Some(1), docker_available: Some(false), swarm_active: Some(false),
            }).unwrap().encode().unwrap();
            tunnel_ws.send(Message::Binary(Bytes::from(hb_wire))).await.unwrap();
            wait_agent_online(&state.tunnel_hub, ws, node_id).await;
            tokio::time::sleep(Duration::from_millis(80)).await;

            // Effective host_shell_enabled is FALSE while host_shell_approved=false
            let node_row: Value = http
                .get(format!("http://{addr}/api/v1/hosts/{node_id}"))
                .header("authorization", format!("Bearer {jwt1}"))
                .header("x-workspace-id", &ws_s).send().await.unwrap().json().await.unwrap();
            assert_eq!(node_row["data"]["host_shell_approved"], false);
            assert_eq!(node_row["data"]["host_shell_enabled"], false);

            // Approve host_shell_approved=true via PATCH /hosts/{id}/shell-approval
            let node_s = node_id.to_string();
            let su_ap = insert_bound_step_up(&state, admin1, ws, ACTION_HOST_SHELL_APPROVAL, &node_s).await;
            let ap_resp = http
                .patch(format!("http://{addr}/api/v1/hosts/{node_id}/shell-approval"))
                .header("authorization", format!("Bearer {jwt1}"))
                .header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_ap)
                .json(&json!({ "approved": true, "reason": "wave14b maintenance" }))
                .send().await.unwrap();
            assert_eq!(ap_resp.status(), StatusCode::OK);
            let ap_json: Value = ap_resp.json().await.unwrap();
            assert_eq!((ap_json["data"]["host_shell_approved"].as_bool(), ap_json["data"]["host_shell_enabled"].as_bool()), (Some(true), Some(true)));

            // 4-Eyes enforcement on PATCH /shell-approval when require_four_eyes=true
            let set_r = http.put(format!("http://{addr}/api/v1/settings"))
                .header("authorization", format!("Bearer {jwt1}"))
                .header("x-workspace-id", &ws_s)
                .json(&json!({ "require_four_eyes": true })).send().await.unwrap();
            assert_eq!(set_r.status(), StatusCode::OK);
            let su_rev_ap = insert_bound_step_up(&state, admin1, ws, ACTION_HOST_SHELL_APPROVAL, &node_s).await;
            let no_4e = http.patch(format!("http://{addr}/api/v1/hosts/{node_id}/shell-approval"))
                .header("authorization", format!("Bearer {jwt1}")).header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_rev_ap).json(&json!({ "approved": false })).send().await.unwrap();
            assert_eq!(no_4e.status(), StatusCode::FORBIDDEN);
            let cr_4e: Value = http.post(format!("http://{addr}/api/v1/approvals"))
                .header("authorization", format!("Bearer {jwt1}")).header("x-workspace-id", &ws_s)
                .json(&json!({
                    "action_kind": ACTION_HOST_SHELL_APPROVAL,
                    "target_id": &node_s,
                    "payload_sha256": hex::encode(canonical_payload_sha256(&json!({ "node_id": node_id, "approved": false })))
                })).send().await.unwrap().json().await.unwrap();
            let req_id_4e = cr_4e["data"]["id"].as_str().unwrap().to_owned();
            assert_eq!(http.post(format!("http://{addr}/api/v1/approvals/{req_id_4e}/approve"))
                .header("authorization", format!("Bearer {jwt2}")).header("x-workspace-id", &ws_s).send().await.unwrap().status(), StatusCode::OK);
            let su_rev_ap2 = insert_bound_step_up(&state, admin1, ws, ACTION_HOST_SHELL_APPROVAL, &node_s).await;
            assert_eq!(http.patch(format!("http://{addr}/api/v1/hosts/{node_id}/shell-approval"))
                .header("authorization", format!("Bearer {jwt1}")).header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_rev_ap2).header("x-approval-request-id", &req_id_4e)
                .json(&json!({ "approved": false })).send().await.unwrap().status(), StatusCode::OK);

            // Renew via trusted proxy header returns rotated serial
            let ren_resp = http
                .post(format!("http://{addr}/api/v1/agents/renew"))
                .header("x-client-cert-pem", pct_encode_pem(&enrolled.cert_pem))
                .json(&AgentRenewRequest { csr_pem: renew_csr.clone() })
                .send().await.unwrap();
            assert_eq!(ren_resp.status(), StatusCode::OK);
            let ren_data: AgentEnrollResponse = serde_json::from_value(ren_resp.json::<Value>().await.unwrap()["data"].clone()).unwrap();
            assert_ne!(ren_data.serial, enrolled.serial);

            // Direct mTLS via serve_with_hardened_hyper_tls on non-windows-gnu
            #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
            verify_direct_mtls_renew(&state, &ca.cert_pem, ca.key_pem.as_str(), &ren_data.cert_pem, &node_key, &renew_csr).await;

            // Revoke cert -> disconnects active tunnel, sets revoked_at, writes host.cert_revoked audit, blocks renew & tunnel
            let su_rev = insert_bound_step_up(&state, admin1, ws, "host.revoke_cert", &node_s).await;
            let rev_resp = http
                .post(format!("http://{addr}/api/v1/hosts/{node_id}/revoke-cert"))
                .header("authorization", format!("Bearer {jwt1}")).header("x-workspace-id", &ws_s)
                .header("x-step-up-token", &su_rev).send().await.unwrap();
            assert_eq!(rev_resp.status(), StatusCode::OK);
            tokio::time::timeout(Duration::from_secs(2), async {
                while state.tunnel_hub.is_connected_in_workspace(ws, node_id) {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }).await.unwrap();
            drop(tunnel_ws);

            let mut tx_c = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let rev_audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_events WHERE workspace_id = $1 AND action = 'host.cert_revoked'").bind(ws.as_uuid()).fetch_one(&mut *tx_c).await.unwrap();
            tx_c.commit().await.unwrap();
            assert_eq!(rev_audits, 1);

            let post_rev = http
                .post(format!("http://{addr}/api/v1/agents/renew"))
                .header("x-client-cert-pem", pct_encode_pem(&ren_data.cert_pem))
                .json(&AgentRenewRequest { csr_pem: renew_csr }).send().await.unwrap();
            assert_eq!(post_rev.status(), StatusCode::UNAUTHORIZED);

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![admin1, admin2]),
    ).await;
}

#[cfg(not(all(target_os = "windows", target_env = "gnu")))]
async fn verify_direct_mtls_renew(
    state: &AppState,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    client_cert_pem: &str,
    client_key: &P256SigningKey,
    renew_csr_pem: &str,
) {
    use control_plane::http::server::{build_rustls_mtls_acceptor, serve_with_hardened_hyper_tls};
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::TokioIo;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

    #[derive(Debug)]
    struct AcceptAnyServer;
    impl rustls::client::danger::ServerCertVerifier for AcceptAnyServer {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_schemes
                .supported_schemes()
        }
    }

    let acceptor = build_rustls_mtls_acceptor(ca_cert_pem, ca_key_pem, ca_cert_pem).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls_stop = state.shutdown.child_token();
    let router = build_router(state.clone());
    tokio::spawn(async move {
        let _ = serve_with_hardened_hyper_tls(
            listener,
            acceptor,
            router,
            tls_stop,
            Duration::from_secs(5),
            Duration::from_secs(30),
            64,
        )
        .await;
    });

    let cert_der = pem::parse(client_cert_pem).unwrap().into_contents();
    let key_pem = client_key.to_pkcs8_pem().unwrap();
    let key_der = pem::parse(key_pem.as_str()).unwrap().into_contents();
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyServer))
    .with_client_auth_cert(
        vec![CertificateDer::from(cert_der)],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
    )
    .unwrap();

    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let tls = connector
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let body = serde_json::to_vec(&AgentRenewRequest {
        csr_pem: renew_csr_pem.to_owned(),
    })
    .unwrap();
    let req = axum::http::Request::builder()
        .method("POST")
        .uri("/api/v1/agents/renew")
        .header("host", addr.to_string())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.unwrap();
}
