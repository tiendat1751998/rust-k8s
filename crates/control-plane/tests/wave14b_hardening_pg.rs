#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[allow(dead_code)]
mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::config::AppConfig;
use control_plane::db::{build_pg_pool, run_migrations};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::{AppState, EphemeralTokenPayload, build_router};
use futures_util::SinkExt;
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

fn pct_encode(raw: &str, encode_unreserved_punct: bool) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for &b in raw.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || (!encode_unreserved_punct && matches!(b, b'-' | b'_' | b'.' | b'~'));
        if keep {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn spawn_mode_server(
    migrator_url: &str,
    app_url: &str,
    app_pool: sqlx::PgPool,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    mode: Option<&str>,
) -> (SocketAddr, AppState) {
    let mut vars = vec![
        ("DATABASE_URL", app_url),
        ("MIGRATOR_DATABASE_URL", migrator_url),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "wave14b-hardening-jwt-secret-32bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("AGENT_CA_CERT_PEM", ca_cert_pem),
        ("AGENT_CA_KEY_PEM", ca_key_pem),
        ("AGENT_REQUIRE_MTLS", "true"),
        ("TRUSTED_PROXY_CIDRS", "127.0.0.1/32"),
    ];
    if let Some(m) = mode {
        vars.push(("AGENT_MTLS_PROXY_HEADER_MODE", m));
    }
    let cfg = Arc::new(AppConfig::from_vars(vars).unwrap());
    let (_tx, rx) = tokio::sync::watch::channel(ReadinessSnapshot::initial());
    let state = AppState::try_new(
        app_pool,
        cfg,
        rx,
        Arc::new(std::sync::atomic::AtomicBool::new(true)),
        CancellationToken::new(),
    )
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let app = build_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    let stop = state.shutdown.child_token();
    tokio::spawn(async move {
        let _ = axum::serve(l, app)
            .with_graceful_shutdown(stop.cancelled_owned())
            .await;
    });
    (addr, state)
}

#[allow(clippy::too_many_arguments)]
async fn enroll_node(
    http: &reqwest::Client,
    addr: SocketAddr,
    state: &AppState,
    uid: UserId,
    ws: WorkspaceId,
    jwt: &str,
    hostname: &str,
    csr_pem: &str,
) -> AgentEnrollResponse {
    let ws_s = ws.to_string();
    let su = format!("sup-{}", Uuid::new_v4());
    state
        .ephemeral_tokens
        .insert_async(
            &su,
            EphemeralTokenPayload::step_up_with_binding(
                uid,
                ws,
                Uuid::new_v4(),
                Some(step_up_binding_sha256("host.enroll_token", &ws_s)),
            ),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    let tok_resp: Value = http
        .post(format!("http://{addr}/api/v1/hosts/enroll-tokens"))
        .header("authorization", format!("Bearer {jwt}"))
        .header("x-workspace-id", &ws_s)
        .header("x-step-up-token", &su)
        .json(&json!({ "node_name": hostname }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let enroll_tok = tok_resp["data"]["token"].as_str().unwrap();
    serde_json::from_value(
        http.post(format!("http://{addr}/api/v1/agents/enroll"))
            .header("authorization", format!("Bearer {enroll_tok}"))
            .json(&AgentEnrollRequest {
                hostname: hostname.to_owned(),
                csr_pem: csr_pem.to_owned(),
                agent_version: "0.2.0".into(),
            })
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["data"]
            .clone(),
    )
    .unwrap()
}

async fn renew_status(
    http: &reqwest::Client,
    addr: SocketAddr,
    hdrs: &[(&str, &str)],
    req: &AgentRenewRequest,
) -> StatusCode {
    let mut builder = http.post(format!("http://{addr}/api/v1/agents/renew"));
    for &(k, v) in hdrs {
        builder = builder.header(k, v);
    }
    builder.json(req).send().await.unwrap().status()
}

#[tokio::test]
async fn pg16_proxy_headers_anti_spoof_and_reenroll_crl() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();
    let ca = generate_ca_cert("hardening-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("h-{}", Uuid::new_v4()),
                Some((uid, &format!("h-{}@ex.test", Uuid::new_v4()))),
            )
            .await?;
            let (addr, state) = spawn_mode_server(
                &migrator_url,
                &app_url,
                app_pool.clone(),
                &ca.cert_pem,
                ca.key_pem.as_str(),
                Some("custom_pem"),
            )
            .await;
            let jwt = create_test_session_jwt(&migrator_pool, &state, uid, ws, false).await?;
            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let key = P256SigningKey::generate().unwrap();
            let csr = generate_agent_csr(
                &key,
                "node-crl",
                &format_enroll_spiffe_uri(ws, "node-crl").unwrap(),
            )
            .unwrap();

            let r1 = enroll_node(&http, addr, &state, uid, ws, &jwt, "node-crl", &csr).await;
            let r2 = enroll_node(&http, addr, &state, uid, ws, &jwt, "node-crl", &csr).await;

            let renew_csr =
                generate_agent_csr(&key, "node-crl", &format_node_spiffe_uri(ws, r2.node_id))
                    .unwrap();
            let renew_req = AgentRenewRequest { csr_pem: renew_csr };
            let r1_pct = pct_encode(&r1.cert_pem, false);
            let r2_pct = pct_encode(&r2.cert_pem, false);
            let r2_b64 = B64.encode(r2.cert_pem.as_bytes());
            let r2_extra = pct_encode(&format!("{}EXTRA", r2.cert_pem), false);

            // Old cert r1 revoked on re-enroll, disallowed header ignored, duplicate header & trailing data rejected.
            assert_eq!(
                renew_status(&http, addr, &[("x-client-cert-pem", &r1_pct)], &renew_req).await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(
                    &http,
                    addr,
                    &[("x-amzn-mtls-clientcert", &r2_b64)],
                    &renew_req
                )
                .await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(
                    &http,
                    addr,
                    &[
                        ("x-client-cert-pem", &r2_pct),
                        ("x-client-cert-pem", &r2_pct)
                    ],
                    &renew_req,
                )
                .await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(&http, addr, &[("x-client-cert-pem", &r2_extra)], &renew_req).await,
                StatusCode::UNAUTHORIZED
            );

            // Live tunnel with valid r2 works cleanly
            let mut ws_req = format!("ws://{addr}/api/v1/agents/tunnel")
                .into_client_request()
                .unwrap();
            ws_req
                .headers_mut()
                .insert("x-client-cert-pem", r2_pct.parse().unwrap());
            let (mut tunnel_ws, _) = connect_async(ws_req).await.unwrap();
            let hb = TunnelFrame::encode_heartbeat(&TunnelHeartbeat {
                agent_version: "0.2.0".into(),
                os_arch: "x86_64".into(),
                host_shell_enabled: false,
                dropped_logs_total: 0,
                sent_at_ms: Some(1),
                docker_available: Some(false),
                swarm_active: Some(false),
            })
            .unwrap()
            .encode()
            .unwrap();
            tunnel_ws
                .send(Message::Binary(Bytes::from(hb)))
                .await
                .unwrap();
            let cnt = AtomicUsize::new(0);
            while !state.tunnel_hub.is_connected_in_workspace(ws, r2.node_id)
                && cnt.fetch_add(1, Ordering::Relaxed) < 40
            {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(state.tunnel_hub.is_connected_in_workspace(ws, r2.node_id));
            drop(tunnel_ws);
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn pg16_proxy_header_modes_enforce_fail_closed_off_and_per_mode_isolation() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();
    let ca = generate_ca_cert("hardening-modes-ca", 365).unwrap();
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("hm-{}", Uuid::new_v4()),
                Some((uid, &format!("hm-{}@ex.test", Uuid::new_v4()))),
            )
            .await?;
            let (off_addr, off_state) = spawn_mode_server(
                &migrator_url,
                &app_url,
                app_pool.clone(),
                &ca.cert_pem,
                ca.key_pem.as_str(),
                None,
            )
            .await;
            let jwt = create_test_session_jwt(&migrator_pool, &off_state, uid, ws, false).await?;
            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let key = P256SigningKey::generate().unwrap();
            let enroll_csr = generate_agent_csr(
                &key,
                "mode-node",
                &format_enroll_spiffe_uri(ws, "mode-node").unwrap(),
            )
            .unwrap();
            let enrolled = enroll_node(
                &http,
                off_addr,
                &off_state,
                uid,
                ws,
                &jwt,
                "mode-node",
                &enroll_csr,
            )
            .await;
            let renew_req = AgentRenewRequest {
                csr_pem: generate_agent_csr(
                    &key,
                    "mode-node",
                    &format_node_spiffe_uri(ws, enrolled.node_id),
                )
                .unwrap(),
            };
            let alb_leaf = pct_encode(&enrolled.cert_pem, true);
            let custom_val = pct_encode(&enrolled.cert_pem, false);
            let passthrough = B64.encode(enrolled.cert_pem.as_bytes());

            // 1) Default Off rejects all proxy cert headers even from trusted 127.0.0.1/32.
            for (hdr, val) in [
                ("x-client-cert-pem", custom_val.as_str()),
                ("x-amzn-mtls-clientcert", passthrough.as_str()),
                ("x-amzn-mtls-clientcert-leaf", alb_leaf.as_str()),
            ] {
                assert_eq!(
                    renew_status(&http, off_addr, &[(hdr, val)], &renew_req).await,
                    StatusCode::UNAUTHORIZED,
                    "Off mode must reject {hdr}"
                );
            }
            off_state.shutdown.cancel();

            // 2) AmznLeaf ignores forged x-client-cert-pem, rejects duplicate leaf, accepts %2D%2D... leaf.
            let (leaf_addr, leaf_state) = spawn_mode_server(
                &migrator_url,
                &app_url,
                app_pool.clone(),
                &ca.cert_pem,
                ca.key_pem.as_str(),
                Some("amzn_leaf"),
            )
            .await;
            assert_eq!(
                renew_status(
                    &http,
                    leaf_addr,
                    &[("x-client-cert-pem", &custom_val)],
                    &renew_req
                )
                .await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(
                    &http,
                    leaf_addr,
                    &[
                        ("x-amzn-mtls-clientcert-leaf", &alb_leaf),
                        ("x-amzn-mtls-clientcert-leaf", &alb_leaf),
                    ],
                    &renew_req,
                )
                .await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(
                    &http,
                    leaf_addr,
                    &[
                        ("x-amzn-mtls-clientcert-leaf", &alb_leaf),
                        ("x-client-cert-pem", "forged-ignored"),
                    ],
                    &renew_req,
                )
                .await,
                StatusCode::OK
            );
            leaf_state.shutdown.cancel();

            // 3) AmznPassthrough accepts x-amzn-mtls-clientcert and ignores forged x-client-cert-pem.
            let (pass_addr, pass_state) = spawn_mode_server(
                &migrator_url,
                &app_url,
                app_pool.clone(),
                &ca.cert_pem,
                ca.key_pem.as_str(),
                Some("amzn_passthrough"),
            )
            .await;
            assert_eq!(
                renew_status(
                    &http,
                    pass_addr,
                    &[("x-client-cert-pem", &custom_val)],
                    &renew_req
                )
                .await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(
                    &http,
                    pass_addr,
                    &[
                        ("x-amzn-mtls-clientcert", &passthrough),
                        ("x-client-cert-pem", "forged-ignored"),
                    ],
                    &renew_req,
                )
                .await,
                StatusCode::OK
            );
            pass_state.shutdown.cancel();

            // 4) CustomPem accepts x-client-cert-pem and ignores x-amzn-mtls-*.
            let (cust_addr, cust_state) = spawn_mode_server(
                &migrator_url,
                &app_url,
                app_pool,
                &ca.cert_pem,
                ca.key_pem.as_str(),
                Some("custom_pem"),
            )
            .await;
            assert_eq!(
                renew_status(
                    &http,
                    cust_addr,
                    &[
                        ("x-amzn-mtls-clientcert-leaf", &alb_leaf),
                        ("x-amzn-mtls-clientcert", &passthrough),
                    ],
                    &renew_req,
                )
                .await,
                StatusCode::UNAUTHORIZED
            );
            assert_eq!(
                renew_status(
                    &http,
                    cust_addr,
                    &[("x-client-cert-pem", &custom_val)],
                    &renew_req
                )
                .await,
                StatusCode::OK
            );
            cust_state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
