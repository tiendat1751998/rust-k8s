#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
mod pg_test_helpers;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router, extract::State as AxumState};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::pki::{
    AgentEnrollRequest, AgentEnrollResponse, AgentRenewRequest, P256SigningKey,
    format_enroll_spiffe_uri, format_node_spiffe_uri, generate_agent_csr, generate_ca_cert,
};
use common::{
    BackupDestKind, BackupDriver, ErrorCode, TunnelFrame, TunnelHeartbeat, UserId, WorkspaceId,
};
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::aws::AwsCredentialProvider;
use control_plane::aws::rds_iam::next_rds_refresh_delay;
use control_plane::backups::{validate_dest_uri, validate_target_path_or_db};
use control_plane::config::aws::validate_role_arn;
use control_plane::config::{AppConfig, AwsEnvConfig, RdsAuthMode, RdsConfig};
use control_plane::db::build_pg_connect_options;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::RuntimeKind;
use control_plane::inventory::shell_approval::spawn_host_shell_revocation_listener;
use control_plane::workloads::k8s_ops::validate_k8s_apply_manifest;
use control_plane::workloads::k8s_pool::{EksStsAuthConfig, K8sClientPool};
use control_plane::{AppState, EphemeralTokenPayload, OtlpExporter, SystemEvent, build_router};
use futures_util::SinkExt;
use k8s_test_helpers::{build_real_k8s_state, layered_k8s_app, req_json};
use pg_test_helpers::{
    create_test_node, create_test_session_jwt, live_db_urls, live_pg_pools, run_with_lifo_cleanup,
    setup_ws_and_user, teardown_lifo,
};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;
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
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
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
                script_runner_enabled: false,
                file_manager_enabled: false,
                sysops_enabled: false,
                health_summary: None,
                agent_x25519_pubkey_hex: None,
                discovered_capabilities: None,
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
    let (migrator_url, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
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

#[test]
fn rds_pg_connect_options_enforces_require_and_verify_full() {
    let cert_path = std::env::temp_dir().join(format!("wave14b-rds-ca-{}.pem", Uuid::new_v4()));
    let ca = generate_ca_cert("rds-test-ca", 30).unwrap();
    std::fs::write(&cert_path, ca.cert_pem.as_bytes()).unwrap();

    let dsn = "postgres://app_user:secret@db.internal:5432/k8sagents";
    let no_ca = RdsConfig {
        ca_bundle_path: None,
        auth_mode: RdsAuthMode::Password,
    };
    let with_ca = RdsConfig {
        ca_bundle_path: Some(cert_path.to_string_lossy().into_owned()),
        auth_mode: RdsAuthMode::Iam,
    };
    let opts_prod = build_pg_connect_options(dsn, &no_ca, None, true).unwrap();
    let opts_iam = build_pg_connect_options(dsn, &with_ca, Some("iam-tok-99"), true).unwrap();
    let dbg_prod = format!("{opts_prod:?}");
    let dbg_iam = format!("{opts_iam:?}");
    let _ = std::fs::remove_file(&cert_path);

    #[cfg(not(all(target_os = "windows", target_env = "gnu")))]
    {
        assert!(dbg_prod.contains("Require"), "got: {dbg_prod}");
        assert!(dbg_iam.contains("VerifyFull"), "got: {dbg_iam}");
    }
    #[cfg(all(target_os = "windows", target_env = "gnu"))]
    let _ = (dbg_prod, dbg_iam);

    assert_eq!(next_rds_refresh_delay(0), Duration::from_secs(600));
    assert_eq!(next_rds_refresh_delay(1), Duration::from_secs(5));
    assert_eq!(next_rds_refresh_delay(2), Duration::from_secs(15));
    assert_eq!(next_rds_refresh_delay(5), Duration::from_secs(30));
}

#[test]
fn aws_role_arn_and_backup_path_hardening() {
    assert!(validate_role_arn("arn:aws:iam::123456789012:role/team/eks-reader").is_ok());
    assert!(validate_role_arn("arn:aws-gov:iam::123456789012:role/r1").is_err());
    assert!(validate_role_arn("arn:aws-us-gov:iam::123456789012:role/r1").is_ok());
    assert!(validate_role_arn("arn:aws:iam::12345:role/short-acct").is_err());
    assert!(validate_role_arn("arn:aws:iam::123456789012:user/not-role").is_err());

    for bad in [
        "/",
        "/.",
        "\\",
        "/dev/sda",
        "/lib/systemd",
        "/lib64/libc.so",
        "/run/docker.sock",
        "/var/run/secrets",
        "C:/Windows/System32",
        "c:\\etc\\passwd",
    ] {
        assert_eq!(
            validate_target_path_or_db(BackupDriver::VolumeDir, bad)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput,
            "volume path '{bad}' must be rejected"
        );
        assert_eq!(
            validate_dest_uri(BackupDestKind::LocalNfs, bad)
                .unwrap_err()
                .code(),
            ErrorCode::InvalidInput,
            "LocalNfs path '{bad}' must be rejected"
        );
    }
    assert!(validate_dest_uri(BackupDestKind::LocalNfs, "/mnt/backups/pg").is_ok());
}

#[test]
fn k8s_pss_restricted_rejects_procmount_sysctls_hostport_selinux_and_volumes() {
    let base_pod = |extra_pod: Value, extra_sc: Value, ports: Value, vols: Value| {
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": { "name": "api", "namespace": "default" },
            "spec": {
                "template": {
                    "spec": {
                        "volumes": vols,
                        "securityContext": extra_pod,
                        "containers": [{
                            "name": "app",
                            "image": "nginx:1.27",
                            "ports": ports,
                            "securityContext": extra_sc
                        }]
                    }
                }
            }
        })
        .to_string()
    };

    let good_sc = json!({
        "allowPrivilegeEscalation": false,
        "runAsNonRoot": true,
        "procMount": "Default",
        "seccompProfile": { "type": "RuntimeDefault" },
        "capabilities": { "drop": ["ALL"] },
        "seLinuxOptions": { "type": "container_t" }
    });
    let good_pod = json!({
        "runAsNonRoot": true,
        "seccompProfile": { "type": "RuntimeDefault" },
        "sysctls": [{ "name": "net.ipv4.ip_local_port_range", "value": "1024 65535" }]
    });
    assert!(
        validate_k8s_apply_manifest(
            &base_pod(
                good_pod.clone(),
                good_sc.clone(),
                json!([{ "containerPort": 8080, "hostPort": 0 }]),
                json!([{ "name": "cfg", "configMap": { "name": "c" } }, { "name": "tmp", "emptyDir": {} }])
            ),
            "default"
        )
        .is_ok()
    );

    let mut unmasked = good_sc.clone();
    unmasked["procMount"] = json!("Unmasked");
    assert!(
        validate_k8s_apply_manifest(
            &base_pod(good_pod.clone(), unmasked, json!([]), json!([])),
            "default"
        )
        .is_err()
    );

    let mut bad_sysctl = good_pod.clone();
    bad_sysctl["sysctls"] = json!([{ "name": "kernel.msgmax", "value": "8192" }]);
    assert!(
        validate_k8s_apply_manifest(
            &base_pod(bad_sysctl, good_sc.clone(), json!([]), json!([])),
            "default"
        )
        .is_err()
    );

    assert!(
        validate_k8s_apply_manifest(
            &base_pod(
                good_pod.clone(),
                good_sc.clone(),
                json!([{ "containerPort": 80, "hostPort": 80 }]),
                json!([])
            ),
            "default"
        )
        .is_err()
    );

    let mut bad_selinux = good_sc.clone();
    bad_selinux["seLinuxOptions"] = json!({ "type": "spc_t", "user": "root" });
    assert!(
        validate_k8s_apply_manifest(
            &base_pod(good_pod.clone(), bad_selinux, json!([]), json!([])),
            "default"
        )
        .is_err()
    );

    assert!(
        validate_k8s_apply_manifest(
            &base_pod(
                good_pod,
                good_sc,
                json!([]),
                json!([{ "name": "bad", "nfs": { "server": "10.0.0.1", "path": "/" } }])
            ),
            "default"
        )
        .is_err()
    );
}

#[tokio::test]
async fn host_shell_revocation_cancels_live_pty_and_eks_external_id_and_otlp_redaction() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("hrev-{ws}"),
                Some((uid, &format!("hrev-{ws}@example.test"))),
            )
            .await?;
            let (node_a, _) =
                create_test_node(&app_pool, ws, "host-a", RuntimeKind::BareMetal, true).await?;
            let (node_b, _) =
                create_test_node(&app_pool, ws, "host-b", RuntimeKind::BareMetal, true).await?;
            let mut tx = control_plane::db::begin_workspace_tx(&app_pool, ws)
                .await
                .map_err(|e| format!("begin tx: {e}"))?;
            sqlx::query("UPDATE nodes SET host_shell_approved = true WHERE id = $1")
                .bind(node_a.as_uuid())
                .execute(&mut *tx)
                .await
                .map_err(|e| format!("approve host-a: {e}"))?;
            tx.commit().await.map_err(|e| format!("commit: {e}"))?;

            let state = build_real_k8s_state(app_pool, &app_url, true);
            state.tunnel_hub.set_host_shell_approved(ws, node_a, true);

            let tok_a = CancellationToken::new();
            let tok_b = CancellationToken::new();
            let (_id_a, _guard_a) = state
                .active_ws
                .register_host_pty(ws, uid, node_a, tok_a.clone());
            let (_id_b, _guard_b) = state
                .active_ws
                .register_host_pty(ws, uid, node_b, tok_b.clone());

            let listener_stop = state.shutdown.child_token();
            let rev_listener =
                spawn_host_shell_revocation_listener(state.clone(), listener_stop.clone());

            let su = format!("sup-{}", Uuid::new_v4());
            state
                .ephemeral_tokens
                .insert_async(
                    &su,
                    EphemeralTokenPayload::step_up_with_binding(
                        uid,
                        ws,
                        Uuid::new_v4(),
                        Some(step_up_binding_sha256(
                            "host.shell_approval",
                            &node_a.to_string(),
                        )),
                    ),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let mut rx = state.event_tx.subscribe();
            let app = layered_k8s_app(
                state.clone(),
                uid,
                ws,
                control_plane::auth::WorkspaceRole::Admin,
                None,
            );
            let (st, _) = req_json(
                app.clone(),
                axum::http::Method::PATCH,
                &format!("/api/v1/hosts/{node_a}/shell-approval"),
                Some(json!({ "approved": false })),
                Some(&su),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            assert!(
                tok_a.is_cancelled(),
                "target node Host PTY must cancel immediately"
            );
            assert!(
                !tok_b.is_cancelled(),
                "other node Host PTY must remain untouched"
            );
            assert!(matches!(
                rx.recv().await.unwrap(),
                SystemEvent::HostShellRevoked { workspace_id, node_id } if workspace_id == ws && node_id == node_a
            ));

            // Mandatory eks_external_id when eks_assume_role_arn is provided
            let (eks_st, _) = req_json(
                app,
                axum::http::Method::POST,
                "/api/v1/clusters",
                Some(json!({
                    "name": "eks-no-ext",
                    "kind": "kubernetes",
                    "auth_mode": "eks_sts",
                    "eks_cluster_name": "prod-cluster",
                    "aws_region": "ap-southeast-1",
                    "eks_assume_role_arn": "arn:aws:iam::123456789012:role/eks-reader",
                    "endpoint_url": "https://8.8.8.8"
                })),
                None,
            )
            .await;
            assert_eq!(eks_st, StatusCode::BAD_REQUEST);
            listener_stop.cancel();
            let _ = rev_listener.await;
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![uid]),
    )
    .await;

    // OTLP SSRF gate on private non-loopback CIDR + client cache reuse + authorization/cookie/dsn redaction
    assert!(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents"
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://10.20.30.40:4318"),
        ])
        .is_err()
    );
    assert!(
        AppConfig::from_vars([
            (
                "DATABASE_URL",
                "postgres://app_user:secret@127.0.0.1:5432/k8sagents"
            ),
            ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
            ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
            (
                "MASTER_ENCRYPTION_KEY",
                "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
            ),
            ("APP_CORS_ORIGINS", "https://console.example.com"),
            ("OTEL_ALLOW_INSECURE_HTTP", "true"),
            ("ALLOW_PRIVATE_OTEL_CIDRS", "10.20.0.0/16"),
            ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://10.20.30.40:4318"),
        ])
        .is_ok()
    );

    let captured = Arc::new(std::sync::Mutex::new(Vec::<Value>::new()));
    let cap_clone = Arc::clone(&captured);
    let l_otlp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let otlp_addr = l_otlp.local_addr().unwrap();
    let otlp_stop = CancellationToken::new();
    let otlp_tok = otlp_stop.child_token();
    let otlp_srv = Router::new().route(
        "/v1/traces",
        post(move |Json(v): Json<Value>| {
            let c = Arc::clone(&cap_clone);
            async move {
                c.lock().unwrap().push(v);
                StatusCode::OK
            }
        }),
    );
    tokio::spawn(async move {
        let _ = axum::serve(l_otlp, otlp_srv)
            .with_graceful_shutdown(otlp_tok.cancelled_owned())
            .await;
    });
    let exporter = Arc::new(OtlpExporter::new(format!("http://{otlp_addr}")));
    let w_stop = CancellationToken::new();
    let w_h = exporter.spawn_worker(w_stop.child_token()).unwrap();
    for i in 0..2 {
        let sub = tracing_subscriber::registry().with(exporter.layer());
        tracing::subscriber::with_default(sub, || {
            let s = tracing::info_span!(
                "redaction_span",
                authorization = "Bearer topsecret",
                cookie = "session=abc",
                dsn = "postgres://u:pw@host/db",
                idx = i
            );
            let _g = s.enter();
            tracing::info!("span");
        });
        exporter.flush().await;
    }
    assert_eq!(exporter.exported_batches_total(), 2);
    assert_eq!(
        exporter.client_builds_total(),
        1,
        "60s OTLP client cache must reuse client"
    );
    let dumped = captured.lock().unwrap()[0].to_string();
    assert!(
        !dumped.contains("topsecret")
            && !dumped.contains("session=abc")
            && !dumped.contains("postgres://u:pw")
    );
    w_stop.cancel();
    let _ = w_h.await;
    otlp_stop.cancel();
}

#[tokio::test]
async fn eks_pool_caches_sts_auth_and_uses_cluster_region_and_session_name() {
    type SeenSts = Arc<std::sync::Mutex<Vec<(String, String)>>>;
    let seen_sts: SeenSts = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_ref = Arc::clone(&seen_sts);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sts_addr = l.local_addr().unwrap();
    let stop = CancellationToken::new();
    let tok = stop.child_token();
    let sts_app = Router::new().route(
        "/",
        post(
            move |AxumState(s): AxumState<SeenSts>, headers: axum::http::HeaderMap, body: String| async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                s.lock().unwrap().push((auth, body));
                r#"<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>AKIAASSUMED01</AccessKeyId><SecretAccessKey>secAssumed</SecretAccessKey><SessionToken>tokAssumed</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>"#
            },
        ),
    ).with_state(seen_ref);
    tokio::spawn(async move {
        let _ = axum::serve(l, sts_app)
            .with_graceful_shutdown(tok.cancelled_owned())
            .await;
    });

    let mut aws_cfg = AwsEnvConfig::empty_defaults();
    aws_cfg.access_key_id = Some("AKIASTATIC01".into());
    aws_cfg.secret_access_key = Some(secrecy::SecretString::from("static-secret"));
    aws_cfg.region = Some("us-east-1".into());
    aws_cfg.sts_endpoint_override = Some(format!("http://{sts_addr}"));
    let provider = Arc::new(AwsCredentialProvider::new(aws_cfg.clone()).unwrap());
    let pool = K8sClientPool::new();
    let ws = WorkspaceId::new_v4();
    let cid = common::ClusterId::new_v4();
    let cfg = EksStsAuthConfig {
        workspace_id: ws,
        cluster_id: cid,
        cluster_name: "prod-eks".into(),
        aws_region: "eu-central-1".into(),
        assume_role_arn: Some("arn:aws:iam::123456789012:role/eks-access".into()),
        external_id: Some("tenant-ext-42".into()),
        aws_cfg,
        aws_provider: provider,
    };
    let (_t1, auth1) = pool.get_or_create_cluster_bundle(cid, 777, Some(cfg.clone()));
    let (_t2, auth2) = pool.get_or_create_cluster_bundle(cid, 777, Some(cfg));
    let (auth1, auth2) = (auth1.unwrap(), auth2.unwrap());
    assert!(
        Arc::ptr_eq(&auth1, &auth2),
        "K8sClientPool must reuse EksStsAuth"
    );
    let tok1 = auth1.bearer_token().await.unwrap();
    let tok2 = auth2.bearer_token().await.unwrap();
    assert_eq!(tok1.expose_secret(), tok2.expose_secret());
    let calls = seen_sts.lock().unwrap();
    assert_eq!(
        calls.len(),
        1,
        "STS AssumeRole must hit once while 45s cache warm"
    );
    assert!(
        calls[0].0.contains("/eu-central-1/sts/aws4_request"),
        "got {}",
        calls[0].0
    );
    assert!(calls[0].1.contains("RoleSessionName=k8sagents-"));
    assert!(calls[0].1.contains("ExternalId=tenant-ext-42"));
    stop.cancel();
}
