#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
mod pg_test_helpers;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::{Method, StatusCode};
use common::{ClusterId, ErrorCode, UserId, WorkspaceId};
use control_plane::auth::WorkspaceRole;
use control_plane::db::begin_workspace_tx;
use control_plane::inventory::clusters::{
    ClusterAuthMode, ClusterKind, ClusterStatus, ClusterSummary, decrypt_kubeconfig,
    encrypt_kubeconfig, encrypt_kubeconfig_with_cipher, probe_kubernetes_clusters_once,
    status_for_probe_error,
};
use control_plane::workloads::k8s_client::{
    K8S_CONNECT_TIMEOUT, K8sClient, K8sEndpointPolicy, is_ssrf_blocked_ip,
    is_ssrf_blocked_ip_with_cidrs, resolve_and_pin, resolve_and_pin_with_cidrs,
    validate_api_endpoint, validate_api_endpoint_with_cidrs,
};
use control_plane::{EphemeralTokenPayload, build_router};
use k8s_test_helpers::{build_real_k8s_state, layered_k8s_app, req_json, test_config_for_url};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, live_pg_pools, run_with_lifo_cleanup, setup_ws_and_user,
    teardown_lifo,
};
use serde_json::json;
use sqlx::Row;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[test]
fn kubeconfig_aes_gcm_aad_roundtrip_tamper_and_cluster_summary_masking() {
    let key = [0x5Au8; 32];
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let (c_1, c_2) = (ClusterId::new_v4(), ClusterId::new_v4());
    let kubeconfig_yaml = b"apiVersion: v1\nkind: Config\nclusters:\n- name: lan\n  cluster:\n    server: https://192.168.1.10:6443\nusers:\n- name: ops\n  user:\n    token: super-secret-k8s-token-9988\n";

    let enc1 = encrypt_kubeconfig(&key, ws_a, c_1, kubeconfig_yaml).unwrap();
    let enc2 = encrypt_kubeconfig(&key, ws_a, c_1, kubeconfig_yaml).unwrap();
    assert_ne!(enc1, enc2, "fresh 96-bit OsRng nonces must differ");

    let dec = decrypt_kubeconfig(&key, ws_a, c_1, &enc1).unwrap();
    assert_eq!(dec.as_slice(), kubeconfig_yaml);

    assert!(decrypt_kubeconfig(&key, ws_b, c_1, &enc1).is_err());
    assert!(decrypt_kubeconfig(&key, ws_a, c_2, &enc1).is_err());

    let mut tampered = enc1.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    assert!(decrypt_kubeconfig(&key, ws_a, c_1, &tampered).is_err());

    let summary = ClusterSummary {
        id: c_1,
        name: "lan-prod".into(),
        kind: ClusterKind::Kubernetes,
        auth_mode: ClusterAuthMode::Kubeconfig,
        connection_mode: Default::default(),
        relay_node_id: None,
        eks_cluster_name: None,
        aws_region: None,
        api_endpoint: Some("https://192.168.1.10:6443".into()),
        has_credentials: true,
        status: ClusterStatus::Healthy,
        checked_at: None,
        last_error: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    let json_text = serde_json::to_string(&summary).unwrap();
    assert!(json_text.contains("\"has_credentials\":true"));
    assert!(!json_text.contains("super-secret-k8s-token-9988"));
    assert!(!json_text.contains("kubeconfig_enc"));

    assert_eq!(
        status_for_probe_error(ErrorCode::UpstreamTimeout),
        ClusterStatus::Unreachable
    );
    assert_eq!(
        status_for_probe_error(ErrorCode::AgentUnreachable),
        ClusterStatus::Unreachable
    );
    assert_eq!(
        status_for_probe_error(ErrorCode::InvalidInput),
        ClusterStatus::Unreachable
    );
    assert_eq!(
        status_for_probe_error(ErrorCode::Unauthorized),
        ClusterStatus::Degraded
    );
}

#[tokio::test]
async fn ssrf_dns_pinning_blocks_loopback_metadata_cgnat_allows_lan_and_fails_fast_800ms() {
    assert_eq!(K8S_CONNECT_TIMEOUT, Duration::from_millis(800));

    for blocked in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
        IpAddr::V6("::ffff:169.254.169.254".parse().unwrap()),
        IpAddr::V6("fd00:ec2::254".parse().unwrap()),
        IpAddr::V6("fd12:3456::1".parse().unwrap()),
        IpAddr::V6("64:ff9b::a9fe:a9fe".parse().unwrap()),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 12, 4)),
        IpAddr::V6("::ffff:192.168.1.10".parse().unwrap()),
    ] {
        assert!(
            is_ssrf_blocked_ip(blocked, false),
            "expected default SSRF block for {blocked}"
        );
    }

    let allowed_lan_cidrs = [
        common::ssrf::IpCidr::parse("192.168.0.0/16").unwrap(),
        common::ssrf::IpCidr::parse("10.0.0.0/8").unwrap(),
        common::ssrf::IpCidr::parse("172.16.0.0/12").unwrap(),
    ];
    for allowed_lan in [
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 12, 4)),
        IpAddr::V6("::ffff:192.168.1.10".parse().unwrap()),
    ] {
        assert!(
            !is_ssrf_blocked_ip_with_cidrs(allowed_lan, false, &allowed_lan_cidrs),
            "expected explicit ALLOW_PRIVATE_K8S_CIDRS allow for {allowed_lan}"
        );
    }
    // Even with RFC1918 allowed, AWS IMDSv6 / IMDSv4 remain strictly blocked
    assert!(is_ssrf_blocked_ip_with_cidrs(
        IpAddr::V6("fd00:ec2::254".parse().unwrap()),
        false,
        &allowed_lan_cidrs,
    ));

    for bad_url in [
        "https://127.0.0.1:6443",
        "https://[::1]:6443",
        "https://169.254.169.254:6443",
        "https://[::ffff:169.254.169.254]:6443",
        "https://[fd00:ec2::254]:6443",
        "https://localhost:6443",
        "http://192.168.1.10:6443",
        "https://192.168.1.10:6443",
        "https://8.8.8.8:9000",
        "https://user:pass@192.168.1.10:6443",
        "https://192.168.1.10:6443?token=leak",
    ] {
        assert!(
            validate_api_endpoint(bad_url, K8sEndpointPolicy::StrictProduction).is_err(),
            "accepted bad endpoint {bad_url}"
        );
    }

    let pub_ep =
        validate_api_endpoint("https://8.8.8.8:6443", K8sEndpointPolicy::StrictProduction).unwrap();
    let pub_pinned = resolve_and_pin(&pub_ep, K8sEndpointPolicy::StrictProduction)
        .await
        .unwrap();
    assert_eq!(pub_pinned[0].port(), 6443);

    for ok_url in ["https://192.168.1.10:6443", "https://10.0.0.5"] {
        let ep = validate_api_endpoint_with_cidrs(
            ok_url,
            K8sEndpointPolicy::StrictProduction,
            &allowed_lan_cidrs,
        )
        .unwrap();
        let pinned = resolve_and_pin_with_cidrs(
            &ep,
            K8sEndpointPolicy::StrictProduction,
            &allowed_lan_cidrs,
        )
        .await
        .unwrap();
        assert_eq!(pinned[0].port(), 6443);
    }

    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;
    let uid = UserId::new_v4();
    let ws = WorkspaceId::new_v4();
    let cleanup_pool = migrator_pool.clone();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("k8s-ssrf-{ws}"),
                Some((uid, &format!("k8s-ssrf-{ws}@example.test"))),
            )
            .await?;

            let state = build_real_k8s_state(app_pool, &app_url, false);
            let op_app = layered_k8s_app(state.clone(), uid, ws, WorkspaceRole::Operator, None);
            let (op_st, _) = req_json(
                op_app,
                Method::POST,
                "/api/v1/clusters",
                Some(json!({ "name": "c1", "kind": "kubernetes", "api_endpoint": "https://192.168.1.10:6443" })),
                None,
            )
            .await;
            assert_eq!(op_st, StatusCode::FORBIDDEN);

            let admin_app = layered_k8s_app(state.clone(), uid, ws, WorkspaceRole::Admin, None);
            for ssrf_ep in ["https://127.0.0.1:6443", "https://169.254.169.254:6443"] {
                let (st, body) = req_json(
                    admin_app.clone(),
                    Method::POST,
                    "/api/v1/clusters",
                    Some(json!({ "name": "ssrf", "kind": "kubernetes", "api_endpoint": ssrf_ep })),
                    None,
                )
                .await;
                assert_eq!(st, StatusCode::BAD_REQUEST, "endpoint {ssrf_ep}");
                assert_eq!(body["error"]["code"], "INVALID_INPUT");
            }

            let slow_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let slow_addr = slow_listener.local_addr().unwrap();
            let slow_cancel = CancellationToken::new();
            let slow_tok = slow_cancel.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = slow_tok.cancelled() => {}
                    Ok((sock, _)) = slow_listener.accept() => {
                        let _held = sock;
                        slow_tok.cancelled().await;
                    }
                }
            });
            let timeout_client =
                K8sClient::new_insecure_http_for_test(&format!("http://{slow_addr}"), None)
                    .unwrap()
                    .with_timeouts(Duration::from_millis(800), Duration::from_millis(250));
            let t0 = Instant::now();
            let err = timeout_client.probe_version().await.unwrap_err();
            assert_eq!(err.code(), ErrorCode::UpstreamTimeout);
            assert!(t0.elapsed() < Duration::from_millis(1200));

            let connect_budget_client =
                K8sClient::new_insecure_http_for_test("http://127.0.0.1:1", None)
                    .unwrap()
                    .with_timeouts(Duration::from_millis(800), Duration::from_millis(800));
            let _ = connect_budget_client.probe_version().await.unwrap_err();
            slow_cancel.cancel();
            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(cleanup_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}

#[tokio::test]
async fn pg16_cluster_probe_timeout_preserves_node_links_while_stepup_delete_nullifies() {
    let (_, app_url) = live_db_urls();
    let (migrator_pool, app_pool) = live_pg_pools().await;

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let cluster_id = ClusterId::new_v4();
    let node_id = common::NodeId::new_v4();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("k8s-pg-{suffix}"),
                Some((uid, &format!("k8s-{suffix}@ex.test"))),
            )
            .await?;
            let state = control_plane::AppState::try_new(
                app_pool.clone(),
                test_config_for_url(&app_url, false),
                tokio::sync::watch::channel(control_plane::http::probes::ReadinessSnapshot::initial()).1,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let app = build_router(state.clone());

            let mut tx = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let enc = encrypt_kubeconfig_with_cipher(&state.crypto, ws, cluster_id, b"token")
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO clusters (id, workspace_id, name, kind, api_endpoint, kubeconfig_enc, kubeconfig_key_version, status) \
                 VALUES ($1, $2, 'lan-c1', 'kubernetes', 'https://192.0.2.1:6443', $3, $4, 'healthy')",
            )
            .bind(cluster_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(enc.ciphertext)
            .bind(enc.key_version)
            .execute(&mut *tx)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO nodes (id, workspace_id, cluster_id, hostname, runtime_kind, agent_token_hash) \
                 VALUES ($1, $2, $3, 'k8s-n1', 'kubernetes', $4)",
            )
            .bind(node_id.as_uuid())
            .bind(ws.as_uuid())
            .bind(cluster_id.as_uuid())
            .bind(format!("hash-{suffix}"))
            .execute(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();

            let _ = probe_kubernetes_clusters_once(&app_pool, &state.crypto, None)
                .await
                .unwrap();
            let mut tx2 = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let crow = sqlx::query("SELECT status, checked_at FROM clusters WHERE id = $1")
                .bind(cluster_id.as_uuid())
                .fetch_one(&mut *tx2)
                .await
                .unwrap();
            let linked: Option<Uuid> = sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE id = $1")
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx2)
                .await
                .unwrap();
            tx2.commit().await.unwrap();
            assert_eq!(crow.try_get::<String, _>("status").unwrap(), "unreachable");
            assert!(crow.try_get::<Option<chrono::DateTime<chrono::Utc>>, _>("checked_at").unwrap().is_some());
            assert_eq!(linked, Some(cluster_id.as_uuid()), "timeout must NOT unlink nodes.cluster_id");

            let jwt = create_test_session_jwt(&app_pool, &state, uid, ws, false).await?;
            let b_cdel = control_plane::auth::step_up_handlers::step_up_binding_sha256(
                "cluster.delete",
                &cluster_id.to_string(),
            );
            state
                .ephemeral_tokens
                .insert_async(
                    "su-pg-del",
                    EphemeralTokenPayload::step_up_with_binding(uid, ws, Uuid::nil(), Some(b_cdel)),
                    Duration::from_secs(30),
                )
                .await
                .unwrap();
            let resp = tower::ServiceExt::oneshot(
                app,
                axum::http::Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("/api/v1/clusters/{cluster_id}"))
                    .header("authorization", format!("Bearer {jwt}"))
                    .header("x-workspace-id", ws.to_string())
                    .header("x-step-up-token", "su-pg-del")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);

            let mut tx3 = begin_workspace_tx(&app_pool, ws).await.unwrap();
            let after_del: Option<Uuid> = sqlx::query_scalar("SELECT cluster_id FROM nodes WHERE id = $1")
                .bind(node_id.as_uuid())
                .fetch_one(&mut *tx3)
                .await
                .unwrap();
            tx3.commit().await.unwrap();
            assert_eq!(after_del, None);
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
