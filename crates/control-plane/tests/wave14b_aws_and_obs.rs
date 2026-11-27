#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;
#[allow(dead_code)]
mod pg_test_helpers;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Extension, State as AxumState};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use common::{ClusterId, UserId, WorkspaceId};
use control_plane::auth::{AuthUser, WorkspaceContext, WorkspaceRole};
use control_plane::aws::AwsCredentialProvider;
use control_plane::backups::verify::{S3AuditorClient, verify_s3_artifact_with_client};
use control_plane::config::AppConfig;
use control_plane::db::{build_pg_pool, run_migrations};
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::InMemoryNodeStore;
use control_plane::workloads::k8s_client::{K8sClient, K8sEndpointPolicy, validate_api_endpoint};
use control_plane::workloads::k8s_pool::{EksStsAuth, EksStsAuthConfig, K8sClientPool};
use control_plane::{AppState, build_router, build_router_with};
use k8s_test_helpers::{layered_k8s_app, make_in_memory_state, req_json, test_config};
use pg_test_helpers::{
    create_test_session_jwt, live_db_urls, run_with_lifo_cleanup, setup_ws_and_user, teardown_lifo,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[tokio::test]
async fn backups_sts_security_token_presign_3600_and_system_path_denylist() {
    #[derive(Clone, Default)]
    struct MockS3 {
        auth_headers: Arc<Mutex<Vec<HeaderMap>>>,
    }
    async fn head_obj(
        AxumState(st): AxumState<MockS3>,
        hdrs: HeaderMap,
    ) -> (StatusCode, HeaderMap) {
        st.auth_headers.lock().unwrap().push(hdrs);
        let mut resp = HeaderMap::new();
        resp.insert("content-length", "20".parse().unwrap());
        (StatusCode::OK, resp)
    }
    async fn get_obj(
        AxumState(st): AxumState<MockS3>,
        hdrs: HeaderMap,
    ) -> (StatusCode, &'static str) {
        st.auth_headers.lock().unwrap().push(hdrs);
        (StatusCode::OK, "{\"enc\":\"ok\"}")
    }

    let mock = MockS3::default();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let stop = CancellationToken::new();
    let stop2 = stop.child_token();
    let app = Router::new()
        .route("/{bucket}/{*key}", get(get_obj).head(head_obj))
        .with_state(mock.clone());
    tokio::spawn(async move {
        let _ = axum::serve(l, app)
            .with_graceful_shutdown(stop2.cancelled_owned())
            .await;
    });

    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:1/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("AWS_ACCESS_KEY_ID", "AKIATESTSTS01"),
        ("AWS_SECRET_ACCESS_KEY", "secret-sts-auditor-key"),
        ("AWS_SESSION_TOKEN", "sts-session-tok-abc"),
        ("AWS_REGION", "ap-southeast-1"),
    ])
    .unwrap();

    let auditor = S3AuditorClient::from_aws_provider(
        Some(format!("http://{addr}")),
        "ap-southeast-1".into(),
        cfg.aws.clone(),
        true,
    )
    .unwrap();
    let presigned = auditor
        .presign_get_url_async("s3://bkt/ws/obj.enc", 7200)
        .await
        .unwrap();
    let ps = secrecy::ExposeSecret::expose_secret(&presigned);
    assert!(ps.contains("X-Amz-Expires=3600"));
    assert!(ps.contains("X-Amz-Security-Token=sts-session-tok-abc"));

    let _ = verify_s3_artifact_with_client(
        &auditor,
        "s3://bkt/ws/obj.enc",
        "0000000000000000000000000000000000000000000000000000000000000000",
        &[0u8; 32],
    )
    .await;
    {
        let captured = mock.auth_headers.lock().unwrap();
        assert_eq!(
            captured[0]
                .get("x-amz-security-token")
                .and_then(|v| v.to_str().ok()),
            Some("sts-session-tok-abc")
        );
    }
    stop.cancel();

    // System path denylist in /api/v1/backups/policies
    let state = make_in_memory_state(Arc::new(InMemoryNodeStore::new()));
    let uid = UserId::new_v4();
    let ws = WorkspaceId::new_v4();
    let bkp_app = Router::new()
        .merge(control_plane::backups::router())
        .layer(Extension(WorkspaceContext {
            workspace_id: ws,
            role: WorkspaceRole::Admin,
        }))
        .layer(Extension(AuthUser {
            user_id: uid,
            is_superadmin: false,
            session_id: None,
            token_session_id: None,
        }));
    let router = build_router_with(state.clone(), bkp_app, Router::new());
    for forbidden_path in ["/etc/cron.d", "\\etc\\k8s-agent", "/usr/bin"] {
        let (st, body) = req_json(
            router.clone(),
            Method::POST,
            "/api/v1/backups/policies",
            Some(json!({
                "node_id": Uuid::new_v4(),
                "name": "bad-sys",
                "driver": "volume_dir",
                "target_path_or_db": forbidden_path,
                "secret_ref": "env:V",
                "x25519_public_key": "1111111111111111111111111111111111111111111111111111111111111111",
                "dest_kind": "local_nfs",
                "dest_uri": "/var/backups",
                "cron_expr": "0 * * * *",
                "retention_count": 3
            })),
            None,
        )
        .await;
        assert_eq!(
            (st, body["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
        );
    }
    state.shutdown.cancel();
}

#[tokio::test]
async fn k8s_imds_v6_insecure_kubeconfig_pss_restricted_eks_sts_and_pool_reuse() {
    let state = make_in_memory_state(Arc::new(InMemoryNodeStore::new()));
    let uid = UserId::new_v4();
    let ws = WorkspaceId::new_v4();
    let admin_app = layered_k8s_app(state.clone(), uid, ws, WorkspaceRole::Admin, None, None);

    // 1) IPv6 AWS IMDS fd00:ec2::254 rejected
    assert!(
        validate_api_endpoint(
            "https://[fd00:ec2::254]:6443",
            K8sEndpointPolicy::StrictProduction
        )
        .is_err()
    );
    let (st_imds, _) = req_json(
        admin_app.clone(),
        Method::POST,
        "/api/v1/clusters",
        Some(json!({ "name": "imds6", "kind": "kubernetes", "api_endpoint": "https://[fd00:ec2::254]:6443" })),
        None,
    )
    .await;
    assert_eq!(st_imds, StatusCode::BAD_REQUEST);

    // 2) insecure-skip-tls-verify: true rejected when ALLOW_INSECURE_K8S_TLS=false
    let bad_kc = "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: https://8.8.8.8:6443\n    insecure-skip-tls-verify: true\n";
    let (st_kc, b_kc) = req_json(
        admin_app,
        Method::POST,
        "/api/v1/clusters",
        Some(json!({ "name": "insec", "kind": "kubernetes", "kubeconfig": bad_kc })),
        None,
    )
    .await;
    assert_eq!(
        (st_kc, b_kc["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("INVALID_INPUT"))
    );

    // 3) K8s PSS Restricted enforcement on POST /api/v1/workloads/k8s/apply
    let op_app = layered_k8s_app(state.clone(), uid, ws, WorkspaceRole::Operator, None, None);
    let non_pss_deploy = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: lax\nspec:\n  template:\n    spec:\n      containers:\n      - name: c\n        image: alpine\n";
    let (st_lax, _) = req_json(
        op_app,
        Method::POST,
        "/api/v1/workloads/k8s/apply",
        Some(json!({ "manifest": non_pss_deploy })),
        None,
    )
    .await;
    assert_eq!(st_lax, StatusCode::BAD_REQUEST);

    let pss_deploy = serde_json::json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": { "name": "strict-ok", "namespace": "default" },
        "spec": {
            "template": {
                "spec": {
                    "securityContext": { "runAsNonRoot": true, "seccompProfile": { "type": "RuntimeDefault" } },
                    "containers": [{
                        "name": "app",
                        "image": "alpine",
                        "securityContext": { "allowPrivilegeEscalation": false, "capabilities": { "drop": ["ALL"] } }
                    }]
                }
            }
        }
    });
    assert!(
        control_plane::workloads::k8s::validate_k8s_apply_manifest(
            &pss_deploy.to_string(),
            "default"
        )
        .is_ok()
    );

    // 4) Live EKS STS k8s-aws-v1. auth + K8sClientPool TCP connection reuse (accept_count == 1 across 3 RPCs)
    let accept_count = Arc::new(AtomicUsize::new(0));
    let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k8s_addr = listener.local_addr().unwrap();
    let srv_stop = CancellationToken::new();
    let srv_tok = srv_stop.child_token();
    let acc_clone = Arc::clone(&accept_count);
    let auth_clone = Arc::clone(&seen_auth);

    tokio::spawn(async move {
        let app = Router::new().route(
            "/version",
            get(move |hdrs: HeaderMap| {
                let auth_c = Arc::clone(&auth_clone);
                async move {
                    if let Some(a) = hdrs.get("authorization").and_then(|v| v.to_str().ok()) {
                        auth_c.lock().unwrap().push(a.to_owned());
                    }
                    Json(json!({ "gitVersion": "v1.31.2-eks" }))
                }
            }),
        );
        loop {
            tokio::select! {
                () = srv_tok.cancelled() => break,
                Ok((stream, _)) = listener.accept() => {
                    acc_clone.fetch_add(1, Ordering::SeqCst);
                    let svc = hyper_util::service::TowerToHyperService::new(app.clone());
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let cfg = AppConfig::from_vars([
        (
            "DATABASE_URL",
            "postgres://app_user:secret@127.0.0.1:1/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:0"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("AWS_ACCESS_KEY_ID", "AKIATESTEKS01"),
        ("AWS_SECRET_ACCESS_KEY", "secret-eks-signing-key"),
        ("AWS_REGION", "ap-southeast-1"),
    ])
    .unwrap();

    let pool = K8sClientPool::new();
    let cid = ClusterId::new_v4();
    let transport = pool.get_or_create_transport(cid, 4242);
    let aws_provider = Arc::new(AwsCredentialProvider::new(cfg.aws.clone()).unwrap());
    let eks_auth = Arc::new(EksStsAuth::new(EksStsAuthConfig {
        workspace_id: WorkspaceId::new_v4(),
        cluster_id: cid,
        cluster_name: "prod-eks".into(),
        aws_region: "ap-southeast-1".into(),
        assume_role_arn: None,
        external_id: None,
        aws_cfg: cfg.aws.clone(),
        aws_provider,
    }));
    let client = K8sClient::from_cluster_spec(
        Some(&format!("http://{k8s_addr}")),
        None,
        K8sEndpointPolicy::allow_loopback_http_for_test(),
        &[],
        false,
        Some(eks_auth),
        Some(transport),
    )
    .unwrap();

    for _ in 0..3 {
        let ver = client.probe_version().await.unwrap();
        assert_eq!(ver, "v1.31.2-eks");
    }
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        1,
        "pooled HTTP/1.1 transport must reuse single TCP socket"
    );
    let auths = seen_auth.lock().unwrap();
    assert_eq!(auths.len(), 3);
    assert!(auths[0].starts_with("Bearer k8s-aws-v1."));

    srv_stop.cancel();
    state.shutdown.cancel();
}

#[tokio::test]
async fn pg16_create_eks_sts_cluster_persists_and_masks_credentials() {
    let Some((migrator_url, app_url)) = live_db_urls() else {
        return;
    };
    run_migrations(&migrator_url).await.unwrap();
    let migrator_pool = build_pg_pool(&migrator_url).await.unwrap();
    let app_pool = build_pg_pool(&app_url).await.unwrap();

    let suffix = Uuid::new_v4();
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let ca = common::pki::generate_ca_cert("eks-test-ca", 365).unwrap();

    run_with_lifo_cleanup(
        || async {
            setup_ws_and_user(
                &migrator_pool,
                ws,
                &format!("eks-{suffix}"),
                Some((uid, &format!("eks-{suffix}@ex.test"))),
            )
            .await?;
            let (_tx, rx) = watch::channel(ReadinessSnapshot::initial());
            let state = AppState::try_new(
                app_pool.clone(),
                test_config(),
                rx,
                Arc::new(std::sync::atomic::AtomicBool::new(true)),
                CancellationToken::new(),
            )
            .unwrap();
            let jwt = create_test_session_jwt(&migrator_pool, &state, uid, ws, false).await?;
            let ws_s = ws.to_string();

            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let app = build_router(state.clone())
                .into_make_service_with_connect_info::<std::net::SocketAddr>();
            let stop = state.shutdown.child_token();
            tokio::spawn(async move {
                let _ = axum::serve(l, app)
                    .with_graceful_shutdown(stop.cancelled_owned())
                    .await;
            });

            let http = reqwest::Client::builder().no_proxy().build().unwrap();
            let cr = http
                .post(format!("http://{addr}/api/v1/clusters"))
                .header("authorization", format!("Bearer {jwt}"))
                .header("x-workspace-id", &ws_s)
                .json(&json!({
                    "name": "eks-prod-1",
                    "kind": "kubernetes",
                    "auth_mode": "eks_sts",
                    "eks_cluster_name": "prod-cluster",
                    "aws_region": "ap-southeast-1",
                    "eks_assume_role_arn": "arn:aws:iam::123456789012:role/eks-reader",
                    "eks_external_id": "ext-id-9988",
                    "endpoint_url": "https://8.8.8.8",
                    "ca_cert_pem": ca.cert_pem
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(cr.status(), StatusCode::CREATED);
            let cr_body: Value = cr.json().await.unwrap();
            assert_eq!(cr_body["data"]["auth_mode"], "eks_sts");
            assert_eq!(cr_body["data"]["eks_cluster_name"], "prod-cluster");
            assert_eq!(cr_body["data"]["aws_region"], "ap-southeast-1");
            assert_eq!(cr_body["data"]["has_credentials"], true);
            assert_eq!(cr_body["data"]["api_endpoint"], "https://8.8.8.8:443");

            let cid: String = cr_body["data"]["id"].as_str().unwrap().to_owned();
            let fetched: Value = http
                .get(format!("http://{addr}/api/v1/clusters/{cid}"))
                .header("authorization", format!("Bearer {jwt}"))
                .header("x-workspace-id", &ws_s)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(fetched["data"]["auth_mode"], "eks_sts");
            assert_eq!(fetched["data"]["has_credentials"], true);

            state.shutdown.cancel();
            Ok(())
        },
        || teardown_lifo(migrator_pool.clone(), vec![ws], vec![uid]),
    )
    .await;
}
