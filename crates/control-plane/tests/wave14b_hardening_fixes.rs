#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod k8s_test_helpers;

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router, extract::State as AxumState};
use common::{BackupDestKind, BackupDriver, ErrorCode, UserId, WorkspaceId};
use control_plane::SystemEvent;
use control_plane::auth::step_up_handlers::step_up_binding_sha256;
use control_plane::aws::AwsCredentialProvider;
use control_plane::aws::rds_iam::next_rds_refresh_delay;
use control_plane::backups::{validate_dest_uri, validate_target_path_or_db};
use control_plane::config::aws::validate_role_arn;
use control_plane::config::{AppConfig, AwsEnvConfig, RdsAuthMode, RdsConfig};
use control_plane::db::build_pg_connect_options;
use control_plane::inventory::shell_approval::spawn_host_shell_revocation_listener;
use control_plane::inventory::{InMemoryNodeStore, RuntimeKind};
use control_plane::workloads::k8s_ops::validate_k8s_apply_manifest;
use control_plane::workloads::k8s_pool::{EksStsAuthConfig, K8sClientPool};
use control_plane::{EphemeralTokenPayload, OtlpExporter};
use k8s_test_helpers::{layered_k8s_app, make_in_memory_state, req_json, seed_in_memory_node};
use secrecy::ExposeSecret;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;
use uuid::Uuid;

#[test]
fn rds_pg_connect_options_enforces_require_and_verify_full() {
    let cert_path = std::env::temp_dir().join(format!("wave14b-rds-ca-{}.pem", Uuid::new_v4()));
    let ca = common::pki::generate_ca_cert("rds-test-ca", 30).unwrap();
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
    let store = Arc::new(InMemoryNodeStore::new());
    let state = make_in_memory_state(Arc::clone(&store));
    let ws = WorkspaceId::new_v4();
    let uid = UserId::new_v4();
    let node_a = seed_in_memory_node(&store, ws, "host-a", RuntimeKind::BareMetal);
    let node_b = seed_in_memory_node(&store, ws, "host-b", RuntimeKind::BareMetal);
    store.set_host_shell_approved(node_a, true);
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
    let rev_listener = spawn_host_shell_revocation_listener(state.clone(), listener_stop.clone());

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
