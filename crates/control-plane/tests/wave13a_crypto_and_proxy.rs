#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod pg_test_helpers;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use common::{UserId, WorkspaceId};
use control_plane::auth::profile::{ClientIp, resolve_client_ip};
use control_plane::auth::totp::{
    decrypt_totp_with_cipher, encrypt_totp_secret, generate_totp_enrollment_with_cipher,
};
use control_plane::auth::{AuthRateLimiter, RateLimitConfig, unknown_email_bucket_key};
use control_plane::config::{AppConfig, IpCidr};
use control_plane::crypto::ENVELOPE_VERSION_V2;
use control_plane::http::probes::ReadinessSnapshot;
use control_plane::inventory::clusters::{
    decrypt_kubeconfig_with_cipher, encrypt_kubeconfig, encrypt_kubeconfig_with_cipher,
};
use control_plane::{AppState, EnvelopeCipher, build_router_with};
use pg_test_helpers::{live_db_urls, live_pg_pools, run_with_lifo_cleanup};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

const MASTER_HEX_V1: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const MASTER_HEX_V2: &str = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";

fn base_config_with(extra: &[(&str, &str)]) -> Arc<AppConfig> {
    let mut vars = vec![
        ("DATABASE_URL", "postgres://app:secret@127.0.0.1:5432/k8s"),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "test-jwt-secret-must-be-at-least-32-bytes"),
        ("MASTER_ENCRYPTION_KEY", MASTER_HEX_V1),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
    ];
    vars.extend_from_slice(extra);
    Arc::new(AppConfig::from_vars(vars).unwrap())
}

#[tokio::test]
async fn trusted_proxy_cidrs_extracts_rightmost_untrusted_client_ip_only_from_trusted_peers() {
    let proxy_cidrs = vec![
        IpCidr::parse("127.0.0.1/32").unwrap(),
        IpCidr::parse("10.0.0.0/8").unwrap(),
    ];
    let peer_trusted = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let peer_untrusted = Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)));

    assert_eq!(
        resolve_client_ip(peer_untrusted, &["203.0.113.5, 10.0.0.1"], &proxy_cidrs),
        peer_untrusted
    );
    assert_eq!(
        resolve_client_ip(peer_trusted, &["203.0.113.5"], &[]),
        peer_trusted
    );
    assert_eq!(
        resolve_client_ip(
            peer_trusted,
            &["1.1.1.1, 198.51.100.77, 10.0.0.42"],
            &proxy_cidrs
        ),
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)))
    );
    assert_eq!(
        resolve_client_ip(peer_trusted, &["not-an-ip, 10.0.0.2"], &proxy_cidrs),
        peer_trusted
    );

    let (_, app_url) = live_db_urls();
    let (_, app_pool) = live_pg_pools().await;
    for (trusted_env, expected_ip) in [
        ("", "127.0.0.1"),
        ("127.0.0.1/32,10.0.0.0/8", "203.0.113.42"),
    ] {
        let cfg = base_config_with(&[
            ("DATABASE_URL", app_url.as_str()),
            ("TRUSTED_PROXY_CIDRS", trusted_env),
        ]);
        let (_tx, readiness) = watch::channel(ReadinessSnapshot::initial());
        let state = AppState::try_new(
            app_pool.clone(),
            cfg,
            readiness,
            Arc::new(AtomicBool::new(true)),
            CancellationToken::new(),
        )
        .unwrap();
        let rest = Router::new().route(
            "/test-ip",
            get(|ClientIp(ip): ClientIp| async move {
                Json(json!({ "ip": ip.map(|a| a.to_string()) }))
            }),
        );
        let app = build_router_with(state.clone(), rest, Router::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sh = state.shutdown.child_token();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(sh.cancelled_owned())
            .await;
        });

        let client = Client::builder().no_proxy().build().unwrap();
        let body: Value = client
            .get(format!("http://{addr}/test-ip"))
            .header("x-forwarded-for", "9.9.9.9, 203.0.113.42, 10.2.3.4")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        state.shutdown.cancel();
        assert_eq!(body["ip"].as_str(), Some(expected_ip));
    }
}

#[tokio::test]
async fn unknown_email_sharding_prevents_bucket_eviction_dos_and_pg_rate_limit_resets() {
    let k1 = unknown_email_bucket_key("  Missing@Example.COM ");
    let shard_num: u16 = k1.strip_prefix("email_bucket:").unwrap().parse().unwrap();
    assert!(shard_num < 1024);

    let (_, app_pool) = live_pg_pools().await;
    let real_uid = UserId::new_v4();
    let uid = UserId::new_v4();
    let cleanup_pool = app_pool.clone();

    run_with_lifo_cleanup(
        || async {
            let limiter = AuthRateLimiter::with_pool(
                RateLimitConfig {
                    login_ip_max: 100_000,
                    login_email_max: 2,
                    mfa_max: 5,
                    step_up_max: 5,
                    window: Duration::from_secs(60),
                },
                app_pool.clone(),
            );
            limiter
                .check_login_email_user(real_uid)
                .await
                .map_err(|e| format!("first hit: {e:?}"))?;

            let spray_limiter = AuthRateLimiter::with_pool(
                RateLimitConfig {
                    login_ip_max: 100_000,
                    login_email_max: 100_000,
                    mfa_max: 5,
                    step_up_max: 5,
                    window: Duration::from_secs(60),
                },
                app_pool.clone(),
            );
            for i in 0..64_usize {
                spray_limiter
                    .check_login_email(&format!("spray-{i}@attacker.test"))
                    .await
                    .map_err(|e| format!("spray hit {i}: {e:?}"))?;
            }
            limiter
                .check_login_email_user(real_uid)
                .await
                .map_err(|e| format!("second hit: {e:?}"))?;
            assert!(limiter.check_login_email_user(real_uid).await.is_err());

            let pg_limiter = AuthRateLimiter::with_pool(
                RateLimitConfig {
                    login_ip_max: 2,
                    login_email_max: 2,
                    mfa_max: 2,
                    step_up_max: 2,
                    window: Duration::from_secs(1),
                },
                app_pool.clone(),
            );
            pg_limiter
                .check_login_email_user(uid)
                .await
                .map_err(|e| format!("pg_limiter 1: {e:?}"))?;
            pg_limiter
                .check_login_email_user(uid)
                .await
                .map_err(|e| format!("pg_limiter 2: {e:?}"))?;
            let third = pg_limiter.check_login_email_user(uid).await;
            assert_eq!(third.unwrap_err().code(), common::ErrorCode::RateLimited);

            tokio::time::sleep(Duration::from_millis(1150)).await;
            pg_limiter
                .check_login_email_user(uid)
                .await
                .map_err(|e| format!("pg_limiter reset: {e:?}"))?;
            Ok(())
        },
        || async move {
            let mut owned_keys: Vec<String> = (0..64_usize)
                .map(|i| unknown_email_bucket_key(&format!("spray-{i}@attacker.test")))
                .collect();
            owned_keys.push(format!("user_email:{real_uid}"));
            owned_keys.push(format!("user_email:{uid}"));
            owned_keys.sort();
            owned_keys.dedup();
            sqlx::query("DELETE FROM auth_rate_limits WHERE bucket_key = ANY($1)")
                .bind(&owned_keys)
                .execute(&cleanup_pool)
                .await
                .unwrap();
        },
    )
    .await;
}

#[tokio::test]
async fn envelope_cipher_v2_rotation_v1_fallback_and_mock_kms_work() {
    let (ws_a, ws_b) = (WorkspaceId::new_v4(), WorkspaceId::new_v4());
    let cid = common::ClusterId::new_v4();
    let uid = UserId::new_v4();

    let cfg_v1 = base_config_with(&[]);
    let cipher_v1 = EnvelopeCipher::from_config(&cfg_v1).unwrap();
    let sealed_v1 = cipher_v1
        .encrypt(ws_a, "k1-test", b"secret-v1")
        .await
        .unwrap();
    assert_eq!(sealed_v1.ciphertext[0], ENVELOPE_VERSION_V2);
    assert_eq!(
        u16::from_be_bytes([sealed_v1.ciphertext[1], sealed_v1.ciphertext[2]]),
        1
    );

    let ring_json = format!(r#"{{"2": "{MASTER_HEX_V2}"}}"#);
    let cfg_v2 = base_config_with(&[
        ("ENCRYPTION_KEYRING_JSON", &ring_json),
        ("ENCRYPTION_ACTIVE_KEY_VERSION", "2"),
    ]);
    let cipher_v2 = EnvelopeCipher::from_config(&cfg_v2).unwrap();
    assert_eq!(cipher_v2.active_key_version(), 2);

    assert_eq!(
        cipher_v2
            .decrypt(ws_a, "k1-test", &sealed_v1.ciphertext)
            .await
            .unwrap()
            .as_slice(),
        b"secret-v1"
    );
    let sealed_v2 = cipher_v2
        .encrypt(ws_a, "k1-test", b"secret-v2")
        .await
        .unwrap();
    assert_eq!(
        u16::from_be_bytes([sealed_v2.ciphertext[1], sealed_v2.ciphertext[2]]),
        2
    );
    assert!(
        cipher_v2
            .decrypt(ws_b, "k1-test", &sealed_v2.ciphertext)
            .await
            .is_err()
    );

    let legacy_key = cfg_v1
        .crypto
        .master_encryption_key
        .as_ref()
        .unwrap()
        .as_bytes();
    let legacy_kube = encrypt_kubeconfig(legacy_key, ws_a, cid, b"legacy-kube-yaml").unwrap();
    assert_eq!(
        decrypt_kubeconfig_with_cipher(&cipher_v2, ws_a, cid, &legacy_kube)
            .await
            .unwrap()
            .as_slice(),
        b"legacy-kube-yaml"
    );
    let v2_kube = encrypt_kubeconfig_with_cipher(&cipher_v2, ws_a, cid, b"v2-kube-yaml")
        .await
        .unwrap();
    assert_eq!(v2_kube.key_version, 2);
    assert_eq!(
        decrypt_kubeconfig_with_cipher(&cipher_v2, ws_a, cid, &v2_kube.ciphertext)
            .await
            .unwrap()
            .as_slice(),
        b"v2-kube-yaml"
    );

    let legacy_totp = encrypt_totp_secret(legacy_key, uid, &[7u8; 20]).unwrap();
    assert_eq!(
        decrypt_totp_with_cipher(&cipher_v2, uid, &legacy_totp)
            .await
            .unwrap()
            .as_slice(),
        &[7u8; 20]
    );
    let (v2_totp, ver) =
        generate_totp_enrollment_with_cipher(&cipher_v2, "k8sagents", uid, "a@b.c")
            .await
            .unwrap();
    assert_eq!(ver, 2);
    assert!(
        decrypt_totp_with_cipher(&cipher_v2, uid, &v2_totp.secret_enc)
            .await
            .is_ok()
    );

    let kms_dek = [0x33u8; 32];
    let kms_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let kms_addr = kms_listener.local_addr().unwrap();
    let kms_app = Router::new().route(
        "/",
        post(
            move |headers: HeaderMap, raw_body: axum::body::Bytes| async move {
                assert_eq!(
                    headers.get("content-type").and_then(|v| v.to_str().ok()),
                    Some("application/x-amz-json-1.1")
                );
                let body: Value = serde_json::from_slice(&raw_body).unwrap();
                let target = headers
                    .get("x-amz-target")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let ctx = format!(
                    "{}:{}",
                    body["EncryptionContext"]["workspace_id"]
                        .as_str()
                        .unwrap_or(""),
                    body["EncryptionContext"]["purpose"].as_str().unwrap_or("")
                );
                if target == "TrentService.GenerateDataKey" {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "CiphertextBlob": BASE64.encode(ctx.as_bytes()),
                            "Plaintext": BASE64.encode(kms_dek)
                        })),
                    )
                } else {
                    let blob = BASE64
                        .decode(body["CiphertextBlob"].as_str().unwrap())
                        .unwrap();
                    if blob != ctx.as_bytes() {
                        return (
                            StatusCode::BAD_REQUEST,
                            Json(json!({"__type":"InvalidCiphertextException"})),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({ "Plaintext": BASE64.encode(kms_dek) })),
                    )
                }
            },
        ),
    );
    let kms_srv = tokio::spawn(async move {
        let _ = axum::serve(kms_listener, kms_app).await;
    });

    let mut kms_cfg = (*base_config_with(&[
        ("CRYPTO_BACKEND", "kms"),
        ("KMS_KEY_ID", "alias/k8s-test"),
        ("AWS_REGION", "us-east-1"),
        ("AWS_ACCESS_KEY_ID", "AKIAKMSE2ETEST01"),
        ("AWS_SECRET_ACCESS_KEY", "kms-e2e-secret-access-key"),
    ]))
    .clone();
    kms_cfg.aws.kms_endpoint_override = Some(format!("http://{kms_addr}"));
    let kms_cipher = EnvelopeCipher::from_config(&kms_cfg).unwrap();
    let kms_sealed = kms_cipher
        .encrypt(ws_a, "kms-purpose", b"kms-secret-data")
        .await
        .unwrap();
    assert_eq!(kms_sealed.ciphertext[0], ENVELOPE_VERSION_V2);
    assert_eq!(
        kms_cipher
            .decrypt(ws_a, "kms-purpose", &kms_sealed.ciphertext)
            .await
            .unwrap()
            .as_slice(),
        b"kms-secret-data"
    );
    assert!(
        kms_cipher
            .decrypt(ws_b, "kms-purpose", &kms_sealed.ciphertext)
            .await
            .is_err()
    );
    kms_srv.abort();
}
