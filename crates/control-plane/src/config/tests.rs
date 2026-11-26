//! Unit tests for `AppConfig` fail-fast validation, defaults, bounds, and secret redaction.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn valid_env() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "DATABASE_URL",
            "postgres://app_user:super-secret-db-pass@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "jwt-secret-must-be-at-least-32-bytes-long"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
        ("APP_CORS_ORIGINS", "https://console.example.com"),
        ("S3_AUDITOR_ACCESS_KEY_ID", "AKIATESTAUDITORKEY12"),
        (
            "S3_AUDITOR_SECRET_ACCESS_KEY",
            "top-secret-auditor-key-value",
        ),
        ("S3_AUDITOR_REGION", "us-east-1"),
    ]
}

fn with_override(key: &'static str, val: &'static str) -> Vec<(&'static str, &'static str)> {
    let mut vars: Vec<(&'static str, &'static str)> =
        valid_env().into_iter().filter(|(k, _)| *k != key).collect();
    vars.push((key, val));
    vars
}

#[test]
fn validates_secure_defaults_empty_cors_and_redacts_secrets() {
    let minimal = valid_env().into_iter().filter(|(k, _)| {
        !matches!(
            *k,
            "CONTROL_PLANE_ADDR"
                | "APP_CORS_ORIGINS"
                | "S3_AUDITOR_ACCESS_KEY_ID"
                | "S3_AUDITOR_SECRET_ACCESS_KEY"
                | "S3_AUDITOR_REGION"
        )
    });
    let defaults = AppConfig::from_vars(minimal).unwrap();
    assert_eq!(defaults.control_plane_addr.to_string(), "0.0.0.0:8080");
    assert_eq!(defaults.log_filter, "info,control_plane=info");
    assert!(defaults.cors_origins().is_empty());
    assert!(defaults.security.cookie_secure);
    assert!(defaults.security.hsts_enabled);
    assert_eq!(defaults.telegram_api_base_url, "https://api.telegram.org");
    assert!(defaults.public_control_plane_url.is_none());
    assert_eq!(defaults.jwt_and_totp.jwt_issuer, "k8sagents-control-plane");
    assert_eq!(defaults.jwt_and_totp.totp_issuer, "k8sagents-rust");
    assert_eq!(defaults.jwt_and_totp.access_ttl_secs, 900);
    assert_eq!(defaults.jwt_and_totp.refresh_ttl_secs, 86_400);
    assert_eq!(defaults.jwt_and_totp.refresh_remember_ttl_secs, 2_592_000);
    assert_eq!(defaults.db_pool.min_connections, 5);
    assert_eq!(defaults.db_pool.max_connections, 25);
    assert_eq!(defaults.retention.raw_metrics_days, 7);
    assert_eq!(defaults.retention.metrics_1m_days, 90);
    assert_eq!(defaults.retention.audit_events_days, 365);
    assert!((defaults.slo.default_target_pct - 99.9).abs() < f64::EPSILON);
    assert_eq!(defaults.slo.window_days, 30);
    assert_eq!(defaults.bootstrap.workspace_slug, "default");
    assert!(defaults.s3_auditor_access_key_id.is_none());

    let mut full = valid_env();
    full.push((
        "MIGRATOR_DATABASE_URL",
        "postgres://k8sagents_migrator:mig-secret-999@127.0.0.1:5432/k8sagents",
    ));
    full.push(("BOOTSTRAP_ADMIN_EMAIL", "Admin@Example.COM"));
    full.push(("BOOTSTRAP_ADMIN_PASSWORD", "BootstrapPass123!"));
    full.push(("PUBLIC_CONTROL_PLANE_URL", "https://cp.example.com:8443/"));
    full.push(("APP_COOKIE_SECURE", "false"));
    full.push(("APP_HSTS_ENABLED", "false"));

    let cfg = AppConfig::from_vars(full).unwrap();
    assert_eq!(cfg.cors_origins().len(), 1);
    assert!(!cfg.security.cookie_secure);
    assert!(!cfg.security.hsts_enabled);
    assert_eq!(
        cfg.public_control_plane_url.as_deref(),
        Some("https://cp.example.com:8443")
    );
    assert_eq!(
        cfg.bootstrap.admin_email.as_deref(),
        Some("admin@example.com")
    );

    let debug_str = format!("{cfg:?}");
    for secret in [
        "super-secret-db-pass",
        "mig-secret-999",
        "jwt-secret-must-be-at-least-32-bytes-long",
        "00112233445566778899aabbccddeeff",
        "AKIATESTAUDITORKEY12",
        "top-secret-auditor-key-value",
        "BootstrapPass123!",
    ] {
        assert!(!debug_str.contains(secret), "leaked {secret} in Debug");
    }
}

#[test]
fn s3_auditor_requires_region_and_matching_keys() {
    let missing_region = valid_env()
        .into_iter()
        .filter(|(k, _)| *k != "S3_AUDITOR_REGION");
    assert!(AppConfig::from_vars(missing_region).is_err());

    let blank_region = with_override("S3_AUDITOR_REGION", "   ");
    assert!(AppConfig::from_vars(blank_region).is_err());

    let only_id = valid_env()
        .into_iter()
        .filter(|(k, _)| *k != "S3_AUDITOR_SECRET_ACCESS_KEY");
    assert!(AppConfig::from_vars(only_id).is_err());

    let only_secret = valid_env()
        .into_iter()
        .filter(|(k, _)| *k != "S3_AUDITOR_ACCESS_KEY_ID");
    assert!(AppConfig::from_vars(only_secret).is_err());
}

#[test]
fn rejects_invalid_security_bounds_and_redacts_bad_migrator_url() {
    for missing in ["DATABASE_URL", "JWT_SECRET", "MASTER_ENCRYPTION_KEY"] {
        let vars = valid_env().into_iter().filter(|(k, _)| *k != missing);
        assert!(AppConfig::from_vars(vars).is_err());
    }

    assert!(AppConfig::from_vars(with_override("JWT_SECRET", "too-short")).is_err());
    assert!(AppConfig::from_vars(with_override("MASTER_ENCRYPTION_KEY", "abcd")).is_err());
    assert!(AppConfig::from_vars(with_override("APP_CORS_ORIGINS", "*")).is_err());
    assert!(AppConfig::from_vars(with_override("JWT_ACCESS_TTL_SECS", "59")).is_err());
    assert!(AppConfig::from_vars(with_override("SLO_DEFAULT_TARGET_PCT", "0")).is_err());
    assert!(AppConfig::from_vars(with_override("SLO_DEFAULT_TARGET_PCT", "100.1")).is_err());
    assert!(AppConfig::from_vars(with_override("SLO_WINDOW_DAYS", "366")).is_err());
    assert!(
        AppConfig::from_vars(with_override(
            "PUBLIC_CONTROL_PLANE_URL",
            "ftp://cp.internal"
        ))
        .is_err()
    );
    assert!(AppConfig::from_vars(with_override("HEARTBEAT_DEGRADED_AFTER_SECS", "15")).is_err());

    let mut min_gt_max = valid_env();
    min_gt_max.push(("DB_POOL_MIN_CONNECTIONS", "30"));
    min_gt_max.push(("DB_POOL_MAX_CONNECTIONS", "10"));
    assert!(AppConfig::from_vars(min_gt_max).is_err());

    let mut partial_boot = valid_env();
    partial_boot.push(("BOOTSTRAP_ADMIN_EMAIL", "admin@example.com"));
    assert!(AppConfig::from_vars(partial_boot).is_err());

    let bad_mig = with_override(
        "MIGRATOR_DATABASE_URL",
        "://k8sagents_migrator:MigSecretValue_99@127.0.0.1/k8sagents",
    );
    let err = AppConfig::from_vars(bad_mig).unwrap_err();
    assert!(!err.to_string().contains("MigSecretValue_99"));
}

#[test]
fn telegram_api_base_url_enforces_https_unless_test_support() {
    let http_res = AppConfig::from_vars(with_override(
        "TELEGRAM_API_BASE_URL",
        "http://127.0.0.1:9999/",
    ));
    #[cfg(feature = "test-support")]
    assert_eq!(
        http_res.unwrap().telegram_api_base_url,
        "http://127.0.0.1:9999"
    );
    #[cfg(not(feature = "test-support"))]
    assert!(http_res.is_err());

    let https_res = AppConfig::from_vars(with_override(
        "TELEGRAM_API_BASE_URL",
        "https://tg-proxy.example.com/",
    ))
    .unwrap();
    assert_eq!(
        https_res.telegram_api_base_url,
        "https://tg-proxy.example.com"
    );
}

#[test]
fn rejects_query_fragment_and_userinfo_in_base_urls() {
    let base = [
        (
            "DATABASE_URL",
            "postgres://app_user:super-secret-db-pass@127.0.0.1:5432/k8sagents",
        ),
        ("CONTROL_PLANE_ADDR", "127.0.0.1:8080"),
        ("JWT_SECRET", "jwt-secret-must-be-at-least-32-bytes-long"),
        (
            "MASTER_ENCRYPTION_KEY",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        ),
    ];
    for (key, bad_urls) in [
        (
            "TELEGRAM_API_BASE_URL",
            [
                "https://api.telegram.org?token=abc",
                "https://api.telegram.org#frag",
                "https://user:pass@api.telegram.org",
            ],
        ),
        (
            "PUBLIC_CONTROL_PLANE_URL",
            [
                "https://cp.example.com?x=1",
                "https://cp.example.com#section",
                "https://user@cp.example.com",
            ],
        ),
        (
            "S3_AUDITOR_ENDPOINT_URL",
            [
                "https://s3.example.com?x=1",
                "https://s3.example.com#frag",
                "https://user:pass@s3.example.com",
            ],
        ),
    ] {
        for bad in bad_urls {
            let mut vars: Vec<(&str, &str)> = base.to_vec();
            vars.push((key, bad));
            assert!(
                AppConfig::from_vars(vars).is_err(),
                "{key}={bad} should fail validation"
            );
        }
    }
}

#[test]
fn parses_kms_keyring_trusted_proxies_eddsa_pem_and_oidc_configs() {
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};

    // 1. CRYPTO_BACKEND=kms requires KMS_KEY_ID and succeeds with AWS_REGION
    let kms_missing = with_override("CRYPTO_BACKEND", "kms");
    assert!(AppConfig::from_vars(kms_missing).is_err());

    let mut kms_ok = with_override("CRYPTO_BACKEND", "kms");
    kms_ok.push(("KMS_KEY_ID", "alias/k8sagents-prod"));
    kms_ok.push(("AWS_REGION", "ap-southeast-1"));
    let kms_cfg = AppConfig::from_vars(kms_ok).unwrap();
    assert_eq!(kms_cfg.crypto.backend, CryptoBackend::Kms);
    assert_eq!(
        kms_cfg.crypto.kms_key_id.as_deref(),
        Some("alias/k8sagents-prod")
    );

    // 2. ENCRYPTION_KEYRING_JSON + ENCRYPTION_ACTIVE_KEY_VERSION
    let mut ring_vars = valid_env();
    let k2 = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let ring_json = format!(r#"{{"2": "{k2}"}}"#);
    ring_vars.push(("ENCRYPTION_KEYRING_JSON", &ring_json));
    ring_vars.push(("ENCRYPTION_ACTIVE_KEY_VERSION", "2"));
    let ring_cfg = AppConfig::from_vars(ring_vars).unwrap();
    assert_eq!(ring_cfg.crypto.active_key_version, 2);
    assert!(ring_cfg.crypto.local_key_for_version(1).is_some());
    assert!(ring_cfg.crypto.local_key_for_version(2).is_some());

    let mut bad_active = valid_env();
    bad_active.push(("ENCRYPTION_ACTIVE_KEY_VERSION", "99"));
    assert!(AppConfig::from_vars(bad_active).is_err());

    // 3. TRUSTED_PROXY_CIDRS IPv4 + IPv6
    let mut proxy_vars = valid_env();
    proxy_vars.push(("TRUSTED_PROXY_CIDRS", "10.0.0.0/8, fd00::/8"));
    let proxy_cfg = AppConfig::from_vars(proxy_vars).unwrap();
    assert_eq!(proxy_cfg.trusted_proxy_cidrs.len(), 2);
    assert!(AppConfig::from_vars(with_override("TRUSTED_PROXY_CIDRS", "not-a-cidr")).is_err());

    // 4. JWT_SIGNING_KEY_PEM without JWT_SECRET + JWT_VERIFYING_KEYS_JSON + Debug redaction
    let sk = SigningKey::from_bytes(&[0x19u8; 32]);
    let old_vk = SigningKey::from_bytes(&[0x2Au8; 32]).verifying_key();
    let pem = sk.to_pkcs8_pem(Default::default()).unwrap();
    let old_spki = old_vk.to_public_key_pem(Default::default()).unwrap();
    let vk_json = serde_json::json!({ "old-k1": old_spki }).to_string();

    let mut ed_vars: Vec<(&str, &str)> = valid_env()
        .into_iter()
        .filter(|(k, _)| *k != "JWT_SECRET")
        .collect();
    ed_vars.push(("JWT_SIGNING_KEY_PEM", pem.as_str()));
    ed_vars.push(("JWT_SIGNING_KID", "active-k2"));
    ed_vars.push(("JWT_VERIFYING_KEYS_JSON", &vk_json));
    let ed_cfg = AppConfig::from_vars(ed_vars).unwrap();
    assert!(ed_cfg.jwt_secret().is_none());
    assert_eq!(ed_cfg.jwt_keys.signing_kid.as_deref(), Some("active-k2"));
    assert!(ed_cfg.jwt_keys.verifying_keys_pem.contains_key("old-k1"));
    assert!(!format!("{ed_cfg:?}").contains("BEGIN PRIVATE KEY"));

    // 5. OIDC_PROVIDERS_JSON validation & client_secret redaction
    let oidc_json = serde_json::json!([{
        "slug": "okta-prod",
        "display_name": "Okta SSO",
        "issuer_url": "https://sso.example.com/oauth2/default/",
        "client_id": "client-123",
        "client_secret": "super-secret-oidc-val",
        "scopes": ["profile", "email"]
    }])
    .to_string();
    let mut oidc_vars = valid_env();
    oidc_vars.push(("OIDC_PROVIDERS_JSON", &oidc_json));
    let oidc_cfg = AppConfig::from_vars(oidc_vars).unwrap();
    assert_eq!(oidc_cfg.oidc_providers.len(), 1);
    assert_eq!(
        oidc_cfg.oidc_providers[0].issuer_url,
        "https://sso.example.com/oauth2/default"
    );
    assert_eq!(
        oidc_cfg.oidc_providers[0].scopes,
        vec!["openid", "profile", "email"]
    );
    assert!(!format!("{oidc_cfg:?}").contains("super-secret-oidc-val"));

    let dup_oidc = serde_json::json!([
        {"slug": "idp", "display_name": "A", "issuer_url": "https://a.example.com", "client_id": "1", "client_secret": "s1"},
        {"slug": "idp", "display_name": "B", "issuer_url": "https://b.example.com", "client_id": "2", "client_secret": "s2"}
    ])
    .to_string();
    let mut dup_vars = valid_env();
    dup_vars.push(("OIDC_PROVIDERS_JSON", &dup_oidc));
    assert!(AppConfig::from_vars(dup_vars).is_err());

    // 6. CRYPTO_BACKEND=kms with KMS_KEY_ID but missing AWS_REGION fails fast
    let mut kms_no_region = with_override("CRYPTO_BACKEND", "kms");
    kms_no_region.push(("KMS_KEY_ID", "alias/k8sagents-prod"));
    assert!(AppConfig::from_vars(kms_no_region).is_err());

    // 7. OIDC allow_email_linking defaults false and honors explicit true
    assert!(!oidc_cfg.oidc_providers[0].allow_email_linking);
    let link_oidc = serde_json::json!([{
        "slug": "okta-link",
        "display_name": "Okta Link",
        "issuer_url": "https://sso.example.com/oauth2/link",
        "client_id": "client-456",
        "client_secret": "super-secret-link-val",
        "allow_email_linking": true
    }])
    .to_string();
    let mut link_vars = valid_env();
    link_vars.push(("OIDC_PROVIDERS_JSON", &link_oidc));
    let link_cfg = AppConfig::from_vars(link_vars).unwrap();
    assert!(link_cfg.oidc_providers[0].allow_email_linking);
}

#[test]
fn parses_wave13b_governance_metrics_and_siem_configs() {
    let base_cfg = AppConfig::from_vars(valid_env()).unwrap();
    assert!(!base_cfg.require_four_eyes_default);
    assert!(!base_cfg.metrics_public_allow);
    assert!(base_cfg.metrics_scrape_token().is_none());
    assert!(base_cfg.audit_siem_s3_uri.is_none());

    let mut gov_vars = valid_env();
    gov_vars.push(("APP_REQUIRE_FOUR_EYES_DEFAULT", "true"));
    gov_vars.push(("METRICS_SCRAPE_TOKEN", "prom-scrape-secret-9981"));
    gov_vars.push(("METRICS_PUBLIC_ALLOW", "false"));
    gov_vars.push(("AUDIT_SIEM_S3_URI", "s3://audit-worm-bucket/prefix/"));
    gov_vars.push(("AWS_REGION", "ap-southeast-1"));
    gov_vars.push(("AUDIT_SIEM_FLUSH_INTERVAL_SECS", "30"));
    let gov_cfg = AppConfig::from_vars(gov_vars).unwrap();
    assert!(gov_cfg.require_four_eyes_default);
    assert!(!gov_cfg.metrics_public_allow);
    assert_eq!(
        gov_cfg.metrics_scrape_token(),
        Some("prom-scrape-secret-9981")
    );
    assert_eq!(
        gov_cfg.audit_siem_s3_uri.as_deref(),
        Some("s3://audit-worm-bucket/prefix")
    );
    assert_eq!(gov_cfg.audit_siem_flush_interval.as_secs(), 30);
    assert!(!format!("{gov_cfg:?}").contains("prom-scrape-secret-9981"));

    // Invalid S3 URI or missing AWS_REGION fails fast
    let mut bad_siem = valid_env();
    bad_siem.push(("AUDIT_SIEM_S3_URI", "https://not-s3-uri/bucket"));
    bad_siem.push(("AWS_REGION", "us-east-1"));
    assert!(AppConfig::from_vars(bad_siem).is_err());

    let mut missing_region = valid_env();
    missing_region.push(("AUDIT_SIEM_S3_URI", "s3://audit-worm-bucket/prefix"));
    assert!(AppConfig::from_vars(missing_region).is_err());
}

#[test]
fn parses_and_validates_wave14b_mtls_terminal_rds_k8s_and_obs_config() {
    use common::pki::generate_ca_cert;

    let ca = generate_ca_cert("test-ca", 365).unwrap();
    let ca_key_marker = "BEGIN PRIVATE KEY";
    let mut vars = valid_env();
    vars.push(("AGENT_CA_CERT_PEM", &ca.cert_pem));
    vars.push(("AGENT_CA_KEY_PEM", ca.key_pem.as_str()));
    vars.push(("AGENT_REQUIRE_MTLS", "true"));
    vars.push(("AGENT_CERT_TTL_DAYS", "14"));
    vars.push(("TERMINAL_IDLE_TIMEOUT_SECS", "900"));
    vars.push(("TERMINAL_RECORDINGS_S3_URI", "s3://term-rec/prefix/"));
    vars.push(("TERMINAL_RECORDINGS_REGION", "ap-southeast-1"));
    vars.push(("RDS_AUTH_MODE", "iam"));
    vars.push(("AWS_REGION", "ap-southeast-1"));
    vars.push(("ALLOW_PRIVATE_K8S_CIDRS", "10.0.0.0/8,192.168.1.0/24"));
    vars.push(("ALLOW_INSECURE_K8S_TLS", "true"));
    vars.push(("LOG_FORMAT", "json"));
    vars.push(("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318/"));

    let cfg = AppConfig::from_vars(vars).unwrap();
    assert!(cfg.agent_pki.require_mtls);
    assert_eq!(cfg.agent_pki.cert_ttl_days, 14);
    assert_eq!(
        cfg.agent_pki.proxy_header_mode,
        AgentMtlsProxyHeaderMode::Off
    );
    assert_eq!(cfg.terminal.idle_timeout.as_secs(), 900);
    assert_eq!(
        cfg.terminal.recordings_s3_uri.as_deref(),
        Some("s3://term-rec/prefix")
    );
    assert_eq!(cfg.rds.auth_mode, super::RdsAuthMode::Iam);
    assert_eq!(cfg.k8s.allow_private_cidrs.len(), 2);
    assert!(cfg.k8s.allow_insecure_tls);
    assert_eq!(cfg.observability.log_format, super::LogFormat::Json);
    assert_eq!(
        cfg.observability.otlp_endpoint.as_deref(),
        Some("http://127.0.0.1:4318")
    );
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(ca_key_marker));

    // Fail-fast bounds & missing prerequisites
    assert!(AppConfig::from_vars(with_override("AGENT_REQUIRE_MTLS", "true")).is_err());
    assert!(AppConfig::from_vars(with_override("AGENT_CERT_TTL_DAYS", "0")).is_err());
    assert!(AppConfig::from_vars(with_override("AGENT_CERT_TTL_DAYS", "31")).is_err());
    assert!(AppConfig::from_vars(with_override("TERMINAL_IDLE_TIMEOUT_SECS", "29")).is_err());
    assert!(AppConfig::from_vars(with_override("RDS_AUTH_MODE", "iam")).is_err());
    assert!(
        AppConfig::from_vars(with_override(
            "RDS_CA_BUNDLE_PATH",
            "/nonexistent/rds-ca.pem"
        ))
        .is_err()
    );
    assert!(AppConfig::from_vars(with_override("LOG_FORMAT", "yaml")).is_err());
}
