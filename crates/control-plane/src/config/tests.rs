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
