//! Minimal environment configuration for `control-plane --migrate-only` jobs.

use core::fmt;
use std::collections::HashMap;

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroize;

use super::aws::{AwsEnvConfig, parse_aws_env_config};
use super::mtls_obs::{LogFormat, RdsConfig, parse_log_format, parse_rds_config};
use super::parsers::{parse_db_pool, parse_non_empty_default, parse_retention};
use super::sections::{DatabasePoolConfig, RetentionConfig};
use super::{DEFAULT_LOG_FILTER, parse_pg_url};

/// Validated CLI configuration for `--migrate-only` without requiring HTTP/JWT runtime secrets.
#[derive(Clone)]
pub struct MigratorCliConfig {
    pub log_filter: String,
    pub log_format: LogFormat,
    pub migrator_database_url: SecretString,
    pub db_pool: DatabasePoolConfig,
    pub retention: RetentionConfig,
    pub rds: RdsConfig,
    pub aws: AwsEnvConfig,
}

impl MigratorCliConfig {
    /// Loads and validates `--migrate-only` configuration from the process environment.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_vars(std::env::vars())
    }

    /// Loads and validates `--migrate-only` configuration from an arbitrary `(key, value)` iterator.
    pub fn from_vars<I, K, V>(vars: I) -> anyhow::Result<Self>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut map: HashMap<String, String> = vars
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect();
        let result = parse_migrator_cli(&mut map);
        for mut leftover in map.into_values() {
            leftover.zeroize();
        }
        result
    }

    /// Returns the validated `MIGRATOR_DATABASE_URL` secret string.
    pub fn migrator_database_url(&self) -> &str {
        self.migrator_database_url.expose_secret()
    }
}

fn parse_migrator_cli(map: &mut HashMap<String, String>) -> anyhow::Result<MigratorCliConfig> {
    let aws = parse_aws_env_config(map)?;
    let rds = parse_rds_config(map, aws.region.as_deref())?;
    let db_pool = parse_db_pool(map)?;
    let retention = parse_retention(map)?;
    let log_format = parse_log_format(map)?;
    let log_filter = parse_non_empty_default(map, "RUST_LOG", DEFAULT_LOG_FILTER);
    let migrator_database_url =
        parse_pg_url(map.remove("MIGRATOR_DATABASE_URL"), "MIGRATOR_DATABASE_URL")?;

    Ok(MigratorCliConfig {
        log_filter,
        log_format,
        migrator_database_url,
        db_pool,
        retention,
        rds,
        aws,
    })
}

impl fmt::Debug for MigratorCliConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigratorCliConfig")
            .field("log_filter", &self.log_filter)
            .field("log_format", &self.log_format)
            .field("migrator_database_url", &"[REDACTED]")
            .field("db_pool", &self.db_pool)
            .field("retention", &self.retention)
            .field("rds", &self.rds)
            .field("aws", &self.aws)
            .finish()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::RdsAuthMode;

    const VALID_MIGRATOR_DSN: &str =
        "postgres://k8sagents_migrator:MigSecret_4412@127.0.0.1:5432/k8sagents";

    #[test]
    fn minimal_env_with_only_migrator_database_url_succeeds_without_runtime_secrets() {
        let cfg =
            MigratorCliConfig::from_vars([("MIGRATOR_DATABASE_URL", VALID_MIGRATOR_DSN)]).unwrap();
        assert_eq!(cfg.migrator_database_url(), VALID_MIGRATOR_DSN);
        assert_eq!(cfg.log_filter, DEFAULT_LOG_FILTER);
        assert_eq!(cfg.log_format, LogFormat::Text);
        assert_eq!(cfg.db_pool.migrator_max_connections, 2);
        assert_eq!(cfg.retention.raw_metrics_days, 7);
        assert_eq!(cfg.retention.metrics_1m_days, 90);
        assert_eq!(cfg.retention.audit_events_days, 365);
        assert_eq!(cfg.retention.raw_upcoming_days, 3);
        assert_eq!(cfg.retention.monthly_upcoming_months, 2);
        assert_eq!(cfg.rds.auth_mode, RdsAuthMode::Password);
        assert!(cfg.aws.region.is_none());

        // Also succeeds when optional/unrelated runtime secrets happen to exist in env.
        let with_extra = MigratorCliConfig::from_vars([
            ("MIGRATOR_DATABASE_URL", VALID_MIGRATOR_DSN),
            (
                "DATABASE_URL",
                "postgres://ignored:ignored@127.0.0.1/ignored",
            ),
            ("JWT_SECRET", "ignored-secret"),
            ("JWT_SIGNING_KEY_PEM", "ignored-pem"),
            ("MASTER_ENCRYPTION_KEY", "ignored-key"),
            ("INTERNAL_MESH_SHARED_SECRET", "ignored-mesh"),
            ("LOG_FORMAT", "text"),
        ])
        .unwrap();
        assert_eq!(with_extra.log_format, LogFormat::Text);
    }

    #[test]
    fn missing_or_blank_or_invalid_migrator_database_url_fails_fast_and_redacts() {
        let missing = MigratorCliConfig::from_vars(std::iter::empty::<(&str, &str)>()).unwrap_err();
        assert!(missing.to_string().contains("MIGRATOR_DATABASE_URL"));

        let blank =
            MigratorCliConfig::from_vars([("MIGRATOR_DATABASE_URL", "   \t  ")]).unwrap_err();
        assert!(blank.to_string().contains("MIGRATOR_DATABASE_URL"));

        let secret = "LeakGuardPass_7731";
        let bad_scheme = MigratorCliConfig::from_vars([(
            "MIGRATOR_DATABASE_URL",
            format!("mysql://migrator:{secret}@127.0.0.1/k8sagents"),
        )])
        .unwrap_err();
        assert!(!bad_scheme.to_string().contains(secret));
        assert!(!format!("{bad_scheme:?}").contains(secret));
    }

    #[test]
    fn debug_output_redacts_migrator_database_url_and_aws_secrets() {
        let cfg = MigratorCliConfig::from_vars([
            ("MIGRATOR_DATABASE_URL", VALID_MIGRATOR_DSN),
            ("AWS_ACCESS_KEY_ID", "AKIATESTMIGRATOR01"),
            ("AWS_SECRET_ACCESS_KEY", "TopSecretAwsKey_9911"),
            ("AWS_REGION", "ap-southeast-1"),
        ])
        .unwrap();
        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("MigSecret_4412"));
        assert!(!dbg.contains("TopSecretAwsKey_9911"));
    }

    #[test]
    fn rds_iam_mode_requires_aws_region_and_accepts_when_present() {
        let err = MigratorCliConfig::from_vars([
            ("MIGRATOR_DATABASE_URL", VALID_MIGRATOR_DSN),
            ("RDS_AUTH_MODE", "iam"),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("AWS_REGION"));

        let cfg = MigratorCliConfig::from_vars([
            ("MIGRATOR_DATABASE_URL", VALID_MIGRATOR_DSN),
            ("RDS_AUTH_MODE", "iam"),
            ("AWS_REGION", "us-west-2"),
        ])
        .unwrap();
        assert_eq!(cfg.rds.auth_mode, RdsAuthMode::Iam);
        assert_eq!(cfg.aws.region.as_deref(), Some("us-west-2"));
    }

    #[test]
    fn log_format_and_retention_overrides_validate_strictly() {
        let bad_fmt = MigratorCliConfig::from_vars([
            ("MIGRATOR_DATABASE_URL", VALID_MIGRATOR_DSN),
            ("LOG_FORMAT", "yaml"),
        ])
        .unwrap_err();
        assert!(bad_fmt.to_string().contains("LOG_FORMAT"));

        let cfg = MigratorCliConfig::from_vars([
            (
                "MIGRATOR_DATABASE_URL",
                "  postgresql://k8sagents_migrator:pw@db.internal:5432/k8sagents  ",
            ),
            ("LOG_FORMAT", "JSON"),
            ("RUST_LOG", "warn,control_plane=debug"),
            ("DB_MIGRATOR_MAX_CONNECTIONS", "4"),
            ("METRICS_RAW_RETENTION_DAYS", "14"),
            ("PARTITION_RAW_UPCOMING_DAYS", "5"),
        ])
        .unwrap();
        assert_eq!(
            cfg.migrator_database_url(),
            "postgresql://k8sagents_migrator:pw@db.internal:5432/k8sagents"
        );
        assert_eq!(cfg.log_format, LogFormat::Json);
        assert_eq!(cfg.log_filter, "warn,control_plane=debug");
        assert_eq!(cfg.db_pool.migrator_max_connections, 4);
        assert_eq!(cfg.retention.raw_metrics_days, 14);
        assert_eq!(cfg.retention.raw_upcoming_days, 5);
    }
}
