//! Pure-Rust AWS RDS IAM (`rds-db:connect`, `900s` TTL) presigned database auth token generator.

use std::time::Duration;

use chrono::{DateTime, Utc};
use common::{SigV4Credentials, SigV4Scope, build_sigv4_presigned_query};
use secrecy::{ExposeSecret, SecretString};
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::{AwsEnvConfig, RdsAuthMode, RdsConfig};
use crate::db::build_pg_connect_options;

use super::{AwsClientError, AwsCredentialProvider, require_non_empty_region};

/// Canonical 15-minute (900s) TTL for AWS RDS IAM database auth tokens.
pub const RDS_IAM_TOKEN_TTL_SECS: u64 = 900;
/// Periodic refresh interval (10m) before the 15m IAM token expires.
pub const RDS_IAM_REFRESH_INTERVAL: Duration = Duration::from_secs(10 * 60);
const RDS_IAM_RETRY_BACKOFFS: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(30),
];

/// Returns `600s` after healthy refresh or exponential backoff (`5s -> 15s -> 30s`) on failures.
pub fn next_rds_refresh_delay(consecutive_failures: u32) -> Duration {
    match consecutive_failures {
        0 => RDS_IAM_REFRESH_INTERVAL,
        1 => RDS_IAM_RETRY_BACKOFFS[0],
        2 => RDS_IAM_RETRY_BACKOFFS[1],
        _ => RDS_IAM_RETRY_BACKOFFS[2],
    }
}

/// Resolves credentials and generates a presigned RDS IAM token for `db_user@db_host:db_port`.
pub async fn fetch_rds_auth_token(
    provider: &AwsCredentialProvider,
    db_host: &str,
    db_port: u16,
    region: &str,
    db_user: &str,
) -> Result<SecretString, AwsClientError> {
    let creds = provider.resolve_credentials().await?;
    generate_rds_auth_token(&creds, db_host, db_port, region, db_user, Utc::now())
}

/// Generates an AWS RDS IAM database authentication token (`rds-db:connect`, 900s TTL).
pub fn generate_rds_auth_token(
    creds: &SigV4Credentials,
    db_host: &str,
    db_port: u16,
    region: &str,
    db_user: &str,
    now: DateTime<Utc>,
) -> Result<SecretString, AwsClientError> {
    let clean_host = db_host.trim();
    if clean_host.is_empty()
        || clean_host.contains("://")
        || clean_host.contains('@')
        || clean_host.contains('/')
        || clean_host.contains('?')
        || clean_host.contains('#')
        || clean_host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(AwsClientError::InvalidInput(
            "RDS IAM db_host must be a valid hostname or IP without scheme or path".to_owned(),
        ));
    }
    if db_port == 0 {
        return Err(AwsClientError::InvalidInput(
            "RDS IAM db_port must be >= 1".to_owned(),
        ));
    }
    let clean_user = db_user.trim();
    if clean_user.is_empty()
        || clean_user.len() > 128
        || clean_user.bytes().any(|b| b.is_ascii_control())
    {
        return Err(AwsClientError::InvalidInput(
            "RDS IAM db_user must be a valid non-empty database role name".to_owned(),
        ));
    }
    let clean_region = require_non_empty_region(Some(region))?;
    let host_header = if clean_host.contains(':') && !clean_host.starts_with('[') {
        format!("[{clean_host}]:{db_port}")
    } else {
        format!("{clean_host}:{db_port}")
    };

    let signed_query = build_sigv4_presigned_query(
        creds,
        SigV4Scope {
            region: &clean_region,
            service: "rds-db",
            now,
        },
        &host_header,
        "/",
        RDS_IAM_TOKEN_TTL_SECS,
        &[("Action", "connect"), ("DBUser", clean_user)],
    )
    .map_err(AwsClientError::InvalidInput)?;

    Ok(SecretString::from(format!(
        "{host_header}/?{}",
        signed_query.expose_secret()
    )))
}

/// Generates a fresh RDS IAM password token and updates `pool`'s `PgConnectOptions`.
pub async fn refresh_rds_pool_iam_token(
    pool: &PgPool,
    base_opts: &PgConnectOptions,
    provider: &AwsCredentialProvider,
    region: &str,
) -> Result<(), AwsClientError> {
    let token = fetch_rds_auth_token(
        provider,
        base_opts.get_host(),
        base_opts.get_port(),
        region,
        base_opts.get_username(),
    )
    .await?;
    pool.set_connect_options(base_opts.clone().password(token.expose_secret()));
    Ok(())
}

/// Spawns a periodic 10-minute RDS IAM auth token refresher for the primary `pool`.
pub fn spawn_rds_iam_token_refresher(
    pool: PgPool,
    database_url: SecretString,
    rds: RdsConfig,
    aws_cfg: AwsEnvConfig,
    shutdown: CancellationToken,
) -> Result<Option<JoinHandle<()>>, AwsClientError> {
    spawn_rds_iam_token_refresher_for_pools(vec![(pool, database_url)], rds, aws_cfg, shutdown)
}

/// Spawns a periodic 10m RDS IAM token refresher (with `5s -> 15s -> 30s` failure retry) across runtime & migrator pools.
pub fn spawn_rds_iam_token_refresher_for_pools(
    pools: Vec<(PgPool, SecretString)>,
    rds: RdsConfig,
    aws_cfg: AwsEnvConfig,
    shutdown: CancellationToken,
) -> Result<Option<JoinHandle<()>>, AwsClientError> {
    if rds.auth_mode != RdsAuthMode::Iam || pools.is_empty() {
        return Ok(None);
    }
    let region = require_non_empty_region(aws_cfg.region.as_deref())?;
    let provider = AwsCredentialProvider::new(aws_cfg)?;
    let enforce_prod_tls = !cfg!(any(test, feature = "test-support"));
    let mut targets = Vec::with_capacity(pools.len());
    for (pool, url) in pools {
        let base_opts = build_pg_connect_options(url.expose_secret(), &rds, None, enforce_prod_tls)
            .map_err(|e| AwsClientError::InvalidInput(e.to_string()))?;
        targets.push((pool, base_opts));
    }

    let handle = tokio::spawn(async move {
        let mut consecutive_failures: u32 = 0;
        loop {
            let delay = next_rds_refresh_delay(consecutive_failures);
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                () = tokio::time::sleep(delay) => {
                    let mut had_error = false;
                    for (pool, base_opts) in &targets {
                        if let Err(err) = refresh_rds_pool_iam_token(pool, base_opts, &provider, &region).await {
                            had_error = true;
                            tracing::error!(
                                error = ?err,
                                db_user = base_opts.get_username(),
                                attempt = consecutive_failures.saturating_add(1),
                                "failed to refresh RDS IAM database auth token"
                            );
                        } else {
                            tracing::debug!(db_user = base_opts.get_username(), "refreshed RDS IAM database auth token on PgPool");
                        }
                    }
                    if had_error {
                        consecutive_failures = consecutive_failures.saturating_add(1);
                    } else {
                        consecutive_failures = 0;
                    }
                }
            }
        }
    });
    Ok(Some(handle))
}
