//! Distributed auth rate limiter backed by PostgreSQL 16 `UNLOGGED auth_rate_limits`.

use std::net::IpAddr;
use std::time::Duration;

use common::UserId;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

use crate::error::AppError;

const UNKNOWN_EMAIL_SHARDS: u16 = 1024;

/// Configurable sliding/fixed window bounds parsed in [`crate::config::AppConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitConfig {
    pub login_ip_max: u32,
    pub login_email_max: u32,
    pub mfa_max: u32,
    pub step_up_max: u32,
    pub window: Duration,
}

/// Rate limiter for auth endpoints backed by PostgreSQL 16 `UNLOGGED auth_rate_limits`,
/// with unknown-email bucket sharding (`1024` shards) preventing email-spray DoS.
pub struct AuthRateLimiter {
    cfg: RateLimitConfig,
    pool: PgPool,
}

/// Maps an unrecognized email to a bounded shard key (`email_bucket:0..1024`).
pub fn unknown_email_bucket_key(normalized_email: &str) -> String {
    let digest = Sha256::digest(normalized_email.trim().to_ascii_lowercase().as_bytes());
    let shard = u16::from_be_bytes([digest[0], digest[1]]) % UNKNOWN_EMAIL_SHARDS;
    format!("email_bucket:{shard}")
}

impl AuthRateLimiter {
    /// Creates a PostgreSQL-backed rate limiter using `UNLOGGED auth_rate_limits`.
    pub fn with_pool(cfg: RateLimitConfig, pool: PgPool) -> Self {
        Self { cfg, pool }
    }

    /// Creates a PostgreSQL-backed rate limiter using `UNLOGGED auth_rate_limits`.
    pub fn new(cfg: RateLimitConfig, pool: PgPool) -> Self {
        Self::with_pool(cfg, pool)
    }

    pub async fn check_login_ip(&self, ip: IpAddr) -> Result<(), AppError> {
        self.check_bucket(&format!("ip:{ip}"), self.cfg.login_ip_max)
            .await
    }

    /// Rate-limits an existing user account by stable `UserId`.
    pub async fn check_login_email_user(&self, user_id: UserId) -> Result<(), AppError> {
        self.check_bucket(&format!("user_email:{user_id}"), self.cfg.login_email_max)
            .await
    }

    /// Rate-limits unrecognized/spray email attempts using `1024` fixed shards.
    pub async fn check_login_email(&self, normalized_email: &str) -> Result<(), AppError> {
        self.check_bucket(
            &unknown_email_bucket_key(normalized_email),
            self.cfg.login_email_max,
        )
        .await
    }

    pub async fn check_mfa(&self, ip: IpAddr, user_id: UserId) -> Result<(), AppError> {
        self.check_bucket(&format!("mfa:{ip}:{user_id}"), self.cfg.mfa_max)
            .await
    }

    pub async fn check_step_up(&self, ip: IpAddr, user_id: UserId) -> Result<(), AppError> {
        self.check_bucket(&format!("stepup:{ip}:{user_id}"), self.cfg.step_up_max)
            .await
    }

    async fn check_bucket(&self, key: &str, max_hits: u32) -> Result<(), AppError> {
        let max_i32 = i32::try_from(max_hits).unwrap_or(i32::MAX - 1);
        let window_secs = self.cfg.window.as_secs_f64().max(1.0);
        let row = sqlx::query(
            "INSERT INTO auth_rate_limits (bucket_key, window_start, hit_count) \
             VALUES ($1, now(), 1) \
             ON CONFLICT (bucket_key) DO UPDATE \
             SET window_start = CASE \
                   WHEN auth_rate_limits.window_start + make_interval(secs => $2) <= now() \
                   THEN now() \
                   ELSE auth_rate_limits.window_start \
                 END, \
                 hit_count = CASE \
                   WHEN auth_rate_limits.window_start + make_interval(secs => $2) <= now() \
                   THEN 1 \
                   ELSE LEAST(auth_rate_limits.hit_count + 1, $3 + 1) \
                 END \
             RETURNING hit_count, \
                       GREATEST(1, CEIL(EXTRACT(EPOCH FROM (window_start + make_interval(secs => $2) - now())))::BIGINT) AS retry_after_secs",
        )
        .bind(key)
        .bind(window_secs)
        .bind(max_i32)
        .fetch_one(&self.pool)
        .await?;

        let hit_count: i32 = row.try_get("hit_count")?;
        if hit_count > max_i32 {
            let retry_after: i64 = row.try_get("retry_after_secs")?;
            return Err(AppError::rate_limited(retry_after.max(1) as u64));
        }
        Ok(())
    }
}
