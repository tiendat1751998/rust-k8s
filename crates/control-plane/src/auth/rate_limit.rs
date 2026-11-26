//! Distributed auth rate limiter backed by PostgreSQL 16 `UNLOGGED auth_rate_limits`.

#[cfg(any(test, feature = "test-support"))]
use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(any(test, feature = "test-support"))]
use std::sync::Mutex;
use std::time::Duration;
#[cfg(any(test, feature = "test-support"))]
use std::time::Instant;

use common::UserId;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};

use crate::error::AppError;

#[cfg(any(test, feature = "test-support"))]
const MAX_RATE_BUCKETS: usize = 16_384;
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

#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy)]
struct MemoryBucket {
    count: u32,
    window_start: Instant,
}

/// Rate limiter for auth endpoints backed by PG `UNLOGGED auth_rate_limits` in production,
/// with unknown-email bucket sharding (`1024` shards) preventing email-spray DoS.
pub struct AuthRateLimiter {
    cfg: RateLimitConfig,
    pool: Option<PgPool>,
    #[cfg(any(test, feature = "test-support"))]
    buckets: Mutex<HashMap<String, MemoryBucket>>,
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
        Self {
            cfg,
            pool: Some(pool),
            #[cfg(any(test, feature = "test-support"))]
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Test-only in-memory rate limiter for router tests without PostgreSQL.
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            pool: None,
            buckets: Mutex::new(HashMap::new()),
        }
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
        if let Some(ref pool) = self.pool {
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
            .fetch_one(pool)
            .await?;

            let hit_count: i32 = row.try_get("hit_count")?;
            if hit_count > max_i32 {
                let retry_after: i64 = row.try_get("retry_after_secs")?;
                return Err(AppError::rate_limited(retry_after.max(1) as u64));
            }
            return Ok(());
        }

        #[cfg(any(test, feature = "test-support"))]
        {
            self.check_memory_bucket(key, max_hits)
        }
        #[cfg(not(any(test, feature = "test-support")))]
        Err(AppError::new(
            common::ErrorCode::InternalError,
            "rate limiter requires PostgreSQL pool",
        ))
    }

    #[cfg(any(test, feature = "test-support"))]
    fn check_memory_bucket(&self, key: &str, max_hits: u32) -> Result<(), AppError> {
        let now = Instant::now();
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_RATE_BUCKETS {
            guard.retain(|_, b| now.duration_since(b.window_start) < self.cfg.window);
            if guard.len() >= MAX_RATE_BUCKETS {
                return Err(AppError::rate_limited(self.cfg.window.as_secs().max(1)));
            }
        }
        match guard.get_mut(key) {
            Some(bucket) if now.duration_since(bucket.window_start) < self.cfg.window => {
                if bucket.count >= max_hits {
                    let retry = self
                        .cfg
                        .window
                        .saturating_sub(now.duration_since(bucket.window_start))
                        .as_secs()
                        .max(1);
                    return Err(AppError::rate_limited(retry));
                }
                bucket.count += 1;
                Ok(())
            }
            _ => {
                guard.insert(
                    key.to_owned(),
                    MemoryBucket {
                        count: 1,
                        window_start: now,
                    },
                );
                Ok(())
            }
        }
    }
}
