//! Stage 11 bounded per-replica pre-DB ingress rate limiter (`<= 4,096` IP buckets per category).
//!
//! Protects unauthenticated / high-fanout endpoints (`POST /api/v1/agents/enroll`,
//! `POST /api/v1/auth/refresh`, `POST /api/v1/automation/telegram/webhook`) BEFORE any DB
//! transaction or expensive cryptographic verification runs.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::config::{AuthConfig, INGRESS_RATE_LIMIT_WINDOW};
use crate::error::AppError;

const MAX_INGRESS_RL_IPS: usize = 4_096;

#[derive(Debug)]
struct IpWindowLimiter {
    buckets: Mutex<HashMap<IpAddr, (Instant, u32)>>,
    limit_per_window: u32,
    window: Duration,
}

impl IpWindowLimiter {
    fn new(limit_per_window: u32, window: Duration) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            limit_per_window: limit_per_window.max(1),
            window,
        }
    }

    fn check(&self, ip: IpAddr) -> Result<(), AppError> {
        let retry_secs = self.window.as_secs().max(1);
        let Ok(mut map) = self.buckets.lock() else {
            return Err(AppError::rate_limited(retry_secs));
        };
        let now = Instant::now();

        if let Some((start, count)) = map.get_mut(&ip) {
            if now.duration_since(*start) < self.window {
                if *count >= self.limit_per_window {
                    let elapsed = now.duration_since(*start).as_secs();
                    let remaining = retry_secs.saturating_sub(elapsed).max(1);
                    return Err(AppError::rate_limited(remaining));
                }
                *count = count.saturating_add(1);
                return Ok(());
            }
            *start = now;
            *count = 1;
            return Ok(());
        }

        if map.len() >= MAX_INGRESS_RL_IPS {
            map.retain(|_, (ts, _)| now.duration_since(*ts) < self.window);
            if map.len() >= MAX_INGRESS_RL_IPS {
                return Err(AppError::rate_limited(retry_secs));
            }
        }
        map.insert(ip, (now, 1));
        Ok(())
    }
}

/// Independent bounded pre-DB L7 rate limiters wired strictly from [`AuthConfig`].
#[derive(Debug)]
pub struct IngressRateLimiter {
    agent_enroll: IpWindowLimiter,
    auth_refresh: IpWindowLimiter,
    telegram_webhook: IpWindowLimiter,
}

impl IngressRateLimiter {
    pub fn from_config(cfg: &AuthConfig) -> Self {
        Self {
            agent_enroll: IpWindowLimiter::new(
                cfg.ingress_rl_agent_enroll_per_min,
                INGRESS_RATE_LIMIT_WINDOW,
            ),
            auth_refresh: IpWindowLimiter::new(
                cfg.ingress_rl_auth_refresh_per_min,
                INGRESS_RATE_LIMIT_WINDOW,
            ),
            telegram_webhook: IpWindowLimiter::new(
                cfg.ingress_rl_telegram_webhook_per_min,
                INGRESS_RATE_LIMIT_WINDOW,
            ),
        }
    }

    pub fn check_agent_enroll(&self, ip: Option<IpAddr>) -> Result<(), AppError> {
        self.agent_enroll
            .check(ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
    }

    pub fn check_auth_refresh(&self, ip: Option<IpAddr>) -> Result<(), AppError> {
        self.auth_refresh
            .check(ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
    }

    pub fn check_telegram_webhook(&self, ip: Option<IpAddr>) -> Result<(), AppError> {
        self.telegram_webhook
            .check(ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use common::ErrorCode;

    #[test]
    fn ingress_rate_limiter_sheds_per_category_and_caps_memory() {
        let mut cfg = AuthConfig::for_test();
        cfg.ingress_rl_agent_enroll_per_min = 2;
        cfg.ingress_rl_auth_refresh_per_min = 3;
        cfg.ingress_rl_telegram_webhook_per_min = 1;
        let rl = IngressRateLimiter::from_config(&cfg);
        let ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));

        assert!(rl.check_agent_enroll(ip).is_ok());
        assert!(rl.check_agent_enroll(ip).is_ok());
        let err = rl.check_agent_enroll(ip).unwrap_err();
        assert_eq!(err.code(), ErrorCode::RateLimited);

        // Independent category buckets must not starve one another.
        assert!(rl.check_auth_refresh(ip).is_ok());
        assert!(rl.check_auth_refresh(ip).is_ok());
        assert!(rl.check_auth_refresh(ip).is_ok());
        assert_eq!(
            rl.check_auth_refresh(ip).unwrap_err().code(),
            ErrorCode::RateLimited
        );

        assert!(rl.check_telegram_webhook(ip).is_ok());
        assert_eq!(
            rl.check_telegram_webhook(ip).unwrap_err().code(),
            ErrorCode::RateLimited
        );

        // Bounded map cap (`<= 4,096` distinct IPs) fails closed rather than OOMing.
        let cap_rl = IpWindowLimiter::new(5, INGRESS_RATE_LIMIT_WINDOW);
        for i in 0..MAX_INGRESS_RL_IPS {
            let octets = (i as u32).to_be_bytes();
            let synthetic_ip = IpAddr::V4(Ipv4Addr::new(10, octets[1], octets[2], octets[3]));
            assert!(cap_rl.check(synthetic_ip).is_ok());
        }
        let overflow_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(
            cap_rl.check(overflow_ip).unwrap_err().code(),
            ErrorCode::RateLimited
        );
    }
}
