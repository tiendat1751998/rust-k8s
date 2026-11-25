//! Authentication, `Argon2id`, rotating refresh JWT, `30s` TOTP step-up, and Workspace RBAC module.

pub mod api_keys;
pub mod handlers;
pub mod jwt;
pub mod password;
pub mod profile;
pub mod rbac;
pub mod refresh;
pub mod totp;
pub mod totp_handlers;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use axum::routing::{delete, get, post};
use axum::{Extension, Router};
use common::{UserId, WorkspaceId};
use secrecy::ExposeSecret;
use sqlx::PgPool;
use uuid::Uuid;

use crate::AppState;
use crate::config::BootstrapConfig;
use crate::db::{AuditEventInsert, record_audit_event};
use crate::error::AppError;

pub use jwt::{WsScope, consume_ws_ticket};
pub use rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, revoke_workspace_user_sessions,
};

const MAX_RATE_BUCKETS: usize = 16_384;
const BOOTSTRAP_LOCK_KEY: i64 = 0x4b38_7341_646d_696e;
const MIN_BOOTSTRAP_PASSWORD_LEN: usize = 12;

/// Configurable rate-limit thresholds for authentication and TOTP endpoints.
#[derive(Debug, Clone, Copy)]
pub struct RateLimitConfig {
    pub login_ip_max: u32,
    pub login_email_max: u32,
    pub mfa_max: u32,
    pub step_up_max: u32,
    pub window: Duration,
}

#[derive(Debug, Clone, Copy)]
struct RateBucket {
    count: u32,
    window_start: Instant,
}

/// Bounded in-memory fixed-window rate limiter returning `429 RATE_LIMITED` + `Retry-After`.
pub struct AuthRateLimiter {
    cfg: RateLimitConfig,
    buckets: Mutex<HashMap<String, RateBucket>>,
}

impl AuthRateLimiter {
    pub fn new(cfg: RateLimitConfig) -> Self {
        Self {
            cfg,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    pub fn check_login_ip(&self, ip: IpAddr) -> Result<(), AppError> {
        self.check_key(&format!("login:ip:{ip}"), self.cfg.login_ip_max)
    }

    pub fn check_login_email(&self, normalized_email: &str) -> Result<(), AppError> {
        self.check_key(
            &format!("login:email:{normalized_email}"),
            self.cfg.login_email_max,
        )
    }

    pub fn check_mfa(&self, ip: IpAddr, user_id: UserId) -> Result<(), AppError> {
        self.check_key(&format!("mfa:ip:{ip}"), self.cfg.mfa_max)?;
        self.check_key(&format!("mfa:user:{user_id}"), self.cfg.mfa_max)
    }

    pub fn check_step_up(&self, ip: IpAddr, user_id: UserId) -> Result<(), AppError> {
        self.check_key(&format!("stepup:ip:{ip}"), self.cfg.step_up_max)?;
        self.check_key(&format!("stepup:user:{user_id}"), self.cfg.step_up_max)
    }

    fn check_key(&self, key: &str, max_attempts: u32) -> Result<(), AppError> {
        let now = Instant::now();
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if !guard.contains_key(key) && guard.len() >= MAX_RATE_BUCKETS {
            guard.retain(|_, b| now.saturating_duration_since(b.window_start) < self.cfg.window);
            if guard.len() >= MAX_RATE_BUCKETS {
                return Err(AppError::rate_limited(self.cfg.window.as_secs().max(1)));
            }
        }

        match guard.get_mut(key) {
            Some(bucket) => {
                let elapsed = now.saturating_duration_since(bucket.window_start);
                if elapsed >= self.cfg.window {
                    bucket.count = 1;
                    bucket.window_start = now;
                    Ok(())
                } else if bucket.count >= max_attempts {
                    let retry_after = self.cfg.window.saturating_sub(elapsed).as_secs().max(1);
                    Err(AppError::rate_limited(retry_after))
                } else {
                    bucket.count += 1;
                    Ok(())
                }
            }
            None => {
                guard.insert(
                    key.to_owned(),
                    RateBucket {
                        count: 1,
                        window_start: now,
                    },
                );
                Ok(())
            }
        }
    }
}

/// Shared runtime state attached to the `/api/v1/auth` sub-router.
pub struct AuthRuntime {
    pub rate_limiter: AuthRateLimiter,
}

impl AuthRuntime {
    pub fn with_rate_limiter(rate_limiter: AuthRateLimiter) -> Self {
        Self { rate_limiter }
    }
}

pub(crate) fn build_auth_router(runtime: Arc<AuthRuntime>) -> Router<AppState> {
    Router::new()
        .route("/login", post(handlers::login))
        .route("/login/mfa", post(handlers::login_mfa))
        .route("/refresh", post(refresh::refresh))
        .route("/logout", post(handlers::logout))
        .route("/me", get(handlers::me))
        .route("/totp/enroll", post(totp_handlers::totp_enroll))
        .route("/totp/verify", post(totp_handlers::totp_verify))
        .route("/step-up", post(totp_handlers::step_up))
        .route("/ws-ticket", post(totp_handlers::ws_ticket))
        .route(
            "/api-keys",
            get(api_keys::list_api_keys).post(api_keys::create_api_key),
        )
        .route("/api-keys/{id}", delete(api_keys::revoke_api_key))
        .layer(Extension(runtime))
}

/// Test-only helper allowing custom [`AuthRuntime`] injection into `/api/v1/auth`.
#[cfg(any(test, feature = "test-support"))]
pub fn router_with_runtime(runtime: Arc<AuthRuntime>) -> Router<AppState> {
    build_auth_router(runtime)
}

/// Seeds an initial superadmin account strictly from [`BootstrapConfig`] when `users` has 0 rows.
#[tracing::instrument(skip(pool, bootstrap))]
pub async fn bootstrap_first_admin_with(
    pool: &PgPool,
    bootstrap: &BootstrapConfig,
) -> anyhow::Result<()> {
    match (
        bootstrap.admin_email.as_deref(),
        bootstrap
            .admin_password
            .as_ref()
            .map(ExposeSecret::expose_secret),
    ) {
        (None, None) => Ok(()),
        (Some(_), None) | (None, Some(_)) => {
            bail!(
                "BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must both be set when bootstrapping an admin"
            );
        }
        (Some(raw_email), Some(raw_pw)) => {
            let normalized_email = raw_email.trim().to_ascii_lowercase();
            ensure!(
                normalized_email.contains('@') && normalized_email.len() <= 254,
                "BOOTSTRAP_ADMIN_EMAIL must be a valid email address"
            );
            ensure!(
                raw_pw.len() >= MIN_BOOTSTRAP_PASSWORD_LEN,
                "BOOTSTRAP_ADMIN_PASSWORD must be at least {MIN_BOOTSTRAP_PASSWORD_LEN} characters"
            );

            let has_users: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)")
                .fetch_one(pool)
                .await
                .context("checking users table before admin bootstrap")?;
            if has_users {
                tracing::info!("users table already populated; skipping first-admin bootstrap");
                return Ok(());
            }

            let pw_hash = password::hash_password(raw_pw).await.map_err(|err| {
                anyhow::anyhow!("hashing bootstrap password failed: {}", err.code())
            })?;

            let mut tx = pool
                .begin()
                .await
                .context("starting bootstrap transaction")?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(BOOTSTRAP_LOCK_KEY)
                .execute(&mut *tx)
                .await
                .context("acquiring bootstrap advisory lock")?;

            let locked_has_users: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users)")
                .fetch_one(&mut *tx)
                .await
                .context("re-checking users table under lock")?;
            if locked_has_users {
                tx.rollback().await?;
                return Ok(());
            }

            let ws_uuid: Uuid =
                match sqlx::query_scalar("SELECT id FROM workspaces WHERE slug = $1")
                    .bind(&bootstrap.workspace_slug)
                    .fetch_optional(&mut *tx)
                    .await
                    .context("looking up bootstrap workspace by slug")?
                {
                    Some(existing) => existing,
                    None => sqlx::query_scalar(
                        "INSERT INTO workspaces (id, slug, name) \
                     VALUES ($1, $2, $3) \
                     ON CONFLICT (slug) DO UPDATE SET slug = EXCLUDED.slug \
                     RETURNING id",
                    )
                    .bind(Uuid::now_v7())
                    .bind(&bootstrap.workspace_slug)
                    .bind(&bootstrap.workspace_name)
                    .fetch_one(&mut *tx)
                    .await
                    .context("creating bootstrap workspace")?,
                };
            let target_ws = WorkspaceId::from_uuid(ws_uuid);
            sqlx::query("SELECT set_config('app.workspace_id', $1, true)")
                .bind(target_ws.to_string())
                .execute(&mut *tx)
                .await
                .context("setting bootstrap workspace RLS context")?;

            let user_id = UserId::new_v4();
            sqlx::query(
                "INSERT INTO users (id, email, display_name, password_hash, is_superadmin, is_active) \
                 VALUES ($1, $2, $3, $4, true, true)",
            )
            .bind(user_id.as_uuid())
            .bind(&normalized_email)
            .bind(bootstrap.admin_name.trim())
            .bind(&pw_hash)
            .execute(&mut *tx)
            .await
            .context("inserting bootstrap admin user")?;

            sqlx::query(
                "INSERT INTO workspace_members (workspace_id, user_id, role) \
                 VALUES ($1, $2, 'admin') ON CONFLICT DO NOTHING",
            )
            .bind(target_ws.as_uuid())
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await
            .context("assigning bootstrap admin to workspace")?;

            record_audit_event(
                &mut tx,
                AuditEventInsert {
                    workspace_id: target_ws,
                    actor_user_id: Some(user_id),
                    request_id: None,
                    step_up: false,
                    action: "auth.bootstrap.admin_created",
                    target_type: "user",
                    target_id: &user_id.to_string(),
                    metadata: serde_json::json!({
                        "email": normalized_email,
                        "workspace_slug": bootstrap.workspace_slug,
                    }),
                    ip_addr: None,
                },
            )
            .await
            .context("recording bootstrap admin audit event")?;
            tx.commit().await.context("committing bootstrap admin")?;
            tracing::info!(
                user_id = %user_id,
                workspace_id = %target_ws,
                "bootstrapped initial workspace superadmin"
            );
            Ok(())
        }
    }
}
