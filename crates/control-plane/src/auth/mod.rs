//! Authentication, `Argon2id`, rotating refresh JWT, `30s` TOTP step-up, and Workspace RBAC module.

pub mod api_keys;
pub mod handlers;
pub mod jwt;
pub mod jwt_keys;
pub mod lockout;
pub mod oidc;
pub mod oidc_http;
pub mod oidc_identity;
pub mod oidc_jwks;
pub mod password;
pub mod profile;
pub mod rate_limit;
pub mod rbac;
pub mod rbac_setup;
pub mod refresh;
pub mod session_handlers;
pub mod step_up_handlers;
pub mod totp;
pub mod totp_handlers;

use std::sync::Arc;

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

pub use jwt::{WsScope, consume_ws_ticket};
pub use jwt_keys::JwtKeys;
pub use rate_limit::{AuthRateLimiter, RateLimitConfig, unknown_email_bucket_key};
pub use rbac::{
    AuthUser, StepUpVerified, WorkspaceContext, WorkspaceRole, revoke_workspace_user_sessions,
};
pub use rbac_setup::TotpSetupUser;

const BOOTSTRAP_LOCK_KEY: i64 = 0x4b38_7341_646d_696e;
const MIN_BOOTSTRAP_PASSWORD_LEN: usize = 12;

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
        .route("/logout", post(session_handlers::logout))
        .route("/me", get(session_handlers::me))
        .route("/oidc/providers", get(oidc::list_providers))
        .route("/oidc/{provider}/start", get(oidc::oidc_start))
        .route("/oidc/{provider}/callback", get(oidc::oidc_callback))
        .route("/totp/enroll", post(totp_handlers::totp_enroll))
        .route("/totp/verify", post(totp_handlers::totp_verify))
        .route("/step-up", post(step_up_handlers::step_up))
        .route("/ws-ticket", post(step_up_handlers::ws_ticket))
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
#[tracing::instrument(skip(pool, bootstrap, audit_chain_key))]
pub async fn bootstrap_first_admin_with(
    pool: &PgPool,
    bootstrap: &BootstrapConfig,
    audit_chain_key: &[u8; 32],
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

            let pw_hash = password::hash_password_for_email(raw_pw, &normalized_email)
                .await
                .map_err(|err| {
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
                audit_chain_key,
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use sqlx::postgres::PgPoolOptions;
    use tracing_subscriber::fmt::format::FmtSpan;

    use super::*;

    struct SharedBufWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedBufWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn bootstrap_first_admin_with_does_not_log_audit_chain_key() -> anyhow::Result<()> {
        let captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = Mutex::new(SharedBufWriter(Arc::clone(&captured)));
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_span_events(FmtSpan::NEW)
            .with_writer(writer)
            .finish();

        let bootstrap = BootstrapConfig {
            admin_email: None,
            admin_password: None,
            admin_name: "Platform Administrator".to_owned(),
            workspace_slug: "default".to_owned(),
            workspace_name: "Default Workspace".to_owned(),
        };
        let key = [0xA5_u8; 32];
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(async {
                let pool = PgPoolOptions::new()
                    .connect_lazy("postgres://app_user:secret@127.0.0.1:1/k8sagents")?;
                bootstrap_first_admin_with(&pool, &bootstrap, &key).await
            })
        })?;

        let logged = {
            let guard = captured
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            String::from_utf8(guard.clone())?
        };
        assert!(
            logged.contains("bootstrap_first_admin_with"),
            "expected JSON span event for bootstrap_first_admin_with, got: {logged}"
        );
        assert!(
            !logged.contains("audit_chain_key"),
            "audit_chain_key field must not appear in tracing JSON logs: {logged}"
        );
        assert!(
            !logged.contains("165,165,165") && !logged.contains("165, 165, 165"),
            "audit_chain_key bytes must not appear in tracing JSON logs: {logged}"
        );
        Ok(())
    }
}
