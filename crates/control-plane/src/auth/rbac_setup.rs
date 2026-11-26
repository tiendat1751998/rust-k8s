//! Dedicated `TotpSetupUser` extractor scoping `TokenPurpose::MfaEnroll` strictly to `/totp/{enroll,verify}`.

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use common::{DomainError, ErrorCode, UserId};
use sqlx::Row;

use crate::AppState;
use crate::auth::jwt::{TokenPurpose, verify_access_or_enroll_token_with_issuer};
use crate::auth::rbac::{AuthUser, extract_bearer_token};
use crate::error::AppError;

/// Extractor accepting active interactive `Access` sessions OR `MfaEnroll` tokens strictly on `/totp/{enroll,verify}`.
#[derive(Debug, Clone)]
pub struct TotpSetupUser {
    pub user_id: UserId,
    pub is_superadmin: bool,
    pub is_enrollment_token: bool,
}

impl FromRequestParts<AppState> for TotpSetupUser {
    type Rejection = AppError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(cached) = parts.extensions.get::<AuthUser>() {
            if cached.session_id.is_none() {
                return Err(AppError::from(DomainError::Forbidden(
                    "interactive user session required for TOTP configuration".to_owned(),
                )));
            }
            return Ok(Self {
                user_id: cached.user_id,
                is_superadmin: cached.is_superadmin,
                is_enrollment_token: false,
            });
        }
        let token = extract_bearer_token(&parts.headers)?;
        if token.starts_with("k8s_") || token.matches('.').count() != 2 {
            return Err(AppError::from(DomainError::Forbidden(
                "interactive user session required for TOTP configuration".to_owned(),
            )));
        }
        let claims = verify_access_or_enroll_token_with_issuer(
            &state.jwt_keys,
            &state.config.jwt_and_totp.jwt_issuer,
            token,
        )?;
        if claims.purpose == TokenPurpose::Access {
            let auth = AuthUser::from_request_parts(parts, state).await?;
            return Ok(Self {
                user_id: auth.user_id,
                is_superadmin: auth.is_superadmin,
                is_enrollment_token: false,
            });
        }
        let row = sqlx::query("SELECT is_active, is_superadmin FROM users WHERE id = $1")
            .bind(claims.sub.as_uuid())
            .fetch_optional(&state.pool)
            .await?
            .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "user account not found"))?;
        let is_active: bool = row.try_get("is_active")?;
        if !is_active {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "user account is inactive",
            ));
        }
        Ok(Self {
            user_id: claims.sub,
            is_superadmin: row.try_get("is_superadmin")?,
            is_enrollment_token: true,
        })
    }
}
