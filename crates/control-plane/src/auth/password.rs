//! Bounded `Argon2id` password hashing and timing-safe verification on Tokio blocking workers.

use std::sync::{Arc, OnceLock};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{Error as PasswordHashError, SaltString};
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use common::ErrorCode;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::error::AppError;

pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_ITERATIONS: u32 = 3;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const ARGON2_OUTPUT_LEN: usize = 32;
pub const ARGON2_SALT_LEN: usize = 16;
pub const MIN_PASSWORD_CHARS: usize = 12;
pub(crate) const MAX_PASSWORD_BYTES: usize = 1024;

fn has_sequential_run(lower: &str, min_run: usize) -> bool {
    let bytes = lower.as_bytes();
    if bytes.len() < min_run {
        return false;
    }
    let mut asc = 1usize;
    let mut desc = 1usize;
    for pair in bytes.windows(2) {
        let (a, b) = (pair[0], pair[1]);
        if a.is_ascii_alphanumeric() && b == a.wrapping_add(1) {
            asc += 1;
            if asc >= min_run {
                return true;
            }
        } else {
            asc = 1;
        }
        if b.is_ascii_alphanumeric() && a == b.wrapping_add(1) {
            desc += 1;
            if desc >= min_run {
                return true;
            }
        } else {
            desc = 1;
        }
    }
    false
}

/// Validates password strength (`>= 12` chars, rejects email local-part and trivial sequences).
pub fn validate_password_policy(password: &str, email: Option<&str>) -> Result<(), AppError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "password length must be between 1 and 1024 bytes",
        ));
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("password must be at least {MIN_PASSWORD_CHARS} characters"),
        ));
    }
    let mut distinct: Vec<char> = password.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 4 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "password is too repetitive",
        ));
    }
    let lower = password.to_ascii_lowercase();
    if has_sequential_run(&lower, 5)
        || lower.contains("password")
        || lower.contains("qwerty")
        || lower.contains("letmein")
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "password contains a disallowed trivial sequence or common word",
        ));
    }
    if let Some(raw_email) = email
        && let Some((local, _)) = raw_email.trim().split_once('@')
    {
        let local_lower = local.trim().to_ascii_lowercase();
        if local_lower.len() >= 3 && lower.contains(&local_lower) {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "password must not contain your email username",
            ));
        }
    }
    Ok(())
}

// Valid `$argon2id$v=19$m=65536,t=3,p=1$` PHC sentinel used on unknown/inactive accounts
// so attackers cannot distinguish valid vs missing emails by response latency.
const DUMMY_PHC_HASH: &str = "$argon2id$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

static ARGON2_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

/// Process-wide concurrency gate (`max(2, available_parallelism)`) capping concurrent 64 MiB KDFs.
pub fn argon2_semaphore() -> &'static Arc<Semaphore> {
    ARGON2_SEMAPHORE.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2)
            .max(2);
        Arc::new(Semaphore::new(permits))
    })
}

fn build_argon2() -> Result<Argon2<'static>, AppError> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_ITERATIONS,
        ARGON2_PARALLELISM,
        Some(ARGON2_OUTPUT_LEN),
    )
    .map_err(|err| {
        tracing::error!(error = %err, "invalid argon2id parameter configuration");
        AppError::new(ErrorCode::InternalError, "authentication service error")
    })?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hashes a password with `Argon2id` (`m=65536, t=3, p=1`, 16B CSPRNG salt) off the async executor.
#[tracing::instrument(skip(password))]
pub async fn hash_password(password: &str) -> Result<String, AppError> {
    validate_password_policy(password, None)?;

    let pw = Zeroizing::new(password.to_owned());
    let permit = Arc::clone(argon2_semaphore())
        .acquire_owned()
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "authentication worker unavailable",
            )
        })?;

    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let mut salt_bytes = Zeroizing::new([0u8; ARGON2_SALT_LEN]);
        OsRng.fill_bytes(salt_bytes.as_mut());
        let salt = SaltString::encode_b64(salt_bytes.as_slice()).map_err(|err| {
            tracing::error!(error = %err, "failed to encode argon2id salt");
            AppError::new(ErrorCode::InternalError, "authentication service error")
        })?;
        let argon2 = build_argon2()?;
        let phc = argon2
            .hash_password(pw.as_bytes(), &salt)
            .map_err(|err| {
                tracing::error!(error = %err, "argon2id password hashing failed");
                AppError::new(ErrorCode::InternalError, "authentication service error")
            })?
            .to_string();
        Ok(phc)
    })
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "argon2id blocking task failed");
        AppError::new(ErrorCode::InternalError, "authentication service error")
    })?
}

/// Hashes a password after enforcing email-aware password policy.
#[tracing::instrument(skip(password, email))]
pub async fn hash_password_for_email(password: &str, email: &str) -> Result<String, AppError> {
    validate_password_policy(password, Some(email))?;
    hash_password(password).await
}

/// Verifies a plaintext password against a stored `Argon2id` PHC string off the async executor.
#[tracing::instrument(skip(password, stored_phc))]
pub async fn verify_password(password: &str, stored_phc: &str) -> Result<bool, AppError> {
    if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
        return Ok(false);
    }
    let is_empty_hash = stored_phc.trim().is_empty();
    let effective_phc = if is_empty_hash {
        DUMMY_PHC_HASH
    } else {
        stored_phc
    };

    let pw = Zeroizing::new(password.to_owned());
    let phc = Zeroizing::new(effective_phc.to_owned());
    let permit = Arc::clone(argon2_semaphore())
        .acquire_owned()
        .await
        .map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "authentication worker unavailable",
            )
        })?;

    let matched = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let parsed = PasswordHash::new(phc.as_str()).map_err(|err| {
            tracing::error!(error = %err, "stored password hash has invalid PHC format");
            AppError::new(ErrorCode::InternalError, "authentication service error")
        })?;
        let argon2 = build_argon2()?;
        match argon2.verify_password(pw.as_bytes(), &parsed) {
            Ok(()) => Ok(true),
            Err(PasswordHashError::Password) => Ok(false),
            Err(err) => {
                tracing::error!(error = %err, "argon2id verification failed");
                Err(AppError::new(
                    ErrorCode::InternalError,
                    "authentication service error",
                ))
            }
        }
    })
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "argon2id blocking task failed");
        AppError::new(ErrorCode::InternalError, "authentication service error")
    })??;
    Ok(!is_empty_hash && matched)
}

/// Runs `verify_password` when an active hash exists, or executes a dummy `Argon2id` verify
/// on missing/inactive accounts to prevent user-enumeration timing leaks.
#[tracing::instrument(skip(password, stored_phc))]
pub async fn verify_password_or_dummy(
    password: &str,
    stored_phc: Option<&str>,
) -> Result<bool, AppError> {
    match stored_phc {
        Some(hash) => verify_password(password, hash).await,
        None => {
            let _dummy_matched: bool = verify_password(password, DUMMY_PHC_HASH).await?;
            Ok(false)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn dummy_phc_parses_with_exact_argon2id_parameters() {
        let parsed = PasswordHash::new(DUMMY_PHC_HASH).unwrap();
        assert_eq!(parsed.algorithm.as_str(), "argon2id");
        assert_eq!(parsed.params.get_decimal("m"), Some(ARGON2_MEMORY_KIB));
        assert_eq!(parsed.params.get_decimal("t"), Some(ARGON2_ITERATIONS));
        assert_eq!(parsed.params.get_decimal("p"), Some(ARGON2_PARALLELISM));
    }

    #[tokio::test]
    async fn hash_rejects_empty_and_oversized_passwords() {
        assert_eq!(
            hash_password("").await.unwrap_err().code(),
            ErrorCode::InvalidInput
        );
        let oversized = "a".repeat(MAX_PASSWORD_BYTES + 1);
        assert_eq!(
            hash_password(&oversized).await.unwrap_err().code(),
            ErrorCode::InvalidInput
        );
    }
}
