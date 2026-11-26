//! RFC 6238 TOTP enrollment/verification, `AES-256-GCM` secret encryption, `totp_last_step` anti-replay, and salted recovery codes.

use core::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use common::{ErrorCode, UserId, WorkspaceId};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{Executor, Postgres};
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, TOTP};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::{EnvelopeCipher, SealedEnvelope};
use crate::error::AppError;

const TOTP_SECRET_BYTES: usize = 20;
const AES_GCM_NONCE_BYTES: usize = 12;
const AES_GCM_TAG_BYTES: usize = 16;
const RECOVERY_CODE_COUNT: usize = 8;
const RECOVERY_CODE_ENTROPY_BYTES: usize = 6;
const RECOVERY_SALT_BYTES: usize = 16;
#[cfg(any(test, feature = "test-support"))]
const TOTP_ISSUER: &str = "k8sagents-rust";

/// Generated TOTP enrollment payload; redacts secret material in `Debug`.
#[derive(Clone)]
pub struct TotpEnrollment {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub secret_enc: Vec<u8>,
}

impl fmt::Debug for TotpEnrollment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrollment")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("secret_enc_len", &self.secret_enc.len())
            .finish()
    }
}

/// Salted SHA-256 recovery code entry persisted inside `users.recovery_codes_hash` (`JSONB`).
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HashedRecoveryCode {
    pub salt: String,
    pub hash: String,
}

impl fmt::Debug for HashedRecoveryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashedRecoveryCode")
            .field("salt", &"[REDACTED]")
            .field("hash", &"[REDACTED]")
            .finish()
    }
}

/// Encrypts a TOTP secret using `AES-256-GCM` with a random 96-bit nonce and AAD `user_id`.
#[tracing::instrument(skip(master_key, secret), fields(user_id = %user_id))]
pub fn encrypt_totp_secret(
    master_key: &[u8; 32],
    user_id: UserId,
    secret: &[u8],
) -> Result<Vec<u8>, AppError> {
    if secret.len() < 16 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "TOTP secret must be at least 128 bits",
        ));
    }

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: secret,
                aad: user_id.as_uuid().as_bytes(),
            },
        )
        .map_err(|_| AppError::new(ErrorCode::InternalError, "failed to encrypt TOTP secret"))?;

    let mut blob = Vec::with_capacity(AES_GCM_NONCE_BYTES + ciphertext.len());
    blob.extend_from_slice(&nonce_bytes);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Decrypts an `AES-256-GCM` TOTP secret verifying AAD `user_id` binding.
#[tracing::instrument(skip(master_key, encrypted), fields(user_id = %user_id))]
pub fn decrypt_totp_secret(
    master_key: &[u8; 32],
    user_id: UserId,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    if encrypted.len() <= AES_GCM_NONCE_BYTES + AES_GCM_TAG_BYTES {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "stored TOTP secret is malformed",
        ));
    }
    let (nonce_bytes, ciphertext) = encrypted.split_at(AES_GCM_NONCE_BYTES);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce_bytes),
            Payload {
                msg: ciphertext,
                aad: user_id.as_uuid().as_bytes(),
            },
        )
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "unable to verify TOTP secret"))?;
    Ok(Zeroizing::new(plaintext))
}

/// Generates a fresh 160-bit TOTP enrollment secret, `otpauth://` URI, and encrypted ciphertext.
#[tracing::instrument(skip(master_key, issuer, account_email), fields(user_id = %user_id))]
pub fn generate_totp_enrollment_with_issuer(
    master_key: &[u8; 32],
    issuer: &str,
    user_id: UserId,
    account_email: &str,
) -> Result<TotpEnrollment, AppError> {
    let mut raw = Zeroizing::new([0u8; TOTP_SECRET_BYTES]);
    OsRng.fill_bytes(raw.as_mut());

    let account = account_email.trim().replace(':', "_");
    let clean_account = if account.is_empty() {
        user_id.to_string()
    } else {
        account
    };

    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        raw.to_vec(),
        Some(issuer.to_owned()),
        clean_account,
    )
    .map_err(|err| {
        tracing::error!(error = %err, "failed to construct TOTP enrollment");
        AppError::new(ErrorCode::InternalError, "failed to generate TOTP secret")
    })?;

    let secret_base32 = totp.get_secret_base32();
    let otpauth_uri = totp.get_url();
    let secret_enc = encrypt_totp_secret(master_key, user_id, raw.as_slice())?;

    Ok(TotpEnrollment {
        secret_base32,
        otpauth_uri,
        secret_enc,
    })
}

/// Encrypts a user TOTP secret via `v2` [`EnvelopeCipher`] bound to user-scoped AAD.
#[tracing::instrument(skip(cipher, secret), fields(user_id = %user_id))]
pub async fn encrypt_totp_with_cipher(
    cipher: &EnvelopeCipher,
    user_id: UserId,
    secret: &[u8],
) -> Result<SealedEnvelope, AppError> {
    if secret.len() < 16 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "TOTP secret must be at least 128 bits",
        ));
    }
    let purpose = format!("totp:{user_id}");
    cipher
        .encrypt(WorkspaceId::from_uuid(Uuid::nil()), &purpose, secret)
        .await
}

/// Decrypts a stored TOTP secret via `v2` [`EnvelopeCipher`] with transparent `v1` fallback.
#[tracing::instrument(skip(cipher, encrypted), fields(user_id = %user_id))]
pub async fn decrypt_totp_with_cipher(
    cipher: &EnvelopeCipher,
    user_id: UserId,
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, AppError> {
    let purpose = format!("totp:{user_id}");
    cipher
        .decrypt_with_v1_fallback(
            WorkspaceId::from_uuid(Uuid::nil()),
            &purpose,
            encrypted,
            user_id.as_uuid().as_bytes(),
        )
        .await
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "unable to verify TOTP secret"))
}

/// Generates a fresh TOTP enrollment encrypted via `v2` [`EnvelopeCipher`], returning `(enrollment, key_version)`.
#[tracing::instrument(skip(cipher, issuer, account_email), fields(user_id = %user_id))]
pub async fn generate_totp_enrollment_with_cipher(
    cipher: &EnvelopeCipher,
    issuer: &str,
    user_id: UserId,
    account_email: &str,
) -> Result<(TotpEnrollment, i16), AppError> {
    let mut raw = Zeroizing::new([0u8; TOTP_SECRET_BYTES]);
    OsRng.fill_bytes(raw.as_mut());

    let account = account_email.trim().replace(':', "_");
    let clean_account = if account.is_empty() {
        user_id.to_string()
    } else {
        account
    };

    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        raw.to_vec(),
        Some(issuer.to_owned()),
        clean_account,
    )
    .map_err(|err| {
        tracing::error!(error = %err, "failed to construct TOTP enrollment");
        AppError::new(ErrorCode::InternalError, "failed to generate TOTP secret")
    })?;

    let secret_base32 = totp.get_secret_base32();
    let otpauth_uri = totp.get_url();
    let sealed = encrypt_totp_with_cipher(cipher, user_id, raw.as_slice()).await?;

    Ok((
        TotpEnrollment {
            secret_base32,
            otpauth_uri,
            secret_enc: sealed.ciphertext,
        },
        sealed.key_version,
    ))
}

#[cfg(any(test, feature = "test-support"))]
pub fn generate_totp_enrollment(
    master_key: &[u8; 32],
    user_id: UserId,
    account_email: &str,
) -> Result<TotpEnrollment, AppError> {
    generate_totp_enrollment_with_issuer(master_key, TOTP_ISSUER, user_id, account_email)
}

/// Verifies a 6-digit RFC 6238 code (`+/-1` step skew) in constant time and enforces `step > last_step`.
#[tracing::instrument(skip(secret, code))]
pub fn verify_totp_code_with_step(
    secret: &[u8],
    code: &str,
    now_unix: i64,
    last_step: Option<i64>,
) -> Result<i64, AppError> {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::new(ErrorCode::Unauthorized, "invalid TOTP code"));
    }
    if now_unix < 0 {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "invalid system clock",
        ));
    }

    let totp = TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        secret.to_vec(),
        None,
        String::new(),
    )
    .map_err(|_| AppError::new(ErrorCode::InternalError, "invalid stored TOTP secret"))?;

    let current_step = now_unix / 30;
    let mut matched_step: Option<i64> = None;

    for offset in [-1_i64, 0_i64, 1_i64] {
        let candidate_step = current_step + offset;
        if candidate_step < 0 {
            continue;
        }
        let Ok(step_secs) = u64::try_from(candidate_step * 30) else {
            continue;
        };
        let expected = totp.generate(step_secs);
        let eq: bool = expected.as_bytes().ct_eq(trimmed.as_bytes()).into();
        if eq && matched_step.is_none() {
            matched_step = Some(candidate_step);
        }
    }

    let Some(step) = matched_step else {
        return Err(AppError::new(ErrorCode::Unauthorized, "invalid TOTP code"));
    };

    if let Some(prev) = last_step
        && step <= prev
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "TOTP code already used in this time window",
        ));
    }

    Ok(step)
}

/// Atomically advances `users.totp_last_step` to block same-window `30s` TOTP code replay.
#[tracing::instrument(skip(executor), fields(user_id = %user_id, step))]
pub async fn consume_totp_step_atomic<'e, E>(
    executor: E,
    user_id: UserId,
    step: i64,
) -> Result<bool, sqlx::Error>
where
    E: Executor<'e, Database = Postgres>,
{
    let updated: Option<uuid::Uuid> = sqlx::query_scalar(
        "UPDATE users \
         SET totp_last_step = $1, updated_at = now() \
         WHERE id = $2 AND (totp_last_step IS NULL OR totp_last_step < $1) \
         RETURNING id",
    )
    .bind(step)
    .bind(user_id.as_uuid())
    .fetch_optional(executor)
    .await?;
    Ok(updated.is_some())
}

fn normalize_recovery_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn hash_recovery_code(salt: &[u8], normalized: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(normalized.as_bytes());
    hasher.finalize().into()
}

/// Generates 8 formatted single-use recovery codes (`XXXX-XXXX-XXXX`) and their salted SHA-256 hashes.
pub fn generate_recovery_codes() -> Result<(Vec<String>, Vec<HashedRecoveryCode>), AppError> {
    let mut plaintext = Vec::with_capacity(RECOVERY_CODE_COUNT);
    let mut hashed = Vec::with_capacity(RECOVERY_CODE_COUNT);

    for _ in 0..RECOVERY_CODE_COUNT {
        let mut raw_bytes = Zeroizing::new([0u8; RECOVERY_CODE_ENTROPY_BYTES]);
        OsRng.fill_bytes(raw_bytes.as_mut());
        let hex_upper = hex::encode_upper(raw_bytes.as_slice());
        let formatted = format!(
            "{}-{}-{}",
            &hex_upper[0..4],
            &hex_upper[4..8],
            &hex_upper[8..12]
        );
        let normalized = normalize_recovery_code(&formatted);

        let mut salt = [0u8; RECOVERY_SALT_BYTES];
        OsRng.fill_bytes(&mut salt);
        let digest = hash_recovery_code(&salt, &normalized);

        plaintext.push(formatted);
        hashed.push(HashedRecoveryCode {
            salt: hex::encode(salt),
            hash: hex::encode(digest),
        });
    }

    Ok((plaintext, hashed))
}

/// Constant-time verifies and consumes one recovery code from `stored`, removing it on match.
#[tracing::instrument(skip(stored, candidate))]
pub fn consume_recovery_code(
    stored: &mut Vec<HashedRecoveryCode>,
    candidate: &str,
) -> Result<bool, AppError> {
    let normalized = Zeroizing::new(normalize_recovery_code(candidate));
    if normalized.is_empty() || normalized.len() > 64 {
        return Ok(false);
    }

    let mut matched_idx: Option<usize> = None;
    for (idx, entry) in stored.iter().enumerate() {
        let Ok(salt_bytes) = hex::decode(&entry.salt) else {
            continue;
        };
        let Ok(expected_digest) = hex::decode(&entry.hash) else {
            continue;
        };
        if expected_digest.len() != 32 {
            continue;
        }
        let actual_digest = hash_recovery_code(&salt_bytes, &normalized);
        let eq: bool = actual_digest.as_slice().ct_eq(&expected_digest).into();
        if eq && matched_idx.is_none() {
            matched_idx = Some(idx);
        }
    }

    if let Some(idx) = matched_idx {
        stored.remove(idx);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_and_recovery_debug_redact_secrets() {
        let key = [0x11u8; 32];
        let uid = UserId::new_v4();
        let enrolled = generate_totp_enrollment(&key, uid, "sec:user@local").unwrap();
        let dbg = format!("{enrolled:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains(&enrolled.secret_base32));

        let (_plain, hashes) = generate_recovery_codes().unwrap();
        let h_dbg = format!("{:?}", hashes[0]);
        assert!(h_dbg.contains("[REDACTED]"));
        assert!(!h_dbg.contains(&hashes[0].hash));
    }
}
