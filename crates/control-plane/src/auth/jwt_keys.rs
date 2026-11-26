//! Asymmetric `EdDSA` (`Ed25519`) JWT signing & multi-`kid` verification key ring.

use core::fmt;
use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::ErrorCode;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::AppConfig;
use crate::error::AppError;

const HKDF_JWT_INFO: &[u8] = b"k8sagents-jwt-ed25519-v1";
const MIN_JWT_SECRET_BYTES: usize = 32;

/// Active Ed25519 signing key (`signing_kid`) and multi-key `kid -> VerifyingKey` ring.
#[derive(Clone)]
pub struct JwtKeys {
    signing_kid: String,
    signing_key: SigningKey,
    verifying_keys: BTreeMap<String, VerifyingKey>,
}

impl fmt::Debug for JwtKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kids: Vec<&str> = self.verifying_keys.keys().map(String::as_str).collect();
        f.debug_struct("JwtKeys")
            .field("signing_kid", &self.signing_kid)
            .field("verifying_kids", &kids)
            .finish()
    }
}

/// Computes canonical 16-char hex `kid = hex(sha256(vk)[..8])` from an Ed25519 verifying key.
pub fn compute_ed25519_kid(vk: &VerifyingKey) -> String {
    let digest = Sha256::digest(vk.as_bytes());
    hex::encode(&digest[..8])
}

impl JwtKeys {
    /// Builds the `EdDSA` key ring from validated [`AppConfig`].
    pub fn from_config(cfg: &AppConfig) -> anyhow::Result<Self> {
        let signing_key = if let Some(ref pem) = cfg.jwt_keys.signing_key_pem {
            SigningKey::from_pkcs8_pem(pem.expose_secret())
                .map_err(|err| anyhow::anyhow!("invalid JWT_SIGNING_KEY_PEM: {err}"))?
        } else {
            let secret = cfg
                .jwt_secret()
                .ok_or_else(|| anyhow::anyhow!("JWT_SIGNING_KEY_PEM or JWT_SECRET is required"))?;
            derive_ed25519_from_secret(secret)
                .map_err(|err| anyhow::anyhow!("JWT_SECRET derivation failed: {}", err.message()))?
        };

        let vk = signing_key.verifying_key();
        let signing_kid = cfg
            .jwt_keys
            .signing_kid
            .clone()
            .unwrap_or_else(|| compute_ed25519_kid(&vk));

        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(signing_kid.clone(), vk);
        for (kid, pem) in &cfg.jwt_keys.verifying_keys_pem {
            let parsed_vk = VerifyingKey::from_public_key_pem(pem)
                .map_err(|err| anyhow::anyhow!("invalid SPKI PEM for kid '{kid}': {err}"))?;
            if let Some(existing) = verifying_keys.get(kid)
                && existing.as_bytes() != parsed_vk.as_bytes()
            {
                anyhow::bail!(
                    "JWT_VERIFYING_KEYS_JSON key for active kid '{kid}' mismatches signing key"
                );
            }
            verifying_keys.insert(kid.clone(), parsed_vk);
        }

        Ok(Self {
            signing_kid,
            signing_key,
            verifying_keys,
        })
    }

    /// Deterministically derives an Ed25519 key ring from a `>= 32`-byte secret via HKDF-SHA256.
    pub fn from_secret(secret: &str) -> Result<Self, AppError> {
        let signing_key = derive_ed25519_from_secret(secret)?;
        let vk = signing_key.verifying_key();
        let signing_kid = compute_ed25519_kid(&vk);
        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(signing_kid.clone(), vk);
        Ok(Self {
            signing_kid,
            signing_key,
            verifying_keys,
        })
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn from_pem_and_verifying(
        signing_pem: &str,
        signing_kid: Option<&str>,
        extra_verifying: &[(&str, &str)],
    ) -> anyhow::Result<Self> {
        let signing_key = SigningKey::from_pkcs8_pem(signing_pem)?;
        let vk = signing_key.verifying_key();
        let kid = signing_kid
            .map(str::to_owned)
            .unwrap_or_else(|| compute_ed25519_kid(&vk));
        let mut verifying_keys = BTreeMap::new();
        verifying_keys.insert(kid.clone(), vk);
        for &(extra_kid, pem) in extra_verifying {
            let extra_vk = VerifyingKey::from_public_key_pem(pem)?;
            verifying_keys.insert(extra_kid.to_owned(), extra_vk);
        }
        Ok(Self {
            signing_kid: kid,
            signing_key,
            verifying_keys,
        })
    }

    pub fn signing_kid(&self) -> &str {
        &self.signing_kid
    }

    pub fn verifying_keys_count(&self) -> usize {
        self.verifying_keys.len()
    }

    pub(crate) fn sign_ed25519(&self, signing_input: &[u8]) -> String {
        let sig = self.signing_key.sign(signing_input);
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    }

    pub(crate) fn verify_ed25519(
        &self,
        kid: &str,
        signing_input: &[u8],
        sig_bytes: &[u8],
    ) -> Result<(), AppError> {
        let Some(vk) = self.verifying_keys.get(kid) else {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "unknown JWT signing key id",
            ));
        };
        let sig = Signature::from_slice(sig_bytes)
            .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid JWT signature format"))?;
        vk.verify(signing_input, &sig)
            .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid token signature"))
    }
}

fn derive_ed25519_from_secret(secret: &str) -> Result<SigningKey, AppError> {
    if secret.trim().len() < MIN_JWT_SECRET_BYTES {
        return Err(AppError::new(
            ErrorCode::InternalError,
            "JWT secret too short for Ed25519 derivation",
        ));
    }
    let hkdf = Hkdf::<Sha256>::new(None, secret.as_bytes());
    let mut seed = Zeroizing::new([0u8; 32]);
    hkdf.expand(HKDF_JWT_INFO, &mut *seed)
        .map_err(|_| AppError::new(ErrorCode::InternalError, "HKDF JWT key expansion failed"))?;
    Ok(SigningKey::from_bytes(&seed))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use chrono::Utc;
    use common::UserId;
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use uuid::Uuid;

    use super::*;
    use crate::auth::jwt::{
        JWT_AUDIENCE, JWT_ISSUER, TokenPurpose, sign_access_token, verify_access_token,
    };

    #[test]
    fn eddsa_jwt_rotation_kid_crit_aud_and_hkdf_determinism() {
        let sk1 = SigningKey::from_bytes(&[0x11u8; 32]);
        let sk2 = SigningKey::from_bytes(&[0x22u8; 32]);
        let pem1 = sk1.to_pkcs8_pem(Default::default()).unwrap();
        let pem2 = sk2.to_pkcs8_pem(Default::default()).unwrap();
        let spki1 = sk1
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();

        let keys_old = JwtKeys::from_pem_and_verifying(pem1.as_str(), Some("k1"), &[]).unwrap();
        let keys_rotated =
            JwtKeys::from_pem_and_verifying(pem2.as_str(), Some("k2"), &[("k1", spki1.as_str())])
                .unwrap();
        assert_eq!(keys_rotated.verifying_keys_count(), 2);

        let uid = UserId::new_v4();
        let sid = Some(Uuid::new_v4());
        let tok_old = sign_access_token(&keys_old, uid, false, sid).unwrap();

        let header_json: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(tok_old.split('.').next().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header_json["alg"], "EdDSA");
        assert_eq!(header_json["kid"], "k1");

        // Rotated keyset still verifies old kid and mints new kid.
        let claims = verify_access_token(&keys_rotated, &tok_old).unwrap();
        assert_eq!((claims.sub, claims.sid), (uid, sid));
        assert_eq!(claims.aud, JWT_AUDIENCE);

        let tok_new = sign_access_token(&keys_rotated, uid, false, sid).unwrap();
        assert!(verify_access_token(&keys_old, &tok_new).is_err());

        // Reject unknown `crit` header even when signature is valid.
        let now = Utc::now().timestamp();
        let crit_hdr = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "alg": "EdDSA",
                "kid": "k2",
                "crit": ["exp"]
            }))
            .unwrap(),
        );
        let valid_claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": JWT_ISSUER,
                "aud": JWT_AUDIENCE,
                "sub": uid,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
                "jti": Uuid::new_v4(),
                "purpose": TokenPurpose::Access,
                "superadmin": false,
                "sid": sid
            }))
            .unwrap(),
        );
        let crit_input = format!("{crit_hdr}.{valid_claims}");
        let crit_sig = keys_rotated.sign_ed25519(crit_input.as_bytes());
        assert!(verify_access_token(&keys_rotated, &format!("{crit_input}.{crit_sig}")).is_err());

        // Reject audience mismatch.
        let bad_aud_claims = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&serde_json::json!({
                "iss": JWT_ISSUER,
                "aud": "wrong-audience",
                "sub": uid,
                "iat": now,
                "nbf": now,
                "exp": now + 300,
                "jti": Uuid::new_v4(),
                "purpose": TokenPurpose::Access,
                "superadmin": false,
                "sid": sid
            }))
            .unwrap(),
        );
        let ok_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"k2"}"#);
        let aud_input = format!("{ok_hdr}.{bad_aud_claims}");
        let aud_sig = keys_rotated.sign_ed25519(aud_input.as_bytes());
        assert!(verify_access_token(&keys_rotated, &format!("{aud_input}.{aud_sig}")).is_err());

        // Deterministic HKDF Ed25519 derivation + 16-hex kid.
        let d1 = JwtKeys::from_secret("secret-at-least-32-bytes-long-abc").unwrap();
        let d2 = JwtKeys::from_secret("secret-at-least-32-bytes-long-abc").unwrap();
        assert_eq!(d1.signing_kid(), d2.signing_kid());
        assert_eq!(d1.signing_kid().len(), 16);
    }
}
