//! Pure-Rust OIDC ID Token (`RS256` / `ES256` / `EdDSA`) JWKS verification and claims validation.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::ErrorCode;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use p256::EncodedPoint;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use rsa::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use rsa::traits::PublicKeyParts as _;
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use sha2::Sha256;

use crate::config::OidcProviderConfig;
use crate::error::AppError;

const MAX_ID_TOKEN_BYTES: usize = 16 * 1024;
const CLOCK_SKEW_SECS: i64 = 30;
const MIN_RSA_MODULUS_BITS: usize = 2048;
const MAX_RSA_MODULUS_BYTES: usize = 1024;

#[derive(Debug, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<JwkKey>,
}

#[derive(Debug, Deserialize)]
pub struct JwkKey {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default, rename = "use")]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OidcJwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    crit: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    Single(String),
    Many(Vec<String>),
}

#[derive(Debug, Deserialize)]
struct RawOidcClaims {
    iss: String,
    sub: String,
    aud: AudClaim,
    #[serde(default)]
    azp: Option<String>,
    #[serde(default)]
    nonce: Option<String>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    name: Option<String>,
}

/// Verified OIDC ID token identity claims returned by [`verify_oidc_id_token`].
#[derive(Debug, Clone)]
pub struct VerifiedOidcClaims {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
}

/// Verifies an OIDC ID token signature (`RS256`, `ES256`, `EdDSA`) against `jwks` and standard claims.
pub fn verify_oidc_id_token(
    id_token: &str,
    provider: &OidcProviderConfig,
    expected_nonce: &str,
    jwks: &JwkSet,
    now_unix: i64,
) -> Result<VerifiedOidcClaims, AppError> {
    if id_token.is_empty() || id_token.len() > MAX_ID_TOKEN_BYTES {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "invalid OIDC ID token length",
        ));
    }
    let mut parts = id_token.split('.');
    let (Some(h_b64), Some(c_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "malformed OIDC ID token",
        ));
    };

    let h_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC JWT header"))?;
    let header: OidcJwtHeader = serde_json::from_slice(&h_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC JWT header"))?;
    if header.crit.is_some() || !matches!(header.alg.as_str(), "RS256" | "ES256" | "EdDSA") {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "unsupported OIDC JWT algorithm",
        ));
    }

    let jwk = select_jwk(jwks, header.kid.as_deref(), &header.alg)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC JWT signature"))?;
    let signing_input = format!("{h_b64}.{c_b64}");
    verify_jws_signature(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes)?;

    let c_bytes = URL_SAFE_NO_PAD
        .decode(c_b64)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC JWT claims"))?;
    let raw: RawOidcClaims = serde_json::from_slice(&c_bytes)
        .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC JWT claims"))?;

    let iss = raw.iss.trim().trim_end_matches('/').to_owned();
    if iss != provider.issuer_url {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC ID token issuer mismatch",
        ));
    }
    let sub = raw.sub.trim().to_owned();
    if sub.is_empty() || sub.len() > 255 {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC ID token subject invalid",
        ));
    }
    validate_aud_and_azp(&raw.aud, raw.azp.as_deref(), &provider.client_id)?;

    if raw.nonce.as_deref() != Some(expected_nonce) {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC ID token nonce mismatch",
        ));
    }
    if raw.exp + CLOCK_SKEW_SECS <= now_unix {
        return Err(AppError::new(
            ErrorCode::TokenExpired,
            "OIDC ID token expired",
        ));
    }
    if let Some(nbf) = raw.nbf
        && nbf - CLOCK_SKEW_SECS > now_unix
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC ID token not yet valid",
        ));
    }

    let email = raw
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 254 && s.contains('@'))
        .map(str::to_ascii_lowercase);
    let display_name = raw
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.chars().count() <= 120)
        .map(str::to_owned);

    Ok(VerifiedOidcClaims {
        issuer: iss,
        subject: sub,
        email,
        email_verified: raw.email_verified.unwrap_or(false),
        display_name,
    })
}

fn validate_aud_and_azp(
    aud: &AudClaim,
    azp: Option<&str>,
    client_id: &str,
) -> Result<(), AppError> {
    if let Some(azp_val) = azp
        && azp_val != client_id
    {
        return Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC azp claim mismatched",
        ));
    }
    match aud {
        AudClaim::Single(single) if single == client_id => Ok(()),
        AudClaim::Many(list) if list.iter().any(|a| a == client_id) => {
            if list.len() > 1 && azp != Some(client_id) {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "OIDC azp claim missing or mismatched for multi-audience token",
                ));
            }
            Ok(())
        }
        _ => Err(AppError::new(
            ErrorCode::Unauthorized,
            "OIDC ID token audience mismatch",
        )),
    }
}

fn select_jwk<'a>(
    jwks: &'a JwkSet,
    header_kid: Option<&str>,
    alg: &str,
) -> Result<&'a JwkKey, AppError> {
    let matches_alg = |k: &JwkKey| -> bool {
        if let Some(ref u) = k.key_use
            && u != "sig"
        {
            return false;
        }
        if let Some(ref k_alg) = k.alg
            && k_alg != alg
        {
            return false;
        }
        match alg {
            "RS256" => k.kty == "RSA",
            "ES256" => k.kty == "EC" && k.crv.as_deref() == Some("P-256"),
            "EdDSA" => k.kty == "OKP" && k.crv.as_deref() == Some("Ed25519"),
            _ => false,
        }
    };

    if let Some(kid) = header_kid.map(str::trim).filter(|s| !s.is_empty()) {
        return jwks
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid) && matches_alg(k))
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::Unauthorized,
                    "OIDC signing kid not found in JWKS",
                )
            });
    }

    let candidates: Vec<&JwkKey> = jwks.keys.iter().filter(|k| matches_alg(k)).collect();
    if candidates.len() == 1 {
        Ok(candidates[0])
    } else {
        Err(AppError::new(
            ErrorCode::Unauthorized,
            "ambiguous or missing OIDC JWKS key",
        ))
    }
}

fn verify_jws_signature(
    alg: &str,
    jwk: &JwkKey,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), AppError> {
    match alg {
        "RS256" => {
            let n_b64 = jwk
                .n
                .as_deref()
                .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "RSA JWK missing modulus"))?;
            let e_b64 = jwk.e.as_deref().ok_or_else(|| {
                AppError::new(ErrorCode::Unauthorized, "RSA JWK missing exponent")
            })?;
            let n = URL_SAFE_NO_PAD
                .decode(n_b64)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid RSA modulus"))?;
            let e = URL_SAFE_NO_PAD
                .decode(e_b64)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid RSA exponent"))?;
            if n.len() > MAX_RSA_MODULUS_BYTES || e.is_empty() {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "RSA JWK key parameters out of bounds",
                ));
            }
            let pub_key = RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e))
                .map_err(|_| {
                    AppError::new(ErrorCode::Unauthorized, "invalid RSA JWK parameters")
                })?;
            if pub_key.n().bits() < MIN_RSA_MODULUS_BITS {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "RSA JWK key size below 2048 bits",
                ));
            }
            let vk = RsaVerifyingKey::<Sha256>::new(pub_key);
            let sig = RsaSignature::try_from(sig_bytes)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid RS256 signature"))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC signature"))
        }
        "ES256" => {
            let x_b64 = jwk
                .x
                .as_deref()
                .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "EC JWK missing x"))?;
            let y_b64 = jwk
                .y
                .as_deref()
                .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "EC JWK missing y"))?;
            let x = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid EC x"))?;
            let y = URL_SAFE_NO_PAD
                .decode(y_b64)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid EC y"))?;
            let x_arr: [u8; 32] = x
                .try_into()
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "EC x not 32 bytes"))?;
            let y_arr: [u8; 32] = y
                .try_into()
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "EC y not 32 bytes"))?;
            let pt = EncodedPoint::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
            let vk = P256VerifyingKey::from_encoded_point(&pt)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid P-256 JWK point"))?;
            let sig = P256Signature::from_slice(sig_bytes)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid ES256 signature"))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC signature"))
        }
        "EdDSA" => {
            let x_b64 = jwk
                .x
                .as_deref()
                .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, "OKP JWK missing x"))?;
            let x = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OKP x"))?;
            let x_arr: [u8; 32] = x
                .try_into()
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "Ed25519 JWK not 32 bytes"))?;
            let vk = EdVerifyingKey::from_bytes(&x_arr)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid Ed25519 JWK"))?;
            let sig = EdSignature::from_slice(sig_bytes)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid EdDSA signature"))?;
            vk.verify(signing_input, &sig)
                .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid OIDC signature"))
        }
        _ => Err(AppError::new(
            ErrorCode::Unauthorized,
            "unsupported OIDC signing algorithm",
        )),
    }
}
