//! Pure Kubernetes Secret payload, RFC-1123, `.dockerconfigjson`, and strict X.509/PEM validation.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use common::{ErrorCode, pki::inspect_cert_der};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::workloads::k8s::validate_k8s_dns_label;
use crate::workloads::k8s_secrets::MAX_K8S_SECRET_DATA_BYTES;

const MAX_K8S_SECRET_CREATE_LABELS: usize = 64;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CreateK8sSecretType {
    #[default]
    #[serde(rename = "Opaque")]
    Opaque,
    #[serde(rename = "kubernetes.io/dockerconfigjson")]
    DockerConfigJson,
    #[serde(rename = "kubernetes.io/tls")]
    Tls,
}

impl CreateK8sSecretType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Opaque => "Opaque",
            Self::DockerConfigJson => "kubernetes.io/dockerconfigjson",
            Self::Tls => "kubernetes.io/tls",
        }
    }
}

pub(crate) fn validate_k8s_rfc1123_subdomain(raw: &str, label: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!(
                "invalid Kubernetes {label}: must be a valid RFC-1123 subdomain (1..=253 chars)"
            ),
        ));
    }
    for segment in trimmed.split('.') {
        validate_k8s_dns_label(segment, label).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid Kubernetes {label}: must be a lowercase RFC-1123 subdomain"),
            )
        })?;
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_secret_labels(labels: &BTreeMap<String, String>) -> Result<(), AppError> {
    if labels.len() > MAX_K8S_SECRET_CREATE_LABELS {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("labels count exceeds maximum {MAX_K8S_SECRET_CREATE_LABELS}"),
        ));
    }
    for (k, v) in labels {
        let key_ok = (1..=253).contains(&k.len())
            && k == k.trim()
            && !k.contains('\0')
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'));
        let val_ok = v.len() <= 63
            && !v.contains('\0')
            && !v.chars().any(char::is_control)
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
        if !key_ok || !val_ok {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "invalid Kubernetes Secret label key or value",
            ));
        }
    }
    Ok(())
}

/// Strictly validates a `tls.crt` PEM bundle: requires `>= 1` valid X.509 `CERTIFICATE` block,
/// rejecting any stray text or non-`CERTIFICATE` PEM blocks (e.g. private keys or CSRs).
pub(crate) fn validate_tls_cert_bundle_pem(crt_bytes: &[u8]) -> Result<(), AppError> {
    const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
    const END_CERT: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(crt_bytes)
        .map_err(|_| AppError::new(ErrorCode::InvalidInput, "tls.crt must be valid UTF-8 PEM"))?;
    let mut rest = text.trim();
    if rest.is_empty() {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "tls.crt must not be empty",
        ));
    }
    let mut count = 0usize;
    while !rest.is_empty() {
        let after_begin = rest.strip_prefix(BEGIN_CERT).ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "tls.crt must contain only PEM CERTIFICATE blocks with no stray text",
            )
        })?;
        let after_nl = after_begin
            .strip_prefix("\r\n")
            .or_else(|| after_begin.strip_prefix('\n'))
            .ok_or_else(|| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "invalid PEM CERTIFICATE header line in tls.crt",
                )
            })?;
        let end_idx = after_nl.find(END_CERT).ok_or_else(|| {
            AppError::new(
                ErrorCode::InvalidInput,
                "unterminated PEM CERTIFICATE block in tls.crt",
            )
        })?;
        let raw_body = &after_nl[..end_idx];
        if !raw_body.ends_with('\n') {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "invalid PEM CERTIFICATE footer line in tls.crt",
            ));
        }
        let b64_compact: String = raw_body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let der = B64.decode(b64_compact.as_bytes()).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                "invalid base64 payload in tls.crt CERTIFICATE block",
            )
        })?;
        inspect_cert_der(&der).map_err(|err| {
            AppError::new(
                ErrorCode::InvalidInput,
                format!("invalid X.509 certificate in tls.crt: {err}"),
            )
        })?;
        count += 1;
        let tail = &after_nl[end_idx + END_CERT.len()..];
        if !tail.is_empty() && !tail.starts_with('\n') && !tail.starts_with("\r\n") {
            return Err(AppError::new(
                ErrorCode::InvalidInput,
                "invalid trailing content after PEM CERTIFICATE footer in tls.crt",
            ));
        }
        rest = tail.trim();
    }
    if count == 0 {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "tls.crt contains no CERTIFICATE blocks",
        ));
    }
    Ok(())
}

/// Strictly validates a single PEM private key block (empty prefix/remainder, allowlisted label,
/// strict Base64 decode into `Zeroizing<Vec<u8>>`, non-empty valid DER/OpenSSH framing) with zero echo.
pub(crate) fn validate_tls_private_key_pem(key_bytes: &[u8]) -> Result<(), AppError> {
    let key_str = Zeroizing::new(
        std::str::from_utf8(key_bytes)
            .map_err(|_| {
                AppError::new(
                    ErrorCode::InvalidInput,
                    "tls.key must be valid UTF-8 PEM text",
                )
            })?
            .to_owned(),
    );
    let trimmed = key_str.trim();
    let pairs: [(&str, &str, bool); 5] = [
        (
            concat!("-----BEGIN ", "PRIVATE KEY-----"),
            concat!("-----END ", "PRIVATE KEY-----"),
            false,
        ),
        (
            concat!("-----BEGIN ", "RSA PRIVATE KEY-----"),
            concat!("-----END ", "RSA PRIVATE KEY-----"),
            false,
        ),
        (
            concat!("-----BEGIN ", "EC PRIVATE KEY-----"),
            concat!("-----END ", "EC PRIVATE KEY-----"),
            false,
        ),
        (
            concat!("-----BEGIN ", "ENCRYPTED PRIVATE KEY-----"),
            concat!("-----END ", "ENCRYPTED PRIVATE KEY-----"),
            false,
        ),
        (
            concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
            concat!("-----END ", "OPENSSH PRIVATE KEY-----"),
            true,
        ),
    ];
    for (begin, end, is_openssh) in pairs {
        let Some(after_begin) = trimmed.strip_prefix(begin) else {
            continue;
        };
        let Some(body_and_nl) = after_begin.strip_suffix(end) else {
            break;
        };
        let Some(after_nl) = body_and_nl
            .strip_prefix("\r\n")
            .or_else(|| body_and_nl.strip_prefix('\n'))
        else {
            break;
        };
        let Some(inner) = after_nl
            .strip_suffix("\r\n")
            .or_else(|| after_nl.strip_suffix('\n'))
        else {
            break;
        };
        let mut b64_compact = Zeroizing::new(String::with_capacity(inner.len()));
        for line in inner.lines() {
            let t = line.trim();
            if t.is_empty() {
                return Err(AppError::new(
                    ErrorCode::InvalidInput,
                    "tls.key must contain a valid PEM-encoded private key block",
                ));
            }
            b64_compact.push_str(t);
        }
        let der = Zeroizing::new(B64.decode(b64_compact.as_bytes()).map_err(|_| {
            AppError::new(
                ErrorCode::InvalidInput,
                "tls.key contains invalid base64 PEM payload",
            )
        })?);
        let framing_ok = if is_openssh {
            der.starts_with(b"openssh-key-v1\0")
        } else {
            der.len() >= 16 && der.first() == Some(&0x30)
        };
        if framing_ok {
            return Ok(());
        }
        break;
    }
    Err(AppError::new(
        ErrorCode::InvalidInput,
        "tls.key must contain a valid PEM-encoded private key block",
    ))
}

pub(crate) fn validate_secret_entries_for_type(
    secret_type: CreateK8sSecretType,
    decoded: &BTreeMap<String, Zeroizing<Vec<u8>>>,
) -> Result<(), AppError> {
    let invalid = |msg: &str| AppError::new(ErrorCode::InvalidInput, msg);
    if decoded.is_empty() {
        return Err(invalid("Secret creation requires at least one data entry"));
    }
    let total_bytes: usize = decoded
        .values()
        .try_fold(0usize, |acc, v| acc.checked_add(v.len()))
        .unwrap_or(usize::MAX);
    if total_bytes > MAX_K8S_SECRET_DATA_BYTES {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            format!("decoded Secret data ({total_bytes} bytes) exceeds 1 MiB safety limit"),
        ));
    }
    match secret_type {
        CreateK8sSecretType::Opaque => Ok(()),
        CreateK8sSecretType::DockerConfigJson => {
            let raw = decoded.get(".dockerconfigjson").ok_or_else(|| {
                invalid("kubernetes.io/dockerconfigjson Secret requires a '.dockerconfigjson' key")
            })?;
            let text = Zeroizing::new(
                std::str::from_utf8(raw.as_slice())
                    .map_err(|_| invalid(".dockerconfigjson must be valid UTF-8 JSON"))?
                    .to_owned(),
            );
            let parsed: Value = serde_json::from_str(text.as_str())
                .map_err(|_| invalid(".dockerconfigjson must be valid JSON"))?;
            let auths = parsed
                .as_object()
                .and_then(|o| o.get("auths"))
                .and_then(Value::as_object)
                .ok_or_else(|| {
                    invalid(".dockerconfigjson must be a JSON object containing an 'auths' object")
                })?;
            if auths.values().any(|entry| !entry.is_object()) {
                return Err(invalid(
                    "every registry entry under '.dockerconfigjson.auths' must be a JSON object",
                ));
            }
            Ok(())
        }
        CreateK8sSecretType::Tls => {
            let crt = decoded.get("tls.crt").ok_or_else(|| {
                invalid("kubernetes.io/tls Secret requires a 'tls.crt' PEM certificate entry")
            })?;
            let key = decoded.get("tls.key").ok_or_else(|| {
                invalid("kubernetes.io/tls Secret requires a 'tls.key' PEM private key entry")
            })?;
            validate_tls_cert_bundle_pem(crt.as_slice())?;
            validate_tls_private_key_pem(key.as_slice())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn validates_rfc1123_subdomain_dockerconfigjson_and_strict_tls_pem() {
        assert!(validate_k8s_rfc1123_subdomain("edge-tls.prod.svc", "name").is_ok());
        assert!(validate_k8s_rfc1123_subdomain("Bad_Upper", "name").is_err());
        assert!(validate_k8s_rfc1123_subdomain("-leading-dash", "name").is_err());
        assert!(validate_k8s_rfc1123_subdomain("double..dot", "name").is_err());

        let valid_cfg = BTreeMap::from([(
            ".dockerconfigjson".to_owned(),
            Zeroizing::new(br#"{"auths":{"ghcr.io":{"auth":"dXNlcjp0b2s="}}}"#.to_vec()),
        )]);
        assert!(
            validate_secret_entries_for_type(CreateK8sSecretType::DockerConfigJson, &valid_cfg)
                .is_ok()
        );
        let bad_cfg = BTreeMap::from([(
            ".dockerconfigjson".to_owned(),
            Zeroizing::new(br#"{"not_auths":{}}"#.to_vec()),
        )]);
        assert!(
            validate_secret_entries_for_type(CreateK8sSecretType::DockerConfigJson, &bad_cfg)
                .is_err()
        );

        let ca = common::pki::generate_ca_cert("tls-unit.example.test", 7).unwrap();
        let valid_tls = BTreeMap::from([
            (
                "tls.crt".to_owned(),
                Zeroizing::new(ca.cert_pem.as_bytes().to_vec()),
            ),
            (
                "tls.key".to_owned(),
                Zeroizing::new(ca.key_pem.as_bytes().to_vec()),
            ),
        ]);
        assert!(validate_secret_entries_for_type(CreateK8sSecretType::Tls, &valid_tls).is_ok());

        // Malformed Base64, bad padding, trailing/leading junk, and non-ASN.1 tls.key MUST fail closed
        let key_hdr = concat!("-----BEGIN ", "PRIVATE KEY-----");
        let key_ftr = concat!("-----END ", "PRIVATE KEY-----");
        for bad_key in [
            "not-a-key".to_owned(),
            format!("{key_hdr}\nnot!valid!base64\n{key_ftr}\n"),
            format!("{key_hdr}\nAAA\n{key_ftr}\n"),
            format!("{key_hdr}\nAAAA\n{key_ftr}\n"),
            format!("prefix\n{}", ca.key_pem.as_str()),
            format!("{}\ntrailing-junk", ca.key_pem.as_str()),
        ] {
            assert!(validate_tls_private_key_pem(bad_key.as_bytes()).is_err());
        }

        // Stray non-CERTIFICATE PEM block or trailing junk in tls.crt MUST fail closed
        let crt_with_key = format!("{}\n{}", ca.cert_pem, ca.key_pem.as_str());
        assert!(validate_tls_cert_bundle_pem(crt_with_key.as_bytes()).is_err());
        let crt_with_junk = format!("{}\nstray-text", ca.cert_pem);
        assert!(validate_tls_cert_bundle_pem(crt_with_junk.as_bytes()).is_err());
        assert!(validate_tls_cert_bundle_pem(b"not-a-cert").is_err());
    }
}
