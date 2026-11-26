//! Pure S3 object URL builder, strict S3 URI validator, and AWS SigV4 encoder/signer shared across crates.

use core::fmt;
use std::collections::BTreeMap;

use secrecy::{ExposeSecret, SecretString};

pub use crate::s3_sigv4::{
    EMPTY_SHA256, SigV4Request, SigV4Scope, SigV4SignedHeaders, build_sigv4_presigned_query,
    sha256_hex, sign_sigv4_headers, sign_sigv4_presigned_get_url,
};

/// AWS SigV4 credentials supporting both static IAM keys and temporary STS (`x-amz-security-token`) sessions.
#[derive(Clone)]
pub struct SigV4Credentials {
    pub access_key_id: String,
    pub secret_access_key: SecretString,
    pub session_token: Option<SecretString>,
}

impl SigV4Credentials {
    /// Validates that key ID, secret key, and optional STS session token are non-empty and free of control bytes.
    pub fn validate(&self) -> Result<(), &'static str> {
        let ak_raw = self.access_key_id.as_str();
        let sk_raw = self.secret_access_key.expose_secret();
        if ak_raw.chars().any(char::is_control) || sk_raw.chars().any(char::is_control) {
            return Err("SigV4 credentials must not contain control characters");
        }
        if ak_raw.trim().is_empty() || sk_raw.trim().is_empty() {
            return Err("SigV4 access_key_id and secret_access_key must be non-empty");
        }
        if let Some(tok) = &self.session_token {
            let tok_raw = tok.expose_secret();
            if tok_raw.chars().any(char::is_control) || tok_raw.trim().is_empty() {
                return Err("SigV4 session_token must be non-empty and printable when provided");
            }
        }
        Ok(())
    }

    pub fn normalized_secret_access_key(&self) -> &str {
        self.secret_access_key.expose_secret().trim()
    }

    pub fn normalized_session_token(&self) -> Option<&str> {
        self.session_token
            .as_ref()
            .map(|t| t.expose_secret().trim())
            .filter(|t| !t.is_empty())
    }
}

impl fmt::Debug for SigV4Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4Credentials")
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"[REDACTED]")
            .field("has_session_token", &self.session_token.is_some())
            .finish()
    }
}

/// Percent-encodes a single S3 path segment or query token per AWS SigV4 rules (`A-Za-z0-9-_.~` unencoded).
pub fn aws_pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Validates an S3 object key (rejecting `\`, `.`, `..`, `?`, `#`, `@`, and control chars).
pub fn validate_s3_key(raw_key: &str, require_non_empty: bool) -> Result<String, &'static str> {
    if raw_key.contains('\\')
        || raw_key.contains('?')
        || raw_key.contains('#')
        || raw_key.contains('@')
        || raw_key.contains('\0')
        || raw_key.chars().any(char::is_control)
    {
        return Err("S3 key contains forbidden characters");
    }
    let clean_key = raw_key.trim_matches('/');
    if clean_key.split('/').any(|seg| seg == "." || seg == "..")
        || (require_non_empty && clean_key.is_empty())
    {
        return Err("S3 URI object key is empty or contains '.'/'..' traversal segments");
    }
    Ok(clean_key.to_owned())
}

/// Validates an S3 bucket name (`3..=63` lowercase ASCII alphanumeric, `-`, or `.`, no `..`).
pub fn validate_s3_bucket(raw_bucket: &str) -> Result<String, &'static str> {
    let bucket = raw_bucket.trim();
    let b = bucket.as_bytes();
    let valid = (3..=63).contains(&b.len())
        && !bucket.contains("..")
        && b.first()
            .is_some_and(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        && b.last()
            .is_some_and(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9'))
        && b.iter()
            .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'));
    if !valid {
        return Err("S3 bucket name is invalid");
    }
    Ok(bucket.to_owned())
}

/// Strictly parses `s3://bucket[/key]`, rejecting invalid bucket names, traversal, `\`, query, fragment, and control chars.
pub fn parse_s3_uri_parts(raw: &str, require_key: bool) -> Result<(String, String), &'static str> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("s3://")
        .ok_or("S3 URI must start with s3://")?;
    if rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains(':')
        || rest.contains('\\')
        || rest.contains('\0')
        || rest.chars().any(char::is_control)
    {
        return Err(
            "S3 URI contains forbidden query, fragment, port, userinfo, backslash, or control bytes",
        );
    }
    let (raw_bucket, raw_key) = rest.split_once('/').unwrap_or((rest, ""));
    let bucket = validate_s3_bucket(raw_bucket)?;
    let clean_key = validate_s3_key(raw_key, require_key)?;
    Ok((bucket, clean_key))
}

/// Formats an S3 object URL using AWS virtual-hosted style when `endpoint` is unset or blank,
/// or path-style when a custom S3-compatible `endpoint` is provided, encoding each key segment per SigV4.
pub fn build_s3_object_url(
    endpoint: Option<&str>,
    region: &str,
    bucket: &str,
    key: &str,
) -> Result<String, &'static str> {
    let valid_bucket = validate_s3_bucket(bucket)?;
    let clean_key = validate_s3_key(key, false)?;
    let trimmed_region = region.trim();
    let encoded_key: String = clean_key
        .split('/')
        .filter(|s| !s.is_empty())
        .map(aws_pct_encode)
        .collect::<Vec<_>>()
        .join("/");
    let custom_endpoint = endpoint
        .map(str::trim)
        .map(|ep| ep.trim_end_matches('/'))
        .filter(|ep| !ep.is_empty());

    Ok(match custom_endpoint {
        Some(ep) if encoded_key.is_empty() => format!("{ep}/{valid_bucket}"),
        Some(ep) => format!("{ep}/{valid_bucket}/{encoded_key}"),
        None => format!("https://{valid_bucket}.s3.{trimmed_region}.amazonaws.com/{encoded_key}"),
    })
}

fn collapse_header_ws(raw: &str) -> String {
    raw.split([' ', '\t'])
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn validate_header_text(name: &str, val: &str) -> Result<(), String> {
    if name.is_empty()
        || name.contains(':')
        || name.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid SigV4 header name '{name}'"));
    }
    if val.contains('\r') || val.contains('\n') || val.contains('\0') {
        return Err(format!("invalid control bytes in SigV4 header '{name}'"));
    }
    Ok(())
}

/// Canonicalizes AWS SigV4 headers and `SignedHeaders` list, injecting `x-amz-security-token` for STS credentials.
pub fn canonicalize_sigv4_headers(
    headers: &[(&str, &str)],
    session_token: Option<&SecretString>,
) -> Result<(String, String), String> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for &(raw_name, raw_val) in headers {
        let lower = raw_name.trim().to_ascii_lowercase();
        validate_header_text(&lower, raw_val)?;
        map.entry(lower)
            .or_default()
            .push(collapse_header_ws(raw_val.trim()));
    }
    if let Some(tok) = session_token {
        let trimmed = tok.expose_secret().trim();
        if !trimmed.is_empty() {
            validate_header_text("x-amz-security-token", trimmed)?;
            if map.contains_key("x-amz-security-token") {
                return Err("duplicate x-amz-security-token header".to_owned());
            }
            map.insert(
                "x-amz-security-token".to_owned(),
                vec![collapse_header_ws(trimmed)],
            );
        }
    }
    if map.is_empty() {
        return Err("SigV4 canonical headers must not be empty".to_owned());
    }

    let mut canonical = String::new();
    let mut signed = String::new();
    for (idx, (name, vals)) in map.iter().enumerate() {
        canonical.push_str(name);
        canonical.push(':');
        canonical.push_str(&vals.join(","));
        canonical.push('\n');
        if idx > 0 {
            signed.push(';');
        }
        signed.push_str(name);
    }
    Ok((canonical, signed))
}

/// Canonicalizes query `(key, value)` pairs per AWS SigV4 (percent-encoded and sorted lexicographically).
pub fn canonicalize_sigv4_query_pairs<'a, I>(pairs: I) -> String
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut encoded: Vec<(String, String)> = pairs
        .into_iter()
        .map(|(k, v)| (aws_pct_encode(k), aws_pct_encode(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};

    #[test]
    fn pct_encode_and_credentials_with_and_without_session_token() -> Result<(), String> {
        assert_eq!(
            aws_pct_encode("café+(1)/~a_b.z"),
            "caf%C3%A9%2B%281%29%2F~a_b.z"
        );
        let now = Utc
            .with_ymd_and_hms(2026, 11, 26, 12, 0, 0)
            .single()
            .ok_or("bad ts")?;
        let base = SigV4Credentials {
            access_key_id: "AKIAUNITTEST".to_owned(),
            secret_access_key: SecretString::from("unit-secret-key"),
            session_token: None,
        };
        let sts = SigV4Credentials {
            access_key_id: "ASIAUNITTEST".to_owned(),
            secret_access_key: SecretString::from("unit-sts-secret"),
            session_token: Some(SecretString::from("tok+abc/def=")),
        };
        let dbg_sts = format!("{sts:?}");
        assert!(
            dbg_sts.contains("ASIAUNITTEST")
                && !dbg_sts.contains("unit-sts-secret")
                && !dbg_sts.contains("tok+abc")
        );
        let scope = SigV4Scope {
            region: "us-east-1",
            service: "s3",
            now,
        };
        let req = SigV4Request {
            method: "HEAD",
            host: "b.s3.us-east-1.amazonaws.com",
            canonical_uri: "/obj",
            raw_query: "",
            payload_sha256_hex: EMPTY_SHA256,
        };
        let no_sts = sign_sigv4_headers(&base, scope, &req, &[])?;
        assert!(no_sts.security_token.is_none());
        assert!(!no_sts.authorization.contains("x-amz-security-token"));
        let with_sts = sign_sigv4_headers(&sts, scope, &req, &[])?;
        assert!(with_sts.authorization.contains("x-amz-security-token"));
        assert!(!format!("{with_sts:?}").contains("tok+abc"));
        let padded = SigV4Credentials {
            access_key_id: " AKIAUNITTEST ".to_owned(),
            secret_access_key: SecretString::from("  unit-secret-key  "),
            session_token: None,
        };
        assert_eq!(
            sign_sigv4_headers(&padded, scope, &req, &[])?.authorization,
            no_sts.authorization
        );
        for (ep, reg, bkt, key, exp) in [
            (
                None,
                "us-east-1",
                "worm-bucket",
                "nightly/run-1.k8sbk",
                "https://worm-bucket.s3.us-east-1.amazonaws.com/nightly/run-1.k8sbk",
            ),
            (
                Some(""),
                "eu-west-1",
                "worm-bucket",
                "/leading/slash.k8sbk",
                "https://worm-bucket.s3.eu-west-1.amazonaws.com/leading/slash.k8sbk",
            ),
            (
                Some("   "),
                "ap-southeast-1",
                "worm-bucket",
                "///",
                "https://worm-bucket.s3.ap-southeast-1.amazonaws.com/",
            ),
            (
                None,
                "us-east-1",
                "worm-bucket",
                "nightly/backup+(1).enc",
                "https://worm-bucket.s3.us-east-1.amazonaws.com/nightly/backup%2B%281%29.enc",
            ),
            (
                Some("https://minio.internal:9000"),
                "us-east-1",
                "worm-bucket",
                "nightly/run-1.k8sbk",
                "https://minio.internal:9000/worm-bucket/nightly/run-1.k8sbk",
            ),
            (
                Some("  https://ceph.internal/rgw///  "),
                "us-east-1",
                "worm-bucket",
                "///nested/run.k8sbk",
                "https://ceph.internal/rgw/worm-bucket/nested/run.k8sbk",
            ),
            (
                Some("https://minio.internal:9000/"),
                "us-east-1",
                "worm-bucket",
                "///",
                "https://minio.internal:9000/worm-bucket",
            ),
        ] {
            assert_eq!(build_s3_object_url(ep, reg, bkt, key)?, exp);
        }
        Ok(())
    }
}
