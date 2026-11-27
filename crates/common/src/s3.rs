//! Pure S3 object URL builder, strict S3 URI validator, and AWS SigV4 SHA-256 request/presigned signer.

use core::fmt;
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use url::{Url, form_urlencoded};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Hex-encoded SHA-256 of an empty payload (`""`), used for `UNSIGNED` empty body requests (`HEAD`/`GET`).
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const MAX_PRESIGN_EXPIRES_SECS: u64 = 604_800;
const RESERVED_SIGV4_QUERY_KEYS: [&str; 7] = [
    "X-Amz-Algorithm",
    "X-Amz-Credential",
    "X-Amz-Date",
    "X-Amz-Expires",
    "X-Amz-Security-Token",
    "X-Amz-SignedHeaders",
    "X-Amz-Signature",
];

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

/// AWS SigV4 credential scope metadata (`region`, `service`, UTC timestamp).
#[derive(Debug, Clone, Copy)]
pub struct SigV4Scope<'a> {
    pub region: &'a str,
    pub service: &'a str,
    pub now: DateTime<Utc>,
}

/// Canonical HTTP target fields signed by [`sign_sigv4_headers`].
#[derive(Debug, Clone, Copy)]
pub struct SigV4Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub canonical_uri: &'a str,
    pub raw_query: &'a str,
    pub payload_sha256_hex: &'a str,
}

/// Output of signing an HTTP request with AWS SigV4 headers (including optional STS `x-amz-security-token`).
#[derive(Clone)]
pub struct SigV4SignedHeaders {
    pub authorization: String,
    pub amz_date: String,
    pub payload_sha256: String,
    pub security_token: Option<SecretString>,
}

impl fmt::Debug for SigV4SignedHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4SignedHeaders")
            .field("authorization", &self.authorization)
            .field("amz_date", &self.amz_date)
            .field("payload_sha256", &self.payload_sha256)
            .field("has_security_token", &self.security_token.is_some())
            .finish()
    }
}

/// Returns lowercase hex SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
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

fn validate_header_text(name: &str, val: &str) -> Result<(), String> {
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

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| format!("HMAC init failed: {e}"))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

struct PreparedScope<'a> {
    region: &'a str,
    service: &'a str,
    host: &'a str,
    amz_date: String,
    date_stamp: String,
    cred_scope: String,
}

impl<'a> PreparedScope<'a> {
    fn new(creds: &SigV4Credentials, scope: SigV4Scope<'a>, host: &'a str) -> Result<Self, String> {
        creds.validate()?;
        let (region, service, h) = (scope.region.trim(), scope.service.trim(), host.trim());
        if region.is_empty() || service.is_empty() || h.is_empty() {
            return Err("SigV4 region, service, and host must be non-empty".to_owned());
        }
        validate_header_text("host", h)?;
        let amz_date = scope.now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = scope.now.format("%Y%m%d").to_string();
        let cred_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
        Ok(Self {
            region,
            service,
            host: h,
            amz_date,
            date_stamp,
            cred_scope,
        })
    }

    fn sign_canonical(&self, secret_key: &str, canonical_req: &str) -> Result<String, String> {
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            self.amz_date,
            self.cred_scope,
            sha256_hex(canonical_req.as_bytes())
        );
        let mut aws4_secret = Zeroizing::new(Vec::with_capacity(4 + secret_key.len()));
        aws4_secret.extend_from_slice(b"AWS4");
        aws4_secret.extend_from_slice(secret_key.as_bytes());
        let k_date = hmac_sha256(&aws4_secret, self.date_stamp.as_bytes())?;
        let k_region = hmac_sha256(&k_date, self.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, self.service.as_bytes())?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        Ok(hex::encode(hmac_sha256(
            &k_signing,
            string_to_sign.as_bytes(),
        )?))
    }
}

fn normalize_canonical_uri(raw: &str) -> String {
    if raw.is_empty() {
        "/".to_owned()
    } else if raw.starts_with('/') {
        raw.to_owned()
    } else {
        format!("/{raw}")
    }
}

/// Builds a signed AWS SigV4 presigned `GET` query string (including `X-Amz-Security-Token` when STS is present).
pub fn build_sigv4_presigned_query(
    creds: &SigV4Credentials,
    scope: SigV4Scope<'_>,
    host_header: &str,
    canonical_uri: &str,
    expires_secs: u64,
    extra_query: &[(&str, &str)],
) -> Result<SecretString, String> {
    if !(1..=MAX_PRESIGN_EXPIRES_SECS).contains(&expires_secs) {
        return Err("SigV4 presigned TTL must be in 1..=604800 seconds".to_owned());
    }
    let ps = PreparedScope::new(creds, scope, host_header)?;
    let credential = format!("{}/{}", creds.access_key_id.trim(), ps.cred_scope);
    let expires_str = expires_secs.to_string();

    let mut pairs = vec![
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", &credential),
        ("X-Amz-Date", &ps.amz_date),
        ("X-Amz-Expires", &expires_str),
        ("X-Amz-SignedHeaders", "host"),
    ];
    if let Some(tok) = creds.normalized_session_token() {
        pairs.push(("X-Amz-Security-Token", tok));
    }
    for &(k, v) in extra_query {
        if RESERVED_SIGV4_QUERY_KEYS
            .iter()
            .any(|res| k.eq_ignore_ascii_case(res))
        {
            return Err(format!("reserved SigV4 query parameter '{k}'"));
        }
        pairs.push((k, v));
    }

    let canonical_query = canonicalize_sigv4_query_pairs(pairs);
    let uri = normalize_canonical_uri(canonical_uri);
    let canonical_request = format!(
        "GET\n{uri}\n{canonical_query}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
        ps.host
    );
    let sig = ps.sign_canonical(creds.normalized_secret_access_key(), &canonical_request)?;
    Ok(SecretString::from(format!(
        "{canonical_query}&X-Amz-Signature={sig}"
    )))
}

/// Signs an S3/AWS HTTP request with SigV4 `Authorization`, `x-amz-date`, and optional `x-amz-security-token`.
pub fn sign_sigv4_headers(
    creds: &SigV4Credentials,
    scope: SigV4Scope<'_>,
    req: &SigV4Request<'_>,
    extra_headers: &[(&str, &str)],
) -> Result<SigV4SignedHeaders, String> {
    let (meth, p_hash) = (req.method.trim(), req.payload_sha256_hex.trim());
    if meth.is_empty() || p_hash.is_empty() {
        return Err("SigV4 HTTP method and payload hash are required".to_owned());
    }
    for &(name, _) in extra_headers {
        if matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "host"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-amz-security-token"
                | "authorization"
        ) {
            return Err(format!("reserved SigV4 header '{name}'"));
        }
    }
    let ps = PreparedScope::new(creds, scope, req.host)?;
    let mut hdrs = Vec::with_capacity(3 + extra_headers.len());
    hdrs.push(("host", ps.host));
    hdrs.push(("x-amz-content-sha256", p_hash));
    hdrs.push(("x-amz-date", &ps.amz_date));
    hdrs.extend_from_slice(extra_headers);

    let (canonical_headers, signed_headers) =
        canonicalize_sigv4_headers(&hdrs, creds.session_token.as_ref())?;
    let uri = normalize_canonical_uri(req.canonical_uri);
    let trimmed_q = req.raw_query.trim().trim_start_matches('?');
    let canonical_query = if trimmed_q.is_empty() {
        String::new()
    } else {
        let parsed: Vec<(String, String)> = form_urlencoded::parse(trimmed_q.as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        canonicalize_sigv4_query_pairs(parsed.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    };

    let canonical_req = format!(
        "{meth}\n{uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{p_hash}"
    );
    let sig = ps.sign_canonical(creds.normalized_secret_access_key(), &canonical_req)?;
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.access_key_id.trim(),
        ps.cred_scope
    );
    Ok(SigV4SignedHeaders {
        authorization,
        amz_date: ps.amz_date,
        payload_sha256: p_hash.to_owned(),
        security_token: creds
            .normalized_session_token()
            .map(|t| SecretString::from(t.to_owned())),
    })
}

/// Builds and SigV4-presigns a complete S3 `GET` URL (`<= 7d`), embedding `X-Amz-Security-Token` when STS is active.
pub fn sign_sigv4_presigned_get_url(
    endpoint: Option<&str>,
    region: &str,
    bucket: &str,
    key: &str,
    creds: &SigV4Credentials,
    expires_secs: u64,
    now: DateTime<Utc>,
) -> Result<SecretString, String> {
    let clean_key = validate_s3_key(key, false).map_err(str::to_owned)?;
    let raw_url = build_s3_object_url(endpoint, region, bucket, &clean_key)?;
    let mut url = Url::parse(&raw_url).map_err(|e| format!("invalid S3 URL: {e}"))?;
    let host = url.host_str().ok_or("S3 URL missing host")?;
    let host_hdr = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_owned(),
    };
    let scope = SigV4Scope {
        region,
        service: "s3",
        now,
    };
    let signed_query =
        build_sigv4_presigned_query(creds, scope, &host_hdr, url.path(), expires_secs, &[])?;
    url.set_query(Some(signed_query.expose_secret()));
    Ok(SecretString::from(String::from(url)))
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
