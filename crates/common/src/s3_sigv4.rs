//! Pure-Rust AWS SigV4 SHA-256 request header and presigned `GET` URL signer (`x-amz-security-token` aware).

use core::fmt;

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use url::{Url, form_urlencoded};
use zeroize::Zeroizing;

use crate::s3::{
    SigV4Credentials, build_s3_object_url, canonicalize_sigv4_headers,
    canonicalize_sigv4_query_pairs, validate_header_text, validate_s3_key,
};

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
