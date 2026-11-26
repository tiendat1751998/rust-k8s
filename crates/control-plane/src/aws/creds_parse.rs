//! Bounded HTTP/file readers, strict input validators, and STS/IMDS/Pod Identity parsers.

use chrono::{DateTime, Utc};
use common::{InStreamRedactor, SigV4Credentials};
use reqwest::Response;
use secrecy::SecretString;
use serde::Deserialize;
use zeroize::Zeroize;

use super::AwsClientError;

#[derive(Clone)]
pub(super) struct CachedCreds {
    pub(super) creds: SigV4Credentials,
    pub(super) expires_at: Option<DateTime<Utc>>,
}

pub(super) async fn read_non_empty_file_async(
    path: &std::path::Path,
    label: &str,
) -> Result<String, AwsClientError> {
    let owned = path.to_path_buf();
    let label_owned = label.to_owned();
    let raw = tokio::task::spawn_blocking(move || {
        std::fs::read_to_string(&owned).map_err(|err| {
            AwsClientError::Client(format!(
                "{label_owned} read {} failed: {err}",
                owned.display()
            ))
        })
    })
    .await
    .map_err(|err| AwsClientError::Client(format!("{label} read join failed: {err}")))??;
    let trimmed = raw.trim().to_owned();
    let mut raw_owned = raw;
    raw_owned.zeroize();
    if trimmed.is_empty() {
        return Err(AwsClientError::Client(format!("{label} file is empty")));
    }
    Ok(trimmed)
}

pub(super) async fn read_bounded_payload(
    mut resp: Response,
    max_bytes: usize,
    label: &str,
) -> Result<String, AwsClientError> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err(AwsClientError::Client(format!(
            "{label} response content-length {len} exceeds {max_bytes} byte limit"
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| AwsClientError::Client(format!("{label} read failed: {err}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            buf.zeroize();
            return Err(AwsClientError::Client(format!(
                "{label} response exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .map_err(|err| AwsClientError::Parse(format!("{label} returned invalid UTF-8: {err}")))
}

pub(super) async fn read_bounded_error_body(mut resp: Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while buf.len() < max_bytes {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(max_bytes - buf.len());
                buf.extend_from_slice(&chunk[..take]);
            }
            Ok(None) => break,
            Err(err) => {
                tracing::debug!(error = %err, "AWS error body read failed");
                break;
            }
        }
    }
    let redacted = InStreamRedactor::redact_str(&String::from_utf8_lossy(&buf));
    if redacted.len() <= max_bytes {
        redacted
    } else {
        let mut end = max_bytes;
        while !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted[..end].to_owned()
    }
}

pub(super) fn validate_imds_role_name(raw: &str) -> Result<&str, AwsClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.contains("..")
        || trimmed
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '?' | '#') || c.is_whitespace() || c.is_control())
    {
        return Err(AwsClientError::Client(
            "IMDSv2 returned invalid IAM role name".to_owned(),
        ));
    }
    Ok(trimmed)
}

pub(super) fn validate_role_session_name(raw: &str) -> Result<&str, AwsClientError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2
        || trimmed.len() > 64
        || !trimmed.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b',' | b'.' | b'@' | b'-')
        })
    {
        return Err(AwsClientError::InvalidInput(
            "AWS role_session_name must be 2..=64 [A-Za-z0-9_=,.@-] characters".to_owned(),
        ));
    }
    Ok(trimmed)
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct JsonAwsCreds {
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    expiration: Option<String>,
}

pub(super) fn parse_sts_or_container_creds(body: &str) -> Result<CachedCreds, AwsClientError> {
    if body.trim_start().starts_with('{') {
        let mut parsed: JsonAwsCreds = serde_json::from_str(body)
            .map_err(|err| AwsClientError::Parse(format!("invalid AWS JSON creds: {err}")))?;
        let token = parsed.token.take().or_else(|| parsed.session_token.take());
        let ak = core::mem::take(&mut parsed.access_key_id);
        let sk = core::mem::take(&mut parsed.secret_access_key);
        let exp = parsed.expiration.take();
        return build_cached_creds(ak, sk, token, exp.as_deref());
    }

    let ak = extract_xml_tag(body, "AccessKeyId")
        .ok_or_else(|| AwsClientError::Parse("STS XML missing <AccessKeyId>".to_owned()))?;
    let sk = extract_xml_tag(body, "SecretAccessKey")
        .ok_or_else(|| AwsClientError::Parse("STS XML missing <SecretAccessKey>".to_owned()))?;
    let token = extract_xml_tag(body, "SessionToken");
    let exp = extract_xml_tag(body, "Expiration");
    build_cached_creds(ak, sk, token, exp.as_deref())
}

fn build_cached_creds(
    ak: String,
    sk: String,
    token: Option<String>,
    expiration: Option<&str>,
) -> Result<CachedCreds, AwsClientError> {
    let expires_at = expiration
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            DateTime::parse_from_rfc3339(s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|err| {
                    AwsClientError::Parse(format!("invalid AWS Expiration `{s}`: {err}"))
                })
        })
        .transpose()?;
    let creds = SigV4Credentials {
        access_key_id: ak,
        secret_access_key: SecretString::from(sk),
        session_token: token
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .map(SecretString::from),
    };
    creds
        .validate()
        .map_err(|msg| AwsClientError::Parse(msg.to_owned()))?;
    Ok(CachedCreds { creds, expires_at })
}

pub(super) fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    Some(xml[start..start + end].trim().to_owned())
}
