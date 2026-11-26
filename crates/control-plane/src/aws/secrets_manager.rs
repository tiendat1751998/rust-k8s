//! Pure-Rust AWS Secrets Manager client (`GetSecretValue`) and allowlisted boot overlay.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use common::{SigV4Request, SigV4Scope, sha256_hex, sign_sigv4_headers};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::config::aws::AwsEnvConfig;

use super::creds_parse::{read_bounded_error_body, read_bounded_payload};
use super::{
    AwsClientError, AwsCredentialProvider, build_aws_http_client, host_header_from_url,
    require_non_empty_region,
};

const SM_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const SM_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SM_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_ERR_BODY_BYTES: usize = 4 * 1024;
const AMZ_JSON_1_1: &str = "application/x-amz-json-1.1";

/// Strict allowlist of boot environment keys that may be populated by `SECRETS_MANAGER_SECRET_ID`.
pub const ALLOWED_SECRET_OVERLAY_KEYS: [&str; 6] = [
    "JWT_SIGNING_KEY_PEM",
    "JWT_SECRET",
    "DATABASE_URL",
    "INTERNAL_MESH_SHARED_SECRET",
    "MASTER_ENCRYPTION_KEY",
    "METRICS_SCRAPE_TOKEN",
];

/// Async AWS Secrets Manager JSON-RPC client using pure-Rust SigV4 request signing.
pub struct SecretsManagerClient {
    creds: Arc<AwsCredentialProvider>,
    http: Client,
    region: String,
    endpoint_url: Url,
    host_header: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GetSecretValueRequest<'a> {
    secret_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GetSecretValueResponse {
    #[serde(default)]
    secret_string: Option<String>,
    #[serde(default)]
    secret_binary: Option<String>,
}

impl SecretsManagerClient {
    pub fn new(
        creds: Arc<AwsCredentialProvider>,
        cfg: &AwsEnvConfig,
    ) -> Result<Self, AwsClientError> {
        let region = require_non_empty_region(cfg.region.as_deref())?;
        #[cfg(any(test, feature = "test-support"))]
        let raw_endpoint = cfg
            .secrets_manager_endpoint_override
            .clone()
            .unwrap_or_else(|| format!("https://secretsmanager.{region}.amazonaws.com"));
        #[cfg(not(any(test, feature = "test-support")))]
        let raw_endpoint = format!("https://secretsmanager.{region}.amazonaws.com");

        let endpoint_url = Url::parse(&raw_endpoint).map_err(|err| {
            AwsClientError::InvalidUri(format!("invalid Secrets Manager endpoint URL: {err}"))
        })?;
        let host_header = host_header_from_url(&endpoint_url)?;
        let http = build_aws_http_client(SM_CONNECT_TIMEOUT, SM_REQUEST_TIMEOUT)?;
        Ok(Self {
            creds,
            http,
            region,
            endpoint_url,
            host_header,
        })
    }

    pub async fn get_secret_value(&self, secret_id: &str) -> Result<SecretString, AwsClientError> {
        let trimmed = secret_id.trim();
        if trimmed.is_empty() {
            return Err(AwsClientError::InvalidInput(
                "SECRETS_MANAGER_SECRET_ID must not be empty".to_owned(),
            ));
        }
        let body = serde_json::to_string(&GetSecretValueRequest { secret_id: trimmed }).map_err(
            |err| AwsClientError::Parse(format!("Secrets Manager encode failed: {err}")),
        )?;

        let creds = self.creds.resolve_credentials().await?;
        let payload_hash = sha256_hex(body.as_bytes());
        let signed = sign_sigv4_headers(
            &creds,
            SigV4Scope {
                region: &self.region,
                service: "secretsmanager",
                now: Utc::now(),
            },
            &SigV4Request {
                method: "POST",
                host: &self.host_header,
                canonical_uri: self.endpoint_url.path(),
                raw_query: "",
                payload_sha256_hex: &payload_hash,
            },
            &[
                ("content-type", AMZ_JSON_1_1),
                ("x-amz-target", "secretsmanager.GetSecretValue"),
            ],
        )
        .map_err(AwsClientError::InvalidInput)?;

        let mut req = self
            .http
            .post(self.endpoint_url.clone())
            .header("authorization", signed.authorization)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256)
            .header("content-type", AMZ_JSON_1_1)
            .header("x-amz-target", "secretsmanager.GetSecretValue")
            .body(body);

        if let Some(ref token) = signed.security_token {
            req = req.header("x-amz-security-token", token.expose_secret());
        }

        let resp = req.send().await.map_err(|err| {
            AwsClientError::Client(format!("Secrets Manager request failed: {err}"))
        })?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(AwsClientError::HttpStatus {
                status: status.as_u16(),
                body: err_body,
            });
        }
        let raw_resp = Zeroizing::new(
            read_bounded_payload(resp, MAX_SM_RESPONSE_BYTES, "Secrets Manager").await?,
        );
        let mut parsed: GetSecretValueResponse = serde_json::from_str(&raw_resp)
            .map_err(|err| AwsClientError::Parse(format!("Secrets Manager JSON error: {err}")))?;

        if let Some(secret_str) = parsed.secret_string.take() {
            return Ok(SecretString::from(secret_str));
        }
        if let Some(mut bin_b64) = parsed.secret_binary.take() {
            let decoded = Zeroizing::new(BASE64.decode(bin_b64.trim()).map_err(|err| {
                AwsClientError::Parse(format!("Secrets Manager SecretBinary base64 error: {err}"))
            })?);
            bin_b64.zeroize();
            let text = String::from_utf8(decoded.to_vec()).map_err(|err| {
                AwsClientError::Parse(format!("Secrets Manager SecretBinary UTF-8 error: {err}"))
            })?;
            return Ok(SecretString::from(text));
        }
        Err(AwsClientError::Parse(
            "Secrets Manager response contained neither SecretString nor SecretBinary".to_owned(),
        ))
    }
}

fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for item in arr {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {}
    }
}

/// Applies allowlisted boot secret keys from a Secrets Manager JSON object onto `vars`.
/// Non-allowlisted keys are ignored so remote secret metadata cannot alter security flags.
pub fn apply_secrets_manager_overlay(
    vars: &mut HashMap<String, String>,
    secret_json: &str,
) -> anyhow::Result<usize> {
    let mut parsed: serde_json::Value = serde_json::from_str(secret_json)
        .context("SECRETS_MANAGER_SECRET_ID payload must be a JSON object")?;
    let res = apply_secrets_overlay_inner(vars, &mut parsed);
    zeroize_json_value(&mut parsed);
    res
}

fn apply_secrets_overlay_inner(
    vars: &mut HashMap<String, String>,
    parsed: &mut serde_json::Value,
) -> anyhow::Result<usize> {
    let Some(obj) = parsed.as_object_mut() else {
        bail!("SECRETS_MANAGER_SECRET_ID payload must be a JSON object");
    };

    let mut applied = 0usize;
    let keys: Vec<String> = obj.keys().cloned().collect();
    for key in keys {
        let Some(mut val) = obj.remove(&key) else {
            continue;
        };
        if !ALLOWED_SECRET_OVERLAY_KEYS.contains(&key.as_str()) {
            tracing::debug!(key = %key, "ignoring non-allowlisted key in Secrets Manager overlay");
            zeroize_json_value(&mut val);
            continue;
        }
        let serde_json::Value::String(ref mut raw_str) = val else {
            zeroize_json_value(&mut val);
            bail!("Secrets Manager key '{key}' must be a JSON string");
        };
        let trimmed = raw_str.trim().to_owned();
        raw_str.zeroize();
        ensure!(
            !trimmed.is_empty(),
            "Secrets Manager key '{key}' must not be empty"
        );
        if let Some(mut old) = vars.insert(key, trimmed) {
            old.zeroize();
        }
        applied += 1;
    }
    Ok(applied)
}

/// Fetches `SECRETS_MANAGER_SECRET_ID` via AWS credentials and overlays allowed keys into `vars`.
pub async fn load_boot_secret_overlay(
    aws_cfg: &AwsEnvConfig,
    secret_id: &str,
    vars: &mut HashMap<String, String>,
) -> anyhow::Result<usize> {
    let creds = Arc::new(
        AwsCredentialProvider::new(aws_cfg.clone())
            .context("initializing AWS credential provider for Secrets Manager overlay")?,
    );
    let client = SecretsManagerClient::new(creds, aws_cfg)
        .context("initializing AWS Secrets Manager client")?;
    let secret = client
        .get_secret_value(secret_id)
        .await
        .context("fetching SECRETS_MANAGER_SECRET_ID")?;
    apply_secrets_manager_overlay(vars, secret.expose_secret())
}
