//! Pure-Rust AWS KMS client (`TrentService.GenerateDataKey` and `TrentService.Decrypt`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::Utc;
use common::{SigV4Request, SigV4Scope, sha256_hex, sign_sigv4_headers};
use reqwest::Client;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::{Zeroize, Zeroizing};

use crate::config::aws::AwsEnvConfig;

use super::creds_parse::{read_bounded_error_body, read_bounded_payload};
use super::{
    AwsClientError, AwsCredentialProvider, build_aws_http_client, host_header_from_url,
    require_non_empty_region,
};

const KMS_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const KMS_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_KMS_RESPONSE_BYTES: usize = 128 * 1024;
const MAX_ERR_BODY_BYTES: usize = 4 * 1024;
const AMZ_JSON_1_1: &str = "application/x-amz-json-1.1";

/// Generated 256-bit data encryption key paired with its KMS-wrapped ciphertext blob.
pub struct GeneratedDataKey {
    pub ciphertext_blob: Vec<u8>,
    pub plaintext_dek: Zeroizing<[u8; 32]>,
    pub key_id: Option<String>,
}

/// Async AWS KMS JSON-RPC client using pure-Rust SigV4 request signing.
pub struct KmsClient {
    creds: Arc<AwsCredentialProvider>,
    http: Client,
    region: String,
    endpoint_url: Url,
    host_header: String,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct GenerateDataKeyRequest<'a> {
    key_id: &'a str,
    key_spec: &'static str,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    encryption_context: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct GenerateDataKeyResponse {
    ciphertext_blob: String,
    plaintext: String,
    #[serde(default)]
    key_id: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct DecryptRequest<'a> {
    ciphertext_blob: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    encryption_context: &'a BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DecryptResponse {
    plaintext: String,
}

impl KmsClient {
    pub fn new(
        creds: Arc<AwsCredentialProvider>,
        cfg: &AwsEnvConfig,
    ) -> Result<Self, AwsClientError> {
        let region = require_non_empty_region(cfg.region.as_deref())?;
        #[cfg(any(test, feature = "test-support"))]
        let raw_endpoint = cfg
            .kms_endpoint_override
            .clone()
            .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
        #[cfg(not(any(test, feature = "test-support")))]
        let raw_endpoint = format!("https://kms.{region}.amazonaws.com");

        let endpoint_url = Url::parse(&raw_endpoint).map_err(|err| {
            AwsClientError::InvalidUri(format!("invalid KMS endpoint URL: {err}"))
        })?;
        let host_header = host_header_from_url(&endpoint_url)?;
        let http = build_aws_http_client(KMS_CONNECT_TIMEOUT, KMS_REQUEST_TIMEOUT)?;
        Ok(Self {
            creds,
            http,
            region,
            endpoint_url,
            host_header,
        })
    }

    pub async fn generate_data_key(
        &self,
        key_id: &str,
        encryption_context: &BTreeMap<String, String>,
    ) -> Result<GeneratedDataKey, AwsClientError> {
        let trimmed_key = key_id.trim();
        if trimmed_key.is_empty() {
            return Err(AwsClientError::InvalidInput(
                "KMS key_id must not be empty".to_owned(),
            ));
        }
        let body = serde_json::to_string(&GenerateDataKeyRequest {
            key_id: trimmed_key,
            key_spec: "AES_256",
            encryption_context,
        })
        .map_err(|err| AwsClientError::Parse(format!("KMS request serialize failed: {err}")))?;

        let raw_resp = Zeroizing::new(
            self.post_json("TrentService.GenerateDataKey", &body)
                .await?,
        );
        let mut parsed: GenerateDataKeyResponse =
            serde_json::from_str(&raw_resp).map_err(|err| {
                AwsClientError::Parse(format!("KMS GenerateDataKey JSON error: {err}"))
            })?;
        let ciphertext_blob = BASE64
            .decode(parsed.ciphertext_blob.trim())
            .map_err(|err| {
                AwsClientError::Parse(format!("invalid KMS CiphertextBlob base64: {err}"))
            })?;
        let decoded_plain =
            Zeroizing::new(BASE64.decode(parsed.plaintext.trim()).map_err(|err| {
                AwsClientError::Parse(format!("invalid KMS Plaintext base64: {err}"))
            })?);
        parsed.plaintext.zeroize();

        let dek_bytes: [u8; 32] = decoded_plain.as_slice().try_into().map_err(|_| {
            AwsClientError::Parse(format!(
                "KMS GenerateDataKey returned {}-byte key instead of 32 bytes",
                decoded_plain.len()
            ))
        })?;
        Ok(GeneratedDataKey {
            ciphertext_blob,
            plaintext_dek: Zeroizing::new(dek_bytes),
            key_id: parsed.key_id,
        })
    }

    pub async fn decrypt(
        &self,
        ciphertext_blob: &[u8],
        key_id: Option<&str>,
        encryption_context: &BTreeMap<String, String>,
    ) -> Result<Zeroizing<Vec<u8>>, AwsClientError> {
        if ciphertext_blob.is_empty() {
            return Err(AwsClientError::InvalidInput(
                "KMS ciphertext_blob must not be empty".to_owned(),
            ));
        }
        let body = serde_json::to_string(&DecryptRequest {
            ciphertext_blob: BASE64.encode(ciphertext_blob),
            key_id: key_id.map(str::trim).filter(|k| !k.is_empty()),
            encryption_context,
        })
        .map_err(|err| AwsClientError::Parse(format!("KMS Decrypt serialize failed: {err}")))?;

        let raw_resp = Zeroizing::new(self.post_json("TrentService.Decrypt", &body).await?);
        let mut parsed: DecryptResponse = serde_json::from_str(&raw_resp)
            .map_err(|err| AwsClientError::Parse(format!("KMS Decrypt JSON error: {err}")))?;
        let plain = BASE64
            .decode(parsed.plaintext.trim())
            .map_err(|err| AwsClientError::Parse(format!("invalid KMS Plaintext base64: {err}")))?;
        parsed.plaintext.zeroize();
        Ok(Zeroizing::new(plain))
    }

    async fn post_json(&self, target: &str, body: &str) -> Result<String, AwsClientError> {
        let creds = self.creds.resolve_credentials().await?;
        let payload_hash = sha256_hex(body.as_bytes());
        let signed = sign_sigv4_headers(
            &creds,
            SigV4Scope {
                region: &self.region,
                service: "kms",
                now: Utc::now(),
            },
            &SigV4Request {
                method: "POST",
                host: &self.host_header,
                canonical_uri: self.endpoint_url.path(),
                raw_query: "",
                payload_sha256_hex: &payload_hash,
            },
            &[("content-type", AMZ_JSON_1_1), ("x-amz-target", target)],
        )
        .map_err(AwsClientError::InvalidInput)?;

        let mut req = self
            .http
            .post(self.endpoint_url.clone())
            .header("authorization", signed.authorization)
            .header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_sha256)
            .header("content-type", AMZ_JSON_1_1)
            .header("x-amz-target", target)
            .body(body.to_owned());

        if let Some(ref token) = signed.security_token {
            req = req.header("x-amz-security-token", token.expose_secret());
        }

        let resp = req
            .send()
            .await
            .map_err(|err| AwsClientError::Client(format!("KMS request failed: {err}")))?;
        let status = resp.status();
        if !status.is_success() {
            let err_body = read_bounded_error_body(resp, MAX_ERR_BODY_BYTES).await;
            return Err(AwsClientError::HttpStatus {
                status: status.as_u16(),
                body: err_body,
            });
        }
        read_bounded_payload(resp, MAX_KMS_RESPONSE_BYTES, "KMS").await
    }
}
