use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use common::tunnel::AgentCommand;
use common::{ErrorCode, WorkspaceId};
use hmac::{Hmac, Mac};
use reqwest::header::HeaderMap;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::error::AppError;

pub use super::mesh_client::MeshClient;

type HmacSha256 = Hmac<Sha256>;

pub const HDR_INTERNAL_TS: &str = "x-internal-ts";
pub const HDR_INTERNAL_NONCE: &str = "x-internal-nonce";
pub const HDR_INTERNAL_SIG: &str = "x-internal-sig";
pub const HDR_INTERNAL_WORKSPACE_ID: &str = "x-internal-workspace-id";
pub const HDR_INTERNAL_GENERATION: &str = "x-internal-generation";

const MAX_TS_SKEW_SECS: i64 = 30;
const NONCE_TTL_SECS: i64 = 35;
const MAX_NONCE_CACHE_ENTRIES: usize = 16_384;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalRpcRequest {
    pub cmd: AgentCommand,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalStreamInit {
    pub cmd: AgentCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalStreamAck {
    pub ok: bool,
    pub code: Option<ErrorCode>,
    pub message: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SignedAuthHeaders {
    pub ts: String,
    pub nonce: String,
    pub workspace_id: String,
    pub generation: String,
    pub sig: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedInternalRequest {
    pub workspace_id: WorkspaceId,
    pub generation: i64,
}

#[derive(Debug)]
struct NonceReplayCache {
    seen: HashSet<String>,
    order: VecDeque<(i64, String)>,
}

impl NonceReplayCache {
    fn new() -> Self {
        Self {
            seen: HashSet::new(),
            order: VecDeque::new(),
        }
    }

    fn insert_if_fresh(&mut self, now_ts: i64, nonce: String) -> bool {
        let cutoff = now_ts - NONCE_TTL_SECS;
        while let Some((ts, _)) = self.order.front() {
            if *ts >= cutoff {
                break;
            }
            if let Some((_, expired)) = self.order.pop_front() {
                self.seen.remove(&expired);
            }
        }
        if self.seen.contains(&nonce) {
            return false;
        }
        while self.order.len() >= MAX_NONCE_CACHE_ENTRIES {
            if let Some((_, oldest)) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(nonce.clone());
        self.order.push_back((now_ts, nonce));
        true
    }
}

/// Constant-time HMAC-SHA256 verifier with ±30s skew and bounded nonce replay rejection.
#[derive(Clone)]
pub struct MeshVerifier {
    secret: Option<SecretString>,
    nonces: Arc<Mutex<NonceReplayCache>>,
}

impl MeshVerifier {
    pub fn new(secret: Option<SecretString>) -> Self {
        Self {
            secret,
            nonces: Arc::new(Mutex::new(NonceReplayCache::new())),
        }
    }

    pub fn verify_headers(
        &self,
        method: &str,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<VerifiedInternalRequest, AppError> {
        let Some(ref secret) = self.secret else {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "internal mesh authentication disabled",
            ));
        };
        let ts_raw = header_str(headers, HDR_INTERNAL_TS)?;
        let nonce = header_str(headers, HDR_INTERNAL_NONCE)?;
        let sig_hex = header_str(headers, HDR_INTERNAL_SIG)?;
        let ws_raw = header_str(headers, HDR_INTERNAL_WORKSPACE_ID)?;
        let gen_raw = header_str(headers, HDR_INTERNAL_GENERATION)?;

        if nonce.is_empty() || nonce.len() > 64 || !nonce.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid internal nonce",
            ));
        }

        let ts: i64 = ts_raw
            .parse()
            .map_err(|_| AppError::new(ErrorCode::Unauthorized, "invalid internal timestamp"))?;
        let now = Utc::now().timestamp();
        if (now - ts).abs() > MAX_TS_SKEW_SECS {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "internal request timestamp expired",
            ));
        }

        let workspace_uuid: Uuid = ws_raw.parse().map_err(|_| {
            AppError::new(ErrorCode::Unauthorized, "invalid internal workspace header")
        })?;
        let generation: i64 = gen_raw.parse().map_err(|_| {
            AppError::new(
                ErrorCode::Unauthorized,
                "invalid internal generation header",
            )
        })?;

        let provided_sig = hex::decode(sig_hex).map_err(|_| {
            AppError::new(ErrorCode::Unauthorized, "invalid internal signature hex")
        })?;
        let body_hash = hex::encode(Sha256::digest(body));
        let expected_sig = compute_hmac_tag(
            secret.expose_secret().as_bytes(),
            method,
            path_and_query,
            ts_raw,
            nonce,
            ws_raw,
            gen_raw,
            &body_hash,
        )?;
        if provided_sig.len() != expected_sig.len()
            || !bool::from(provided_sig.ct_eq(&expected_sig))
        {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "invalid internal HMAC signature",
            ));
        }

        let fresh = {
            let mut guard = self
                .nonces
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert_if_fresh(now, nonce.to_owned())
        };
        if !fresh {
            return Err(AppError::new(
                ErrorCode::Unauthorized,
                "replayed internal nonce",
            ));
        }

        Ok(VerifiedInternalRequest {
            workspace_id: WorkspaceId::from(workspace_uuid),
            generation,
        })
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str, AppError> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .ok_or_else(|| AppError::new(ErrorCode::Unauthorized, format!("missing header {name}")))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_hmac_tag(
    secret: &[u8],
    method: &str,
    path_and_query: &str,
    ts: &str,
    nonce: &str,
    workspace_id: &str,
    generation: &str,
    body_hash_hex: &str,
) -> Result<[u8; 32], AppError> {
    let mut mac = HmacSha256::new_from_slice(secret).map_err(|err| {
        AppError::new(
            ErrorCode::InternalError,
            format!("invalid HMAC secret: {err}"),
        )
    })?;
    mac.update(method.as_bytes());
    mac.update(b"\n");
    mac.update(path_and_query.as_bytes());
    mac.update(b"\n");
    mac.update(ts.as_bytes());
    mac.update(b"\n");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(workspace_id.as_bytes());
    mac.update(b"\n");
    mac.update(generation.as_bytes());
    mac.update(b"\n");
    mac.update(body_hash_hex.as_bytes());

    let bytes = mac.finalize().into_bytes();
    let mut out = [0_u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use common::NodeId;
    use reqwest::header::HeaderValue;

    use super::*;

    #[test]
    fn verifier_rejects_bad_hmac_expired_ts_and_replayed_nonce() -> anyhow::Result<()> {
        let secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
        let client = MeshClient::new(Some(secret.clone()))?;
        let verifier = MeshVerifier::new(Some(secret));
        let ws = WorkspaceId::new_v4();
        let node = NodeId::new_v4();
        let path = format!("/internal/v1/nodes/{node}/rpc");
        let body = b"{}";

        let signed = client
            .sign("POST", &path, ws, 7, body)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let mut headers = HeaderMap::new();
        headers.insert(HDR_INTERNAL_TS, HeaderValue::from_str(&signed.ts)?);
        headers.insert(HDR_INTERNAL_NONCE, HeaderValue::from_str(&signed.nonce)?);
        headers.insert(HDR_INTERNAL_SIG, HeaderValue::from_str(&signed.sig)?);
        headers.insert(
            HDR_INTERNAL_WORKSPACE_ID,
            HeaderValue::from_str(&signed.workspace_id)?,
        );
        headers.insert(
            HDR_INTERNAL_GENERATION,
            HeaderValue::from_str(&signed.generation)?,
        );

        assert!(
            verifier
                .verify_headers("POST", &path, &headers, body)
                .is_ok()
        );
        assert!(
            verifier
                .verify_headers("POST", &path, &headers, body)
                .is_err()
        );

        let signed2 = client
            .sign("POST", &path, ws, 7, body)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let mut bad_sig_headers = HeaderMap::new();
        bad_sig_headers.insert(HDR_INTERNAL_TS, HeaderValue::from_str(&signed2.ts)?);
        bad_sig_headers.insert(HDR_INTERNAL_NONCE, HeaderValue::from_str(&signed2.nonce)?);
        bad_sig_headers.insert(
            HDR_INTERNAL_SIG,
            HeaderValue::from_static(
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        );
        bad_sig_headers.insert(
            HDR_INTERNAL_WORKSPACE_ID,
            HeaderValue::from_str(&signed2.workspace_id)?,
        );
        bad_sig_headers.insert(
            HDR_INTERNAL_GENERATION,
            HeaderValue::from_str(&signed2.generation)?,
        );
        assert!(
            verifier
                .verify_headers("POST", &path, &bad_sig_headers, body)
                .is_err()
        );
        Ok(())
    }
}
