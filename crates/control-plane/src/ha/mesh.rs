use core::fmt;
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::Utc;
use common::tunnel::{AgentCommand, RpcRequest};
use common::{ErrorCode, TunnelFrame, WorkspaceId};
use hmac::{Hmac, Mac};
use reqwest::header::HeaderMap;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use crate::error::AppError;

pub use super::mesh_client::MeshClient;

type HmacSha256 = Hmac<Sha256>;

pub const HDR_INTERNAL_TS: &str = "x-internal-ts";
pub const HDR_INTERNAL_NONCE: &str = "x-internal-nonce";
pub const HDR_INTERNAL_SIG: &str = "x-internal-sig";
pub const HDR_INTERNAL_WORKSPACE_ID: &str = "x-internal-workspace-id";
pub const HDR_INTERNAL_GENERATION: &str = "x-internal-generation";

const MAX_TS_SKEW_SECS: u64 = 30;
const NONCE_TTL_SECS: i64 = 65;
const MAX_NONCE_CACHE_ENTRIES: usize = 131_072;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalErrorPayload {
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalRpcRequest {
    pub cmd_frame_b64: String,
    pub timeout_ms: u64,
}

impl fmt::Debug for InternalRpcRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalRpcRequest")
            .field("cmd_frame_b64", &"[REDACTED]")
            .field("timeout_ms", &self.timeout_ms)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InternalStreamInit {
    pub cmd_frame_b64: String,
}

impl fmt::Debug for InternalStreamInit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InternalStreamInit")
            .field("cmd_frame_b64", &"[REDACTED]")
            .finish()
    }
}

pub(crate) fn encode_wire_cmd_b64(cmd: &AgentCommand) -> Result<String, AppError> {
    let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
        id: Uuid::nil(),
        cmd: cmd.clone(),
    })?;
    let raw = frame.encode()?;
    Ok(BASE64_STANDARD.encode(raw))
}

pub(crate) fn decode_wire_cmd_b64(encoded: &str) -> Result<AgentCommand, AppError> {
    let raw = BASE64_STANDARD.decode(encoded.as_bytes()).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid internal command frame base64: {err}"),
        )
    })?;
    let frame = TunnelFrame::decode(&raw)?;
    let req = frame.decode_rpc_request()?;
    Ok(req.cmd)
}

pub(crate) fn validate_internal_base_url(raw: &str) -> Result<Url, AppError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|err| {
        AppError::new(
            ErrorCode::InvalidInput,
            format!("invalid replica internal_url: {err}"),
        )
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must use http:// or https://",
        ));
    }
    if !parsed.has_authority() || parsed.host_str().is_none_or(str::is_empty) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must include a valid host",
        ));
    }
    if parsed.port() == Some(0) {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must not use port 0",
        ));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must not contain userinfo, query, or fragment",
        ));
    }
    if !parsed.path().is_empty() && parsed.path() != "/" {
        return Err(AppError::new(
            ErrorCode::InvalidInput,
            "replica internal_url must not include a path",
        ));
    }
    Ok(parsed)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonceCheck {
    Fresh,
    Replayed,
    CacheFull,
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

    fn insert_if_fresh(&mut self, now_ts: i64, nonce: String, max_entries: usize) -> NonceCheck {
        let cutoff = now_ts.saturating_sub(NONCE_TTL_SECS);
        while let Some((ts, _)) = self.order.front() {
            if *ts >= cutoff {
                break;
            }
            if let Some((_, expired)) = self.order.pop_front() {
                self.seen.remove(&expired);
            }
        }
        if self.seen.contains(&nonce) {
            return NonceCheck::Replayed;
        }
        if self.order.len() >= max_entries {
            return NonceCheck::CacheFull;
        }
        self.seen.insert(nonce.clone());
        self.order.push_back((now_ts, nonce));
        NonceCheck::Fresh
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
        if now.abs_diff(ts) > MAX_TS_SKEW_SECS {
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

        let outcome = {
            let mut guard = self
                .nonces
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert_if_fresh(now, nonce.to_owned(), MAX_NONCE_CACHE_ENTRIES)
        };
        match outcome {
            NonceCheck::Fresh => {}
            NonceCheck::Replayed => {
                return Err(AppError::new(
                    ErrorCode::Unauthorized,
                    "replayed internal nonce",
                ));
            }
            NonceCheck::CacheFull => {
                return Err(AppError::rate_limited(5));
            }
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

    fn headers_from_signed(s: &SignedAuthHeaders) -> anyhow::Result<HeaderMap> {
        let mut h = HeaderMap::new();
        for (k, v) in [
            (HDR_INTERNAL_TS, &s.ts),
            (HDR_INTERNAL_NONCE, &s.nonce),
            (HDR_INTERNAL_SIG, &s.sig),
            (HDR_INTERNAL_WORKSPACE_ID, &s.workspace_id),
            (HDR_INTERNAL_GENERATION, &s.generation),
        ] {
            h.insert(k, HeaderValue::from_str(v)?);
        }
        Ok(h)
    }

    #[test]
    fn verifier_rejects_bad_hmac_expired_ts_and_replayed_nonce() -> anyhow::Result<()> {
        let secret = SecretString::from("0123456789abcdef0123456789abcdef".to_owned());
        let client = MeshClient::new(Some(secret.clone()))?;
        let verifier = MeshVerifier::new(Some(secret));
        let (ws, node, body) = (WorkspaceId::new_v4(), NodeId::new_v4(), b"{}");
        let path = format!("/internal/v1/nodes/{node}/rpc");

        let signed = client
            .sign("POST", &path, ws, 7, body)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let headers = headers_from_signed(&signed)?;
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

        let mut bad_sig = headers_from_signed(
            &client
                .sign("POST", &path, ws, 7, body)
                .map_err(|e| anyhow::anyhow!("{e:?}"))?,
        )?;
        bad_sig.insert(
            HDR_INTERNAL_SIG,
            HeaderValue::from_static(
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        );
        assert!(
            verifier
                .verify_headers("POST", &path, &bad_sig, body)
                .is_err()
        );

        let mut min_ts = headers;
        min_ts.insert(
            HDR_INTERNAL_TS,
            HeaderValue::from_static("-9223372036854775808"),
        );
        let Err(err) = verifier.verify_headers("POST", &path, &min_ts, body) else {
            anyhow::bail!("expected Unauthorized for i64::MIN timestamp");
        };
        assert_eq!(err.code(), ErrorCode::Unauthorized);
        Ok(())
    }

    #[test]
    fn nonce_cache_enforces_65s_ttl_and_rejects_when_full_without_eviction() {
        let mut cache = NonceReplayCache::new();
        for (ts, nonce, expected) in [
            (1000, "skewed-nonce", NonceCheck::Fresh),
            (1064, "skewed-nonce", NonceCheck::Replayed),
            (1001, "live-2", NonceCheck::Fresh),
            (1002, "new-3", NonceCheck::CacheFull),
            (1002, "skewed-nonce", NonceCheck::Replayed),
            (1067, "after-ttl", NonceCheck::Fresh),
        ] {
            assert_eq!(cache.insert_if_fresh(ts, nonce.into(), 2), expected);
        }
    }

    #[test]
    fn wire_cmd_preserves_run_restore_secrets_and_validates_urls() -> anyhow::Result<()> {
        use common::{BackupDestKind, BackupDriver, BackupRunId, SecretRefName};
        let cmd = AgentCommand::RunRestore {
            run_id: BackupRunId::new_v4(),
            source_run_id: BackupRunId::new_v4(),
            driver: BackupDriver::Postgres,
            target_path_or_db: "db".into(),
            secret_ref: SecretRefName::parse("env:PG_DSN")?,
            dest_kind: BackupDestKind::S3Worm,
            artifact_uri: "s3://b/k".into(),
            dry_run: true,
            x25519_private_key: SecretString::from("AGE-SECRET-KEY-1TESTPRIVATEKEY"),
            presigned_get_url: Some(SecretString::from("https://s3.example.com/obj?sig=1")),
            expected_sha256_manifest: Some("a".repeat(64)),
        };
        assert!(serde_json::to_string(&cmd)?.contains("[REDACTED]"));
        let raw = encode_wire_cmd_b64(&cmd).map_err(|e| anyhow::anyhow!("{e:?}"))?;
        let AgentCommand::RunRestore {
            x25519_private_key: k,
            presigned_get_url: p,
            ..
        } = decode_wire_cmd_b64(&raw).map_err(|e| anyhow::anyhow!("{e:?}"))?
        else {
            anyhow::bail!("expected RunRestore");
        };
        assert_eq!(k.expose_secret(), "AGE-SECRET-KEY-1TESTPRIVATEKEY");
        assert_eq!(
            p.as_ref().map(ExposeSecret::expose_secret),
            Some("https://s3.example.com/obj?sig=1")
        );
        assert!(validate_internal_base_url("http://10.0.1.5:8081").is_ok());
        for bad in [
            "https://u:p@h:8081",
            "http://h:8081/p",
            "http://h:8081?q=1",
            "http://h:0",
            "ftp://h:8081",
        ] {
            assert!(validate_internal_base_url(bad).is_err(), "{bad}");
        }
        Ok(())
    }
}
