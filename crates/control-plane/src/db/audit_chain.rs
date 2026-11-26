//! Cryptographic `HMAC-SHA256` audit log hash-chain construction and contiguous verification.

use core::fmt;
use core::ops::Deref;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use common::{UserId, WorkspaceId};
use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::Sha256;
use sqlx::{Postgres, Row, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::AppConfig;
use crate::error::AppError;

type HmacSha256 = Hmac<Sha256>;

const AUDIT_CHAIN_DOMAIN: &[u8] = b"k8sagents-audit-chain-v1";
pub const AUDIT_CHAIN_GENESIS_HASH: &[u8] = &[0_u8];

/// Zeroizing 32-byte HMAC-SHA256 key used to seal workspace `audit_events` chains.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AuditChainKey([u8; 32]);

impl AuditChainKey {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn derive_from_config(cfg: &AppConfig) -> Self {
        Self(cfg.derive_audit_chain_key())
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Deref for AuditChainKey {
    type Target = [u8; 32];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Debug for AuditChainKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Summary returned by `GET /api/v1/audit/verify-chain`.
#[derive(Debug, Clone, Serialize)]
pub struct AuditChainVerification {
    pub workspace_id: WorkspaceId,
    pub verified: bool,
    pub checked_events: i64,
    pub last_seq: i64,
    pub broken_at_seq: Option<i64>,
    pub reason: Option<String>,
}

/// Inputs bound into the deterministic HMAC-SHA256 chain hash for each `audit_events` row.
pub struct AuditHashFields<'a> {
    pub workspace_id: WorkspaceId,
    pub chain_seq: i64,
    pub prev_hash: &'a [u8],
    pub occurred_at_micros: i64,
    pub actor_user_id: Option<UserId>,
    pub request_id: Option<Uuid>,
    pub step_up: bool,
    pub action: &'a str,
    pub target_type: &'a str,
    pub target_id: &'a str,
    pub metadata: &'a serde_json::Value,
    pub ip_addr: Option<IpAddr>,
}

/// Computes `HMAC-SHA256(chain_key, framed_fields)` covering chain sequence, previous hash, and payload.
pub fn compute_audit_entry_hash(chain_key: &[u8; 32], fields: &AuditHashFields<'_>) -> [u8; 32] {
    let mut mac = match HmacSha256::new_from_slice(chain_key) {
        Ok(m) => m,
        Err(_) => unreachable!("HMAC-SHA256 accepts any 32-byte key"),
    };
    mac.update(AUDIT_CHAIN_DOMAIN);
    mac.update(fields.workspace_id.as_uuid().as_bytes());
    mac.update(&fields.chain_seq.to_be_bytes());
    update_framed_bytes(&mut mac, fields.prev_hash);
    mac.update(&fields.occurred_at_micros.to_be_bytes());
    update_opt_uuid(&mut mac, fields.actor_user_id.map(Uuid::from));
    update_opt_uuid(&mut mac, fields.request_id);
    mac.update(&[u8::from(fields.step_up)]);
    update_framed_str(&mut mac, fields.action);
    update_framed_str(&mut mac, fields.target_type);
    update_framed_str(&mut mac, fields.target_id);
    let canon_meta = canonical_json_bytes(fields.metadata);
    update_framed_bytes(&mut mac, &canon_meta);
    let ip_str = fields.ip_addr.map(|ip| ip.to_string());
    update_framed_str(&mut mac, ip_str.as_deref().unwrap_or(""));
    mac.finalize().into_bytes().into()
}

fn update_framed_str(mac: &mut HmacSha256, val: &str) {
    update_framed_bytes(mac, val.as_bytes());
}

fn update_framed_bytes(mac: &mut HmacSha256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    mac.update(&len.to_be_bytes());
    mac.update(bytes);
}

fn update_opt_uuid(mac: &mut HmacSha256, val: Option<Uuid>) {
    match val {
        Some(id) => {
            mac.update(&[1_u8]);
            mac.update(id.as_bytes());
        }
        None => mac.update(&[0_u8]),
    }
}

fn canonical_json_bytes(val: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec())
}

/// Verifies contiguous `chain_seq`, `prev_hash`, `entry_hash` HMACs, and final `audit_chain_state`.
pub async fn verify_workspace_audit_chain(
    tx: &mut Transaction<'_, Postgres>,
    chain_key: &[u8; 32],
    workspace_id: WorkspaceId,
) -> Result<AuditChainVerification, AppError> {
    let state_row =
        sqlx::query("SELECT last_seq, last_hash FROM audit_chain_state WHERE workspace_id = $1")
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

    let (state_last_seq, state_last_hash) = match state_row {
        Some(r) => (
            r.try_get::<i64, _>("last_seq")?,
            r.try_get::<Vec<u8>, _>("last_hash")?,
        ),
        None => (0_i64, AUDIT_CHAIN_GENESIS_HASH.to_vec()),
    };

    let rows = sqlx::query(
        "SELECT chain_seq, prev_hash, entry_hash, actor_user_id, request_id, step_up, \
                action, target_type, target_id, metadata, host(ip_addr) AS ip_str, occurred_at \
         FROM audit_events \
         WHERE workspace_id = $1 AND chain_seq IS NOT NULL \
         ORDER BY chain_seq ASC",
    )
    .bind(workspace_id.as_uuid())
    .fetch_all(&mut **tx)
    .await?;

    if rows.is_empty() && state_last_seq == 0 {
        return Ok(AuditChainVerification {
            workspace_id,
            verified: true,
            checked_events: 0,
            last_seq: 0,
            broken_at_seq: None,
            reason: None,
        });
    }
    let Some(first_row) = rows.first() else {
        return Ok(broken_report(
            workspace_id,
            0,
            state_last_seq,
            state_last_seq,
            "audit_chain_state diverges from tail audit event",
        ));
    };

    let first_seq = first_row
        .try_get::<Option<i64>, _>("chain_seq")?
        .unwrap_or(0);
    if first_seq < 1 {
        return Ok(broken_report(
            workspace_id,
            0,
            state_last_seq,
            first_seq,
            "invalid starting audit chain_seq",
        ));
    }
    let Some(first_prev) = first_row.try_get::<Option<Vec<u8>>, _>("prev_hash")? else {
        return Ok(broken_report(
            workspace_id,
            0,
            state_last_seq,
            first_seq,
            "missing prev_hash on audit event",
        ));
    };
    let mut expected_prev = if first_seq == 1 {
        if !bool::from(first_prev.as_slice().ct_eq(AUDIT_CHAIN_GENESIS_HASH)) {
            return Ok(broken_report(
                workspace_id,
                0,
                state_last_seq,
                1,
                "prev_hash mismatch against genesis hash",
            ));
        }
        AUDIT_CHAIN_GENESIS_HASH.to_vec()
    } else {
        // Older monthly partitions may have been pruned; anchor on the retained partition head.
        if first_prev.len() != 32 {
            return Ok(broken_report(
                workspace_id,
                0,
                state_last_seq,
                first_seq,
                "invalid prev_hash length on retained partition head",
            ));
        }
        first_prev
    };

    let mut last_verified_seq = 0_i64;
    let mut checked = 0_i64;
    for (expected_seq, row) in (first_seq..).zip(rows.iter()) {
        let chain_seq: Option<i64> = row.try_get("chain_seq")?;
        let prev_hash: Option<Vec<u8>> = row.try_get("prev_hash")?;
        let entry_hash: Option<Vec<u8>> = row.try_get("entry_hash")?;
        if chain_seq != Some(expected_seq) {
            return Ok(broken_report(
                workspace_id,
                checked,
                state_last_seq,
                chain_seq.unwrap_or(expected_seq),
                "non-contiguous or missing audit chain_seq",
            ));
        }
        let Some(ref actual_prev) = prev_hash else {
            return Ok(broken_report(
                workspace_id,
                checked,
                state_last_seq,
                expected_seq,
                "missing prev_hash on audit event",
            ));
        };
        if !bool::from(actual_prev.as_slice().ct_eq(expected_prev.as_slice())) {
            return Ok(broken_report(
                workspace_id,
                checked,
                state_last_seq,
                expected_seq,
                "prev_hash mismatch against predecessor entry_hash",
            ));
        }
        let Some(ref actual_entry) = entry_hash else {
            return Ok(broken_report(
                workspace_id,
                checked,
                state_last_seq,
                expected_seq,
                "missing entry_hash on audit event",
            ));
        };

        let actor_uuid: Option<Uuid> = row.try_get("actor_user_id")?;
        let request_id: Option<Uuid> = row.try_get("request_id")?;
        let step_up: bool = row.try_get("step_up")?;
        let action: String = row.try_get("action")?;
        let target_type: String = row.try_get("target_type")?;
        let target_id: String = row.try_get("target_id")?;
        let metadata: sqlx::types::Json<serde_json::Value> = row.try_get("metadata")?;
        let ip_str: Option<String> = row.try_get("ip_str")?;
        let ip_addr = ip_str.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
        let occurred_at: DateTime<Utc> = row.try_get("occurred_at")?;

        let expected_hash = compute_audit_entry_hash(
            chain_key,
            &AuditHashFields {
                workspace_id,
                chain_seq: expected_seq,
                prev_hash: actual_prev,
                occurred_at_micros: occurred_at.timestamp_micros(),
                actor_user_id: actor_uuid.map(UserId::from_uuid),
                request_id,
                step_up,
                action: &action,
                target_type: &target_type,
                target_id: &target_id,
                metadata: &metadata.0,
                ip_addr,
            },
        );
        if !bool::from(actual_entry.as_slice().ct_eq(&expected_hash)) {
            return Ok(broken_report(
                workspace_id,
                checked,
                state_last_seq,
                expected_seq,
                "entry_hash HMAC verification failed",
            ));
        }
        expected_prev = expected_hash.to_vec();
        last_verified_seq = expected_seq;
        checked += 1;
    }

    if last_verified_seq != state_last_seq
        || !bool::from(expected_prev.as_slice().ct_eq(state_last_hash.as_slice()))
    {
        return Ok(broken_report(
            workspace_id,
            checked,
            state_last_seq,
            state_last_seq.max(last_verified_seq),
            "audit_chain_state diverges from tail audit event",
        ));
    }

    Ok(AuditChainVerification {
        workspace_id,
        verified: true,
        checked_events: checked,
        last_seq: state_last_seq,
        broken_at_seq: None,
        reason: None,
    })
}

fn broken_report(
    workspace_id: WorkspaceId,
    checked_events: i64,
    last_seq: i64,
    seq: i64,
    reason: &str,
) -> AuditChainVerification {
    AuditChainVerification {
        workspace_id,
        verified: false,
        checked_events,
        last_seq,
        broken_at_seq: Some(seq),
        reason: Some(reason.to_owned()),
    }
}
