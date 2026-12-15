//! Zero-Trust per-RPC Ed25519 command signing, active capability lease attachment,
//! and ephemeral X25519 vault secret sealing for outbound agent RPCs.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use common::{
    AgentCommand, DbConnectionCredentials, ErrorCode, NodeId, NodeLeaseCapability, RpcAuthClaims,
    SealedSecretEnvelope, SecretRefName, SignedCapabilityLeaseWire, SignedRpcAuth, WorkspaceId,
    compute_rpc_cmd_digest, seal_secret_for_agent, sign_rpc_auth,
};
use ed25519_dalek::SigningKey;
use secrecy::ExposeSecret;
use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::EnvelopeCipher;
use crate::db::begin_workspace_tx;
use crate::error::AppError;

const RPC_AUTH_TTL_MS: i64 = 120_000;

/// Canonical AES-256-GCM AAD string binding a `vault_secrets` ciphertext to `(workspace_id, secret_id)`.
pub fn vault_secret_aad(workspace_id: WorkspaceId, secret_id: Uuid) -> String {
    format!("vault_secret:{workspace_id}:{secret_id}")
}

/// Stateful per-replica RPC signer wiring deterministic Ed25519 keys, shared PG16 `rpc_auth_seq`
/// anti-replay sequencing, PG16 active leases, and ephemeral X25519 vault sealing into `TunnelHub`.
pub struct TunnelRpcSigner {
    pool: PgPool,
    crypto: Arc<EnvelopeCipher>,
    signing_key: Arc<SigningKey>,
}

impl TunnelRpcSigner {
    pub(crate) fn new(
        pool: PgPool,
        crypto: Arc<EnvelopeCipher>,
        signing_key: Arc<SigningKey>,
    ) -> Self {
        Self {
            pool,
            crypto,
            signing_key,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test(
        pool: PgPool,
        crypto: Arc<EnvelopeCipher>,
        signing_key: Arc<SigningKey>,
    ) -> Self {
        Self::new(pool, crypto, signing_key)
    }

    #[cfg(any(test, feature = "test-support"))]
    pub async fn sign_command_for_test(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: &AgentCommand,
    ) -> Result<SignedRpcAuth, AppError> {
        self.sign_command(workspace_id, node_id, cmd).await
    }

    /// Signs `cmd` for `(workspace_id, node_id)`, allocating an HA-monotonic `rpc_seq` from
    /// PG16 `rpc_auth_seq`, attaching any active non-revoked/non-expired capability lease, and
    /// sealing any referenced `vault:<uuid>` secrets strictly outside DB TXs.
    pub(crate) async fn sign_command(
        &self,
        workspace_id: WorkspaceId,
        node_id: NodeId,
        cmd: &AgentCommand,
    ) -> Result<SignedRpcAuth, AppError> {
        let (cmd_kind, cmd_sha256) = compute_rpc_cmd_digest(cmd)?;
        let vault_refs = extract_vault_secret_refs(cmd);

        // Short workspace RLS transaction: allocate shared HA sequence + read active lease +
        // (if needed) node X25519 key & vault blobs. Strictly committed BEFORE decryption,
        // X25519 sealing, or tunnel network I/O.
        let mut tx = begin_workspace_tx(&self.pool, workspace_id).await?;

        let rpc_seq_i64: i64 = sqlx::query_scalar("SELECT nextval('rpc_auth_seq')::bigint")
            .fetch_one(&mut *tx)
            .await?;
        let rpc_seq = u64::try_from(rpc_seq_i64).map_err(|_| {
            AppError::new(
                ErrorCode::InternalError,
                "corrupt non-positive rpc_auth_seq value",
            )
        })?;

        let active_lease_row = sqlx::query(
            "SELECT id, capabilities, issued_at, expires_at, lease_seq, signature_hex \
             FROM node_capability_leases \
             WHERE workspace_id = $1 AND node_id = $2 \
               AND revoked_at IS NULL AND expires_at > now() \
             ORDER BY lease_seq DESC \
             LIMIT 1",
        )
        .bind(workspace_id.as_uuid())
        .bind(node_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let mut agent_x25519_pub: Option<String> = None;
        let mut encrypted_secrets: HashMap<Uuid, (Vec<u8>, Option<Uuid>)> = HashMap::new();

        if !vault_refs.is_empty() {
            agent_x25519_pub = sqlx::query_scalar::<_, Option<String>>(
                "SELECT agent_x25519_pubkey_hex FROM nodes WHERE id = $1 AND workspace_id = $2",
            )
            .bind(node_id.as_uuid())
            .bind(workspace_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?
            .flatten();

            let secret_ids: Vec<Uuid> = vault_refs.iter().map(|(_, id)| *id).collect();
            let rows = sqlx::query(
                "SELECT id, ciphertext, scoped_node_id \
                 FROM vault_secrets \
                 WHERE workspace_id = $1 AND id = ANY($2)",
            )
            .bind(workspace_id.as_uuid())
            .bind(&secret_ids)
            .fetch_all(&mut *tx)
            .await?;
            for row in rows {
                let id: Uuid = row.try_get("id")?;
                let ciphertext: Vec<u8> = row.try_get("ciphertext")?;
                let scoped_node_id: Option<Uuid> = row.try_get("scoped_node_id")?;
                encrypted_secrets.insert(id, (ciphertext, scoped_node_id));
            }
        }
        tx.commit().await?;

        let lease = match active_lease_row {
            Some(row) => {
                let lease_id: Uuid = row.try_get("id")?;
                let raw_caps: Vec<String> = row.try_get("capabilities")?;
                let mut capabilities = Vec::with_capacity(raw_caps.len());
                for raw in raw_caps {
                    capabilities.push(raw.parse::<NodeLeaseCapability>()?);
                }
                let issued_at: DateTime<Utc> = row.try_get("issued_at")?;
                let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
                let lease_seq_i64: i64 = row.try_get("lease_seq")?;
                let lease_seq = u64::try_from(lease_seq_i64).map_err(|_| {
                    AppError::new(
                        ErrorCode::InternalError,
                        "corrupt negative lease_seq in node_capability_leases",
                    )
                })?;
                let cp_ed25519_sig_hex: String = row.try_get("signature_hex")?;
                Some(SignedCapabilityLeaseWire {
                    lease_id,
                    workspace_id,
                    node_id,
                    capabilities,
                    issued_at_ms: issued_at.timestamp_millis(),
                    expires_at_ms: expires_at.timestamp_millis(),
                    lease_seq,
                    cp_ed25519_sig_hex,
                })
            }
            None => None,
        };

        let mut sealed_secrets: BTreeMap<String, SealedSecretEnvelope> = BTreeMap::new();
        if !vault_refs.is_empty() {
            let pub_hex = agent_x25519_pub.ok_or_else(|| {
                AppError::new(
                    ErrorCode::UnprocessableEntity,
                    "target edge agent has not published an X25519 sealing key yet; reconnect agent before using vault secrets",
                )
            })?;

            for (secret_ref, secret_id) in vault_refs {
                let Some((ciphertext, scoped_node_id)) = encrypted_secrets.get(&secret_id) else {
                    return Err(AppError::new(
                        ErrorCode::NotFound,
                        format!("vault secret '{secret_ref}' not found in workspace"),
                    ));
                };
                if let Some(allowed_node) = scoped_node_id
                    && *allowed_node != node_id.as_uuid()
                {
                    return Err(AppError::new(
                        ErrorCode::Forbidden,
                        format!(
                            "vault secret '{secret_ref}' is scoped to a different host node and cannot be sealed for this target"
                        ),
                    ));
                }

                let aad = vault_secret_aad(workspace_id, secret_id);
                let plain_bytes = self.crypto.decrypt(workspace_id, &aad, ciphertext).await?;
                let plain_str =
                    Zeroizing::new(String::from_utf8(plain_bytes.to_vec()).map_err(|_| {
                        AppError::new(
                            ErrorCode::InternalError,
                            "decrypted vault secret payload is not valid UTF-8",
                        )
                    })?);
                let envelope =
                    seal_secret_for_agent(&pub_hex, node_id, &secret_ref, plain_str.as_str())?;
                sealed_secrets.insert(secret_ref, envelope);
            }
        }

        let issued_at_ms = Utc::now().timestamp_millis();
        let expires_at_ms = issued_at_ms + RPC_AUTH_TTL_MS;
        let claims = RpcAuthClaims {
            workspace_id,
            node_id,
            issued_at_ms,
            expires_at_ms,
            rpc_seq,
            cmd_kind,
            cmd_sha256,
            lease,
            sealed_secrets,
        };
        sign_rpc_auth(&self.signing_key, claims).map_err(AppError::from)
    }
}

fn push_secret_ref(out: &mut Vec<(String, Uuid)>, sref: &SecretRefName) {
    if let Some(id) = sref.vault_secret_id() {
        let canonical = sref.as_str().to_owned();
        if !out.iter().any(|(_, existing)| *existing == id) {
            out.push((canonical, id));
        }
    }
}

fn push_db_creds(out: &mut Vec<(String, Uuid)>, creds: &DbConnectionCredentials) {
    if let Some(ref pw) = creds.password {
        let trimmed = pw.expose_secret().trim();
        if trimmed.starts_with("vault:")
            && let Ok(sref) = SecretRefName::parse(trimmed)
        {
            push_secret_ref(out, &sref);
        }
    }
}

/// Collects deduplicated `(canonical_secret_ref, vault_secret_uuid)` tuples referenced by `cmd`.
pub(crate) fn extract_vault_secret_refs(cmd: &AgentCommand) -> Vec<(String, Uuid)> {
    let mut out = Vec::new();
    match cmd {
        AgentCommand::RunBackup { secret_ref, .. }
        | AgentCommand::RunRestore { secret_ref, .. } => push_secret_ref(&mut out, secret_ref),
        AgentCommand::InspectPgReplication(req) => push_secret_ref(&mut out, &req.dsn_secret_ref),
        AgentCommand::PromotePgStandby(req) => push_secret_ref(&mut out, &req.dsn_secret_ref),
        AgentCommand::DbInspect(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbQuery(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbDumpPrepare(req) | AgentCommand::StreamDbDump(req) => {
            push_db_creds(&mut out, &req.credentials)
        }
        AgentCommand::DbListTables(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbInspectTable(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbListActivity(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbSignalSession(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbRestoreBegin(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbExplain(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::DbInspectLocks(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::RedisBrowseKeys(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::RedisGetKey(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::RedisMutateKey(req) => push_db_creds(&mut out, &req.credentials),
        AgentCommand::RedisInspectDiagnostics(req) => push_db_creds(&mut out, &req.credentials),
        _ => {}
    }
    out
}
