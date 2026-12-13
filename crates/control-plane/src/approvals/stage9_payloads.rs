//! Canonical 4-Eyes approval payload builders for Stage 9 high-risk mutations (`v13..v17`).
//!
//! Each builder outputs a deterministic `serde_json::Value` with canonical ordering of arrays
//! and explicit `null` fields so FE TypeScript and BE Rust compute identical SHA-256 digests.

use std::collections::BTreeMap;

use common::{
    BackupDestKind, BackupDriver, ClusterId, NodeId, PolicyId, SwarmNodeAvailability,
    SysctlKeyValue,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Canonical `host.sysctl_mutate` 4-Eyes payload (`entries` sorted ascending by trimmed `key`).
pub fn build_host_sysctl_apply_approval_payload(
    node_id: NodeId,
    entries: &[SysctlKeyValue],
    persist: bool,
) -> Value {
    let mut sorted: Vec<(&str, &str)> = entries
        .iter()
        .map(|e| (e.key.trim(), e.value.trim()))
        .collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    let canonical_entries: Vec<Value> = sorted
        .into_iter()
        .map(|(k, v)| json!({ "key": k, "value": v }))
        .collect();
    json!({
        "node_id": node_id,
        "entries": canonical_entries,
        "persist": persist,
    })
}

/// Canonical `swarm.node.availability` 4-Eyes payload.
pub fn build_swarm_node_availability_approval_payload(
    node_id: NodeId,
    target_node: &str,
    availability: SwarmNodeAvailability,
) -> Value {
    json!({
        "node_id": node_id,
        "target_node": target_node.trim(),
        "availability": availability,
    })
}

/// Canonical `automation.script_schedule.mutate` 4-Eyes payload
/// (`target_node_ids` sorted ascending by canonical UUID string, `script_sha256` lowercase hex).
pub fn build_script_schedule_mutate_approval_payload(
    template_id: Uuid,
    cron_enabled: bool,
    cron_expr: Option<&str>,
    target_node_ids: &[NodeId],
    script_sha256: &str,
) -> Value {
    let mut sorted_nodes: Vec<String> = target_node_ids.iter().map(ToString::to_string).collect();
    sorted_nodes.sort();
    sorted_nodes.dedup();
    json!({
        "template_id": template_id,
        "cron_enabled": cron_enabled,
        "cron_expr": cron_expr.map(str::trim),
        "target_node_ids": sorted_nodes,
        "script_sha256": script_sha256.trim().to_ascii_lowercase(),
    })
}

/// Computes length-prefixed SHA-256 over Secret entries for `k8s.secret.mutate` (`mode: "create"`),
/// matching `workloads::k8s_secrets::compute_entries_sha256` framing without storing plaintext.
pub fn compute_k8s_secret_create_entries_sha256(
    entries: &BTreeMap<String, Zeroizing<Vec<u8>>>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"k8sagents-k8s-secret-mutate-v1:");
    hasher.update(b"create\0");
    for (k, v) in entries {
        hasher.update((k.len() as u64).to_be_bytes());
        hasher.update(k.as_bytes());
        hasher.update((v.len() as u64).to_be_bytes());
        hasher.update(v.as_slice());
    }
    hasher.update(b":remove:");
    hex::encode(hasher.finalize())
}

/// Canonical `k8s.secret.mutate` 4-Eyes payload for Secret creation (`mode: "create"`).
pub fn build_k8s_secret_create_approval_payload(
    cluster_id: ClusterId,
    namespace: &str,
    name: &str,
    secret_type: &str,
    entries: &BTreeMap<String, Zeroizing<Vec<u8>>>,
) -> Value {
    let key_names: Vec<&str> = entries.keys().map(String::as_str).collect();
    let entries_sha256 = compute_k8s_secret_create_entries_sha256(entries);
    json!({
        "cluster_id": cluster_id,
        "namespace": namespace.trim(),
        "name": name.trim(),
        "secret_type": secret_type.trim(),
        "mode": "create",
        "entries_sha256": entries_sha256,
        "key_names": key_names,
    })
}

/// Canonical `backup_policy.etcd_mutate` 4-Eyes payload for creating/updating an `etcd` backup policy.
/// Binds `x25519_public_key` alongside target/destination parameters to prevent key substitution.
#[allow(clippy::too_many_arguments)]
pub fn build_backup_policy_etcd_upsert_approval_payload(
    node_id: NodeId,
    policy_id: Option<PolicyId>,
    name: &str,
    target_path_or_db: &str,
    secret_ref: &str,
    x25519_public_key: &str,
    dest_kind: BackupDestKind,
    dest_uri: &str,
    cron_expr: &str,
) -> Value {
    json!({
        "node_id": node_id,
        "policy_id": policy_id,
        "name": name.trim(),
        "driver": BackupDriver::Etcd,
        "target_path_or_db": target_path_or_db.trim(),
        "secret_ref": secret_ref.trim(),
        "x25519_public_key": x25519_public_key.trim().to_ascii_lowercase(),
        "dest_kind": dest_kind,
        "dest_uri": dest_uri.trim(),
        "cron_expr": cron_expr.trim(),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::approvals::canonical_payload_sha256;

    #[test]
    fn sysctl_and_script_schedule_builders_are_order_independent() {
        let n1 = NodeId::new_v4();
        let n2 = NodeId::new_v4();

        let p_a = build_host_sysctl_apply_approval_payload(
            n1,
            &[
                SysctlKeyValue {
                    key: "vm.swappiness".to_owned(),
                    value: "10".to_owned(),
                },
                SysctlKeyValue {
                    key: "net.core.somaxconn".to_owned(),
                    value: "4096".to_owned(),
                },
            ],
            true,
        );
        let p_b = build_host_sysctl_apply_approval_payload(
            n1,
            &[
                SysctlKeyValue {
                    key: "net.core.somaxconn".to_owned(),
                    value: "4096".to_owned(),
                },
                SysctlKeyValue {
                    key: "vm.swappiness".to_owned(),
                    value: "10".to_owned(),
                },
            ],
            true,
        );
        assert_eq!(
            canonical_payload_sha256(&p_a),
            canonical_payload_sha256(&p_b)
        );

        let tid = Uuid::new_v4();
        let sha = "a".repeat(64);
        let s_a = build_script_schedule_mutate_approval_payload(
            tid,
            true,
            Some("0 3 * * *"),
            &[n2, n1],
            &sha,
        );
        let s_b = build_script_schedule_mutate_approval_payload(
            tid,
            true,
            Some("0 3 * * *"),
            &[n1, n2],
            &sha,
        );
        assert_eq!(
            canonical_payload_sha256(&s_a),
            canonical_payload_sha256(&s_b)
        );
    }
}
