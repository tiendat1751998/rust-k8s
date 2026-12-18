//! Canonical 4-Eyes approval payload builders for Stage 10 Zero-SSH high-risk mutations (`v18..v20`).
//!
//! Each builder outputs a deterministic `serde_json::Value` with canonical array ordering so FE TypeScript
//! and BE Rust compute byte-identical UTF-8 sorted JSON and SHA-256 digests.

use std::collections::BTreeSet;

use common::{
    HostSecurityHardeningRequest, K8sRemediationAction, NodeId, NodeLeaseCapability, NodeLeaseMode,
};
use serde_json::{Value, json};

/// Canonical `host.capability_lease.grant` 4-Eyes payload (`v18_node_capability_lease_grant`).
/// Deduplicates and sorts `capabilities` ascending by canonical UTF-8 `snake_case` name.
pub fn build_node_capability_lease_grant_approval_payload(
    node_id: NodeId,
    capabilities: &[NodeLeaseCapability],
    lease_mode: NodeLeaseMode,
    ttl_secs: u64,
    reason: &str,
) -> Value {
    let sorted_caps: Vec<&'static str> = capabilities
        .iter()
        .map(|cap| cap.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    json!({
        "node_id": node_id,
        "capabilities": sorted_caps,
        "lease_mode": lease_mode,
        "ttl_secs": ttl_secs,
        "reason": reason.trim(),
    })
}

/// Canonical `host.k8s_rescue.etcd_recover` 4-Eyes payload (`v19_k8s_etcd_corrupt_recovery`).
pub fn build_k8s_etcd_recover_approval_payload(
    node_id: NodeId,
    allow_clean_rebootstrap_on_unrecoverable: bool,
) -> Value {
    let action = K8sRemediationAction::RepairEtcdDataDir {
        allow_clean_rebootstrap_on_unrecoverable,
    };
    json!({
        "node_id": node_id,
        "action": action,
    })
}

/// Canonical `host.security_hardening.apply` 4-Eyes payload (`v20_host_security_hardening_apply` & `v21_host_security_hardening_v2_apply`).
/// Stage 11 v2 booleans are inserted ONLY when `true` so Stage 10 `v20` digests remain 100% byte-identical.
pub fn build_host_security_hardening_approval_payload(
    node_id: NodeId,
    req: &HostSecurityHardeningRequest,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("node_id".to_owned(), json!(node_id));
    map.insert("dry_run".to_owned(), json!(req.dry_run));
    map.insert(
        "close_docker_tcp_2375".to_owned(),
        json!(req.close_docker_tcp_2375),
    );
    map.insert(
        "restrict_redis_6379_to_local_and_lan".to_owned(),
        json!(req.restrict_redis_6379_to_local_and_lan),
    );
    map.insert(
        "ensure_lan_safe_host_firewall".to_owned(),
        json!(req.ensure_lan_safe_host_firewall),
    );
    if req.lock_down_exposed_internal_services {
        map.insert(
            "lock_down_exposed_internal_services".to_owned(),
            json!(true),
        );
    }
    if req.restrict_k8s_control_ports_to_lan {
        map.insert("restrict_k8s_control_ports_to_lan".to_owned(), json!(true));
    }
    if req.throttle_ssh_port_22_bruteforce {
        map.insert("throttle_ssh_port_22_bruteforce".to_owned(), json!(true));
    }
    Value::Object(map)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::approvals::canonical_payload_sha256;

    #[test]
    fn stage10_builders_are_canonical_and_tamper_sensitive() {
        let node = NodeId::new_v4();

        let lease_a = build_node_capability_lease_grant_approval_payload(
            node,
            &[
                NodeLeaseCapability::SysctlWrite,
                NodeLeaseCapability::FirewallAndHardening,
                NodeLeaseCapability::SysctlWrite,
            ],
            NodeLeaseMode::Jit,
            900,
            "  incident triage  ",
        );
        let lease_b = build_node_capability_lease_grant_approval_payload(
            node,
            &[
                NodeLeaseCapability::FirewallAndHardening,
                NodeLeaseCapability::SysctlWrite,
            ],
            NodeLeaseMode::Jit,
            900,
            "incident triage",
        );
        let lease_tampered = build_node_capability_lease_grant_approval_payload(
            node,
            &[
                NodeLeaseCapability::FirewallAndHardening,
                NodeLeaseCapability::SysctlWrite,
            ],
            NodeLeaseMode::WorkspaceManaged,
            900,
            "incident triage",
        );
        assert_eq!(
            canonical_payload_sha256(&lease_a),
            canonical_payload_sha256(&lease_b)
        );
        assert_ne!(
            canonical_payload_sha256(&lease_a),
            canonical_payload_sha256(&lease_tampered)
        );

        let etcd_safe = build_k8s_etcd_recover_approval_payload(node, false);
        let etcd_rebootstrap = build_k8s_etcd_recover_approval_payload(node, true);
        assert_ne!(
            canonical_payload_sha256(&etcd_safe),
            canonical_payload_sha256(&etcd_rebootstrap)
        );

        let hard_a = build_host_security_hardening_approval_payload(
            node,
            &HostSecurityHardeningRequest {
                dry_run: false,
                close_docker_tcp_2375: true,
                restrict_redis_6379_to_local_and_lan: true,
                ensure_lan_safe_host_firewall: true,
                ..Default::default()
            },
        );
        let hard_b = build_host_security_hardening_approval_payload(
            node,
            &HostSecurityHardeningRequest {
                dry_run: true,
                close_docker_tcp_2375: true,
                restrict_redis_6379_to_local_and_lan: true,
                ensure_lan_safe_host_firewall: true,
                ..Default::default()
            },
        );
        let hard_v2 = build_host_security_hardening_approval_payload(
            node,
            &HostSecurityHardeningRequest {
                dry_run: false,
                close_docker_tcp_2375: true,
                restrict_redis_6379_to_local_and_lan: true,
                ensure_lan_safe_host_firewall: true,
                lock_down_exposed_internal_services: true,
                restrict_k8s_control_ports_to_lan: true,
                throttle_ssh_port_22_bruteforce: true,
            },
        );
        assert_ne!(
            canonical_payload_sha256(&hard_a),
            canonical_payload_sha256(&hard_b)
        );
        assert_ne!(
            canonical_payload_sha256(&hard_a),
            canonical_payload_sha256(&hard_v2)
        );
    }
}
