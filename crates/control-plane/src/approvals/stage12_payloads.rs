//! Canonical 4-Eyes approval payload builders for Stage 12 DevSecOps high-risk mutations (`v22`).
//!
//! Each builder outputs a deterministic `serde_json::Value` with canonical key ordering so FE TypeScript
//! and BE Rust compute byte-identical UTF-8 sorted JSON and SHA-256 digests.

#![forbid(unsafe_code)]

use std::net::IpAddr;

use common::{IpBanAction, NodeId, normalize_ip_addr};
use serde_json::{Value, json};

/// Canonical `host.secops.ip_banlist.mutate` 4-Eyes payload (`v22_host_secops_ip_banlist_mutate`).
/// Normalizes IPv4-mapped IPv6 addresses to IPv4 and trims optional reason (`None` / blank -> `null`).
pub fn build_host_ip_banlist_approval_payload(
    node_id: NodeId,
    action: IpBanAction,
    ip: IpAddr,
    ttl_secs: Option<u32>,
    reason: Option<&str>,
) -> Value {
    let normalized_ip = normalize_ip_addr(ip);
    let clean_reason = reason.map(str::trim).filter(|s| !s.is_empty());
    json!({
        "action": action,
        "ip": normalized_ip.to_string(),
        "node_id": node_id,
        "reason": clean_reason,
        "ttl_secs": ttl_secs,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::approvals::canonical_payload_sha256;

    #[test]
    fn stage12_ip_banlist_builder_is_canonical_and_tamper_sensitive() {
        let node: NodeId = "11111111-1111-4111-8111-111111111101".parse().unwrap();
        let ipv4: IpAddr = "198.51.100.77".parse().unwrap();
        let mapped_v6: IpAddr = "::ffff:198.51.100.77".parse().unwrap();

        let p_v4 = build_host_ip_banlist_approval_payload(
            node,
            IpBanAction::Ban,
            ipv4,
            Some(86_400),
            Some("  SSH brute-force threshold exceeded  "),
        );
        let p_mapped = build_host_ip_banlist_approval_payload(
            node,
            IpBanAction::Ban,
            mapped_v6,
            Some(86_400),
            Some("SSH brute-force threshold exceeded"),
        );
        assert_eq!(
            serde_json::to_string(&p_v4).unwrap(),
            r#"{"action":"ban","ip":"198.51.100.77","node_id":"11111111-1111-4111-8111-111111111101","reason":"SSH brute-force threshold exceeded","ttl_secs":86400}"#
        );
        assert_eq!(
            canonical_payload_sha256(&p_v4),
            canonical_payload_sha256(&p_mapped)
        );

        let p_unban =
            build_host_ip_banlist_approval_payload(node, IpBanAction::Unban, ipv4, None, Some(" "));
        assert_eq!(
            serde_json::to_string(&p_unban).unwrap(),
            r#"{"action":"unban","ip":"198.51.100.77","node_id":"11111111-1111-4111-8111-111111111101","reason":null,"ttl_secs":null}"#
        );
        assert_ne!(
            canonical_payload_sha256(&p_v4),
            canonical_payload_sha256(&p_unban)
        );
    }
}
