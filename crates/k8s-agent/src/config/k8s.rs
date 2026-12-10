//! Kubernetes API NAT-relay environment parsing and CIDR allowlist validation for `k8s-agent`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{bail, ensure};
use common::IpCidr;

pub const DEFAULT_K8S_SA_DIR: &str = "/var/run/secrets/kubernetes.io/serviceaccount";

const FORBIDDEN_IPV4_CIDRS: [(Ipv4Addr, u8, &str); 2] = [
    (Ipv4Addr::new(127, 0, 0, 0), 8, "loopback 127.0.0.0/8"),
    (
        Ipv4Addr::new(169, 254, 0, 0),
        16,
        "link-local/IMDS 169.254.0.0/16",
    ),
];

const FORBIDDEN_IPV6_CIDRS: [(Ipv6Addr, u8, &str); 7] = [
    (Ipv6Addr::LOCALHOST, 128, "loopback ::1/128"),
    (
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0),
        10,
        "link-local fe80::/10",
    ),
    (
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0),
        7,
        "ULA/IMDS fc00::/7",
    ),
    (
        Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0),
        96,
        "NAT64 well-known 64:ff9b::/96",
    ),
    (
        Ipv6Addr::new(0x0064, 0xff9b, 0x0001, 0, 0, 0, 0, 0),
        48,
        "NAT64 local 64:ff9b:1::/48",
    ),
    (
        Ipv6Addr::new(0x2001, 0x0000, 0, 0, 0, 0, 0, 0),
        32,
        "Teredo 2001::/32",
    ),
    (
        Ipv6Addr::new(0x2002, 0, 0, 0, 0, 0, 0, 0),
        16,
        "6to4 2002::/16",
    ),
];

/// Parses comma-separated `AGENT_K8S_ALLOW_CIDRS` entries (empty = fail-closed) and rejects any overlap with loopback/link-local/IMDS/ULA.
pub(crate) fn parse_k8s_allow_cidrs(raw: Option<String>) -> anyhow::Result<Vec<IpCidr>> {
    parse_cidr_allowlist(raw, "AGENT_K8S_ALLOW_CIDRS", false)
}

/// Parses a comma-separated CIDR allowlist, rejecting IMDS/link-local/ULA overlap (and loopback unless `allow_loopback`).
pub(crate) fn parse_cidr_allowlist(
    raw: Option<String>,
    var_name: &str,
    allow_loopback: bool,
) -> anyhow::Result<Vec<IpCidr>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in val.split(',') {
        let trimmed = entry.trim();
        ensure!(!trimmed.is_empty(), "{var_name} contains empty list entry");
        let cidr = IpCidr::parse(trimmed)
            .map_err(|err| anyhow::anyhow!("invalid CIDR `{trimmed}` in {var_name}: {err}"))?;
        if let Some(reason) = overlapping_forbidden_cidr_reason(cidr, allow_loopback) {
            bail!("{var_name} CIDR `{cidr}` overlaps forbidden {reason}");
        }
        out.push(cidr);
    }
    Ok(out)
}

fn overlapping_forbidden_cidr_reason(cand: IpCidr, allow_loopback: bool) -> Option<&'static str> {
    match cand.addr {
        IpAddr::V4(v4) => check_ipv4_overlap(v4, cand.prefix_len, allow_loopback),
        IpAddr::V6(v6) => {
            for (f_net, f_len, label) in FORBIDDEN_IPV6_CIDRS {
                if allow_loopback && f_net == Ipv6Addr::LOCALHOST {
                    continue;
                }
                if ipv6_cidrs_overlap(v6, cand.prefix_len, f_net, f_len) {
                    return Some(label);
                }
            }
            // Deprecated IPv4-compatible / unspecified ::/96 (permit ONLY exact ::1/128 when allow_loopback).
            let is_exact_v6_loopback =
                allow_loopback && v6 == Ipv6Addr::LOCALHOST && cand.prefix_len == 128;
            if !is_exact_v6_loopback
                && ipv6_cidrs_overlap(v6, cand.prefix_len, Ipv6Addr::UNSPECIFIED, 96)
            {
                return Some("unspecified/IPv4-compatible ::/96");
            }
            let mapped_prefix = Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0);
            if cand.prefix_len <= 96 && ipv6_cidrs_overlap(v6, cand.prefix_len, mapped_prefix, 96) {
                return Some("IPv4-mapped loopback/IMDS ::ffff:0:0/96");
            }
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                let v4_len = cand.prefix_len.saturating_sub(96);
                if let Some(reason) = check_ipv4_overlap(mapped_v4, v4_len, allow_loopback) {
                    return Some(reason);
                }
            }
            let siit_prefix = Ipv6Addr::new(0, 0, 0, 0, 0xffff, 0, 0, 0);
            if ipv6_cidrs_overlap(v6, cand.prefix_len, siit_prefix, 96) {
                return Some("SIIT IPv4-translated ::ffff:0:0:0/96");
            }
            None
        }
    }
}

fn check_ipv4_overlap(cand: Ipv4Addr, cand_len: u8, allow_loopback: bool) -> Option<&'static str> {
    for (f_net, f_len, label) in FORBIDDEN_IPV4_CIDRS {
        if allow_loopback && f_net == Ipv4Addr::new(127, 0, 0, 0) {
            continue;
        }
        if ipv4_cidrs_overlap(cand, cand_len, f_net, f_len) {
            return Some(label);
        }
    }
    None
}

fn ipv4_cidrs_overlap(a: Ipv4Addr, a_len: u8, b: Ipv4Addr, b_len: u8) -> bool {
    let min_len = a_len.min(b_len);
    let mask = if min_len == 0 {
        0_u32
    } else {
        !0_u32 << (32 - u32::from(min_len))
    };
    (u32::from(a) & mask) == (u32::from(b) & mask)
}

fn ipv6_cidrs_overlap(a: Ipv6Addr, a_len: u8, b: Ipv6Addr, b_len: u8) -> bool {
    let min_len = a_len.min(b_len);
    let mask = if min_len == 0 {
        0_u128
    } else {
        !0_u128 << (128 - u32::from(min_len))
    };
    (u128::from(a) & mask) == (u128::from(b) & mask)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::AgentConfig;
    use std::path::PathBuf;

    fn valid_vars() -> Vec<(&'static str, &'static str)> {
        vec![
            (
                "CONTROL_PLANE_URL",
                "wss://cp.internal:8080/api/v1/agents/tunnel",
            ),
            (
                "AGENT_AUTH_TOKEN",
                "k8sa_11111111-2222-4333-8444-555555555555_0123456789abcdef0123456789abcdef",
            ),
            ("AGENT_HOSTNAME", "edge-k8s-cfg-01"),
            ("AGENT_OS_PAGE_SIZE", "4096"),
        ]
    }

    #[test]
    fn k8s_relay_env_defaults_and_rejects_overlapping_ssrf_cidrs() {
        let defaults = AgentConfig::from_vars(valid_vars()).unwrap();
        assert!(defaults.k8s_allow_cidrs.is_empty());
        assert!(!defaults.k8s_in_cluster);
        assert_eq!(defaults.k8s_sa_dir, PathBuf::from(DEFAULT_K8S_SA_DIR));

        let mut allowed_vars = valid_vars();
        allowed_vars.extend([
            (
                "AGENT_K8S_ALLOW_CIDRS",
                "10.0.0.0/8, 172.16.0.0/12, 192.168.10.0/24",
            ),
            ("AGENT_K8S_IN_CLUSTER", "true"),
            ("AGENT_K8S_SA_DIR", "/run/custom-sa"),
        ]);
        let configured = AgentConfig::from_vars(allowed_vars).unwrap();
        assert_eq!(configured.k8s_allow_cidrs.len(), 3);
        assert!(configured.k8s_in_cluster);
        assert_eq!(configured.k8s_sa_dir, PathBuf::from("/run/custom-sa"));

        for bad_cidr in [
            "127.0.0.0/8",
            "127.0.0.1/32",
            "126.0.0.0/7",
            "0.0.0.0/0",
            "169.254.0.0/16",
            "169.254.169.254/32",
            "169.0.0.0/8",
            "::1/128",
            "::/0",
            "fe80::/10",
            "fe80::1/128",
            "fc00::/7",
            "fd00:ec2::254/128",
            "::ffff:127.0.0.1/128",
            "::ffff:169.254.169.254/128",
            "::ffff:0:0/96",
            "10.0.0.0/8, , 192.168.1.0/24",
            "not-a-cidr",
        ] {
            let mut vars = valid_vars();
            vars.push(("AGENT_K8S_ALLOW_CIDRS", bad_cidr));
            assert!(
                AgentConfig::from_vars(vars).is_err(),
                "AGENT_K8S_ALLOW_CIDRS='{bad_cidr}' must be rejected"
            );
        }
    }
}
