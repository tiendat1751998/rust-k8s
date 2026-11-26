use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, bail, ensure};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use super::parsers;

const DEFAULT_INTERNAL_MESH_PORT: u16 = 8081;
const MIN_INTERNAL_MESH_SECRET_BYTES: usize = 32;

/// Operating mode for control-plane high availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HaMode {
    /// Single replica mode (in-memory hub, no cross-replica mesh forwarding required).
    #[default]
    Single,
    /// Multi-replica HA mode using PG advisory locks, LISTEN/NOTIFY bus, and `:8081` mesh.
    Cluster,
}

impl HaMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Cluster => "cluster",
        }
    }
}

/// High-availability, internal replica mesh, and graceful drain configuration.
#[derive(Clone)]
pub struct HaConfig {
    pub mode: HaMode,
    pub internal_mesh_shared_secret: Option<SecretString>,
    pub replica_advertise_url: Option<String>,
    pub internal_mesh_bind_addr: SocketAddr,
    pub drain_ready_grace: Duration,
    pub drain_tunnel_stagger: Duration,
    pub http_keepalive_timeout: Duration,
}

impl HaConfig {
    pub fn is_cluster(&self) -> bool {
        self.mode == HaMode::Cluster
    }

    pub fn internal_mesh_secret(&self) -> Option<&[u8]> {
        self.internal_mesh_shared_secret
            .as_ref()
            .map(|secret| secret.expose_secret().as_bytes())
    }
}

impl fmt::Debug for HaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HaConfig")
            .field("mode", &self.mode)
            .field(
                "internal_mesh_shared_secret",
                &self
                    .internal_mesh_shared_secret
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("replica_advertise_url", &self.replica_advertise_url)
            .field("internal_mesh_bind_addr", &self.internal_mesh_bind_addr)
            .field("drain_ready_grace", &self.drain_ready_grace)
            .field("drain_tunnel_stagger", &self.drain_tunnel_stagger)
            .field("http_keepalive_timeout", &self.http_keepalive_timeout)
            .finish()
    }
}

pub(super) fn parse_ha_config(map: &mut HashMap<String, String>) -> anyhow::Result<HaConfig> {
    let mode = match parsers::parse_optional_trimmed(map.remove("HA_MODE")) {
        None => HaMode::Single,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "single" => HaMode::Single,
            "cluster" => HaMode::Cluster,
            other => bail!("HA_MODE must be 'single' or 'cluster', got '{other}'"),
        },
    };

    let internal_mesh_shared_secret = map
        .remove("INTERNAL_MESH_SHARED_SECRET")
        .and_then(parsers::trim_to_secret);
    if let Some(ref secret) = internal_mesh_shared_secret {
        ensure!(
            secret.expose_secret().len() >= MIN_INTERNAL_MESH_SECRET_BYTES,
            "INTERNAL_MESH_SHARED_SECRET must be at least {MIN_INTERNAL_MESH_SECRET_BYTES} bytes"
        );
    }

    let replica_advertise_url = parse_replica_advertise_url(map.remove("REPLICA_ADVERTISE_URL"))?;
    if mode == HaMode::Cluster {
        ensure!(
            internal_mesh_shared_secret.is_some(),
            "INTERNAL_MESH_SHARED_SECRET (>= 32 bytes) is required when HA_MODE=cluster"
        );
        ensure!(
            replica_advertise_url.is_some(),
            "REPLICA_ADVERTISE_URL is required when HA_MODE=cluster"
        );
    }

    let internal_mesh_bind_addr =
        match parsers::parse_optional_trimmed(map.remove("INTERNAL_MESH_BIND_ADDR")) {
            Some(val) => val
                .parse::<SocketAddr>()
                .context("INTERNAL_MESH_BIND_ADDR must be host:port")?,
            None => SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                DEFAULT_INTERNAL_MESH_PORT,
            ),
        };

    let drain_ready_grace_secs =
        parsers::parse_range(map, "DRAIN_READY_GRACE_SECS", 25_u64, 0, 45)?;
    let drain_tunnel_stagger_secs =
        parsers::parse_range(map, "DRAIN_TUNNEL_STAGGER_SECS", 5_u64, 0, 15)?;
    ensure!(
        drain_ready_grace_secs.saturating_add(drain_tunnel_stagger_secs) <= 50,
        "DRAIN_READY_GRACE_SECS + DRAIN_TUNNEL_STAGGER_SECS must be <= 50"
    );

    #[cfg(any(test, feature = "test-support"))]
    let min_keepalive_secs = 5_u64;
    #[cfg(not(any(test, feature = "test-support")))]
    let min_keepalive_secs = 61_u64;

    let http_keepalive_secs = parsers::parse_range(
        map,
        "HTTP_KEEPALIVE_TIMEOUT_SECS",
        75_u64,
        min_keepalive_secs,
        3_600,
    )?;

    Ok(HaConfig {
        mode,
        internal_mesh_shared_secret,
        replica_advertise_url,
        internal_mesh_bind_addr,
        drain_ready_grace: Duration::from_secs(drain_ready_grace_secs),
        drain_tunnel_stagger: Duration::from_secs(drain_tunnel_stagger_secs),
        http_keepalive_timeout: Duration::from_secs(http_keepalive_secs),
    })
}

fn parse_replica_advertise_url(raw: Option<String>) -> anyhow::Result<Option<String>> {
    let Some(val) = parsers::parse_optional_trimmed(raw) else {
        return Ok(None);
    };
    let parsed = Url::parse(&val).context("REPLICA_ADVERTISE_URL must be a valid URL")?;
    ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "REPLICA_ADVERTISE_URL must use http:// or https://"
    );
    ensure!(
        parsed.has_authority() && parsed.host_str().is_some_and(|h| !h.is_empty()),
        "REPLICA_ADVERTISE_URL must include a non-empty authority"
    );
    ensure!(
        parsed.port() != Some(0),
        "REPLICA_ADVERTISE_URL must not use port 0"
    );
    ensure!(
        parsed.username().is_empty()
            && parsed.password().is_none()
            && parsed.query().is_none()
            && parsed.fragment().is_none(),
        "REPLICA_ADVERTISE_URL must not contain userinfo, query, or fragment"
    );
    ensure!(
        parsed.path().is_empty() || parsed.path() == "/",
        "REPLICA_ADVERTISE_URL must not include a path prefix"
    );
    Ok(Some(parsed.as_str().trim_end_matches('/').to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map_from(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn defaults_and_cluster_validation() -> anyhow::Result<()> {
        let defaults = parse_ha_config(&mut HashMap::new())?;
        assert_eq!(defaults.mode, HaMode::Single);
        assert_eq!(
            defaults.internal_mesh_bind_addr,
            SocketAddr::from(([0, 0, 0, 0], 8081))
        );
        assert_eq!(defaults.drain_ready_grace, Duration::from_secs(25));
        assert_eq!(defaults.drain_tunnel_stagger, Duration::from_secs(5));
        assert_eq!(defaults.http_keepalive_timeout, Duration::from_secs(75));

        assert!(parse_ha_config(&mut map_from(&[("HA_MODE", "invalid")])).is_err());
        assert!(parse_ha_config(&mut map_from(&[("HA_MODE", "cluster")])).is_err());
        assert!(
            parse_ha_config(&mut map_from(&[
                ("HA_MODE", "cluster"),
                ("INTERNAL_MESH_SHARED_SECRET", "too-short"),
                ("REPLICA_ADVERTISE_URL", "http://127.0.0.1:8081"),
            ]))
            .is_err()
        );
        assert!(
            parse_ha_config(&mut map_from(&[
                ("HA_MODE", "cluster"),
                (
                    "INTERNAL_MESH_SHARED_SECRET",
                    "0123456789abcdef0123456789abcdef"
                ),
                ("REPLICA_ADVERTISE_URL", "ftp://127.0.0.1:8081"),
            ]))
            .is_err()
        );
        assert!(
            parse_ha_config(&mut map_from(&[
                ("DRAIN_READY_GRACE_SECS", "40"),
                ("DRAIN_TUNNEL_STAGGER_SECS", "11"),
            ]))
            .is_err()
        );
        assert!(parse_ha_config(&mut map_from(&[("HTTP_KEEPALIVE_TIMEOUT_SECS", "4")])).is_err());

        let cluster_secret = "0123456789abcdef0123456789abcdef_secret";
        let cluster = parse_ha_config(&mut map_from(&[
            ("HA_MODE", "cluster"),
            ("INTERNAL_MESH_SHARED_SECRET", cluster_secret),
            ("REPLICA_ADVERTISE_URL", "http://127.0.0.1:18081/"),
            ("INTERNAL_MESH_BIND_ADDR", "127.0.0.1:18081"),
            ("DRAIN_READY_GRACE_SECS", "1"),
            ("DRAIN_TUNNEL_STAGGER_SECS", "1"),
            ("HTTP_KEEPALIVE_TIMEOUT_SECS", "5"),
        ]))?;
        assert_eq!(cluster.mode, HaMode::Cluster);
        assert_eq!(
            cluster.replica_advertise_url.as_deref(),
            Some("http://127.0.0.1:18081")
        );
        let debug_str = format!("{cluster:?}");
        assert!(!debug_str.contains(cluster_secret));
        assert!(debug_str.contains("[REDACTED]"));
        Ok(())
    }
}
