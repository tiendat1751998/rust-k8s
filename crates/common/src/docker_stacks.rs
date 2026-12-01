//! Shared Docker Compose stack, volume, network, image, and ephemeral registry wire contracts.

use core::fmt;
use std::collections::BTreeMap;

use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

pub const MAX_STACK_SERVICES: usize = 32;
pub const MAX_STACK_VOLUMES: usize = 32;
pub const MAX_STACK_NETWORKS: usize = 16;
pub const MAX_STACK_REPLICAS: u16 = 32;
pub const MAX_COMPOSE_YAML_BYTES: usize = 262_144;

/// Validates Docker resource identifiers (`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`).
pub fn is_valid_docker_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validates a POSIX container target path (`/app/data`, no `..`, no control chars).
fn validate_container_target_path(target: &str) -> Result<(), String> {
    if target.is_empty()
        || target.len() > 1024
        || !target.starts_with('/')
        || target.chars().any(char::is_control)
        || target.contains("//")
        || target.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(format!("invalid container mount target '{target}'"));
    }
    Ok(())
}

/// Validates host bind-mount source paths fail-closed against daemon sockets, system trees, and non-normalized paths.
pub fn validate_safe_bind_source(source: &str) -> Result<(), String> {
    if source.is_empty() || source.len() > 1024 {
        return Err("bind mount source must be 1..=1024 bytes".to_owned());
    }
    if source.chars().any(char::is_control) {
        return Err("bind mount source contains control characters".to_owned());
    }
    if !source.starts_with('/') {
        return Err(format!(
            "bind mount source '{source}' must be a normalized absolute path starting with '/'"
        ));
    }
    if source == "/" {
        return Err("bind mounting '/' is forbidden".to_owned());
    }
    if source.ends_with('/') || source.contains("//") {
        return Err(format!(
            "bind mount source '{source}' must be normalized without '//' or trailing '/'"
        ));
    }
    if source.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(format!(
            "bind mount source '{source}' must not contain '.' or '..' segments"
        ));
    }
    let lower = source.to_ascii_lowercase();
    if lower == "/docker.sock"
        || lower.ends_with("/docker.sock")
        || lower == "/containerd.sock"
        || lower.ends_with("/containerd.sock")
    {
        return Err(format!(
            "bind mounting container runtime socket '{source}' is forbidden"
        ));
    }
    for prefix in ["/proc", "/sys", "/etc", "/dev"] {
        if lower == prefix || lower.starts_with(&format!("{prefix}/")) {
            return Err(format!(
                "bind mounting protected host tree '{prefix}' ('{source}') is forbidden"
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DockerMountKind {
    Volume,
    Bind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerMountSpec {
    pub kind: DockerMountKind,
    pub source: String,
    pub target: String,
    #[serde(default)]
    pub read_only: bool,
}

fn default_port_protocol() -> String {
    "tcp".to_owned()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerPortPublishSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_port: Option<u16>,
    pub container_port: u16,
    #[serde(default = "default_port_protocol")]
    pub protocol: String,
}

fn default_replicas() -> u16 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerStackServiceSpec {
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub environment: BTreeMap<String, String>,
    #[serde(default)]
    pub ports: Vec<DockerPortPublishSpec>,
    #[serde(default)]
    pub volumes: Vec<DockerMountSpec>,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_policy: Option<String>,
    #[serde(default = "default_replicas")]
    pub replicas: u16,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nano_cpus: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerStackVolumeSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default)]
    pub driver_opts: BTreeMap<String, String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub external: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerStackNetworkSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driver: Option<String>,
    #[serde(default)]
    pub internal: bool,
    #[serde(default)]
    pub attachable: bool,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub external: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerStackSpec {
    #[serde(default)]
    pub services: BTreeMap<String, DockerStackServiceSpec>,
    #[serde(default)]
    pub volumes: BTreeMap<String, DockerStackVolumeSpec>,
    #[serde(default)]
    pub networks: BTreeMap<String, DockerStackNetworkSpec>,
}

impl DockerStackSpec {
    /// Returns `true` when any service declares a host bind mount.
    pub fn has_bind_mounts(&self) -> bool {
        self.services
            .values()
            .any(|svc| svc.volumes.iter().any(|m| m.kind == DockerMountKind::Bind))
    }

    /// Enforces service/volume/network cardinality, replica, port, name, and bind-mount safety bounds.
    pub fn validate_bounds(&self) -> Result<(), String> {
        if self.services.len() > MAX_STACK_SERVICES {
            return Err(format!(
                "stack defines {} services, max is {MAX_STACK_SERVICES}",
                self.services.len()
            ));
        }
        if self.volumes.len() > MAX_STACK_VOLUMES {
            return Err(format!(
                "stack defines {} volumes, max is {MAX_STACK_VOLUMES}",
                self.volumes.len()
            ));
        }
        if self.networks.len() > MAX_STACK_NETWORKS {
            return Err(format!(
                "stack defines {} networks, max is {MAX_STACK_NETWORKS}",
                self.networks.len()
            ));
        }
        for vol_name in self.volumes.keys() {
            if !is_valid_docker_name(vol_name) {
                return Err(format!("invalid volume name '{vol_name}'"));
            }
        }
        for net_name in self.networks.keys() {
            if !is_valid_docker_name(net_name) {
                return Err(format!("invalid network name '{net_name}'"));
            }
        }
        for (svc_name, svc) in &self.services {
            if !is_valid_docker_name(svc_name) {
                return Err(format!("invalid service name '{svc_name}'"));
            }
            validate_service_spec(svc_name, svc)?;
        }
        Ok(())
    }
}

fn validate_service_spec(svc_name: &str, svc: &DockerStackServiceSpec) -> Result<(), String> {
    if svc.image.trim().is_empty()
        || svc.image.len() > 512
        || svc.image.chars().any(char::is_control)
    {
        return Err(format!("service '{svc_name}' has invalid image reference"));
    }
    if !(1..=MAX_STACK_REPLICAS).contains(&svc.replicas) {
        return Err(format!(
            "service '{svc_name}' replicas {} must be within 1..={MAX_STACK_REPLICAS}",
            svc.replicas
        ));
    }
    if svc.command.len() > 128
        || svc
            .command
            .iter()
            .any(|arg| arg.len() > 4096 || arg.contains('\0'))
    {
        return Err(format!("service '{svc_name}' command exceeds bounds"));
    }
    if svc.environment.len() > 256
        || svc.environment.iter().any(|(k, v)| {
            k.is_empty()
                || k.len() > 256
                || k.contains('\0')
                || v.len() > 16_384
                || v.contains('\0')
        })
    {
        return Err(format!("service '{svc_name}' environment exceeds bounds"));
    }
    if svc.labels.len() > 128
        || svc.labels.iter().any(|(k, v)| {
            k.is_empty() || k.len() > 256 || k.contains('\0') || v.len() > 4096 || v.contains('\0')
        })
    {
        return Err(format!("service '{svc_name}' labels exceed bounds"));
    }
    if svc.ports.len() > 64 {
        return Err(format!("service '{svc_name}' exceeds max 64 ports"));
    }
    for port in &svc.ports {
        if port.container_port == 0 {
            return Err(format!(
                "service '{svc_name}' container_port must be within 1..=65535"
            ));
        }
        if port.host_port == Some(0) {
            return Err(format!(
                "service '{svc_name}' host_port must be within 1..=65535"
            ));
        }
        if !matches!(port.protocol.as_str(), "tcp" | "udp") {
            return Err(format!(
                "service '{svc_name}' unsupported port protocol '{}'",
                port.protocol
            ));
        }
        if let Some(ip) = &port.host_ip
            && (ip.trim().is_empty() || ip.len() > 64 || ip.chars().any(char::is_control))
        {
            return Err(format!("service '{svc_name}' has invalid host_ip"));
        }
    }
    if svc.volumes.len() > 64 {
        return Err(format!("service '{svc_name}' exceeds max 64 mounts"));
    }
    for m in &svc.volumes {
        validate_container_target_path(&m.target)?;
        match m.kind {
            DockerMountKind::Volume => {
                if !is_valid_docker_name(&m.source) {
                    return Err(format!(
                        "service '{svc_name}' named volume '{}' has invalid name",
                        m.source
                    ));
                }
            }
            DockerMountKind::Bind => validate_safe_bind_source(&m.source)?,
        }
    }
    if svc.networks.len() > MAX_STACK_NETWORKS {
        return Err(format!(
            "service '{svc_name}' exceeds max {MAX_STACK_NETWORKS} networks"
        ));
    }
    for net in &svc.networks {
        if !is_valid_docker_name(net) {
            return Err(format!(
                "service '{svc_name}' references invalid network '{net}'"
            ));
        }
    }
    if let Some(rp) = &svc.restart_policy {
        let ok = matches!(rp.as_str(), "no" | "always" | "unless-stopped")
            || rp
                .strip_prefix("on-failure:")
                .is_some_and(|n| n.parse::<u16>().is_ok())
            || rp == "on-failure";
        if !ok {
            return Err(format!(
                "service '{svc_name}' has invalid restart_policy '{rp}'"
            ));
        }
    }
    Ok(())
}

/// Ephemeral registry credential delivered strictly over encrypted WSS/mTLS/HMAC tunnels.
#[derive(Clone, PartialEq, Eq)]
pub struct EphemeralRegistryAuth {
    pub server_address: String,
    pub username: Option<String>,
    pub secret: Zeroizing<String>,
    pub tls_verify: bool,
}

impl fmt::Debug for EphemeralRegistryAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EphemeralRegistryAuth")
            .field("server_address", &self.server_address)
            .field("username", &self.username)
            .field("secret", &"[REDACTED]")
            .field("tls_verify", &self.tls_verify)
            .finish()
    }
}

impl Serialize for EphemeralRegistryAuth {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut st = serializer.serialize_struct("EphemeralRegistryAuth", 4)?;
        st.serialize_field("server_address", &self.server_address)?;
        st.serialize_field("username", &self.username)?;
        st.serialize_field("secret", self.secret.as_str())?;
        st.serialize_field("tls_verify", &self.tls_verify)?;
        st.end()
    }
}

fn default_tls_verify() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEphemeralRegistryAuth {
    server_address: String,
    #[serde(default)]
    username: Option<String>,
    secret: String,
    #[serde(default = "default_tls_verify")]
    tls_verify: bool,
}

impl<'de> Deserialize<'de> for EphemeralRegistryAuth {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawEphemeralRegistryAuth::deserialize(deserializer)?;
        Ok(Self {
            server_address: raw.server_address,
            username: raw.username,
            secret: Zeroizing::new(raw.secret),
            tls_verify: raw.tls_verify,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerStackServiceStatus {
    pub name: String,
    pub image: String,
    pub desired_replicas: u16,
    pub running_replicas: u16,
    pub status: String,
    #[serde(default)]
    pub container_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerStackInspectReport {
    pub stack_name: String,
    pub spec_sha256: String,
    #[serde(default)]
    pub services: Vec<DockerStackServiceStatus>,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerVolumeDto {
    pub name: String,
    pub driver: String,
    pub mountpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub scope: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerNetworkDto {
    pub id: String,
    pub name: String,
    pub driver: String,
    pub scope: String,
    pub internal: bool,
    pub attachable: bool,
    pub containers_count: u64,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerImageDto {
    pub id: String,
    #[serde(default)]
    pub repo_tags: Vec<String>,
    pub size_bytes: u64,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerPruneReport {
    pub removed_count: u64,
    pub reclaimed_bytes: u64,
    #[serde(default)]
    pub removed_ids: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_service(image: &str) -> DockerStackServiceSpec {
        DockerStackServiceSpec {
            image: image.to_owned(),
            command: Vec::new(),
            environment: BTreeMap::new(),
            ports: vec![DockerPortPublishSpec {
                host_ip: None,
                host_port: Some(8080),
                container_port: 80,
                protocol: "tcp".to_owned(),
            }],
            volumes: vec![DockerMountSpec {
                kind: DockerMountKind::Volume,
                source: "app_data".to_owned(),
                target: "/var/lib/app".to_owned(),
                read_only: false,
            }],
            networks: vec!["backend".to_owned()],
            restart_policy: Some("unless-stopped".to_owned()),
            replicas: 2,
            labels: BTreeMap::new(),
            memory_limit_bytes: Some(256 * 1024 * 1024),
            nano_cpus: Some(500_000_000),
        }
    }

    #[test]
    fn ephemeral_registry_auth_redacts_debug_and_roundtrips_zeroizing_secret() -> Result<(), String>
    {
        let auth = EphemeralRegistryAuth {
            server_address: "ghcr.io".to_owned(),
            username: Some("robot".to_owned()),
            secret: Zeroizing::new("ghp_super_secret_token_42".to_owned()),
            tls_verify: true,
        };
        let dbg = format!("{auth:?}");
        assert!(dbg.contains("[REDACTED]"), "debug output: {dbg}");
        assert!(
            !dbg.contains("ghp_super_secret_token_42"),
            "plaintext leaked in debug: {dbg}"
        );

        let encoded = serde_json::to_string(&auth).map_err(|e| e.to_string())?;
        let decoded: EphemeralRegistryAuth =
            serde_json::from_str(&encoded).map_err(|e| e.to_string())?;
        assert_eq!(decoded.server_address, "ghcr.io");
        assert_eq!(decoded.username.as_deref(), Some("robot"));
        assert_eq!(decoded.secret.as_str(), "ghp_super_secret_token_42");
        assert!(decoded.tls_verify);
        Ok(())
    }

    #[test]
    fn stack_spec_detects_bind_mounts_and_validates_bounds() -> Result<(), String> {
        let mut spec = DockerStackSpec::default();
        spec.services
            .insert("web".to_owned(), sample_service("nginx:1.27"));
        spec.volumes
            .insert("app_data".to_owned(), DockerStackVolumeSpec::default());
        spec.networks
            .insert("backend".to_owned(), DockerStackNetworkSpec::default());

        assert!(!spec.has_bind_mounts());
        spec.validate_bounds()?;

        let web = spec
            .services
            .get_mut("web")
            .ok_or_else(|| "missing web service".to_owned())?;
        web.volumes.push(DockerMountSpec {
            kind: DockerMountKind::Bind,
            source: "/opt/web/html".to_owned(),
            target: "/usr/share/nginx/html".to_owned(),
            read_only: true,
        });
        assert!(spec.has_bind_mounts());
        spec.validate_bounds()?;
        Ok(())
    }

    #[test]
    fn validate_bounds_rejects_excess_counts_bad_ports_and_unsafe_binds() -> Result<(), String> {
        let mut too_many = DockerStackSpec::default();
        for i in 0..=MAX_STACK_SERVICES {
            too_many
                .services
                .insert(format!("svc-{i}"), sample_service("alpine:3.20"));
        }
        assert!(too_many.validate_bounds().is_err());

        for bad_bind in [
            "/",
            "/var/run/docker.sock",
            "/run/containerd/containerd.sock",
            "/etc",
            "/etc/passwd",
            "/proc/self",
            "/sys/fs/cgroup",
            "/dev/null",
            "relative/path",
            "/opt/app/../etc",
            "/opt/app/",
        ] {
            let mut spec = DockerStackSpec::default();
            let mut svc = sample_service("alpine:3.20");
            svc.volumes = vec![DockerMountSpec {
                kind: DockerMountKind::Bind,
                source: bad_bind.to_owned(),
                target: "/mnt".to_owned(),
                read_only: false,
            }];
            spec.services.insert("bad".to_owned(), svc);
            assert!(
                spec.validate_bounds().is_err(),
                "bind path '{bad_bind}' must be rejected"
            );
        }

        let mut bad_port = DockerStackSpec::default();
        bad_port
            .services
            .insert("web".to_owned(), sample_service("nginx"));
        bad_port
            .services
            .get_mut("web")
            .ok_or_else(|| "missing web".to_owned())?
            .ports[0]
            .container_port = 0;
        assert!(bad_port.validate_bounds().is_err());

        let mut bad_rep = DockerStackSpec::default();
        bad_rep
            .services
            .insert("web".to_owned(), sample_service("nginx"));
        bad_rep
            .services
            .get_mut("web")
            .ok_or_else(|| "missing web".to_owned())?
            .replicas = 33;
        let Err(rep_err) = bad_rep.validate_bounds() else {
            return Err("expected replicas > 32 to fail".to_owned());
        };
        assert!(!rep_err.contains("not implemented"), "{rep_err}");
        Ok(())
    }

    #[test]
    fn tunnel_frame_roundtrips_deploy_docker_stack_with_ephemeral_registry_secret()
    -> Result<(), String> {
        use crate::tunnel::{AgentCommand, RpcRequest, TunnelFrame};
        use uuid::Uuid;

        let mut spec = DockerStackSpec::default();
        spec.services.insert(
            "api".to_owned(),
            sample_service("registry.example.com/api:1.0"),
        );
        let cmd = AgentCommand::DeployDockerStack {
            stack_name: "prod-api".to_owned(),
            spec_sha256: "a".repeat(64),
            spec,
            registries: vec![EphemeralRegistryAuth {
                server_address: "registry.example.com".to_owned(),
                username: Some("ci-bot".to_owned()),
                secret: Zeroizing::new("secret-token-xyz".to_owned()),
                tls_verify: true,
            }],
        };
        let dbg = format!("{cmd:?}");
        assert!(
            !dbg.contains("secret-token-xyz"),
            "AgentCommand Debug leaked: {dbg}"
        );

        let frame = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd,
        })
        .map_err(|e| e.to_string())?;
        let decoded = frame.decode_rpc_request().map_err(|e| e.to_string())?;
        match decoded.cmd {
            AgentCommand::DeployDockerStack {
                stack_name,
                registries,
                ..
            } => {
                assert_eq!(stack_name, "prod-api");
                assert_eq!(registries.len(), 1);
                assert_eq!(registries[0].secret.as_str(), "secret-token-xyz");
            }
            other => return Err(format!("unexpected cmd: {other:?}")),
        }

        // Invalid network reservation blocked by AgentCommand::validate
        let bad_net = TunnelFrame::encode_rpc_request(&RpcRequest {
            id: Uuid::new_v4(),
            cmd: AgentCommand::CreateDockerNetwork {
                name: "bridge".to_owned(),
                driver: None,
                internal: false,
                attachable: false,
                labels: BTreeMap::new(),
            },
        });
        assert!(bad_net.is_err());

        // Unit vs `{}` expression/pattern compatibility verified
        let _u_list = AgentCommand::ListDockerVolumes;
        let _s_list = AgentCommand::ListDockerVolumes {};
        Ok(())
    }
}
