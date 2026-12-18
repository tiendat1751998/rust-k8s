//! Host inventory, outbound agent WebSocket tunnel hub, and per-node enrollment tokens.

pub mod cluster_discovery;
pub mod cluster_doctor;
pub mod cluster_eks;
pub mod cluster_probe;
pub mod clusters;
pub mod diagnostics;
pub mod discoveries;
pub mod drift;
pub mod hardening;
pub mod host_files;
pub mod host_files_ext;
pub mod host_inspector;
pub mod hosts;
pub mod k8s_rescue;
pub mod leases;
mod mtls_auth;
pub mod networking_fleet;
pub mod node_state;
pub mod pg_ha;
pub mod pki;
pub mod pty_proxy;
pub mod pty_recording;
pub mod shell_approval;
pub mod stream_bridge;
pub mod stream_quota;
pub mod sysops;
pub mod token_rotation;
pub mod tokens;
pub mod tunnel_fleet;
pub mod tunnel_hub;
pub mod tunnel_rpc_auth;
pub mod tunnel_session;
pub mod tunnel_stream;

use core::fmt;
use core::str::FromStr;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, patch, post, put};
use common::DomainError;
use serde::{Deserialize, Serialize};

use crate::AppState;

pub use clusters::{ClusterAuthMode, ClusterConnectionMode, spawn_cluster_probe_worker};
pub use mtls_auth::AgentMtlsPeer;
pub use node_state::{
    ConnectedAgentDto, HeartbeatTiming, LiveNodeTelemetry, StreamChunk, TunnelPushEvent,
    evaluate_heartbeat_staleness,
};
pub use stream_bridge::{ActiveJobStreams, JobStreamKind, SharedPgTailRegistry};
pub use stream_quota::{StreamPoolKind, StreamQuotaLimiter, StreamQuotaPermit};
pub use tunnel_hub::TunnelHub;
pub use tunnel_stream::AgentStreamHandle;

/// Canonical node runtime kind matching `nodes.runtime_kind` PostgreSQL constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    BareMetal,
    Docker,
    DockerSwarm,
    Kubernetes,
}

impl RuntimeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BareMetal => "bare_metal",
            Self::Docker => "docker",
            Self::DockerSwarm => "docker_swarm",
            Self::Kubernetes => "kubernetes",
        }
    }
}

impl fmt::Display for RuntimeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RuntimeKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "bare_metal" => Ok(Self::BareMetal),
            "docker" => Ok(Self::Docker),
            "docker_swarm" => Ok(Self::DockerSwarm),
            "kubernetes" => Ok(Self::Kubernetes),
            other => Err(DomainError::InvalidInput(format!(
                "invalid runtime_kind '{other}'; expected bare_metal, docker, docker_swarm, or kubernetes"
            ))),
        }
    }
}

/// Canonical node tunnel lifecycle status matching `nodes.status` PostgreSQL constraint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    Online,
    Degraded,
    Offline,
}

impl NodeStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Online => "online",
            Self::Degraded => "degraded",
            Self::Offline => "offline",
        }
    }
}

impl fmt::Display for NodeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "online" => Ok(Self::Online),
            "degraded" => Ok(Self::Degraded),
            "offline" => Ok(Self::Offline),
            other => Err(DomainError::InvalidInput(format!(
                "invalid node status '{other}'; expected online, degraded, or offline"
            ))),
        }
    }
}

/// Timeout-protected REST routes for `/api/v1/agents/*`, `/api/v1/hosts/*`, and `/api/v1/clusters*`.
pub fn rest_router() -> Router<AppState> {
    Router::new()
        .route("/api/v1/agents/tokens", post(tokens::issue_agent_token))
        .route("/api/v1/agents/enroll", post(pki::enroll_agent))
        .route("/api/v1/agents/renew", post(pki::renew_agent))
        .route(
            "/api/v1/agents/command-verify-key",
            get(pki::get_command_verify_key),
        )
        .route("/api/v1/agents", get(hosts::list_connected_agents))
        .route("/api/v1/hosts", get(hosts::list_hosts))
        .route(
            "/api/v1/hosts/discoveries",
            get(discoveries::list_host_discoveries),
        )
        .route("/api/v1/hosts/enroll-tokens", post(pki::issue_enroll_token))
        .route(
            "/api/v1/hosts/{id}",
            get(hosts::get_host).delete(hosts::delete_host),
        )
        .route(
            "/api/v1/hosts/{id}/onboard-discovered",
            post(discoveries::onboard_discovered_host),
        )
        .route(
            "/api/v1/hosts/{id}/capability-leases",
            get(leases::list_node_capability_leases).put(leases::grant_node_capability_lease),
        )
        .route(
            "/api/v1/hosts/{id}/capability-leases/{lease_id}",
            delete(leases::revoke_node_capability_lease),
        )
        .route(
            "/api/v1/hosts/{id}/journal",
            get(k8s_rescue::read_host_journal),
        )
        .route(
            "/api/v1/hosts/{id}/telemetry/deep",
            get(host_inspector::get_host_deep_telemetry),
        )
        .route(
            "/api/v1/hosts/{id}/systemd/units",
            get(host_inspector::list_host_systemd_units),
        )
        .route(
            "/api/v1/hosts/{id}/k8s-discovery",
            get(cluster_discovery::inspect_host_k8s_discovery),
        )
        .route(
            "/api/v1/hosts/{id}/systemd",
            post(k8s_rescue::host_systemd_op),
        )
        .route(
            "/api/v1/hosts/{id}/files",
            get(host_files::list_host_dir).delete(host_files::delete_host_path),
        )
        .route(
            "/api/v1/hosts/{id}/files/mkdir",
            post(host_files::create_host_dir),
        )
        .route(
            "/api/v1/hosts/{id}/files/read",
            get(host_files_ext::read_host_file_chunk),
        )
        .route(
            "/api/v1/hosts/{id}/files/move",
            post(host_files_ext::move_host_path),
        )
        .route(
            "/api/v1/hosts/{id}/files/copy",
            post(host_files_ext::copy_host_path),
        )
        .route(
            "/api/v1/hosts/{id}/files/chmod",
            post(host_files_ext::chmod_host_path),
        )
        .route(
            "/api/v1/hosts/{id}/files/search",
            post(host_files_ext::search_host_files),
        )
        .route(
            "/api/v1/hosts/{id}/files/disk-usage",
            get(diagnostics::analyze_host_disk_usage),
        )
        .route(
            "/api/v1/hosts/{id}/diagnostics/net-probe",
            post(diagnostics::run_host_net_probe),
        )
        .route(
            "/api/v1/hosts/{id}/diagnostics/sockets",
            get(diagnostics::inspect_host_sockets),
        )
        .route(
            "/api/v1/hosts/{id}/diagnostics/kernel-journal",
            get(diagnostics::read_host_kernel_journal),
        )
        .route(
            "/api/v1/hosts/{id}/diagnostics/sysctl",
            get(diagnostics::inspect_host_sysctl).put(diagnostics::apply_host_sysctl),
        )
        .route(
            "/api/v1/hosts/{id}/diagnostics/ssh-posture",
            get(diagnostics::audit_host_ssh_posture),
        )
        .route(
            "/api/v1/hosts/{id}/processes/{pid}/signal",
            post(sysops::process::signal_host_process),
        )
        .route(
            "/api/v1/hosts/{id}/firewall",
            get(sysops::firewall::inspect_host_firewall),
        )
        .route(
            "/api/v1/hosts/{id}/firewall/rules",
            post(sysops::firewall::add_firewall_rule),
        )
        .route(
            "/api/v1/hosts/{id}/firewall/rules/{number}",
            delete(sysops::firewall::delete_firewall_rule),
        )
        .route(
            "/api/v1/hosts/{id}/packages",
            get(sysops::packages::list_host_packages),
        )
        .route(
            "/api/v1/hosts/{id}/schedules",
            get(sysops::schedules::list_host_schedules),
        )
        .route(
            "/api/v1/hosts/{id}/schedules/cron/{slug}",
            put(sysops::schedules::upsert_managed_cron)
                .delete(sysops::schedules::delete_managed_cron),
        )
        .route(
            "/api/v1/hosts/{id}/nginx",
            get(sysops::nginx::inspect_host_nginx),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/traffic",
            get(sysops::nginx_traffic::inspect_host_nginx_traffic),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/traffic/logs",
            get(sysops::nginx_traffic::query_host_nginx_logs),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/revisions",
            get(sysops::nginx::list_host_nginx_revisions),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/revisions/{rev_id}",
            get(sysops::nginx::get_host_nginx_revision),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/wizard/preview",
            post(sysops::certbot::preview_nginx_wizard),
        )
        .route(
            "/api/v1/hosts/{id}/revoke-cert",
            post(pki::revoke_host_cert),
        )
        .route(
            "/api/v1/hosts/{id}/shell-approval",
            patch(shell_approval::update_host_shell_approval),
        )
        .route(
            "/api/v1/hosts/{id}/rotate-token",
            post(token_rotation::rotate_host_token),
        )
        .route(
            "/api/v1/hosts/{id}/revoke-prev-token",
            post(token_rotation::revoke_prev_host_token),
        )
        .route("/api/v1/hosts/drift", get(drift::list_drift_baselines))
        .route("/api/v1/hosts/drift/check", post(drift::check_drift))
        .route(
            "/api/v1/hosts/drift/{id}",
            delete(drift::delete_drift_baseline),
        )
        .route(
            "/api/v1/hosts/drift/{id}/accept",
            post(drift::accept_drift_baseline),
        )
        .route(
            "/api/v1/clusters",
            get(clusters::list_clusters).post(clusters::create_cluster),
        )
        .route(
            "/api/v1/clusters/{id}",
            get(clusters::get_cluster)
                .put(clusters::update_cluster)
                .delete(clusters::delete_cluster),
        )
        .route("/api/v1/clusters/{id}/test", post(clusters::test_cluster))
        .route(
            "/api/v1/hosts/pg-ha",
            get(pg_ha::list_pg_ha_clusters).post(pg_ha::create_pg_ha_cluster),
        )
        .route(
            "/api/v1/hosts/pg-ha/{id}",
            get(pg_ha::get_pg_ha_cluster)
                .put(pg_ha::update_pg_ha_cluster)
                .delete(pg_ha::delete_pg_ha_cluster),
        )
        .route(
            "/api/v1/networking/overview",
            get(networking_fleet::get_fleet_networking_overview),
        )
        .route(
            "/api/v1/networking/mesh-probe",
            post(networking_fleet::run_fleet_mesh_probe),
        )
}

/// Long-operation routes (`http_long_ops_timeout`) for PostgreSQL HA inspect & failover promote.
pub fn long_ops_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/hosts/cluster-doctor",
            post(cluster_doctor::run_cluster_doctor),
        )
        .route(
            "/api/v1/hosts/{id}/k8s-rescue/inspect",
            post(k8s_rescue::inspect_k8s_node_health),
        )
        .route(
            "/api/v1/hosts/{id}/k8s-rescue/remediate",
            post(k8s_rescue::remediate_k8s_node),
        )
        .route(
            "/api/v1/hosts/{id}/security-hardening",
            post(hardening::apply_host_security_hardening),
        )
        .route(
            "/api/v1/hosts/pg-ha/{id}/inspect",
            post(pg_ha::inspect_pg_ha_cluster),
        )
        .route(
            "/api/v1/hosts/pg-ha/{id}/promote",
            post(pg_ha::promote_pg_ha_cluster),
        )
        .route(
            "/api/v1/hosts/{id}/files/content",
            get(host_files::read_host_file_content)
                .put(host_files::write_host_file_content)
                .layer(DefaultBodyLimit::max(3 * 1024 * 1024)),
        )
        .route(
            "/api/v1/hosts/{id}/files/download",
            get(host_files::download_host_file),
        )
        .route(
            "/api/v1/hosts/{id}/files/upload",
            post(host_files::upload_host_file).layer(DefaultBodyLimit::max(17 * 1024 * 1024)),
        )
        .route(
            "/api/v1/hosts/{id}/files/compress",
            post(host_files_ext::compress_host_paths),
        )
        .route(
            "/api/v1/hosts/{id}/files/extract",
            post(host_files_ext::extract_host_archive),
        )
        .route(
            "/api/v1/hosts/{id}/packages/refresh",
            post(sysops::packages::refresh_apt_index),
        )
        .route(
            "/api/v1/hosts/{id}/packages/upgrade",
            post(sysops::packages::upgrade_host_packages),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/vhosts",
            put(sysops::nginx::apply_host_nginx_vhost).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/vhosts/{layout}/{name}",
            get(sysops::nginx::read_host_nginx_vhost)
                .delete(sysops::nginx::delete_host_nginx_vhost),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/revisions/{rev_id}/rollback",
            post(sysops::nginx::rollback_host_nginx_revision),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/wizard/apply",
            post(sysops::certbot::apply_nginx_wizard).layer(DefaultBodyLimit::max(512 * 1024)),
        )
        .route(
            "/api/v1/hosts/{id}/nginx/certbot",
            post(sysops::certbot::issue_nginx_tls_cert),
        )
        .route(
            "/api/v1/sysops/fleet/systemd",
            post(sysops::fleet::fleet_systemd_op),
        )
        .route(
            "/api/v1/sysops/fleet/packages",
            post(sysops::fleet::fleet_packages_op),
        )
}

/// Timeout-exempt long-lived WebSocket & SSE routes for outbound `k8s-agent` tunnels, Host PTY, journal, and APT upgrade streams.
pub fn stream_router() -> Router<AppState> {
    Router::new()
        .route(
            "/api/v1/agents/tunnel",
            get(tunnel_session::agent_tunnel_ws),
        )
        .route("/api/v1/hosts/{id}/pty", get(pty_proxy::host_pty_ws))
        .route(
            "/api/v1/hosts/{id}/journal/stream",
            get(k8s_rescue::stream_host_journal),
        )
        .route(
            "/api/v1/hosts/{id}/packages/upgrade/stream",
            post(sysops::packages::upgrade_host_packages_stream),
        )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use common::{ErrorCode, NodeId, WorkspaceId};
    use tokio_util::sync::CancellationToken;
    use uuid::Uuid;

    use super::{HeartbeatTiming, RuntimeKind, TunnelHub, tokens::AuthenticatedNode};

    #[test]
    fn slot_reservation_rejects_duplicate_and_prevents_stale_drop_eviction() {
        let hub = Arc::new(TunnelHub::with_timing(HeartbeatTiming::default()));
        let node = AuthenticatedNode {
            node_id: NodeId::new_v4(),
            workspace_id: WorkspaceId::new_v4(),
            hostname: "edge-01".into(),
            runtime_kind: RuntimeKind::Docker,
        };

        let first = hub
            .reserve_session(node.clone(), CancellationToken::new(), None)
            .unwrap();
        assert_eq!(hub.connected_count(), 1);

        let dup = hub.reserve_session(node.clone(), CancellationToken::new(), None);
        assert!(matches!(dup, Err(err) if err.code() == ErrorCode::TunnelAlreadyActive));
        assert_eq!(hub.connected_count(), 1);

        first.guard.release_now();
        assert_eq!(hub.connected_count(), 0);

        let second = hub
            .reserve_session(node.clone(), CancellationToken::new(), None)
            .unwrap();
        assert_eq!(hub.connected_count(), 1);

        hub.release_slot_if_matches(node.node_id, Uuid::new_v4());
        assert_eq!(hub.connected_count(), 1);

        drop(second.guard);
        assert_eq!(hub.connected_count(), 0);
    }
}
