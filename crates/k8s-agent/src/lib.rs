//! Lean edge daemon libraries: fail-fast config, loopback health/metrics, logs, and outbound WS tunnel client.

#![forbid(unsafe_code)]

pub mod backup;
pub mod baseline;
pub mod config;
pub mod db_ops;
pub mod diagnostics;
pub mod discovery;
pub mod dispatcher;
pub mod docker_compose_cli;
#[cfg(any(unix, test, feature = "test-support"))]
pub mod docker_container_ops;
#[cfg(any(unix, test, feature = "test-support"))]
pub mod docker_images;
pub mod docker_ops;
#[cfg(any(unix, test, feature = "test-support"))]
pub mod docker_resources;
#[cfg(any(unix, test, feature = "test-support"))]
pub mod docker_stacks;
#[cfg(any(unix, test, feature = "test-support"))]
pub mod docker_swarm;
pub(crate) mod docker_volume_policy;
pub mod git_deploy;
pub mod health;
pub mod health_summary;
pub mod host_archive;
pub mod host_files;
pub mod host_files_ext;
pub mod host_ops;
pub mod host_telemetry;
pub mod k8s_discovery;
pub mod k8s_kubeconfig;
pub mod k8s_relay;
pub mod k8s_rescue;
pub mod logs_archive;
pub mod logs_coalesce;
pub mod logs_query;
pub mod logs_ring;
pub mod logs_rotated;
pub mod logs_watcher;
pub mod mtls;
pub mod pg_ha;
pub mod process_guard;
pub mod pty_session;
pub mod registry_v2;
pub mod rpc_auth;
pub mod script_runner;
pub mod stream_dispatcher;
pub mod sysops;
pub mod systemd_units;
pub mod telemetry_proc;
pub mod token_rotation;
pub mod tunnel_client;
