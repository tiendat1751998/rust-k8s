//! Lean edge daemon libraries: fail-fast config, loopback health/metrics, logs, and outbound WS tunnel client.

#![forbid(unsafe_code)]

pub mod backup;
pub mod config;
pub mod dispatcher;
pub mod docker_ops;
pub mod health;
pub mod host_ops;
pub mod logs_coalesce;
pub mod logs_query;
pub mod logs_ring;
pub mod logs_watcher;
pub mod mtls;
pub mod pty_session;
pub mod telemetry_proc;
pub mod tunnel_client;
