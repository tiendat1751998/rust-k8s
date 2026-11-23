//! Lean edge daemon libraries: fail-fast config, loopback health/metrics, and outbound WS tunnel client.

#![forbid(unsafe_code)]

pub mod config;
pub mod dispatcher;
pub mod docker_ops;
pub mod health;
pub mod host_ops;
pub mod pty_session;
pub mod tunnel_client;
