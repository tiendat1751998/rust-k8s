//! Lean edge daemon libraries: fail-fast config, loopback health/metrics, and outbound WS tunnel client.

#![forbid(unsafe_code)]

pub mod config;
pub mod dispatcher;
pub mod health;
pub mod telemetry_proc;
pub mod tunnel_client;
