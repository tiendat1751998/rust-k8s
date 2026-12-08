//! Bounded default timeouts for guarded `k8s-agent` PostgreSQL HA `psql` operations.

use std::time::Duration;

/// Default total deadline for `InspectPgReplication` overview and peer queries.
pub const DEFAULT_PG_HA_INSPECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default deadline for Step 1 `pg_is_in_recovery()` precheck before `pg_promote`.
pub const DEFAULT_PG_HA_PROMOTE_PRECHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// Default deadline for Step 3 post-promote `pg_is_in_recovery()` and WAL LSN verification.
pub const DEFAULT_PG_HA_PROMOTE_POSTCHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// Additional deadline buffer added on top of `PromotePgStandbyRequest.wait_secs`.
pub const DEFAULT_PG_HA_PROMOTE_EXEC_TIMEOUT_BUFFER_SECS: u64 = 15;

/// Libpq `PGCONNECT_TIMEOUT` seconds enforced on every `psql` subprocess invocation.
pub const DEFAULT_PG_HA_CONNECT_TIMEOUT_SECS: &str = "5";
