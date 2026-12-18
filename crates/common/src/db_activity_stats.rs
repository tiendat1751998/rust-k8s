//! Stage 12 live PostgreSQL `pg_stat_database` & connection-pool summary DTO attached to `DbActivityListResult`.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

use crate::error::DomainError;

/// Real-time PostgreSQL database health and cache-hit metrics captured alongside `pg_stat_activity`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PgDatabaseLiveStatsDto {
    pub database_size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_hit_ratio_pct: Option<f64>,
    pub xact_commit: u64,
    pub xact_rollback: u64,
    pub deadlocks: u64,
    pub temp_bytes: u64,
    pub active_connections: u32,
    pub idle_connections: u32,
    pub idle_in_tx_connections: u32,
    pub max_connections: u32,
}

impl PgDatabaseLiveStatsDto {
    /// Validates numeric invariants (`cache_hit_ratio_pct` finite and within `0.0..=100.0`).
    pub fn validate(&self) -> Result<(), DomainError> {
        if let Some(pct) = self.cache_hit_ratio_pct
            && (!pct.is_finite() || !(0.0..=100.0).contains(&pct))
        {
            return Err(DomainError::InvalidInput(format!(
                "cache_hit_ratio_pct {pct} must be finite and within 0.0..=100.0"
            )));
        }
        Ok(())
    }
}
