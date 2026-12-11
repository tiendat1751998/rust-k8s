//! Tier-1 constants and Tier-2 fail-closed env parsing for Stage 5 M5 Quick PostgreSQL & Redis DB Ops.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(any(test, feature = "test-support"))]
use anyhow::ensure;
use anyhow::{Context, bail};
use common::{
    DB_DUMP_STAGED_TTL_SECS, DB_RESTORE_EXEC_TIMEOUT_SECS, DB_RESTORE_SESSION_TTL_SECS, IpCidr,
};

use super::docker_compose::validate_jailed_agent_dir;
use super::k8s::parse_cidr_allowlist;

pub const DEFAULT_ENABLE_DB_OPS: bool = false;
pub const DEFAULT_ALLOW_DB_MUTATIONS: bool = false;
pub const DEFAULT_DB_OPS_DUMP_DIR: &str = "/var/lib/k8s-agent/db-dumps";
pub const DEFAULT_DB_OPS_MAX_CONCURRENCY: usize = 2;
pub const MIN_DB_OPS_MAX_CONCURRENCY: usize = 1;
pub const MAX_DB_OPS_MAX_CONCURRENCY: usize = 4;
pub const DEFAULT_DB_OPS_DUMP_TIMEOUT_SECS: u64 = 110;
pub const MIN_DB_OPS_DUMP_TIMEOUT_SECS: u64 = 15;
pub const MAX_DB_OPS_DUMP_TIMEOUT_SECS: u64 = 260;

pub const DEFAULT_PSQL_BIN: &str = "psql";
pub const DEFAULT_PG_DUMP_BIN: &str = "pg_dump";
pub const DEFAULT_REDIS_CLI_BIN: &str = "redis-cli";
pub const FALLBACK_VALKEY_CLI_BIN: &str = "valkey-cli";
pub const DEFAULT_PG_PORT: u16 = 5432;
pub const DEFAULT_REDIS_PORT: u16 = 6379;
pub const DB_OPS_CONNECT_TIMEOUT_SECS: &str = "5";
pub const DB_OPS_SAFE_PATH_UNIX: &str =
    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const DB_OPS_SAFE_LC_ALL: &str = "C";

pub const DB_OPS_INSPECT_TIMEOUT: Duration = Duration::from_secs(15);
pub const DB_OPS_INSPECT_MIN_REMAINING: Duration = Duration::from_secs(1);
pub const DB_OPS_QUERY_TIMEOUT: Duration = Duration::from_secs(10);
pub const DB_OPS_DNS_TIMEOUT: Duration = Duration::from_secs(5);
pub const DB_OPS_KILL_GRACE: Duration = Duration::from_secs(3);
pub const DB_OPS_PGID_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub const DB_DUMP_STAGED_TTL: Duration = Duration::from_secs(DB_DUMP_STAGED_TTL_SECS);
pub const DB_RESTORE_SESSION_TTL: Duration = Duration::from_secs(DB_RESTORE_SESSION_TTL_SECS);
pub const DB_RESTORE_EXEC_TIMEOUT: Duration =
    Duration::from_secs(DB_RESTORE_EXEC_TIMEOUT_SECS as u64);
pub const DB_STREAM_DUMP_DEFAULT_TIMEOUT: Duration =
    Duration::from_secs(DEFAULT_DB_OPS_DUMP_TIMEOUT_SECS);

#[cfg(windows)]
const DEFAULT_WINDOWS_SYSTEM_ROOT: &str = r"C:\Windows";

/// Validated agent-local configuration for Stage 5 M5 Quick PostgreSQL & Redis DB Ops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbOpsConfig {
    pub enabled: bool,
    pub allow_mutations: bool,
    pub allow_cidrs: Vec<IpCidr>,
    pub dump_dir: PathBuf,
    pub max_concurrency: usize,
    pub dump_timeout: Duration,
    #[cfg(windows)]
    pub windows_system_root: PathBuf,
    #[cfg(any(test, feature = "test-support"))]
    pub psql_bin_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub pg_dump_bin_override: Option<String>,
    #[cfg(any(test, feature = "test-support"))]
    pub redis_bin_override: Option<String>,
}

pub(crate) fn parse_db_ops_config(
    map: &mut HashMap<String, String>,
) -> anyhow::Result<DbOpsConfig> {
    let enabled = parse_bool_default(
        map.remove("AGENT_ENABLE_DB_OPS"),
        DEFAULT_ENABLE_DB_OPS,
        "AGENT_ENABLE_DB_OPS",
    )?;
    let allow_mutations = parse_bool_default(
        map.remove("AGENT_ALLOW_DB_MUTATIONS"),
        DEFAULT_ALLOW_DB_MUTATIONS,
        "AGENT_ALLOW_DB_MUTATIONS",
    )?;
    let allow_cidrs = parse_cidr_allowlist(
        map.remove("AGENT_DB_OPS_ALLOW_CIDRS"),
        "AGENT_DB_OPS_ALLOW_CIDRS",
        true,
    )?;
    let raw_dir = map
        .remove("AGENT_DB_OPS_DUMP_DIR")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_DB_OPS_DUMP_DIR.to_owned());
    let dump_dir = validate_db_ops_dump_dir(Path::new(&raw_dir))?;
    let max_concurrency = parse_clamped_concurrency(map.remove("AGENT_DB_OPS_MAX_CONCURRENCY"))?;
    let dump_timeout = parse_clamped_timeout(map.remove("AGENT_DB_OPS_DUMP_TIMEOUT_SECS"))?;

    #[cfg(windows)]
    let windows_system_root = map
        .get("SYSTEMROOT")
        .or_else(|| map.get("SystemRoot"))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_SYSTEM_ROOT));

    #[cfg(any(test, feature = "test-support"))]
    let psql_bin_override =
        parse_optional_bin(map.remove("AGENT_DB_OPS_PSQL_BIN"), "AGENT_DB_OPS_PSQL_BIN")?;
    #[cfg(any(test, feature = "test-support"))]
    let pg_dump_bin_override = parse_optional_bin(
        map.remove("AGENT_DB_OPS_PG_DUMP_BIN"),
        "AGENT_DB_OPS_PG_DUMP_BIN",
    )?;
    #[cfg(any(test, feature = "test-support"))]
    let redis_bin_override = parse_optional_bin(
        map.remove("AGENT_DB_OPS_REDIS_BIN"),
        "AGENT_DB_OPS_REDIS_BIN",
    )?;

    Ok(DbOpsConfig {
        enabled,
        allow_mutations,
        allow_cidrs,
        dump_dir,
        max_concurrency,
        dump_timeout,
        #[cfg(windows)]
        windows_system_root,
        #[cfg(any(test, feature = "test-support"))]
        psql_bin_override,
        #[cfg(any(test, feature = "test-support"))]
        pg_dump_bin_override,
        #[cfg(any(test, feature = "test-support"))]
        redis_bin_override,
    })
}

pub fn validate_db_ops_dump_dir(path: &Path) -> anyhow::Result<PathBuf> {
    validate_jailed_agent_dir(path, "AGENT_DB_OPS_DUMP_DIR")
}

fn parse_bool_default(raw: Option<String>, default: bool, name: &str) -> anyhow::Result<bool> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(default);
    };
    match val.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        other => bail!("{name} must be boolean (true/false), got '{other}'"),
    }
}

fn parse_clamped_timeout(raw: Option<String>) -> anyhow::Result<Duration> {
    let secs = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v.parse::<u64>().with_context(|| {
            format!("AGENT_DB_OPS_DUMP_TIMEOUT_SECS must be an integer, got '{v}'")
        })?,
        None => DEFAULT_DB_OPS_DUMP_TIMEOUT_SECS,
    };
    Ok(Duration::from_secs(secs.clamp(
        MIN_DB_OPS_DUMP_TIMEOUT_SECS,
        MAX_DB_OPS_DUMP_TIMEOUT_SECS,
    )))
}

fn parse_clamped_concurrency(raw: Option<String>) -> anyhow::Result<usize> {
    let val = match raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) {
        Some(v) => v.parse::<usize>().with_context(|| {
            format!("AGENT_DB_OPS_MAX_CONCURRENCY must be an integer, got '{v}'")
        })?,
        None => DEFAULT_DB_OPS_MAX_CONCURRENCY,
    };
    Ok(val.clamp(MIN_DB_OPS_MAX_CONCURRENCY, MAX_DB_OPS_MAX_CONCURRENCY))
}

#[cfg(any(test, feature = "test-support"))]
fn parse_optional_bin(raw: Option<String>, var_name: &str) -> anyhow::Result<Option<String>> {
    let Some(val) = raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    ensure!(
        !val.contains('\0') && !val.chars().any(char::is_control),
        "{var_name} must not contain NUL or control characters"
    );
    Ok(Some(val))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn db_ops_config_defaults_fail_closed_blocks_imds_and_clamps() {
        let mut empty = HashMap::new();
        let def = parse_db_ops_config(&mut empty).unwrap();
        assert!(!def.enabled);
        assert!(!def.allow_mutations);
        assert!(def.allow_cidrs.is_empty());
        assert_eq!(def.dump_dir, PathBuf::from(DEFAULT_DB_OPS_DUMP_DIR));
        assert_eq!(def.max_concurrency, 2);
        assert_eq!(def.dump_timeout, Duration::from_secs(110));

        let mut bad_imds = HashMap::from([(
            "AGENT_DB_OPS_ALLOW_CIDRS".to_owned(),
            "169.254.169.254/32".to_owned(),
        )]);
        assert!(parse_db_ops_config(&mut bad_imds).is_err());

        let mut ok_rfc = HashMap::from([
            ("AGENT_ENABLE_DB_OPS".to_owned(), "true".to_owned()),
            ("AGENT_ALLOW_DB_MUTATIONS".to_owned(), "true".to_owned()),
            (
                "AGENT_DB_OPS_ALLOW_CIDRS".to_owned(),
                "10.20.0.0/16".to_owned(),
            ),
            ("AGENT_DB_OPS_MAX_CONCURRENCY".to_owned(), "99".to_owned()),
            ("AGENT_DB_OPS_DUMP_TIMEOUT_SECS".to_owned(), "5".to_owned()),
        ]);
        let parsed = parse_db_ops_config(&mut ok_rfc).unwrap();
        assert!(parsed.enabled);
        assert!(parsed.allow_mutations);
        assert_eq!(parsed.max_concurrency, 4);
        assert_eq!(parsed.dump_timeout, Duration::from_secs(15));
    }
}
