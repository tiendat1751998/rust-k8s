//! Guarded PostgreSQL streaming replication inspection and standby promotion via shell-free `psql`.

mod dsn;
mod psql;

use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::Duration;

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, InStreamRedactor, InspectPgReplicationRequest,
    MAX_PG_PROMOTE_WAIT_SECS, MIN_PG_PROMOTE_WAIT_SECS, PgReplicationSnapshot,
    PromotePgStandbyRequest, PromotePgStandbyResult,
};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::config::pg_ha::{
    DEFAULT_PG_HA_INSPECT_TIMEOUT, DEFAULT_PG_HA_PROMOTE_EXEC_TIMEOUT_BUFFER_SECS,
    DEFAULT_PG_HA_PROMOTE_POSTCHECK_TIMEOUT, DEFAULT_PG_HA_PROMOTE_PRECHECK_TIMEOUT,
};

use self::dsn::{SecretScrubContext, resolve_dsn_env};
use self::psql::{
    MAX_LSN_LEN, MAX_MESSAGE_LEN, MAX_SHORT_FIELD_LEN, MAX_STATE_LEN, run_psql_query,
};

pub use dsn::{PgEnvPairs, extract_psql_env};
pub use psql::{
    PgOverviewRow, parse_pg_overview_row, parse_pg_promote_exec, parse_pg_promote_postcheck,
    parse_pg_promote_precheck, parse_pg_replica_peers,
};

const DEFAULT_PSQL_BIN: &str = "psql";

const OVERVIEW_SQL: &str = "SET default_transaction_read_only = on; \
    SET transaction_read_only = on; \
    SELECT pg_is_in_recovery(), \
    replace(translate(left(version(), 128), E'\\r\\n', '  '), '|', ' '), \
    CASE WHEN pg_is_in_recovery() THEN COALESCE(pg_last_wal_receive_lsn()::text, pg_last_wal_replay_lsn()::text, '0/0') ELSE COALESCE(pg_current_wal_lsn()::text, '0/0') END, \
    CASE WHEN pg_is_in_recovery() THEN COALESCE(pg_last_wal_replay_lsn()::text, '') ELSE '' END, \
    CASE WHEN pg_is_in_recovery() THEN GREATEST(COALESCE(pg_wal_lsn_diff(pg_last_wal_receive_lsn(), pg_last_wal_replay_lsn())::bigint, 0), 0) ELSE 0 END, \
    CASE WHEN pg_is_in_recovery() THEN replace(translate(left(COALESCE((SELECT status FROM pg_stat_wal_receiver ORDER BY pid LIMIT 1), ''), 128), E'\\r\\n', '  '), '|', ' ') ELSE '' END";

const REPLICATION_PEERS_SQL: &str = "SET default_transaction_read_only = on; \
    SET transaction_read_only = on; \
    SELECT replace(translate(left(COALESCE(NULLIF(application_name, ''), COALESCE(client_addr::text, 'replica')), 128), E'\\r\\n', '  '), '|', ' '), \
    COALESCE(client_addr::text, ''), \
    replace(translate(left(COALESCE(NULLIF(state, ''), 'unknown'), 64), E'\\r\\n', '  '), '|', ' '), \
    replace(translate(left(COALESCE(NULLIF(sync_state, ''), 'unknown'), 64), E'\\r\\n', '  '), '|', ' '), \
    GREATEST(COALESCE(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn)::bigint, 0), 0) \
    FROM pg_stat_replication \
    ORDER BY application_name, client_addr \
    LIMIT 32";

const PRECHECK_RECOVERY_SQL: &str = "SET default_transaction_read_only = on; \
    SET transaction_read_only = on; \
    SELECT pg_is_in_recovery()";

const POST_PROMOTE_VERIFY_SQL: &str = "SET default_transaction_read_only = on; \
    SET transaction_read_only = on; \
    SELECT pg_is_in_recovery(), \
    CASE WHEN pg_is_in_recovery() THEN COALESCE(pg_last_wal_replay_lsn()::text, '') ELSE COALESCE(pg_current_wal_lsn()::text, '') END";

/// Inspects PostgreSQL streaming replication topology and lag using `env:<KEY>` DSN from process env.
pub async fn inspect_pg_replication(req: InspectPgReplicationRequest) -> AgentResponse {
    inspect_pg_replication_inner(req, None, None, None, None, None).await
}

pub(crate) async fn inspect_pg_replication_with_context(
    req: InspectPgReplicationRequest,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
    psql_override: Option<&str>,
    timeout_override: Option<Duration>,
) -> AgentResponse {
    inspect_pg_replication_inner(
        req,
        secrets_env_path,
        secret_overrides,
        unsealed_secrets,
        psql_override,
        timeout_override,
    )
    .await
}

/// Test-only entrypoint permitting isolated `secrets.env`, secret overrides, `psql` binary, and timeout overrides.
#[cfg(any(test, feature = "test-support"))]
pub async fn inspect_pg_replication_with_options(
    req: InspectPgReplicationRequest,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    psql_override: Option<&str>,
    timeout_override: Option<Duration>,
) -> AgentResponse {
    inspect_pg_replication_inner(
        req,
        secrets_env_path,
        secret_overrides,
        None,
        psql_override,
        timeout_override,
    )
    .await
}

async fn inspect_pg_replication_inner(
    req: InspectPgReplicationRequest,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
    psql_override: Option<&str>,
    timeout_override: Option<Duration>,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return err_resp(
            ErrorCode::InvalidInput,
            InStreamRedactor::redact_str(&err.to_string()),
        );
    }

    let (env_pairs, scrub_ctx) = match resolve_dsn_env(
        &req.dsn_secret_ref,
        secrets_env_path,
        secret_overrides,
        unsealed_secrets,
    ) {
        Ok(res) => res,
        Err((code, msg)) => return err_resp(code, msg),
    };

    let psql_bin = psql_override.unwrap_or(DEFAULT_PSQL_BIN);
    let total_timeout = timeout_override.unwrap_or(DEFAULT_PG_HA_INSPECT_TIMEOUT);
    let deadline = tokio::time::Instant::now() + total_timeout;

    let overview_stdout = match run_psql_query(
        psql_bin,
        &env_pairs,
        &scrub_ctx,
        OVERVIEW_SQL,
        total_timeout,
    )
    .await
    {
        Ok(out) => out,
        Err((code, msg)) => return err_resp(code, msg),
    };

    let overview = match parse_pg_overview_row(&overview_stdout) {
        Ok(row) => row,
        Err((code, msg)) => return err_resp(code, scrub_ctx.scrub_error(&msg)),
    };

    let replicas = if overview.is_in_recovery {
        Vec::new()
    } else {
        let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            return err_resp(
                ErrorCode::UpstreamTimeout,
                format!(
                    "PostgreSQL replication inspection timed out after {}s",
                    total_timeout.as_secs()
                ),
            );
        };
        if remaining.is_zero() {
            return err_resp(
                ErrorCode::UpstreamTimeout,
                format!(
                    "PostgreSQL replication inspection timed out after {}s",
                    total_timeout.as_secs()
                ),
            );
        }
        let peers_stdout = match run_psql_query(
            psql_bin,
            &env_pairs,
            &scrub_ctx,
            REPLICATION_PEERS_SQL,
            remaining,
        )
        .await
        {
            Ok(out) => out,
            Err((code, msg)) => return err_resp(code, msg),
        };
        match parse_pg_replica_peers(&peers_stdout) {
            Ok(peers) => peers,
            Err((code, msg)) => return err_resp(code, scrub_ctx.scrub_error(&msg)),
        }
    };

    let mut snapshot = PgReplicationSnapshot {
        is_in_recovery: overview.is_in_recovery,
        pg_version: overview.pg_version,
        current_or_receive_lsn: overview.current_or_receive_lsn,
        replay_lsn: overview.replay_lsn,
        replay_lag_bytes: overview.replay_lag_bytes,
        wal_receiver_status: overview.wal_receiver_status,
        replicas,
        captured_at: Utc::now(),
    };
    scrub_snapshot(&scrub_ctx, &mut snapshot);

    if let Err(err) = snapshot.validate() {
        return err_resp(
            ErrorCode::InternalError,
            scrub_ctx.scrub_error(&format!(
                "PostgreSQL replication snapshot validation failed: {err}"
            )),
        );
    }

    AgentResponse::PgReplication(snapshot)
}

fn scrub_snapshot(scrub_ctx: &SecretScrubContext, snapshot: &mut PgReplicationSnapshot) {
    snapshot.pg_version = scrub_ctx.scrub_field(&snapshot.pg_version, MAX_SHORT_FIELD_LEN);
    snapshot.current_or_receive_lsn =
        scrub_ctx.scrub_field(&snapshot.current_or_receive_lsn, MAX_LSN_LEN);
    snapshot.replay_lsn = snapshot
        .replay_lsn
        .take()
        .map(|v| scrub_ctx.scrub_field(&v, MAX_LSN_LEN));
    snapshot.wal_receiver_status = snapshot
        .wal_receiver_status
        .take()
        .map(|v| scrub_ctx.scrub_field(&v, MAX_SHORT_FIELD_LEN));
    for peer in &mut snapshot.replicas {
        peer.application_name = scrub_ctx.scrub_field(&peer.application_name, MAX_SHORT_FIELD_LEN);
        peer.client_addr = peer
            .client_addr
            .take()
            .map(|v| scrub_ctx.scrub_field(&v, MAX_SHORT_FIELD_LEN));
        peer.state = scrub_ctx.scrub_field(&peer.state, MAX_STATE_LEN);
        peer.sync_state = scrub_ctx.scrub_field(&peer.sync_state, MAX_STATE_LEN);
    }
}

/// Promotes a standby PostgreSQL instance cleanly after fail-closed recovery precheck and post-verify.
pub async fn promote_pg_standby(req: PromotePgStandbyRequest) -> AgentResponse {
    promote_pg_standby_inner(req, None, None, None, None, None).await
}

pub(crate) async fn promote_pg_standby_with_context(
    req: PromotePgStandbyRequest,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
    psql_override: Option<&str>,
    timeout_override: Option<Duration>,
) -> AgentResponse {
    promote_pg_standby_inner(
        req,
        secrets_env_path,
        secret_overrides,
        unsealed_secrets,
        psql_override,
        timeout_override,
    )
    .await
}

/// Test-only entrypoint permitting isolated `secrets.env`, secret overrides, `psql` binary, and timeout overrides.
#[cfg(any(test, feature = "test-support"))]
pub async fn promote_pg_standby_with_options(
    req: PromotePgStandbyRequest,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    psql_override: Option<&str>,
    timeout_override: Option<Duration>,
) -> AgentResponse {
    promote_pg_standby_inner(
        req,
        secrets_env_path,
        secret_overrides,
        None,
        psql_override,
        timeout_override,
    )
    .await
}

async fn promote_pg_standby_inner(
    req: PromotePgStandbyRequest,
    secrets_env_path: Option<&Path>,
    secret_overrides: Option<&HashMap<String, SecretString>>,
    unsealed_secrets: Option<&BTreeMap<String, Zeroizing<String>>>,
    psql_override: Option<&str>,
    timeout_override: Option<Duration>,
) -> AgentResponse {
    if let Err(err) = req.validate() {
        return err_resp(
            ErrorCode::InvalidInput,
            InStreamRedactor::redact_str(&err.to_string()),
        );
    }
    if !(MIN_PG_PROMOTE_WAIT_SECS..=MAX_PG_PROMOTE_WAIT_SECS).contains(&req.wait_secs) {
        return err_resp(
            ErrorCode::InvalidInput,
            format!(
                "wait_secs must be between {MIN_PG_PROMOTE_WAIT_SECS} and {MAX_PG_PROMOTE_WAIT_SECS}"
            ),
        );
    }

    let (env_pairs, scrub_ctx) = match resolve_dsn_env(
        &req.dsn_secret_ref,
        secrets_env_path,
        secret_overrides,
        unsealed_secrets,
    ) {
        Ok(res) => res,
        Err((code, msg)) => return err_resp(code, msg),
    };

    let psql_bin = psql_override.unwrap_or(DEFAULT_PSQL_BIN);
    let precheck_timeout = timeout_override.unwrap_or(DEFAULT_PG_HA_PROMOTE_PRECHECK_TIMEOUT);

    // Step 1: Fail-closed recovery precheck — NEVER invoke pg_promote() on an existing primary.
    let precheck_stdout = match run_psql_query(
        psql_bin,
        &env_pairs,
        &scrub_ctx,
        PRECHECK_RECOVERY_SQL,
        precheck_timeout,
    )
    .await
    {
        Ok(out) => out,
        Err((code, msg)) => return err_resp(code, msg),
    };
    let in_recovery = match parse_pg_promote_precheck(&precheck_stdout) {
        Ok(flag) => flag,
        Err((code, msg)) => return err_resp(code, scrub_ctx.scrub_error(&msg)),
    };
    if !in_recovery {
        return err_resp(
            ErrorCode::Conflict,
            "target PostgreSQL node is not in recovery (already primary)".to_owned(),
        );
    }

    // Step 2: Guarded pg_promote(true, <validated u16 wait_secs>).
    let promote_sql = format!("SELECT pg_promote(true, {})", req.wait_secs);
    let promote_timeout = timeout_override.unwrap_or_else(|| {
        Duration::from_secs(
            u64::from(req.wait_secs) + DEFAULT_PG_HA_PROMOTE_EXEC_TIMEOUT_BUFFER_SECS,
        )
    });
    let promote_stdout = match run_psql_query(
        psql_bin,
        &env_pairs,
        &scrub_ctx,
        &promote_sql,
        promote_timeout,
    )
    .await
    {
        Ok(out) => out,
        Err((code, msg)) => return err_resp(code, msg),
    };
    let promote_ok = match parse_pg_promote_exec(&promote_stdout) {
        Ok(ok) => ok,
        Err((code, msg)) => return err_resp(code, scrub_ctx.scrub_error(&msg)),
    };

    // Step 3: Post-promote verification confirming recovery exit and current WAL LSN.
    let postcheck_timeout = timeout_override.unwrap_or(DEFAULT_PG_HA_PROMOTE_POSTCHECK_TIMEOUT);
    let postcheck_stdout = match run_psql_query(
        psql_bin,
        &env_pairs,
        &scrub_ctx,
        POST_PROMOTE_VERIFY_SQL,
        postcheck_timeout,
    )
    .await
    {
        Ok(out) => out,
        Err((code, msg)) => return err_resp(code, msg),
    };
    let (post_promote_in_recovery, raw_lsn) = match parse_pg_promote_postcheck(&postcheck_stdout) {
        Ok(parsed) => parsed,
        Err((code, msg)) => return err_resp(code, scrub_ctx.scrub_error(&msg)),
    };

    let timeline_or_lsn = raw_lsn.map(|v| scrub_ctx.scrub_field(&v, MAX_SHORT_FIELD_LEN));
    let message_raw = match (promote_ok, post_promote_in_recovery) {
        (true, false) => "PostgreSQL standby promoted to primary".to_owned(),
        (true, true) => {
            "pg_promote returned true but PostgreSQL instance is still in recovery".to_owned()
        }
        (false, true) => {
            "pg_promote timed out waiting for standby promotion while still in recovery".to_owned()
        }
        (false, false) => {
            "pg_promote returned false although PostgreSQL instance exited recovery".to_owned()
        }
    };
    let message = scrub_ctx.scrub_field(&message_raw, MAX_MESSAGE_LEN);

    let result = PromotePgStandbyResult {
        promoted: promote_ok,
        post_promote_in_recovery,
        timeline_or_lsn,
        message,
    };
    if let Err(err) = result.validate() {
        return err_resp(
            ErrorCode::InternalError,
            scrub_ctx.scrub_error(&format!(
                "PostgreSQL standby promotion result validation failed: {err}"
            )),
        );
    }

    AgentResponse::PgStandbyPromoted(result)
}

fn err_resp(code: ErrorCode, message: String) -> AgentResponse {
    AgentResponse::Error { code, message }
}
