//! Stage 6 Track 3B interactive PostgreSQL 16 workbench: table listing, read-only schema/index/data preview,
//! redacted `pg_stat_activity`, and fail-closed `pg_cancel_backend`/`pg_terminate_backend` signaling.

use std::collections::BTreeSet;
use std::time::Instant;

use chrono::Utc;
use common::{
    AgentResponse, DB_PG_LOCK_TIMEOUT_MS, DB_PG_STATEMENT_TIMEOUT_MS,
    DEFAULT_DB_EXPLAIN_TIMEOUT_MS, DbActivityListResult, DbExplainRequest, DbExplainResult,
    DbInspectLocksRequest, DbInspectTableRequest, DbListActivityRequest, DbListTablesRequest,
    DbLocksResult, DbSignalSessionRequest, DbSignalSessionResult, DbTableDetailResult,
    DbTablesListResult, ErrorCode, MAX_DB_ACTIVITY_ROWS, MAX_DB_EXPLAIN_JSON_BYTES,
    MAX_DB_EXPLAIN_JSON_DEPTH, MAX_DB_LIST_TABLES, MAX_DB_LOCKS_QUERY_PREVIEW_BYTES,
    MAX_DB_LOCKS_ROWS, MAX_DB_OPS_RESPONSE_FRAME_BYTES, MAX_DB_QUERY_OUTPUT_BYTES,
    MAX_DB_TABLE_PREVIEW_ROWS, MIN_DB_EXPLAIN_TIMEOUT_MS, PgDatabaseLiveStatsDto, PgLockSessionDto,
    PgSessionActivityDto, PgTableColumnDto, PgTableIndexDto, PgTableListEntryDto,
    check_json_max_depth, quote_pg_identifier, validate_pg_explain_target_sql,
    validate_pg_identifier,
};

use crate::config::db_ops::{
    DB_OPS_INSPECT_MIN_REMAINING, DB_OPS_INSPECT_TIMEOUT, DB_OPS_QUERY_TIMEOUT,
};
use crate::docker_ops::truncate_utf8_bytes;

use super::pg_parse::parse_rfc4180_csv;
use super::postgres::{build_pg_env, psql_bin};
use super::sql_guard::PsqlRestoreSqlScanner;
use super::transport::run_db_command_captured;
use super::{DbExecCtx, elapsed_ms};

const MAX_TABLE_COLUMNS: usize = 512;
const MAX_TABLE_INDEXES: usize = 256;

fn psql_csv_args(sql: &str) -> Vec<String> {
    vec![
        "-X".to_owned(),
        "-q".to_owned(),
        "--csv".to_owned(),
        "--no-password".to_owned(),
        "-v".to_owned(),
        "ON_ERROR_STOP=1".to_owned(),
        "-c".to_owned(),
        sql.to_owned(),
    ]
}

fn csv_cell(row: &[Option<String>], idx: usize) -> &str {
    row.get(idx).and_then(|c| c.as_deref()).unwrap_or("")
}

/// Lists user tables/views/materialized views with size & row estimates (read-only).
pub(crate) async fn list_tables(ctx: &DbExecCtx<'_>, req: &DbListTablesRequest) -> AgentResponse {
    let started = Instant::now();
    let schema_clause = match req.schema.as_deref() {
        Some(s) => {
            if let Err(err) = validate_pg_identifier(s) {
                return AgentResponse::Error {
                    code: err.error_code(),
                    message: err.to_string(),
                };
            }
            format!("AND n.nspname = '{s}'")
        }
        None => String::new(),
    };

    let sql = format!(
        "SELECT n.nspname, c.relname, \
         CASE c.relkind WHEN 'r' THEN 'table' WHEN 'p' THEN 'partitioned_table' \
         WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized_view' ELSE 'other' END, \
         COALESCE(GREATEST(c.reltuples::bigint, 0), 0), \
         COALESCE(pg_total_relation_size(c.oid), 0), \
         COALESCE(pg_indexes_size(c.oid), 0) \
         FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r','p','v','m') \
         AND n.nspname NOT LIKE 'pg_%' AND n.nspname <> 'information_schema' \
         {schema_clause} \
         ORDER BY pg_total_relation_size(c.oid) DESC, n.nspname ASC, c.relname ASC \
         LIMIT {}",
        MAX_DB_LIST_TABLES + 1
    );

    let env = build_pg_env(ctx, true);
    let out = match run_db_command_captured(
        ctx,
        psql_bin(ctx),
        &psql_csv_args(&sql),
        &env,
        DB_OPS_INSPECT_TIMEOUT,
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let search_lower = req
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let mut tables = Vec::new();
    let mut schemas_set = BTreeSet::new();
    let mut truncated = out.truncated;

    let (_, rows) = parse_rfc4180_csv(&out.stdout);
    for row in rows {
        let schema = csv_cell(&row, 0).trim();
        let name = csv_cell(&row, 1).trim();
        let table_type = {
            let t = csv_cell(&row, 2).trim();
            if t.is_empty() { "table" } else { t }
        };
        let row_estimate = csv_cell(&row, 3).trim().parse::<i64>().unwrap_or(0).max(0);
        let total_bytes = csv_cell(&row, 4).trim().parse::<u64>().unwrap_or(0);
        let index_bytes = csv_cell(&row, 5).trim().parse::<u64>().unwrap_or(0);
        if schema.is_empty() || name.is_empty() {
            continue;
        }
        schemas_set.insert(truncate_utf8_bytes(schema, 63));
        if let Some(ref needle) = search_lower
            && !name.to_ascii_lowercase().contains(needle.as_str())
            && !schema.to_ascii_lowercase().contains(needle.as_str())
        {
            continue;
        }
        if tables.len() >= MAX_DB_LIST_TABLES {
            truncated = true;
            break;
        }
        tables.push(PgTableListEntryDto {
            schema: truncate_utf8_bytes(schema, 63),
            name: truncate_utf8_bytes(name, 63),
            table_type: truncate_utf8_bytes(table_type, 32),
            row_estimate,
            total_bytes,
            index_bytes,
        });
    }

    let mut result = DbTablesListResult {
        database: truncate_utf8_bytes(ctx.target.database.as_deref().unwrap_or("postgres"), 128),
        schemas: schemas_set.into_iter().take(MAX_DB_LIST_TABLES).collect(),
        tables,
        truncated,
        duration_ms: elapsed_ms(started),
    };
    enforce_tables_frame_cap(&mut result);
    AgentResponse::DbTablesList(result)
}

/// Inspects a single PostgreSQL table: columns, indexes, sizes, and bounded `BEGIN READ ONLY` data preview (`<= 200` rows).
pub(crate) async fn inspect_table(
    ctx: &DbExecCtx<'_>,
    req: &DbInspectTableRequest,
) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;

    let (quoted_schema, quoted_table) = match (
        quote_pg_identifier(&req.schema),
        quote_pg_identifier(&req.table),
    ) {
        (Ok(s), Ok(t)) => (s, t),
        (Err(e), _) | (_, Err(e)) => {
            return AgentResponse::Error {
                code: e.error_code(),
                message: e.to_string(),
            };
        }
    };
    // Both `req.schema` and `req.table` strictly match `^[A-Za-z_][A-Za-z0-9_$]*$` (validated above).
    let schema_lit = &req.schema;
    let table_lit = &req.table;

    let env = build_pg_env(ctx, true);
    let bin = psql_bin(ctx);

    let meta_sql = format!(
        "SELECT COALESCE(GREATEST(c.reltuples::bigint, 0), 0), \
         COALESCE(pg_total_relation_size(c.oid), 0), \
         COALESCE(pg_indexes_size(c.oid), 0) \
         FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = '{schema_lit}' AND c.relname = '{table_lit}' LIMIT 1"
    );
    let meta_out = match run_db_command_captured(
        ctx,
        bin,
        &psql_csv_args(&meta_sql),
        &env,
        deadline.saturating_duration_since(Instant::now()),
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let (row_estimate, total_bytes, index_bytes) = parse_table_meta_csv(&meta_out.stdout);

    let cols_sql = format!(
        "SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod), \
         NOT a.attnotnull, COALESCE(pg_get_expr(ad.adbin, ad.adrelid), ''), \
         EXISTS(SELECT 1 FROM pg_index i WHERE i.indrelid = c.oid AND i.indisprimary AND a.attnum = ANY(i.indkey)) \
         FROM pg_attribute a \
         JOIN pg_class c ON c.oid = a.attrelid \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum \
         WHERE n.nspname = '{schema_lit}' AND c.relname = '{table_lit}' \
         AND a.attnum > 0 AND NOT a.attisdropped \
         ORDER BY a.attnum ASC LIMIT {MAX_TABLE_COLUMNS}"
    );
    let columns =
        if deadline.saturating_duration_since(Instant::now()) >= DB_OPS_INSPECT_MIN_REMAINING {
            match run_db_command_captured(
                ctx,
                bin,
                &psql_csv_args(&cols_sql),
                &env,
                deadline.saturating_duration_since(Instant::now()),
                MAX_DB_QUERY_OUTPUT_BYTES,
            )
            .await
            {
                Ok(o) => parse_table_columns_csv(&o.stdout),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

    let idx_sql = format!(
        "SELECT ic.relname, i.indisunique, i.indisprimary, \
         pg_get_indexdef(i.indexrelid), COALESCE(pg_relation_size(i.indexrelid), 0) \
         FROM pg_index i \
         JOIN pg_class tc ON tc.oid = i.indrelid \
         JOIN pg_namespace n ON n.oid = tc.relnamespace \
         JOIN pg_class ic ON ic.oid = i.indexrelid \
         WHERE n.nspname = '{schema_lit}' AND tc.relname = '{table_lit}' \
         ORDER BY i.indisprimary DESC, ic.relname ASC LIMIT {MAX_TABLE_INDEXES}"
    );
    let indexes =
        if deadline.saturating_duration_since(Instant::now()) >= DB_OPS_INSPECT_MIN_REMAINING {
            match run_db_command_captured(
                ctx,
                bin,
                &psql_csv_args(&idx_sql),
                &env,
                deadline.saturating_duration_since(Instant::now()),
                MAX_DB_QUERY_OUTPUT_BYTES,
            )
            .await
            {
                Ok(o) => parse_table_indexes_csv(ctx, &o.stdout),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };

    let preview_limit = usize::from(req.preview_limit.min(MAX_DB_TABLE_PREVIEW_ROWS));
    let mut preview_columns = Vec::new();
    let mut preview_rows = Vec::new();
    let mut preview_truncated = false;

    if preview_limit > 0
        && deadline.saturating_duration_since(Instant::now()) >= DB_OPS_INSPECT_MIN_REMAINING
    {
        let select_sql = format!(
            "SELECT * FROM {quoted_schema}.{quoted_table} LIMIT {} OFFSET {}",
            preview_limit + 1,
            req.preview_offset
        );
        let preview_args = vec![
            "-X".to_owned(),
            "-q".to_owned(),
            "--csv".to_owned(),
            "--no-password".to_owned(),
            "-v".to_owned(),
            "ON_ERROR_STOP=1".to_owned(),
            "-c".to_owned(),
            "BEGIN READ ONLY".to_owned(),
            "-c".to_owned(),
            format!("SET LOCAL statement_timeout = '{DB_PG_STATEMENT_TIMEOUT_MS}ms'"),
            "-c".to_owned(),
            select_sql,
            "-c".to_owned(),
            "COMMIT".to_owned(),
        ];
        match run_db_command_captured(
            ctx,
            bin,
            &preview_args,
            &env,
            deadline.saturating_duration_since(Instant::now()),
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
        {
            Ok(out) => {
                let (cols, mut rows) = parse_rfc4180_csv(&out.stdout);
                preview_truncated = out.truncated;
                if rows.len() > preview_limit {
                    rows.truncate(preview_limit);
                    preview_truncated = true;
                }
                preview_columns = cols.into_iter().take(256).collect();
                preview_rows = rows
                    .into_iter()
                    .map(|row| {
                        row.into_iter()
                            .take(256)
                            .map(|cell| cell.map(|v| truncate_utf8_bytes(&ctx.scrub(&v), 1024)))
                            .collect()
                    })
                    .collect();
            }
            Err(resp) => return *resp,
        }
    }

    let mut detail = DbTableDetailResult {
        schema: req.schema.clone(),
        table: req.table.clone(),
        row_estimate,
        total_bytes,
        index_bytes,
        columns,
        indexes,
        preview_columns,
        preview_rows,
        preview_truncated,
        duration_ms: elapsed_ms(started),
    };
    enforce_table_detail_frame_cap(&mut detail);
    AgentResponse::DbTableDetail(Box::new(detail))
}

/// Lists active/recent PostgreSQL sessions from `pg_stat_activity` with redacted queries (`<= 100` rows).
pub(crate) async fn list_activity(
    ctx: &DbExecCtx<'_>,
    req: &DbListActivityRequest,
) -> AgentResponse {
    let started = Instant::now();
    let state_filter = if req.include_idle {
        ""
    } else {
        "AND COALESCE(state, '') <> 'idle'"
    };
    let sql = format!(
        "SELECT pid, COALESCE(usename, ''), COALESCE(datname, ''), \
         COALESCE(application_name, ''), COALESCE(host(client_addr), ''), \
         COALESCE(state, ''), COALESCE(wait_event_type, ''), COALESCE(wait_event, ''), \
         COALESCE(GREATEST(EXTRACT(EPOCH FROM (now() - COALESCE(query_start, state_change, backend_start)))::bigint * 1000, 0), 0), \
         (pid = pg_backend_pid()), \
         left(regexp_replace(COALESCE(query, ''), E'[\\r\\n\\t]+', ' ', 'g'), 512) \
         FROM pg_stat_activity \
         WHERE datname = current_database() {state_filter} \
         ORDER BY query_start ASC NULLS LAST, pid ASC \
         LIMIT {}",
        MAX_DB_ACTIVITY_ROWS + 1
    );

    let env = build_pg_env(ctx, true);
    let out = match run_db_command_captured(
        ctx,
        psql_bin(ctx),
        &psql_csv_args(&sql),
        &env,
        DB_OPS_QUERY_TIMEOUT,
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let mut sessions = Vec::new();
    let mut truncated = out.truncated;

    let (_, rows) = parse_rfc4180_csv(&out.stdout);
    for row in rows {
        let Ok(pid) = csv_cell(&row, 0).trim().parse::<i32>() else {
            continue;
        };
        let username = truncate_utf8_bytes(csv_cell(&row, 1).trim(), 128);
        let database = truncate_utf8_bytes(csv_cell(&row, 2).trim(), 128);
        let application_name = truncate_utf8_bytes(&ctx.scrub(csv_cell(&row, 3).trim()), 128);
        let client_addr = {
            let s = csv_cell(&row, 4).trim();
            (!s.is_empty()).then(|| truncate_utf8_bytes(s, 64))
        };
        let state = truncate_utf8_bytes(csv_cell(&row, 5).trim(), 64);
        let wait_event_type = {
            let s = csv_cell(&row, 6).trim();
            (!s.is_empty()).then(|| truncate_utf8_bytes(s, 64))
        };
        let wait_event = {
            let s = csv_cell(&row, 7).trim();
            (!s.is_empty()).then(|| truncate_utf8_bytes(s, 64))
        };
        let duration_ms = csv_cell(&row, 8).trim().parse::<u64>().unwrap_or(0);
        let is_current_backend = matches!(csv_cell(&row, 9).trim(), "t" | "true" | "1");
        let query_preview = truncate_utf8_bytes(&ctx.scrub(csv_cell(&row, 10).trim()), 512);

        if sessions.len() >= MAX_DB_ACTIVITY_ROWS {
            truncated = true;
            break;
        }
        sessions.push(PgSessionActivityDto {
            pid,
            username,
            database,
            application_name,
            client_addr,
            state,
            wait_event_type,
            wait_event,
            duration_ms,
            query_preview,
            is_current_backend,
        });
    }

    let stats_remaining = DB_OPS_QUERY_TIMEOUT.saturating_sub(started.elapsed());
    let db_stats = if stats_remaining >= DB_OPS_INSPECT_MIN_REMAINING {
        match run_db_command_captured(
            ctx,
            psql_bin(ctx),
            &psql_csv_args(PG_DB_LIVE_STATS_SQL),
            &env,
            stats_remaining,
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
        {
            Ok(stats_out) => parse_pg_db_live_stats_csv(&stats_out.stdout),
            Err(_) => None,
        }
    } else {
        None
    };

    AgentResponse::DbActivityList(DbActivityListResult {
        sessions,
        truncated,
        captured_at: Utc::now(),
        duration_ms: elapsed_ms(started),
        db_stats,
    })
}

const PG_DB_LIVE_STATS_SQL: &str = "\
SELECT \
  COALESCE(pg_database_size(current_database()), 0)::bigint, \
  COALESCE(d.blks_hit, 0)::bigint, \
  COALESCE(d.blks_read, 0)::bigint, \
  COALESCE(d.xact_commit, 0)::bigint, \
  COALESCE(d.xact_rollback, 0)::bigint, \
  COALESCE(d.deadlocks, 0)::bigint, \
  COALESCE(d.temp_bytes, 0)::bigint, \
  COALESCE((SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'active'), 0)::int, \
  COALESCE((SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle'), 0)::int, \
  COALESCE((SELECT COUNT(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%'), 0)::int, \
  COALESCE(NULLIF(current_setting('max_connections'), '')::int, 0) \
FROM pg_stat_database d \
WHERE d.datname = current_database() \
LIMIT 1";

/// Parses 11-column read-only `pg_stat_database` + connection-count CSV output into [`PgDatabaseLiveStatsDto`].
/// Strictly requires all 11 numeric columns so unrelated `psql` responses return `None`.
pub fn parse_pg_db_live_stats_csv(raw: &str) -> Option<PgDatabaseLiveStatsDto> {
    let (_, rows) = parse_rfc4180_csv(raw);
    let row = rows.first()?;
    if row.len() < 11 {
        return None;
    }
    let database_size_bytes = csv_cell(row, 0).trim().parse::<u64>().ok()?;
    let blks_hit = csv_cell(row, 1).trim().parse::<u64>().ok()?;
    let blks_read = csv_cell(row, 2).trim().parse::<u64>().ok()?;
    let xact_commit = csv_cell(row, 3).trim().parse::<u64>().ok()?;
    let xact_rollback = csv_cell(row, 4).trim().parse::<u64>().ok()?;
    let deadlocks = csv_cell(row, 5).trim().parse::<u64>().ok()?;
    let temp_bytes = csv_cell(row, 6).trim().parse::<u64>().ok()?;
    let active_connections = csv_cell(row, 7).trim().parse::<u32>().ok()?;
    let idle_connections = csv_cell(row, 8).trim().parse::<u32>().ok()?;
    let idle_in_tx_connections = csv_cell(row, 9).trim().parse::<u32>().ok()?;
    let max_connections = csv_cell(row, 10).trim().parse::<u32>().ok()?;

    let total_blks = blks_hit.saturating_add(blks_read);
    let cache_hit_ratio_pct = if total_blks > 0 {
        let pct = (blks_hit as f64 / total_blks as f64) * 100.0;
        Some(((pct * 100.0).round() / 100.0).clamp(0.0, 100.0))
    } else {
        None
    };

    Some(PgDatabaseLiveStatsDto {
        database_size_bytes,
        cache_hit_ratio_pct,
        xact_commit,
        xact_rollback,
        deadlocks,
        temp_bytes,
        active_connections,
        idle_connections,
        idle_in_tx_connections,
        max_connections,
    })
}

/// Executes `pg_cancel_backend(pid)` or `pg_terminate_backend(pid)` guarded by `WHERE pid <> pg_backend_pid()`.
/// Caller MUST enforce `AGENT_ALLOW_DB_MUTATIONS=true` before invoking.
pub(crate) async fn signal_session(
    ctx: &DbExecCtx<'_>,
    req: &DbSignalSessionRequest,
) -> AgentResponse {
    if req.pid <= 0 {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: "postgresql backend pid must be positive (> 0)".to_owned(),
        };
    }
    let pg_fn = req.signal.as_pg_fn();
    let pid = req.pid;
    let sql = format!(
        "SELECT COALESCE((SELECT {pg_fn}(pid) FROM pg_stat_activity WHERE pid = {pid} AND datname = current_database() AND pid <> pg_backend_pid()), false)"
    );
    let env = build_pg_env(ctx, false);
    let args = vec![
        "-X".to_owned(),
        "-A".to_owned(),
        "-t".to_owned(),
        "--no-password".to_owned(),
        "-v".to_owned(),
        "ON_ERROR_STOP=1".to_owned(),
        "-c".to_owned(),
        format!("SET statement_timeout = '{DB_PG_STATEMENT_TIMEOUT_MS}ms'"),
        "-c".to_owned(),
        sql,
    ];
    let out =
        match run_db_command_captured(ctx, psql_bin(ctx), &args, &env, DB_OPS_QUERY_TIMEOUT, 4096)
            .await
        {
            Ok(o) => o,
            Err(resp) => return *resp,
        };

    let signaled = out
        .stdout
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .is_some_and(|v| matches!(v, "t" | "true" | "1"));

    let message = if signaled {
        format!("{pg_fn}({pid}) delivered")
    } else {
        format!("{pg_fn}({pid}) returned false (session not found or is current backend)")
    };

    AgentResponse::DbSessionSignaled(DbSignalSessionResult {
        pid,
        signal: req.signal,
        signaled,
        message,
    })
}

fn parse_table_meta_csv(raw: &str) -> (i64, u64, u64) {
    let (_, rows) = parse_rfc4180_csv(raw);
    let Some(row) = rows.first() else {
        return (0, 0, 0);
    };
    let est = csv_cell(row, 0).trim().parse::<i64>().unwrap_or(0).max(0);
    let total = csv_cell(row, 1).trim().parse::<u64>().unwrap_or(0);
    let idx = csv_cell(row, 2).trim().parse::<u64>().unwrap_or(0);
    (est, total, idx)
}

fn parse_table_columns_csv(raw: &str) -> Vec<PgTableColumnDto> {
    let (_, rows) = parse_rfc4180_csv(raw);
    let mut out = Vec::new();
    for row in rows {
        let name = csv_cell(&row, 0).trim();
        if name.is_empty() {
            continue;
        }
        let data_type = {
            let t = csv_cell(&row, 1).trim();
            if t.is_empty() { "text" } else { t }
        };
        let nullable = matches!(csv_cell(&row, 2).trim(), "t" | "true" | "1");
        let default_expr = {
            let d = csv_cell(&row, 3).trim();
            (!d.is_empty()).then(|| truncate_utf8_bytes(d, 256))
        };
        let is_primary_key = matches!(csv_cell(&row, 4).trim(), "t" | "true" | "1");
        out.push(PgTableColumnDto {
            name: truncate_utf8_bytes(name, 63),
            data_type: truncate_utf8_bytes(data_type, 128),
            nullable,
            default_expr,
            is_primary_key,
        });
        if out.len() >= MAX_TABLE_COLUMNS {
            break;
        }
    }
    out
}

fn parse_table_indexes_csv(ctx: &DbExecCtx<'_>, raw: &str) -> Vec<PgTableIndexDto> {
    let (_, rows) = parse_rfc4180_csv(raw);
    let mut out = Vec::new();
    for row in rows {
        let name = csv_cell(&row, 0).trim();
        if name.is_empty() {
            continue;
        }
        let is_unique = matches!(csv_cell(&row, 1).trim(), "t" | "true" | "1");
        let is_primary = matches!(csv_cell(&row, 2).trim(), "t" | "true" | "1");
        let definition = truncate_utf8_bytes(&ctx.scrub(csv_cell(&row, 3).trim()), 512);
        let size_bytes = csv_cell(&row, 4).trim().parse::<u64>().unwrap_or(0);
        out.push(PgTableIndexDto {
            name: truncate_utf8_bytes(name, 63),
            is_unique,
            is_primary,
            definition,
            size_bytes,
        });
        if out.len() >= MAX_TABLE_INDEXES {
            break;
        }
    }
    out
}

fn enforce_tables_frame_cap(res: &mut DbTablesListResult) {
    while serde_json::to_vec(res).is_ok_and(|b| b.len() > MAX_DB_OPS_RESPONSE_FRAME_BYTES)
        && !res.tables.is_empty()
    {
        let keep = res.tables.len() / 2;
        res.tables.truncate(keep);
        res.truncated = true;
    }
}

fn enforce_table_detail_frame_cap(detail: &mut DbTableDetailResult) {
    while serde_json::to_vec(detail).is_ok_and(|b| b.len() > MAX_DB_OPS_RESPONSE_FRAME_BYTES)
        && !detail.preview_rows.is_empty()
    {
        let keep = detail.preview_rows.len() / 2;
        detail.preview_rows.truncate(keep);
        detail.preview_truncated = true;
    }
}

fn enforce_locks_frame_cap(res: &mut DbLocksResult) {
    while serde_json::to_vec(res).is_ok_and(|b| b.len() > MAX_DB_OPS_RESPONSE_FRAME_BYTES)
        && !res.locks.is_empty()
    {
        let keep = res.locks.len() / 2;
        res.locks.truncate(keep);
        res.truncated = true;
    }
}

/// Parsed `EXPLAIN (FORMAT JSON)` tuple: `(plan_json, planning_time_ms, execution_time_ms, total_cost)`.
pub type ParsedPgExplain = (serde_json::Value, Option<f64>, Option<f64>, Option<f64>);

/// Parses raw PostgreSQL `EXPLAIN ([ANALYZE, ]BUFFERS, FORMAT JSON)` stdout with `<= 256 KiB`
/// serialized size and `<= 64` recursive depth guards, extracting top-level timing/cost metrics.
pub fn parse_pg_explain_json(raw: &str) -> Result<ParsedPgExplain, (ErrorCode, String)> {
    let trimmed = raw.trim();
    let json_slice = if trimmed.starts_with('[') && trimmed.ends_with(']') {
        trimmed
    } else {
        let Some(start) = trimmed.find('[') else {
            return Err((
                ErrorCode::InternalError,
                "PostgreSQL EXPLAIN output did not contain a JSON plan array".to_owned(),
            ));
        };
        let Some(end) = trimmed.rfind(']') else {
            return Err((
                ErrorCode::InternalError,
                "PostgreSQL EXPLAIN output contained an incomplete JSON plan array".to_owned(),
            ));
        };
        if end < start {
            return Err((
                ErrorCode::InternalError,
                "PostgreSQL EXPLAIN output contained malformed JSON delimiters".to_owned(),
            ));
        }
        &trimmed[start..=end]
    };

    if json_slice.len() > MAX_DB_EXPLAIN_JSON_BYTES {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "PostgreSQL EXPLAIN plan ({} B) exceeds {MAX_DB_EXPLAIN_JSON_BYTES} B limit",
                json_slice.len()
            ),
        ));
    }

    let plan_json: serde_json::Value = serde_json::from_str(json_slice).map_err(|err| {
        (
            ErrorCode::InternalError,
            format!("failed to parse PostgreSQL EXPLAIN JSON: {err}"),
        )
    })?;

    if !check_json_max_depth(&plan_json, MAX_DB_EXPLAIN_JSON_DEPTH) {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "PostgreSQL EXPLAIN plan nesting depth exceeds {MAX_DB_EXPLAIN_JSON_DEPTH} limit"
            ),
        ));
    }

    let serialized_len = serde_json::to_vec(&plan_json)
        .map_err(|err| {
            (
                ErrorCode::InternalError,
                format!("failed to measure PostgreSQL EXPLAIN JSON: {err}"),
            )
        })?
        .len();
    if serialized_len > MAX_DB_EXPLAIN_JSON_BYTES {
        return Err((
            ErrorCode::InvalidInput,
            format!(
                "PostgreSQL EXPLAIN plan ({serialized_len} B) exceeds {MAX_DB_EXPLAIN_JSON_BYTES} B limit"
            ),
        ));
    }

    let root_obj = match &plan_json {
        serde_json::Value::Array(arr) => arr.first().and_then(serde_json::Value::as_object),
        serde_json::Value::Object(obj) => Some(obj),
        _ => None,
    };
    let Some(root) = root_obj else {
        return Err((
            ErrorCode::InternalError,
            "PostgreSQL EXPLAIN JSON root array is empty or missing plan object".to_owned(),
        ));
    };

    let planning_time_ms = root
        .get("Planning Time")
        .and_then(serde_json::Value::as_f64)
        .filter(|v| v.is_finite());
    let execution_time_ms = root
        .get("Execution Time")
        .and_then(serde_json::Value::as_f64)
        .filter(|v| v.is_finite());
    let total_cost = root
        .get("Plan")
        .and_then(serde_json::Value::as_object)
        .and_then(|p| p.get("Total Cost"))
        .and_then(serde_json::Value::as_f64)
        .filter(|v| v.is_finite());

    Ok((plan_json, planning_time_ms, execution_time_ms, total_cost))
}

fn scrub_json_strings_iter(root: &mut serde_json::Value, scrub: impl Fn(&str) -> String) {
    let mut stack: Vec<&mut serde_json::Value> = vec![root];
    while let Some(node) = stack.pop() {
        match node {
            serde_json::Value::String(s) => {
                let scrubbed = scrub(s);
                if scrubbed != *s {
                    *s = scrubbed;
                }
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push(item);
                }
            }
            serde_json::Value::Object(map) => {
                for val in map.values_mut() {
                    stack.push(val);
                }
            }
            serde_json::Value::Null | serde_json::Value::Bool(_) | serde_json::Value::Number(_) => {
            }
        }
    }
}

/// Triple-guarded read-only PostgreSQL `EXPLAIN ([ANALYZE, ]BUFFERS, FORMAT JSON)` with unconditional `ROLLBACK`.
pub(crate) async fn explain_query(ctx: &DbExecCtx<'_>, req: &DbExplainRequest) -> AgentResponse {
    let started = Instant::now();

    // Layer 1: strict read-only target SQL validator (SELECT|WITH|TABLE|VALUES only, psql parity).
    let cleaned_sql = match validate_pg_explain_target_sql(&req.sql) {
        Ok(v) => v,
        Err(err) => {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
    };

    // Layer 2: full `psqlscan.l` stateful scanner pass on the agent.
    let mut scanner = PsqlRestoreSqlScanner::new();
    if let Err((code, msg)) = scanner.feed(cleaned_sql.as_bytes()) {
        return AgentResponse::Error { code, message: msg };
    }
    if let Err((code, msg)) = scanner.finish() {
        return AgentResponse::Error { code, message: msg };
    }

    let timeout_ms = req
        .timeout_ms
        .unwrap_or(DEFAULT_DB_EXPLAIN_TIMEOUT_MS)
        .clamp(MIN_DB_EXPLAIN_TIMEOUT_MS, common::MAX_DB_EXPLAIN_TIMEOUT_MS);
    let explain_opts = if req.analyze {
        "ANALYZE, BUFFERS, FORMAT JSON"
    } else {
        "BUFFERS, FORMAT JSON"
    };
    let explain_sql = format!("EXPLAIN ({explain_opts}) {cleaned_sql}");

    // Layer 3: `PGOPTIONS default_transaction_read_only=on` + explicit `BEGIN READ ONLY ... ROLLBACK`.
    let env = build_pg_env(ctx, true);
    let args = vec![
        "-X".to_owned(),
        "-A".to_owned(),
        "-t".to_owned(),
        "-q".to_owned(),
        "--no-password".to_owned(),
        "-v".to_owned(),
        "ON_ERROR_STOP=1".to_owned(),
        "-c".to_owned(),
        "BEGIN READ ONLY".to_owned(),
        "-c".to_owned(),
        format!("SET LOCAL statement_timeout = '{timeout_ms}ms'"),
        "-c".to_owned(),
        format!("SET LOCAL lock_timeout = '{DB_PG_LOCK_TIMEOUT_MS}ms'"),
        "-c".to_owned(),
        explain_sql,
        "-c".to_owned(),
        "ROLLBACK".to_owned(),
    ];

    let out = match run_db_command_captured(
        ctx,
        psql_bin(ctx),
        &args,
        &env,
        DB_OPS_INSPECT_TIMEOUT,
        MAX_DB_EXPLAIN_JSON_BYTES.saturating_add(1024),
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    if out.truncated {
        return AgentResponse::Error {
            code: ErrorCode::InvalidInput,
            message: format!(
                "PostgreSQL EXPLAIN plan output exceeded {MAX_DB_EXPLAIN_JSON_BYTES} B limit"
            ),
        };
    }

    let scrubbed_stdout = ctx.scrub(&out.stdout);
    let (mut plan_json, planning_time_ms, execution_time_ms, total_cost) =
        match parse_pg_explain_json(&scrubbed_stdout) {
            Ok(parsed) => parsed,
            Err((code, msg)) => {
                return AgentResponse::Error {
                    code,
                    message: ctx.scrub(&msg),
                };
            }
        };
    scrub_json_strings_iter(&mut plan_json, |s| ctx.scrub(s));

    let result = DbExplainResult {
        analyze: req.analyze,
        planning_time_ms,
        execution_time_ms,
        total_cost,
        plan_json,
        truncated: false,
        duration_ms: elapsed_ms(started),
    };
    if let Err(err) = result.validate() {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    AgentResponse::DbExplainResult(Box::new(result))
}

/// Builds the read-only PostgreSQL 16 `pg_locks` + `pg_stat_activity` + `pg_blocking_pids` query (`LIMIT 201`).
pub fn build_pg_locks_sql(only_blocking: bool) -> String {
    let blocking_filter = if only_blocking {
        "AND (NOT COALESCE(l.granted, true) OR cardinality(COALESCE(bg.blocked_by, ARRAY[]::integer[])) > 0 OR ab.blocker_pid IS NOT NULL)"
    } else {
        ""
    };
    format!(
        "WITH blocking_graph AS ( \
            SELECT a.pid, pg_blocking_pids(a.pid) AS blocked_by \
            FROM pg_stat_activity a \
            WHERE a.datname = current_database() \
        ), \
        all_blockers AS ( \
            SELECT DISTINCT unnest(blocked_by) AS blocker_pid \
            FROM blocking_graph \
            WHERE cardinality(blocked_by) > 0 \
        ) \
        SELECT \
            a.pid, \
            COALESCE(a.usename, ''), \
            COALESCE(a.datname, ''), \
            COALESCE(a.state, ''), \
            COALESCE(a.wait_event_type, ''), \
            COALESCE(a.wait_event, ''), \
            COALESCE(array_to_string(bg.blocked_by, ','), ''), \
            COALESCE(GREATEST(EXTRACT(EPOCH FROM (now() - COALESCE(a.query_start, a.state_change, a.backend_start)))::bigint * 1000, 0), 0), \
            left(regexp_replace(COALESCE(a.query, ''), E'[\\r\\n\\t]+', ' ', 'g'), {MAX_DB_LOCKS_QUERY_PREVIEW_BYTES}), \
            COALESCE(l.mode, ''), \
            COALESCE(l.locktype, ''), \
            COALESCE(l.granted, true), \
            COALESCE(CASE WHEN n.nspname IS NOT NULL AND c.relname IS NOT NULL THEN n.nspname || '.' || c.relname ELSE '' END, ''), \
            (a.pid = pg_backend_pid()), \
            (ab.blocker_pid IS NOT NULL) \
        FROM pg_locks l \
        JOIN pg_stat_activity a ON a.pid = l.pid \
        LEFT JOIN blocking_graph bg ON bg.pid = a.pid \
        LEFT JOIN all_blockers ab ON ab.blocker_pid = a.pid \
        LEFT JOIN pg_class c ON c.oid = l.relation \
        LEFT JOIN pg_namespace n ON n.oid = c.relnamespace \
        WHERE a.datname = current_database() \
          AND (l.database IS NULL OR l.database = 0 OR l.database = (SELECT oid FROM pg_database WHERE datname = current_database())) \
          {blocking_filter} \
        ORDER BY COALESCE(l.granted, true) ASC, \
                 (ab.blocker_pid IS NOT NULL) DESC, \
                 cardinality(COALESCE(bg.blocked_by, ARRAY[]::integer[])) DESC, \
                 (a.pid = pg_backend_pid()) ASC, \
                 a.query_start ASC NULLS LAST, \
                 a.pid ASC \
        LIMIT {}",
        MAX_DB_LOCKS_ROWS + 1
    )
}

/// Parses RFC-4180 CSV output from [`build_pg_locks_sql`] into bounded, scrubbed [`PgLockSessionDto`] rows,
/// returning `(locks, waiting_count, blocking_root_pids, truncated)`.
pub fn parse_pg_locks_csv(
    raw: &str,
    scrub: impl Fn(&str) -> String,
) -> (Vec<PgLockSessionDto>, u32, Vec<i32>, bool) {
    let (_, rows) = parse_rfc4180_csv(raw);
    let mut locks = Vec::new();
    let mut truncated = false;

    for row in rows {
        let Ok(pid) = csv_cell(&row, 0).trim().parse::<i32>() else {
            continue;
        };
        if locks.len() >= MAX_DB_LOCKS_ROWS {
            truncated = true;
            break;
        }
        let opt_col = |idx: usize, cap: usize| -> Option<String> {
            let s = csv_cell(&row, idx).trim();
            (!s.is_empty()).then(|| truncate_utf8_bytes(&scrub(s), cap))
        };
        let mut blocking_set = BTreeSet::new();
        for tok in csv_cell(&row, 6).split(',') {
            if let Ok(bpid) = tok.trim().parse::<i32>()
                && bpid > 0
            {
                blocking_set.insert(bpid);
            }
        }
        let blocking_pids: Vec<i32> = blocking_set.into_iter().collect();
        let duration_ms = csv_cell(&row, 7).trim().parse::<u64>().unwrap_or(0);
        let query_preview = truncate_utf8_bytes(
            &scrub(csv_cell(&row, 8).trim()),
            MAX_DB_LOCKS_QUERY_PREVIEW_BYTES,
        );
        let granted = matches!(csv_cell(&row, 11).trim(), "t" | "true" | "1");
        let is_current_backend = matches!(csv_cell(&row, 13).trim(), "t" | "true" | "1");
        let is_blocker = matches!(csv_cell(&row, 14).trim(), "t" | "true" | "1");

        locks.push(PgLockSessionDto {
            pid,
            usename: opt_col(1, 128),
            datname: opt_col(2, 128),
            state: opt_col(3, 64),
            wait_event_type: opt_col(4, 64),
            wait_event: opt_col(5, 64),
            blocking_pids,
            duration_ms,
            query_preview,
            lock_mode: opt_col(9, 64),
            lock_type: opt_col(10, 64),
            granted,
            relation_name: opt_col(12, 192),
            is_current_backend,
            is_blocker,
        });
    }

    let mut waiting_pids = BTreeSet::new();
    let mut blocked_by_someone = BTreeSet::new();
    let mut all_blockers = BTreeSet::new();
    for entry in &locks {
        if !entry.granted || !entry.blocking_pids.is_empty() {
            waiting_pids.insert(entry.pid);
        }
        if !entry.blocking_pids.is_empty() {
            blocked_by_someone.insert(entry.pid);
            for &bpid in &entry.blocking_pids {
                all_blockers.insert(bpid);
            }
        }
        if entry.is_blocker {
            all_blockers.insert(entry.pid);
        }
    }
    for entry in &mut locks {
        if all_blockers.contains(&entry.pid) {
            entry.is_blocker = true;
        }
    }
    let mut blocking_root_pids: Vec<i32> = all_blockers
        .iter()
        .copied()
        .filter(|pid| !blocked_by_someone.contains(pid))
        .take(MAX_DB_LOCKS_ROWS)
        .collect();
    if blocking_root_pids.is_empty() && !all_blockers.is_empty() {
        blocking_root_pids = all_blockers.into_iter().take(MAX_DB_LOCKS_ROWS).collect();
    }
    let waiting_count = u32::try_from(waiting_pids.len()).unwrap_or(u32::MAX);

    (locks, waiting_count, blocking_root_pids, truncated)
}

/// Inspects active PostgreSQL locks and blocking PID chains (`pg_locks` + `pg_stat_activity` + `pg_blocking_pids`).
pub(crate) async fn inspect_locks(
    ctx: &DbExecCtx<'_>,
    req: &DbInspectLocksRequest,
) -> AgentResponse {
    let started = Instant::now();
    let sql = build_pg_locks_sql(req.only_blocking);
    let env = build_pg_env(ctx, true);

    let out = match run_db_command_captured(
        ctx,
        psql_bin(ctx),
        &psql_csv_args(&sql),
        &env,
        DB_OPS_QUERY_TIMEOUT,
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let (locks, waiting_count, blocking_root_pids, parsed_truncated) =
        parse_pg_locks_csv(&out.stdout, |s| ctx.scrub(s));

    let mut result = DbLocksResult {
        locks,
        waiting_count,
        blocking_root_pids,
        truncated: out.truncated || parsed_truncated,
        captured_at: Utc::now(),
        duration_ms: elapsed_ms(started),
    };
    enforce_locks_frame_cap(&mut result);
    AgentResponse::DbLocksResult(Box::new(result))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn nested_json_depth(depth: usize) -> String {
        let mut s = String::from("[{\"Plan\":{\"Node Type\":\"Result\",\"Total Cost\":1.0");
        // root array (1) -> object (2) -> Plan object (3) -> add nested "Child":{...}
        let extra = depth.saturating_sub(3);
        for i in 0..extra {
            if i == 0 {
                s.push_str(",\"Child\":{");
            } else {
                s.push_str("\"Child\":{");
            }
        }
        for _ in 0..extra {
            s.push('}');
        }
        s.push_str("},\"Planning Time\":0.12,\"Execution Time\":0.34}]");
        s
    }

    #[test]
    fn explain_json_parser_extracts_metrics_and_enforces_depth_and_size_caps() {
        let sample = r#"
[
  {
    "Plan": {
      "Node Type": "Seq Scan",
      "Relation Name": "orders",
      "Total Cost": 42.75,
      "Shared Hit Blocks": 3
    },
    "Planning Time": 0.421,
    "Execution Time": 1.255
  }
]
"#;
        let (plan, planning, exec, cost) = parse_pg_explain_json(sample).unwrap();
        assert!(plan.is_array());
        assert_eq!(planning, Some(0.421));
        assert_eq!(exec, Some(1.255));
        assert_eq!(cost, Some(42.75));

        // Depth 64 allowed, depth 65 rejected.
        let ok64 = nested_json_depth(MAX_DB_EXPLAIN_JSON_DEPTH);
        assert!(parse_pg_explain_json(&ok64).is_ok());

        let deep65 = nested_json_depth(MAX_DB_EXPLAIN_JSON_DEPTH + 1);
        let err = parse_pg_explain_json(&deep65).unwrap_err();
        assert_eq!(err.0, ErrorCode::InvalidInput);

        // Oversized > 256 KiB rejected.
        let big = format!(
            "[{{\"Plan\":{{\"Node Type\":\"Result\",\"Note\":\"{}\"}}}}]",
            "a".repeat(MAX_DB_EXPLAIN_JSON_BYTES + 64)
        );
        let err_big = parse_pg_explain_json(&big).unwrap_err();
        assert_eq!(err_big.0, ErrorCode::InvalidInput);
    }

    #[test]
    fn pg_locks_csv_parser_builds_blocking_graph_and_scrubs_queries() {
        let synth_secret = concat!("tok_", "live_", "pg_lock_secret_999");
        let csv = format!(
            "pid,usename,datname,state,wait_event_type,wait_event,blocked_by,duration_ms,query,mode,locktype,granted,rel,cur,blocker\n\
             2002,app_user,appdb,active,Lock,transactionid,\"1001\",1450,\"UPDATE orders SET secret='Bearer {synth_secret}' WHERE id=1\",ShareLock,transactionid,f,public.orders,f,f\n\
             1001,app_user,appdb,idle in transaction,,,\"\",5200,\"BEGIN; UPDATE orders SET qty=2 WHERE id=1\",RowExclusiveLock,relation,t,public.orders,f,t\n"
        );
        let (locks, waiting_count, roots, truncated) =
            parse_pg_locks_csv(&csv, |s| s.replace(synth_secret, "[REDACTED]"));
        assert!(!truncated);
        assert_eq!(locks.len(), 2);
        assert_eq!(waiting_count, 1);
        assert_eq!(roots, vec![1001]);
        assert_eq!(locks[0].pid, 2002);
        assert!(!locks[0].granted);
        assert_eq!(locks[0].blocking_pids, vec![1001]);
        assert!(!locks[0].query_preview.contains(synth_secret));
        assert!(locks[0].query_preview.contains("[REDACTED]"));
        assert_eq!(locks[1].pid, 1001);
        assert!(locks[1].granted);
        assert!(locks[1].is_blocker);
        assert_eq!(locks[1].relation_name.as_deref(), Some("public.orders"));
    }
}
