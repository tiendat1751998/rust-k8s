//! Stage 6 Track 3B interactive PostgreSQL 16 workbench: table listing, read-only schema/index/data preview,
//! redacted `pg_stat_activity`, and fail-closed `pg_cancel_backend`/`pg_terminate_backend` signaling.

use std::collections::BTreeSet;
use std::time::Instant;

use chrono::Utc;
use common::{
    AgentResponse, DB_PG_STATEMENT_TIMEOUT_MS, DbActivityListResult, DbInspectTableRequest,
    DbListActivityRequest, DbListTablesRequest, DbSignalSessionRequest, DbSignalSessionResult,
    DbTableDetailResult, DbTablesListResult, ErrorCode, MAX_DB_ACTIVITY_ROWS, MAX_DB_LIST_TABLES,
    MAX_DB_OPS_RESPONSE_FRAME_BYTES, MAX_DB_QUERY_OUTPUT_BYTES, MAX_DB_TABLE_PREVIEW_ROWS,
    PgSessionActivityDto, PgTableColumnDto, PgTableIndexDto, PgTableListEntryDto,
    quote_pg_identifier, validate_pg_identifier,
};

use crate::config::db_ops::{
    DB_OPS_INSPECT_MIN_REMAINING, DB_OPS_INSPECT_TIMEOUT, DB_OPS_QUERY_TIMEOUT,
};
use crate::docker_ops::truncate_utf8_bytes;

use super::pg_parse::parse_rfc4180_csv;
use super::postgres::{build_pg_env, psql_bin};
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

    AgentResponse::DbActivityList(DbActivityListResult {
        sessions,
        truncated,
        captured_at: Utc::now(),
        duration_ms: elapsed_ms(started),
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
