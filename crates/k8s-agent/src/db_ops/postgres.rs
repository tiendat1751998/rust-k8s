//! Quick PostgreSQL inspect, read-only query (`PGOPTIONS` + CSV parser), and streaming `pg_dump` `.sql.gz`.

use std::io::ErrorKind;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, DB_PG_LOCK_TIMEOUT_MS, DB_PG_STATEMENT_TIMEOUT_MS, DbAccessMode,
    DbConnectionStatus, DbDumpPrepareRequest, DbEngine, DbInspectSnapshot, DbQueryOutput,
    ErrorCode, MAX_DB_INSPECT_TABLES, MAX_DB_QUERY_OUTPUT_BYTES, MAX_DB_QUERY_ROWS,
    validate_pg_readonly_sql,
};
use secrecy::ExposeSecret;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::backup::exec_transport::{ExecLocation, ExecSpec, spawn_streaming_exec};
use crate::config::db_ops::{
    DB_OPS_CONNECT_TIMEOUT_SECS, DB_OPS_INSPECT_MIN_REMAINING, DB_OPS_INSPECT_TIMEOUT,
    DB_OPS_QUERY_TIMEOUT, DEFAULT_PG_DUMP_BIN, DEFAULT_PG_PORT, DEFAULT_PSQL_BIN,
};
use crate::docker_ops::truncate_utf8_bytes;

use super::pg_parse::{
    parse_pg_active_queries, parse_pg_overview, parse_pg_tables, parse_rfc4180_csv,
    sanitize_filename_token,
};
use super::staging::{
    DumpSlotGuard, FinalizeDumpOpts, finalize_dump_file, spawn_gzip_sink, unlink_quietly,
};
use super::transport::{
    build_cleared_host_cmd, run_db_command_captured, terminate_db_child_and_reap,
};
use super::{DbExecCtx, elapsed_ms, enforce_query_output_frame_cap, internal_box, map_exec_err};

/// Inherited libpq environment variables guaranteed never to leak into `psql` / `pg_dump` children.
pub const INHERITED_PG_ENV_TO_CLEAR: &[&str] = &[
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGOPTIONS",
    "PGAPPNAME",
    "PGCONNECT_TIMEOUT",
    "PSQLRC",
    "PSQL_HISTORY",
];

const OVERVIEW_SQL: &str = "SELECT version(), pg_database_size(current_database()), (SELECT count(*) FROM pg_stat_activity WHERE state = 'active'), (SELECT count(*) FROM pg_stat_activity WHERE state = 'idle')";
const SCHEMAS_SQL: &str = "SELECT schema_name FROM information_schema.schemata WHERE schema_name NOT LIKE 'pg_%' AND schema_name <> 'information_schema' ORDER BY schema_name LIMIT 200";
const TABLES_SQL: &str = "SELECT schemaname, relname, COALESCE(n_live_tup, 0), pg_total_relation_size(relid) FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 200";
const QUERIES_SQL: &str = "SELECT pid, COALESCE(usename, ''), COALESCE(state, ''), COALESCE(GREATEST(EXTRACT(EPOCH FROM (now() - query_start))::bigint * 1000, 0), 0), left(regexp_replace(COALESCE(query, ''), E'[\\r\\n\\t]+', ' ', 'g'), 256) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() ORDER BY query_start ASC NULLS LAST LIMIT 25";

pub(super) fn psql_bin<'a>(ctx: &'a DbExecCtx<'_>) -> &'a str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = ctx.cfg.psql_bin_override {
        return b.as_str();
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = ctx;
    DEFAULT_PSQL_BIN
}

pub(super) fn pg_dump_bin<'a>(ctx: &'a DbExecCtx<'_>) -> &'a str {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref b) = ctx.cfg.pg_dump_bin_override {
        return b.as_str();
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = ctx;
    DEFAULT_PG_DUMP_BIN
}

pub(super) fn build_pg_env(
    ctx: &DbExecCtx<'_>,
    include_readonly_pgoptions: bool,
) -> Vec<(String, Zeroizing<String>)> {
    let port = ctx.target.port.unwrap_or(DEFAULT_PG_PORT);
    let db = ctx.target.database.as_deref().unwrap_or("postgres");
    let mut env = vec![
        (
            "PGHOST".to_owned(),
            Zeroizing::new(ctx.effective_host.clone()),
        ),
        ("PGPORT".to_owned(), Zeroizing::new(port.to_string())),
        ("PGDATABASE".to_owned(), Zeroizing::new(db.to_owned())),
        (
            "PGSSLMODE".to_owned(),
            Zeroizing::new(ctx.target.tls_mode.as_pg_sslmode().to_owned()),
        ),
        (
            "PGCONNECT_TIMEOUT".to_owned(),
            Zeroizing::new(DB_OPS_CONNECT_TIMEOUT_SECS.to_owned()),
        ),
        (
            "PGAPPNAME".to_owned(),
            Zeroizing::new("k8sagents-db-ops".to_owned()),
        ),
    ];
    if ctx.target.access_mode == DbAccessMode::HostTcp
        && let Some(ip) = ctx.resolved_ip
    {
        env.push(("PGHOSTADDR".to_owned(), Zeroizing::new(ip.to_string())));
    } else if ctx.target.access_mode == DbAccessMode::DockerContainer {
        // Neutralize every inherited container-side libpq / psql env var.
        for (k, v) in [
            ("PGHOSTADDR", ""),
            ("PGPASSFILE", "/dev/null"),
            ("PSQLRC", "/dev/null"),
            ("PSQL_HISTORY", "/dev/null"),
            ("PGSSLROOTCERT", ""),
            ("PGSSLCERT", ""),
            ("PGSSLKEY", ""),
        ] {
            env.push((k.to_owned(), Zeroizing::new(v.to_owned())));
        }
    }
    if let Some(ref u) = ctx.creds.username {
        env.push(("PGUSER".to_owned(), Zeroizing::new(u.clone())));
    }
    if let Some(ref p) = ctx.creds.password {
        env.push((
            "PGPASSWORD".to_owned(),
            Zeroizing::new(p.expose_secret().to_owned()),
        ));
    } else if ctx.target.access_mode == DbAccessMode::DockerContainer {
        env.push(("PGPASSWORD".to_owned(), Zeroizing::new(String::new())));
    }
    if include_readonly_pgoptions {
        env.push((
            "PGOPTIONS".to_owned(),
            Zeroizing::new(format!(
                "-c default_transaction_read_only=on -c standard_conforming_strings=on -c statement_timeout={DB_PG_STATEMENT_TIMEOUT_MS} -c lock_timeout={DB_PG_LOCK_TIMEOUT_MS}"
            )),
        ));
    } else if ctx.target.access_mode == DbAccessMode::DockerContainer {
        env.push(("PGOPTIONS".to_owned(), Zeroizing::new(String::new())));
    }
    env
}

pub(super) fn psql_pipe_args(sql: &str) -> Vec<String> {
    [
        "-X",
        "-A",
        "-t",
        "-F",
        "|",
        "--no-password",
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// Inspects PostgreSQL version, DB size, connections, schemas, top tables, and redacted active queries.
pub(crate) async fn inspect_postgres(ctx: &DbExecCtx<'_>) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;
    let env = build_pg_env(ctx, true);
    let bin = psql_bin(ctx);

    let rem = deadline.saturating_duration_since(Instant::now());
    let overview_out = match run_db_command_captured(
        ctx,
        bin,
        &psql_pipe_args(OVERVIEW_SQL),
        &env,
        rem,
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let (server_version, db_size_bytes, active_connections, idle_connections) =
        match parse_pg_overview(&overview_out.stdout) {
            Ok(v) => v,
            Err(msg) => {
                return AgentResponse::Error {
                    code: ErrorCode::InternalError,
                    message: msg,
                };
            }
        };

    let rem_schemas = deadline.saturating_duration_since(Instant::now());
    let pg_schemas = if rem_schemas >= DB_OPS_INSPECT_MIN_REMAINING {
        match run_db_command_captured(
            ctx,
            bin,
            &psql_pipe_args(SCHEMAS_SQL),
            &env,
            rem_schemas,
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
        {
            Ok(o) => o
                .stdout
                .lines()
                .map(|l| l.trim_end_matches('\r').trim())
                .filter(|l| !l.is_empty())
                .take(MAX_DB_INSPECT_TABLES)
                .map(|s| truncate_utf8_bytes(s, 128))
                .collect(),
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let rem_tables = deadline.saturating_duration_since(Instant::now());
    let pg_tables = if rem_tables >= DB_OPS_INSPECT_MIN_REMAINING {
        match run_db_command_captured(
            ctx,
            bin,
            &psql_pipe_args(TABLES_SQL),
            &env,
            rem_tables,
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
        {
            Ok(o) => parse_pg_tables(&o.stdout),
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let rem_queries = deadline.saturating_duration_since(Instant::now());
    let pg_active_queries = if rem_queries >= DB_OPS_INSPECT_MIN_REMAINING {
        match run_db_command_captured(
            ctx,
            bin,
            &psql_pipe_args(QUERIES_SQL),
            &env,
            rem_queries,
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
        {
            Ok(o) => parse_pg_active_queries(ctx, &o.stdout),
            Err(_) => Vec::new(),
        }
    } else {
        Vec::new()
    };

    AgentResponse::DbInspectResult(Box::new(DbInspectSnapshot {
        engine: DbEngine::Postgres,
        status: DbConnectionStatus::Healthy,
        server_version,
        db_size_bytes: Some(db_size_bytes),
        active_connections: Some(active_connections),
        idle_connections: Some(idle_connections),
        pg_schemas,
        pg_tables,
        pg_active_queries,
        redis_used_memory_bytes: None,
        redis_connected_clients: None,
        redis_uptime_secs: None,
        redis_total_keys: None,
        redis_ops_per_sec: None,
        redis_info_sections: Default::default(),
        redis_key_preview: Vec::new(),
        duration_ms: elapsed_ms(started),
        captured_at: Utc::now(),
    }))
}

/// Executes a validated read-only PostgreSQL query with `PGOPTIONS` and `LIMIT 201` truncation detection.
pub(crate) async fn query_postgres(ctx: &DbExecCtx<'_>, sql: &str) -> AgentResponse {
    let started = Instant::now();
    let validated = match validate_pg_readonly_sql(sql) {
        Ok(v) => v,
        Err(err) => {
            return AgentResponse::Error {
                code: err.error_code(),
                message: err.to_string(),
            };
        }
    };
    let effective_sql = if validated.wrappable_in_subquery {
        format!(
            "SELECT * FROM (\n{}\n) AS _k8sa_q LIMIT {}",
            validated.cleaned_sql,
            MAX_DB_QUERY_ROWS + 1
        )
    } else {
        validated.cleaned_sql
    };

    let env = build_pg_env(ctx, true);
    let args = vec![
        "-X".to_owned(),
        "-1".to_owned(),
        "-q".to_owned(),
        "--csv".to_owned(),
        "--no-password".to_owned(),
        "-v".to_owned(),
        "ON_ERROR_STOP=1".to_owned(),
        "-c".to_owned(),
        effective_sql,
    ];
    let out = match run_db_command_captured(
        ctx,
        psql_bin(ctx),
        &args,
        &env,
        DB_OPS_QUERY_TIMEOUT,
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let (columns, mut rows) = parse_rfc4180_csv(&out.stdout);
    let mut truncated = out.truncated;
    if rows.len() > MAX_DB_QUERY_ROWS {
        rows.truncate(MAX_DB_QUERY_ROWS);
        truncated = true;
    }
    let row_count = rows.len();
    let raw_output = if columns.is_empty() && !out.stdout.trim().is_empty() {
        Some(out.stdout)
    } else {
        None
    };

    let mut result = DbQueryOutput {
        engine: DbEngine::Postgres,
        columns,
        rows,
        row_count,
        raw_output,
        truncated,
        duration_ms: elapsed_ms(started),
    };
    enforce_query_output_frame_cap(&mut result);
    AgentResponse::DbQueryResult(result)
}

/// Streams `pg_dump --no-owner --no-privileges --format=plain` into `0600` `.sql.gz` (`<= 16 MiB` compressed).
pub(crate) async fn dump_postgres(
    ctx: &DbExecCtx<'_>,
    req: &DbDumpPrepareRequest,
    timeout: Duration,
    slot: DumpSlotGuard,
) -> AgentResponse {
    let started = Instant::now();
    let env = build_pg_env(ctx, false);
    let args = vec![
        "--no-owner".to_owned(),
        "--no-privileges".to_owned(),
        "--format=plain".to_owned(),
        "--no-password".to_owned(),
    ];

    let sink = match spawn_gzip_sink(ctx.cfg.dump_dir.clone(), req.dump_id).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };

    let stream_res = stream_pg_dump_source(ctx, &args, &env, timeout, sink.tx).await;
    let write_res = sink
        .task
        .await
        .map_err(|e| internal_box(format!("gzip writer task join failed: {e}")));

    match (write_res, stream_res) {
        (Ok(Err(w_err)), _) => {
            unlink_quietly(&sink.path);
            *w_err
        }
        (Err(join_err), _) => {
            unlink_quietly(&sink.path);
            *join_err
        }
        (_, Err(s_err)) => {
            unlink_quietly(&sink.path);
            *s_err
        }
        (Ok(Ok((compressed_bytes, sha256_hex))), Ok(())) => {
            let db_label =
                sanitize_filename_token(ctx.target.database.as_deref().unwrap_or("postgres"));
            let filename = format!("{db_label}-{}.sql.gz", req.dump_id);
            finalize_dump_file(
                ctx.service,
                req,
                FinalizeDumpOpts {
                    slot,
                    path: sink.path,
                    filename,
                    compressed_bytes,
                    sha256_hex,
                    truncated: false,
                    started,
                },
            )
            .await
        }
    }
}

async fn stream_pg_dump_source(
    ctx: &DbExecCtx<'_>,
    args: &[String],
    env: &[(String, Zeroizing<String>)],
    timeout: Duration,
    chunk_tx: mpsc::Sender<Zeroizing<Vec<u8>>>,
) -> Result<(), Box<AgentResponse>> {
    let bin = pg_dump_bin(ctx);
    match ctx.target.access_mode {
        DbAccessMode::DockerContainer => {
            let container = ctx.target.container_name.clone().unwrap_or_default();
            let spec = ExecSpec {
                location: ExecLocation::Docker {
                    container,
                    socket_path: Some(ctx.service.docker_sock_path.clone()),
                },
                program: bin.to_owned(),
                args: args.to_vec(),
                env: env
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().to_owned()))
                    .collect(),
            };
            let mut handle = spawn_streaming_exec(spec, Some(&ctx.service.docker), None, timeout)
                .await
                .map_err(|e| map_exec_err(ctx, e.error_code(), &e.to_string()))?;
            let mut sink_closed = false;
            while let Some(chunk) = handle.stdout_rx.recv().await {
                if chunk_tx.send(chunk).await.is_err() {
                    sink_closed = true;
                    break;
                }
            }
            drop(chunk_tx);
            if sink_closed {
                drop(handle.stdout_rx);
                handle.wait_task.abort_now();
                return Ok(());
            }
            handle
                .wait_task
                .await
                .map_err(|e| internal_box(format!("docker pg_dump join failed: {e}")))?
                .map_err(|e| map_exec_err(ctx, e.error_code(), &e.to_string()))
        }
        DbAccessMode::HostTcp => {
            let mut cmd = build_cleared_host_cmd(ctx.cfg, bin, args, env);
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::AgentUnreachable,
                        message: format!("RUNTIME_UNAVAILABLE: '{bin}' is not installed"),
                    }));
                }
                Err(e) => {
                    return Err(internal_box(
                        ctx.scrub(&format!("spawn pg_dump failed: {e}")),
                    ));
                }
            };
            let stdout = child.stdout.take();
            let mut stderr = child.stderr.take();
            let err_task = tokio::spawn(async move {
                let mut err_buf = Vec::new();
                if let Some(ref mut s) = stderr
                    && let Err(e) = s.take(64 * 1024).read_to_end(&mut err_buf).await
                {
                    tracing::debug!(error = %e, "pg_dump stderr read failed");
                }
                err_buf
            });
            let mut sink_closed = false;
            let pump_res = tokio::time::timeout(timeout, async {
                if let Some(mut out) = stdout {
                    let mut buf = vec![0u8; 64 * 1024];
                    loop {
                        let n = out.read(&mut buf).await?;
                        if n == 0 {
                            break;
                        }
                        if chunk_tx
                            .send(Zeroizing::new(buf[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            sink_closed = true;
                            break;
                        }
                    }
                }
                drop(chunk_tx);
                if sink_closed {
                    return Ok(None);
                }
                child.wait().await.map(Some)
            })
            .await;

            if sink_closed {
                terminate_db_child_and_reap(&mut child).await;
                err_task.abort();
                return Ok(());
            }
            let status = match pump_res {
                Ok(Ok(Some(st))) => st,
                Ok(Ok(None)) => return Ok(()),
                Ok(Err(e)) => {
                    terminate_db_child_and_reap(&mut child).await;
                    return Err(internal_box(ctx.scrub(&format!("pg_dump I/O failed: {e}"))));
                }
                Err(_) => {
                    terminate_db_child_and_reap(&mut child).await;
                    return Err(Box::new(AgentResponse::Error {
                        code: ErrorCode::UpstreamTimeout,
                        message: format!("pg_dump timed out after {}s", timeout.as_secs()),
                    }));
                }
            };
            let err_bytes = err_task.await.unwrap_or_default();
            if !status.success() {
                let msg = ctx.scrub(&String::from_utf8_lossy(&err_bytes));
                return Err(Box::new(AgentResponse::Error {
                    code: ErrorCode::UnprocessableEntity,
                    message: format!(
                        "pg_dump exited with code {}: {}",
                        status.code().unwrap_or(-1),
                        truncate_utf8_bytes(msg.trim(), 512)
                    ),
                }));
            }
            Ok(())
        }
    }
}
