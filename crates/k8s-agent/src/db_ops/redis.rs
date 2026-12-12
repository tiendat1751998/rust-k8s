//! Quick Redis/Valkey inspect (`INFO` + bounded `SCAN`), allowlisted read-only query, and streaming `.json.gz` dump.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, DbAccessMode, DbConnectionStatus, DbDumpPrepareRequest, DbEngine,
    DbInspectSnapshot, DbQueryOutput, ErrorCode, MAX_DB_QUERY_OUTPUT_BYTES,
    MAX_REDIS_COLLECTION_ITEMS, MAX_REDIS_DUMP_KEYS, MAX_REDIS_SCAN_COUNT, MAX_REDIS_SLOWLOG_COUNT,
    RedisKeyPreviewDto, RedisReadOnlyCommand, validate_redis_readonly_command,
};
use secrecy::ExposeSecret;
use zeroize::Zeroizing;

use crate::config::db_ops::{
    DB_OPS_INSPECT_MIN_REMAINING, DB_OPS_INSPECT_TIMEOUT, DB_OPS_QUERY_TIMEOUT,
    DEFAULT_REDIS_CLI_BIN, DEFAULT_REDIS_PORT, FALLBACK_VALKEY_CLI_BIN,
};
use crate::docker_ops::truncate_utf8_bytes;

use super::redis_parse::{RedisCliVal, parse_redis_cli_noraw, parse_redis_cli_noraw_truncated};
use super::staging::{
    DumpSlotGuard, FinalizeDumpOpts, finalize_dump_file, spawn_gzip_sink, unlink_quietly,
};
use super::transport::run_db_command_captured_with_stdin;
use super::{DbExecCtx, elapsed_ms, enforce_query_output_frame_cap, internal_box};

const INSPECT_SCAN_COUNT: &str = "50";
const DUMP_SCAN_COUNT: &str = "100";

fn redis_program<'a>(ctx: &'a DbExecCtx<'_>) -> (&'a str, bool) {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(ref bin) = ctx.cfg.redis_bin_override {
        return (bin.as_str(), false);
    }
    #[cfg(not(any(test, feature = "test-support")))]
    let _ = ctx;
    (DEFAULT_REDIS_CLI_BIN, true)
}

fn build_redis_args_with_opts(
    ctx: &DbExecCtx<'_>,
    no_raw: bool,
    read_last_arg_stdin: bool,
    cmd_tokens: &[String],
) -> Vec<String> {
    let port = ctx.target.port.unwrap_or(DEFAULT_REDIS_PORT);
    let db = ctx.target.redis_db.unwrap_or(0);
    let connect_host = if ctx.target.access_mode == DbAccessMode::HostTcp
        && let Some(ip) = ctx.resolved_ip
    {
        ip.to_string()
    } else {
        ctx.effective_host.clone()
    };
    let mut args = Vec::with_capacity(cmd_tokens.len() + 14);
    if no_raw {
        args.push("--no-raw".to_owned());
    }
    args.extend([
        "--no-auth-warning".to_owned(),
        "-h".to_owned(),
        connect_host,
        "-p".to_owned(),
        port.to_string(),
        "-n".to_owned(),
        db.to_string(),
    ]);
    if ctx.target.tls_mode.enables_redis_tls() {
        args.push("--tls".to_owned());
        if ctx.target.access_mode == DbAccessMode::HostTcp
            && ctx.resolved_ip.is_some()
            && ctx.effective_host.parse::<IpAddr>().is_err()
        {
            args.push("--sni".to_owned());
            args.push(ctx.effective_host.clone());
        }
    }
    if let Some(ref user) = ctx.creds.username {
        args.push("--user".to_owned());
        args.push(user.clone());
    }
    if read_last_arg_stdin {
        args.push("-x".to_owned());
    }
    args.extend(cmd_tokens.iter().cloned());
    args
}

fn build_redis_env(ctx: &DbExecCtx<'_>) -> Vec<(String, Zeroizing<String>)> {
    let mut env = Vec::new();
    if let Some(ref pw) = ctx.creds.password {
        env.push((
            "REDISCLI_AUTH".to_owned(),
            Zeroizing::new(pw.expose_secret().to_owned()),
        ));
    } else if ctx.target.access_mode == DbAccessMode::DockerContainer {
        env.push(("REDISCLI_AUTH".to_owned(), Zeroizing::new(String::new())));
    }
    env
}

async fn exec_redis_cli(
    ctx: &DbExecCtx<'_>,
    args: &[String],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<(String, bool), Box<AgentResponse>> {
    let env = build_redis_env(ctx);
    let (primary_bin, allow_valkey_fallback) = redis_program(ctx);
    match run_db_command_captured_with_stdin(
        ctx,
        primary_bin,
        args,
        &env,
        stdin_bytes,
        timeout,
        max_bytes,
    )
    .await
    {
        Ok(out) => Ok((out.stdout, out.truncated)),
        Err(resp)
            if allow_valkey_fallback
                && matches!(
                    *resp,
                    AgentResponse::Error {
                        code: ErrorCode::AgentUnreachable,
                        ..
                    }
                ) =>
        {
            let out = run_db_command_captured_with_stdin(
                ctx,
                FALLBACK_VALKEY_CLI_BIN,
                args,
                &env,
                stdin_bytes,
                timeout,
                max_bytes,
            )
            .await?;
            Ok((out.stdout, out.truncated))
        }
        Err(resp) => Err(resp),
    }
}

pub(super) async fn run_redis_cmd(
    ctx: &DbExecCtx<'_>,
    cmd_tokens: &[String],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(String, bool), Box<AgentResponse>> {
    let args = build_redis_args_with_opts(ctx, false, false, cmd_tokens);
    exec_redis_cli(ctx, &args, None, timeout, max_bytes).await
}

/// Runs `redis-cli --no-raw <cmd_tokens...>` and returns the parsed RESP2/RESP3 AST without trapping `(error)`.
pub(super) async fn run_redis_noraw_raw(
    ctx: &DbExecCtx<'_>,
    cmd_tokens: &[String],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(RedisCliVal, bool), Box<AgentResponse>> {
    let args = build_redis_args_with_opts(ctx, true, false, cmd_tokens);
    let (stdout, truncated) = exec_redis_cli(ctx, &args, None, timeout, max_bytes).await?;
    let val = parse_redis_cli_noraw_truncated(&stdout, truncated).map_err(|msg| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
        })
    })?;
    Ok((val, truncated))
}

/// Runs `redis-cli --no-raw INFO` handling real `redis-cli`/`valkey-cli` raw multiline `INFO` text
/// (forced raw even under `--no-raw`), quoted C-string fallback, and `(error)` trapping.
pub(super) async fn run_redis_noraw_info_text(
    ctx: &DbExecCtx<'_>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<String, Box<AgentResponse>> {
    let args = build_redis_args_with_opts(ctx, true, false, &["INFO".to_owned()]);
    let (stdout, _) = exec_redis_cli(ctx, &args, None, timeout, max_bytes).await?;
    let trimmed = stdout.trim_start();
    if let Some(rest) = trimmed.strip_prefix("(error)") {
        let msg = rest.trim();
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: truncate_utf8_bytes(&ctx.scrub(msg), 512),
        }));
    }
    if trimmed.starts_with('"') {
        let val = parse_redis_cli_noraw(trimmed).map_err(|msg| {
            Box::new(AgentResponse::Error {
                code: ErrorCode::UnprocessableEntity,
                message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
            })
        })?;
        let val = trap_redis_error(ctx, val)?;
        return Ok(val.as_str().unwrap_or("").to_owned());
    }
    Ok(stdout)
}

/// Traps `(error) ...` replies from `redis-cli --no-raw` into scrubbed `UnprocessableEntity` errors.
pub(super) fn trap_redis_error(
    ctx: &DbExecCtx<'_>,
    val: RedisCliVal,
) -> Result<RedisCliVal, Box<AgentResponse>> {
    if let RedisCliVal::Error(msg) = val {
        return Err(Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
        }));
    }
    Ok(val)
}

/// Runs `redis-cli --no-raw <cmd_tokens...>`, trapping `(error)` replies cleanly.
pub(super) async fn run_redis_noraw(
    ctx: &DbExecCtx<'_>,
    cmd_tokens: &[String],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(RedisCliVal, bool), Box<AgentResponse>> {
    let (val, truncated) = run_redis_noraw_raw(ctx, cmd_tokens, timeout, max_bytes).await?;
    Ok((trap_redis_error(ctx, val)?, truncated))
}

/// Runs `redis-cli --no-raw -x <cmd_tokens...>` piping the final argument strictly over stdin (`0` secret argv bytes).
pub(super) async fn run_redis_noraw_stdin_x(
    ctx: &DbExecCtx<'_>,
    cmd_tokens: &[String],
    stdin_bytes: &[u8],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(RedisCliVal, bool), Box<AgentResponse>> {
    let args = build_redis_args_with_opts(ctx, true, true, cmd_tokens);
    let (stdout, truncated) =
        exec_redis_cli(ctx, &args, Some(stdin_bytes), timeout, max_bytes).await?;
    let val = parse_redis_cli_noraw(&stdout).map_err(|msg| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
        })
    })?;
    Ok((trap_redis_error(ctx, val)?, truncated))
}

/// Runs `redis-cli --no-raw` reading a single strict `sdssplitargs` hex-escaped command line from stdin (`0` secret argv bytes).
pub(super) async fn run_redis_noraw_stdin_line(
    ctx: &DbExecCtx<'_>,
    stdin_line: &[u8],
    timeout: Duration,
    max_bytes: usize,
) -> Result<(RedisCliVal, bool), Box<AgentResponse>> {
    let args = build_redis_args_with_opts(ctx, true, false, &[]);
    let (stdout, truncated) =
        exec_redis_cli(ctx, &args, Some(stdin_line), timeout, max_bytes).await?;
    let val = parse_redis_cli_noraw(&stdout).map_err(|msg| {
        Box::new(AgentResponse::Error {
            code: ErrorCode::UnprocessableEntity,
            message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
        })
    })?;
    Ok((trap_redis_error(ctx, val)?, truncated))
}

/// Inspects Redis/Valkey `INFO` sections plus bounded `SCAN 0 COUNT 50` with `TYPE`/`TTL` preview (never `KEYS *`).
pub(crate) async fn inspect_redis(ctx: &DbExecCtx<'_>) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;
    let (info_raw, _) = match run_redis_cmd(
        ctx,
        &["INFO".to_owned()],
        deadline.saturating_duration_since(Instant::now()),
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let parsed = parse_redis_info(&info_raw);
    let mut key_preview = Vec::new();
    let scan_rem = deadline.saturating_duration_since(Instant::now());
    if scan_rem >= DB_OPS_INSPECT_MIN_REMAINING
        && let Ok((scan_out, _)) = run_redis_cmd(
            ctx,
            &[
                "SCAN".to_owned(),
                "0".to_owned(),
                "COUNT".to_owned(),
                INSPECT_SCAN_COUNT.to_owned(),
            ],
            scan_rem,
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
    {
        let (_, keys) = parse_scan_output(&scan_out);
        for key in keys.into_iter().take(50) {
            let step_rem = deadline.saturating_duration_since(Instant::now());
            if step_rem < DB_OPS_INSPECT_MIN_REMAINING {
                break;
            }
            let key_type = run_redis_cmd(ctx, &["TYPE".to_owned(), key.clone()], step_rem, 1024)
                .await
                .map(|(s, _)| truncate_utf8_bytes(s.trim(), 32))
                .unwrap_or_else(|_| "unknown".to_owned());
            let ttl_rem = deadline.saturating_duration_since(Instant::now());
            if ttl_rem < DB_OPS_INSPECT_MIN_REMAINING {
                break;
            }
            let ttl_secs = run_redis_cmd(ctx, &["TTL".to_owned(), key.clone()], ttl_rem, 256)
                .await
                .ok()
                .and_then(|(s, _)| s.trim().parse::<i64>().ok())
                .unwrap_or(-2);
            key_preview.push(RedisKeyPreviewDto {
                key: truncate_utf8_bytes(&key, 256),
                key_type,
                ttl_secs,
            });
        }
    }

    AgentResponse::DbInspectResult(Box::new(DbInspectSnapshot {
        engine: DbEngine::Redis,
        status: DbConnectionStatus::Healthy,
        server_version: parsed.version,
        db_size_bytes: None,
        active_connections: None,
        idle_connections: None,
        pg_schemas: Vec::new(),
        pg_tables: Vec::new(),
        pg_active_queries: Vec::new(),
        redis_used_memory_bytes: parsed.used_memory,
        redis_connected_clients: parsed.connected_clients,
        redis_uptime_secs: parsed.uptime_secs,
        redis_total_keys: Some(parsed.total_keys),
        redis_ops_per_sec: parsed.ops_per_sec,
        redis_info_sections: parsed.sections,
        redis_key_preview: key_preview,
        duration_ms: elapsed_ms(started),
        captured_at: Utc::now(),
    }))
}

/// Executes a validated allowlisted read-only Redis command capped at `256 KiB`.
pub(crate) async fn query_redis(
    ctx: &DbExecCtx<'_>,
    cmd: RedisReadOnlyCommand,
    args: &[String],
) -> AgentResponse {
    let started = Instant::now();
    if let Err(err) = validate_redis_readonly_command(cmd, args) {
        return AgentResponse::Error {
            code: err.error_code(),
            message: err.to_string(),
        };
    }
    let mut tokens: Vec<String> = cmd
        .as_redis_argv()
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    tokens.extend(args.iter().cloned());

    if cmd == RedisReadOnlyCommand::Scan && !args.iter().any(|a| a.eq_ignore_ascii_case("COUNT")) {
        tokens.push("COUNT".to_owned());
        tokens.push(MAX_REDIS_SCAN_COUNT.to_string());
    } else if cmd == RedisReadOnlyCommand::SlowlogGet && args.is_empty() {
        tokens.push(MAX_REDIS_SLOWLOG_COUNT.to_string());
    }

    let (raw_out, mut truncated) = match run_redis_cmd(
        ctx,
        &tokens,
        DB_OPS_QUERY_TIMEOUT,
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let mut lines: Vec<Vec<Option<String>>> = raw_out
        .lines()
        .take(MAX_REDIS_COLLECTION_ITEMS + 1)
        .map(|l| vec![Some(l.trim_end_matches('\r').to_owned())])
        .collect();
    if lines.len() > MAX_REDIS_COLLECTION_ITEMS {
        lines.truncate(MAX_REDIS_COLLECTION_ITEMS);
        truncated = true;
    }
    let row_count = lines.len();

    let mut result = DbQueryOutput {
        engine: DbEngine::Redis,
        columns: vec!["value".to_owned()],
        rows: lines,
        row_count,
        raw_output: Some(raw_out),
        truncated,
        duration_ms: elapsed_ms(started),
    };
    enforce_query_output_frame_cap(&mut result);
    AgentResponse::DbQueryResult(result)
}

/// Performs bounded `SCAN` up to `MAX_REDIS_DUMP_KEYS` (`2_000`) keys and streams JSON lines into `0600` `.json.gz`.
pub(crate) async fn dump_redis(
    ctx: &DbExecCtx<'_>,
    req: &DbDumpPrepareRequest,
    timeout: Duration,
    slot: DumpSlotGuard,
) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + timeout;
    let sink = match spawn_gzip_sink(ctx.cfg.dump_dir.clone(), req.dump_id).await {
        Ok(s) => s,
        Err(resp) => return *resp,
    };

    let mut cursor = "0".to_owned();
    let mut keys_written: usize = 0;
    let mut truncated = false;
    let mut visited_iters: usize = 0;
    let mut stream_err: Option<Box<AgentResponse>> = None;

    'scan: loop {
        if Instant::now() >= deadline {
            stream_err = Some(Box::new(AgentResponse::Error {
                code: ErrorCode::UpstreamTimeout,
                message: format!("redis dump timed out after {}s", timeout.as_secs()),
            }));
            break;
        }
        visited_iters += 1;
        if visited_iters > MAX_REDIS_DUMP_KEYS {
            truncated = true;
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        let (scan_out, _) = match run_redis_cmd(
            ctx,
            &[
                "SCAN".to_owned(),
                cursor.clone(),
                "COUNT".to_owned(),
                DUMP_SCAN_COUNT.to_owned(),
            ],
            rem.min(DB_OPS_QUERY_TIMEOUT),
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
        {
            Ok(o) => o,
            Err(resp) => {
                stream_err = Some(resp);
                break;
            }
        };
        let (next_cursor, batch_keys) = parse_scan_output(&scan_out);
        for key in batch_keys {
            if keys_written >= MAX_REDIS_DUMP_KEYS {
                truncated = true;
                break 'scan;
            }
            let rem_k = deadline.saturating_duration_since(Instant::now());
            if rem_k.is_zero() {
                stream_err = Some(Box::new(AgentResponse::Error {
                    code: ErrorCode::UpstreamTimeout,
                    message: format!("redis dump timed out after {}s", timeout.as_secs()),
                }));
                break 'scan;
            }
            let mut line = fetch_bounded_redis_key_json(ctx, &key, rem_k.min(DB_OPS_QUERY_TIMEOUT))
                .await
                .into_bytes();
            line.push(b'\n');
            if sink.tx.send(Zeroizing::new(line)).await.is_err() {
                break 'scan;
            }
            keys_written += 1;
        }
        if keys_written >= MAX_REDIS_DUMP_KEYS && next_cursor != "0" {
            truncated = true;
            break;
        }
        if next_cursor == "0" || next_cursor.is_empty() {
            break;
        }
        cursor = next_cursor;
    }

    drop(sink.tx);
    let write_res = sink
        .task
        .await
        .map_err(|e| internal_box(format!("redis dump finish join failed: {e}")));

    match (write_res, stream_err) {
        (Ok(Err(w_err)), _) => {
            unlink_quietly(&sink.path);
            *w_err
        }
        (Err(join_err), _) => {
            unlink_quietly(&sink.path);
            *join_err
        }
        (_, Some(s_err)) => {
            unlink_quietly(&sink.path);
            *s_err
        }
        (Ok(Ok((compressed_bytes, sha256_hex))), None) => {
            let db_idx = ctx.target.redis_db.unwrap_or(0);
            let filename = format!("redis-db{db_idx}-{}.json.gz", req.dump_id);
            finalize_dump_file(
                ctx.service,
                req,
                FinalizeDumpOpts {
                    slot,
                    path: sink.path,
                    filename,
                    compressed_bytes,
                    sha256_hex,
                    truncated,
                    started,
                },
            )
            .await
        }
    }
}

async fn fetch_bounded_redis_key_json(ctx: &DbExecCtx<'_>, key: &str, timeout: Duration) -> String {
    let key_type = run_redis_cmd(ctx, &["TYPE".to_owned(), key.to_owned()], timeout, 1024)
        .await
        .map(|(s, _)| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    let ttl = run_redis_cmd(ctx, &["TTL".to_owned(), key.to_owned()], timeout, 256)
        .await
        .ok()
        .and_then(|(s, _)| s.trim().parse::<i64>().ok())
        .unwrap_or(-2);

    let max_idx = (MAX_REDIS_COLLECTION_ITEMS - 1).to_string();
    let val_cmd: Option<Vec<String>> = match key_type.as_str() {
        "string" => Some(vec!["GET".to_owned(), key.to_owned()]),
        "hash" => Some(vec!["HGETALL".to_owned(), key.to_owned()]),
        "list" => Some(vec![
            "LRANGE".to_owned(),
            key.to_owned(),
            "0".to_owned(),
            max_idx,
        ]),
        "set" => Some(vec!["SMEMBERS".to_owned(), key.to_owned()]),
        "zset" => Some(vec![
            "ZRANGE".to_owned(),
            key.to_owned(),
            "0".to_owned(),
            max_idx,
            "WITHSCORES".to_owned(),
        ]),
        _ => None,
    };
    let value = match val_cmd {
        Some(tokens) => run_redis_cmd(ctx, &tokens, timeout, 16 * 1024)
            .await
            .map(|(s, _)| s)
            .unwrap_or_default(),
        None => String::new(),
    };
    serde_json::json!({
        "key": key,
        "type": key_type,
        "ttl": ttl,
        "value": value,
    })
    .to_string()
}

pub struct ParsedRedisInfo {
    pub version: String,
    pub used_memory: Option<u64>,
    pub connected_clients: Option<u32>,
    pub uptime_secs: Option<u64>,
    pub total_keys: u64,
    pub ops_per_sec: Option<u64>,
    pub sections: BTreeMap<String, BTreeMap<String, String>>,
}

/// Parses Redis/Valkey `INFO` output into structured core metrics and bounded section maps.
pub fn parse_redis_info(raw: &str) -> ParsedRedisInfo {
    let allowed = ["server", "memory", "clients", "stats", "keyspace"];
    let mut current_sec = "server".to_owned();
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut version = String::new();
    let mut used_memory = None;
    let mut connected_clients = None;
    let mut uptime_secs = None;
    let mut total_keys: u64 = 0;
    let mut ops_per_sec = None;

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if let Some(sec) = line.strip_prefix('#') {
            current_sec = sec.trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "redis_version" | "valkey_version" if version.is_empty() => {
                version = truncate_utf8_bytes(val, 128);
            }
            "used_memory" => used_memory = val.parse::<u64>().ok(),
            "connected_clients" => connected_clients = val.parse::<u32>().ok(),
            "uptime_in_seconds" => uptime_secs = val.parse::<u64>().ok(),
            "instantaneous_ops_per_sec" => ops_per_sec = val.parse::<u64>().ok(),
            _ => {}
        }
        if current_sec == "keyspace" && key.starts_with("db") {
            for part in val.split(',') {
                if let Some(n_str) = part.strip_prefix("keys=")
                    && let Ok(n) = n_str.parse::<u64>()
                {
                    total_keys = total_keys.saturating_add(n);
                }
            }
        }
        if allowed.contains(&current_sec.as_str()) {
            let map = sections.entry(current_sec.clone()).or_default();
            if map.len() < 32 {
                map.insert(truncate_utf8_bytes(key, 64), truncate_utf8_bytes(val, 128));
            }
        }
    }
    if version.is_empty() {
        version = "unknown".to_owned();
    }
    ParsedRedisInfo {
        version,
        used_memory,
        connected_clients,
        uptime_secs,
        total_keys,
        ops_per_sec,
        sections,
    }
}

/// Parses `redis-cli SCAN` raw output (first line = next cursor, subsequent lines = keys).
pub fn parse_scan_output(raw: &str) -> (String, Vec<String>) {
    let mut lines = raw
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty());
    let cursor = lines.next().unwrap_or("0").trim().to_owned();
    let keys = lines.map(str::to_owned).collect();
    (cursor, keys)
}
