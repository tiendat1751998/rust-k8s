//! Stage 8.3 interactive Redis 8 6-Structure Deep Studio: cursor-based `SCAN MATCH` browser (never `KEYS *`),
//! `--no-raw` RESP2/RESP3 typed key viewer (`string|hash|list|set|zset|stream`, `PTTL`, `MEMORY USAGE`),
//! 16-verb secret-safe mutations (`-x` stdin + strict `sdssplitargs` hex-escaped `XADD`), and `INFO`+`SLOWLOG` diagnostics.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use chrono::Utc;
use common::{
    AgentResponse, ErrorCode, MAX_DB_QUERY_OUTPUT_BYTES, MAX_REDIS_BROWSE_COUNT,
    MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT, MAX_REDIS_GET_ITEMS, MAX_REDIS_GET_VALUE_BYTES,
    MAX_REDIS_LIST_OFFSET, RedisBrowseKeysRequest, RedisBrowseKeysResult, RedisDiagnosticsResult,
    RedisGetKeyRequest, RedisGetKeyResult, RedisInspectDiagnosticsRequest, RedisKeyPreviewDto,
    RedisKeyType, RedisMutateAction, RedisMutateKeyRequest, RedisMutateKeyResult,
    RedisScoredMemberDto, validate_redis_stream_id,
};
use secrecy::ExposeSecret;

use crate::config::db_ops::{
    DB_OPS_INSPECT_MIN_REMAINING, DB_OPS_INSPECT_TIMEOUT, DB_OPS_QUERY_TIMEOUT,
};
use crate::docker_ops::truncate_utf8_bytes;

use super::redis::{
    run_redis_noraw, run_redis_noraw_info_text, run_redis_noraw_raw, run_redis_noraw_stdin_line,
    run_redis_noraw_stdin_x,
};
use super::redis_parse::{
    RedisCliVal, encode_redis_cli_stdin_line, extract_scan_reply, parse_redis_diagnostics_info,
    parse_redis_slowlog_entries, parse_redis_stream_entries,
};
use super::{DbExecCtx, elapsed_ms};

/// Browses Redis keys strictly using `SCAN <cursor> MATCH <pattern> COUNT <count>` (NEVER `KEYS *`).
pub(crate) async fn browse_keys(
    ctx: &DbExecCtx<'_>,
    req: &RedisBrowseKeysRequest,
) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;
    let clamped_count = req.count.clamp(1, MAX_REDIS_BROWSE_COUNT);

    let tokens = vec![
        "SCAN".to_owned(),
        req.cursor.to_string(),
        "MATCH".to_owned(),
        req.pattern.clone(),
        "COUNT".to_owned(),
        clamped_count.to_string(),
    ];

    let (scan_val, scan_trunc) = match run_redis_noraw(
        ctx,
        &tokens,
        deadline.saturating_duration_since(Instant::now()),
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };

    let (next_cursor, raw_keys) = match extract_scan_reply(scan_val) {
        Ok(pair) => pair,
        Err(msg) => {
            return AgentResponse::Error {
                code: ErrorCode::UnprocessableEntity,
                message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
            };
        }
    };
    let mut truncated = scan_trunc || raw_keys.len() > usize::from(clamped_count);
    let mut keys = Vec::with_capacity(raw_keys.len().min(usize::from(clamped_count)));

    for key in raw_keys.into_iter().take(usize::from(clamped_count)) {
        let step_rem = deadline.saturating_duration_since(Instant::now());
        if step_rem < DB_OPS_INSPECT_MIN_REMAINING {
            truncated = true;
            break;
        }
        let key_type = run_redis_noraw(ctx, &["TYPE".to_owned(), key.clone()], step_rem, 256)
            .await
            .ok()
            .and_then(|(v, _)| v.as_str().map(|s| truncate_utf8_bytes(s.trim(), 32)))
            .unwrap_or_else(|| "unknown".to_owned());

        let ttl_rem = deadline.saturating_duration_since(Instant::now());
        if ttl_rem < DB_OPS_INSPECT_MIN_REMAINING {
            truncated = true;
            break;
        }
        let ttl_secs = run_redis_noraw(ctx, &["TTL".to_owned(), key.clone()], ttl_rem, 256)
            .await
            .ok()
            .and_then(|(v, _)| v.as_i64())
            .unwrap_or(-2);

        keys.push(RedisKeyPreviewDto {
            key: truncate_utf8_bytes(&key, 512),
            key_type,
            ttl_secs,
        });
    }

    AgentResponse::RedisKeysBrowsed(RedisBrowseKeysResult {
        cursor: req.cursor,
        next_cursor,
        pattern: req.pattern.clone(),
        keys,
        truncated,
        duration_ms: elapsed_ms(started),
    })
}

/// Inspects a single Redis key across all 6 data structures (`string|hash|list|set|zset|stream`),
/// including `TTL`, `PTTL`, graceful `MEMORY USAGE <key> SAMPLES 5`, cursor/offset/stream paging,
/// strict item (`<= 200`) & byte (`<= 64 KiB`) caps, and full `ctx.scrub` redaction.
pub(crate) async fn get_key(ctx: &DbExecCtx<'_>, req: &RedisGetKeyRequest) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;
    let max_items = usize::from(req.max_items.clamp(1, MAX_REDIS_GET_ITEMS));
    let list_offset = req.list_offset.min(MAX_REDIS_LIST_OFFSET);

    let (type_val, _) = match run_redis_noraw(
        ctx,
        &["TYPE".to_owned(), req.key.clone()],
        deadline.saturating_duration_since(Instant::now()),
        256,
    )
    .await
    {
        Ok(o) => o,
        Err(resp) => return *resp,
    };
    let key_type = RedisKeyType::from_redis_type(type_val.as_str().unwrap_or("none"));

    if key_type == RedisKeyType::None {
        return AgentResponse::RedisKeyValue(Box::new(RedisGetKeyResult {
            key: req.key.clone(),
            key_type,
            exists: false,
            ttl_secs: -2,
            pttl_ms: None,
            memory_bytes: None,
            total_items: 0,
            next_cursor: 0,
            list_offset,
            string_value: None,
            list_values: Vec::new(),
            hash_entries: BTreeMap::new(),
            zset_entries: Vec::new(),
            stream_entries: Vec::new(),
            truncated: false,
            duration_ms: elapsed_ms(started),
        }));
    }

    let step_timeout = |dl: Instant| {
        dl.saturating_duration_since(Instant::now())
            .min(DB_OPS_QUERY_TIMEOUT)
    };

    let ttl_secs = run_redis_noraw(
        ctx,
        &["TTL".to_owned(), req.key.clone()],
        step_timeout(deadline),
        256,
    )
    .await
    .ok()
    .and_then(|(v, _)| v.as_i64())
    .unwrap_or(-1);

    let pttl_ms =
        if deadline.saturating_duration_since(Instant::now()) >= DB_OPS_INSPECT_MIN_REMAINING {
            run_redis_noraw_raw(
                ctx,
                &["PTTL".to_owned(), req.key.clone()],
                step_timeout(deadline),
                256,
            )
            .await
            .ok()
            .and_then(|(v, _)| match v {
                RedisCliVal::Error(_) | RedisCliVal::Nil => None,
                other => other.as_i64(),
            })
        } else {
            None
        };

    // `MEMORY USAGE <key> SAMPLES 5`: gracefully degrades to `None` on `(nil)`, `NOPERM`, or unsupported servers.
    let memory_bytes =
        if deadline.saturating_duration_since(Instant::now()) >= DB_OPS_INSPECT_MIN_REMAINING {
            run_redis_noraw_raw(
                ctx,
                &[
                    "MEMORY".to_owned(),
                    "USAGE".to_owned(),
                    req.key.clone(),
                    "SAMPLES".to_owned(),
                    "5".to_owned(),
                ],
                step_timeout(deadline),
                256,
            )
            .await
            .ok()
            .and_then(|(v, _)| match v {
                RedisCliVal::Int(n) if n >= 0 => Some(n as u64),
                _ => None,
            })
        } else {
            None
        };

    let mut total_items: u64 = 0;
    let mut next_cursor: u64 = 0;
    let mut string_value = None;
    let mut list_values = Vec::new();
    let mut hash_entries = BTreeMap::new();
    let mut zset_entries = Vec::new();
    let mut stream_entries = Vec::new();
    let mut truncated = false;

    let rem = step_timeout(deadline);

    match key_type {
        RedisKeyType::String => {
            // Server-bounded `GETRANGE <key> 0 65536` (`MAX_REDIS_GET_VALUE_BYTES + 1` bytes)
            // detects truncation cleanly without multi-MiB transfers or mid-quote stdout cuts.
            let (val, was_trunc) = match run_redis_noraw(
                ctx,
                &[
                    "GETRANGE".to_owned(),
                    req.key.clone(),
                    "0".to_owned(),
                    MAX_REDIS_GET_VALUE_BYTES.to_string(),
                ],
                rem,
                MAX_REDIS_GET_VALUE_BYTES * 4 + 64,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            if let Some(raw) = val.as_str() {
                let server_truncated = raw.len() > MAX_REDIS_GET_VALUE_BYTES;
                let cleaned = ctx.scrub(raw);
                let bounded = truncate_utf8_bytes(&cleaned, MAX_REDIS_GET_VALUE_BYTES);
                truncated = was_trunc || server_truncated || bounded.len() < cleaned.len();
                total_items = 1;
                string_value = Some(bounded);
            }
        }
        RedisKeyType::Hash => {
            total_items = fetch_card(ctx, "HLEN", &req.key, rem).await;
            let mut tokens = vec!["HSCAN".to_owned(), req.key.clone(), req.cursor.to_string()];
            if let Some(ref pat) = req.field_pattern {
                tokens.push("MATCH".to_owned());
                tokens.push(pat.clone());
            }
            tokens.push("COUNT".to_owned());
            tokens.push(max_items.to_string());
            let (val, was_trunc) = match run_redis_noraw(
                ctx,
                &tokens,
                step_timeout(deadline),
                MAX_DB_QUERY_OUTPUT_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            let (cur, scan_items) = match extract_scan_reply(val) {
                Ok(pair) => pair,
                Err(msg) => {
                    return AgentResponse::Error {
                        code: ErrorCode::UnprocessableEntity,
                        message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
                    };
                }
            };
            next_cursor = cur;
            truncated = was_trunc || next_cursor != 0 || total_items > max_items as u64;
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for pair in scan_items.chunks(2) {
                if hash_entries.len() >= max_items {
                    truncated = true;
                    break;
                }
                let Some(field) = pair.first() else {
                    break;
                };
                let val_raw = pair.get(1).map_or("", String::as_str);
                let clean_f = truncate_utf8_bytes(&ctx.scrub(field), 512);
                let clean_v = truncate_utf8_bytes(&ctx.scrub(val_raw), 4096);
                let cost = clean_f.len().saturating_add(clean_v.len());
                if cost > budget {
                    truncated = true;
                    break;
                }
                budget = budget.saturating_sub(cost);
                hash_entries.insert(clean_f, clean_v);
            }
            if total_items == 0 {
                total_items = hash_entries.len() as u64;
            }
        }
        RedisKeyType::List => {
            total_items = fetch_card(ctx, "LLEN", &req.key, rem).await;
            let stop_idx = list_offset
                .saturating_add(max_items as u64)
                .saturating_sub(1);
            let (val, was_trunc) = match run_redis_noraw(
                ctx,
                &[
                    "LRANGE".to_owned(),
                    req.key.clone(),
                    list_offset.to_string(),
                    stop_idx.to_string(),
                ],
                step_timeout(deadline),
                MAX_DB_QUERY_OUTPUT_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            let raw_items = val.into_array().unwrap_or_default();
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for item in raw_items {
                if list_values.len() >= max_items {
                    truncated = true;
                    break;
                }
                let raw = item.as_str().unwrap_or("");
                let clean = truncate_utf8_bytes(&ctx.scrub(raw), 4096);
                if clean.len() > budget {
                    truncated = true;
                    break;
                }
                budget = budget.saturating_sub(clean.len());
                list_values.push(clean);
            }
            if total_items == 0 {
                total_items = list_offset.saturating_add(list_values.len() as u64);
            }
            truncated = truncated
                || was_trunc
                || list_offset.saturating_add(list_values.len() as u64) < total_items;
        }
        RedisKeyType::Set => {
            total_items = fetch_card(ctx, "SCARD", &req.key, rem).await;
            let mut tokens = vec!["SSCAN".to_owned(), req.key.clone(), req.cursor.to_string()];
            if let Some(ref pat) = req.field_pattern {
                tokens.push("MATCH".to_owned());
                tokens.push(pat.clone());
            }
            tokens.push("COUNT".to_owned());
            tokens.push(max_items.to_string());
            let (val, was_trunc) = match run_redis_noraw(
                ctx,
                &tokens,
                step_timeout(deadline),
                MAX_DB_QUERY_OUTPUT_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            let (cur, scan_items) = match extract_scan_reply(val) {
                Ok(pair) => pair,
                Err(msg) => {
                    return AgentResponse::Error {
                        code: ErrorCode::UnprocessableEntity,
                        message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
                    };
                }
            };
            next_cursor = cur;
            truncated = was_trunc || next_cursor != 0 || total_items > max_items as u64;
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for member in scan_items {
                if list_values.len() >= max_items {
                    truncated = true;
                    break;
                }
                let clean = truncate_utf8_bytes(&ctx.scrub(&member), 4096);
                if clean.len() > budget {
                    truncated = true;
                    break;
                }
                budget = budget.saturating_sub(clean.len());
                list_values.push(clean);
            }
            if total_items == 0 {
                total_items = list_values.len() as u64;
            }
        }
        RedisKeyType::Zset => {
            total_items = fetch_card(ctx, "ZCARD", &req.key, rem).await;
            let use_scan = req.zset_use_scan || req.field_pattern.is_some() || req.cursor > 0;
            let (flat_pairs, was_trunc) = if use_scan {
                let mut tokens = vec!["ZSCAN".to_owned(), req.key.clone(), req.cursor.to_string()];
                if let Some(ref pat) = req.field_pattern {
                    tokens.push("MATCH".to_owned());
                    tokens.push(pat.clone());
                }
                tokens.push("COUNT".to_owned());
                tokens.push(max_items.to_string());
                let (val, t) = match run_redis_noraw(
                    ctx,
                    &tokens,
                    step_timeout(deadline),
                    MAX_DB_QUERY_OUTPUT_BYTES,
                )
                .await
                {
                    Ok(o) => o,
                    Err(resp) => return *resp,
                };
                let (cur, items) = match extract_scan_reply(val) {
                    Ok(pair) => pair,
                    Err(msg) => {
                        return AgentResponse::Error {
                            code: ErrorCode::UnprocessableEntity,
                            message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
                        };
                    }
                };
                next_cursor = cur;
                (items, t || next_cursor != 0)
            } else {
                let stop_idx = list_offset
                    .saturating_add(max_items as u64)
                    .saturating_sub(1);
                let (val, t) = match run_redis_noraw(
                    ctx,
                    &[
                        "ZRANGE".to_owned(),
                        req.key.clone(),
                        list_offset.to_string(),
                        stop_idx.to_string(),
                        "WITHSCORES".to_owned(),
                    ],
                    step_timeout(deadline),
                    MAX_DB_QUERY_OUTPUT_BYTES,
                )
                .await
                {
                    Ok(o) => o,
                    Err(resp) => return *resp,
                };
                let items = val
                    .into_array()
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|v| match v {
                        RedisCliVal::Str(s) | RedisCliVal::Status(s) | RedisCliVal::Double(s) => {
                            Some(s)
                        }
                        RedisCliVal::Int(n) => Some(n.to_string()),
                        _ => None,
                    })
                    .collect();
                (items, t)
            };
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for pair in flat_pairs.chunks(2) {
                if zset_entries.len() >= max_items {
                    truncated = true;
                    break;
                }
                let Some(member_raw) = pair.first() else {
                    break;
                };
                let score_raw = pair.get(1).map_or("0", String::as_str);
                let member = truncate_utf8_bytes(&ctx.scrub(member_raw), 4096);
                let score = truncate_utf8_bytes(score_raw.trim(), 64);
                let cost = member.len().saturating_add(score.len());
                if cost > budget {
                    truncated = true;
                    break;
                }
                budget = budget.saturating_sub(cost);
                zset_entries.push(RedisScoredMemberDto { member, score });
            }
            if total_items == 0 {
                total_items = zset_entries.len() as u64;
            }
            truncated = truncated
                || was_trunc
                || if use_scan {
                    total_items > max_items as u64
                } else {
                    list_offset.saturating_add(zset_entries.len() as u64) < total_items
                };
        }
        RedisKeyType::Stream => {
            total_items = fetch_card(ctx, "XLEN", &req.key, rem).await;
            let start_bound = req.stream_start.as_deref().unwrap_or("-");
            let end_bound = req.stream_end.as_deref().unwrap_or("+");
            let tokens = if req.stream_reverse {
                vec![
                    "XREVRANGE".to_owned(),
                    req.key.clone(),
                    end_bound.to_owned(),
                    start_bound.to_owned(),
                    "COUNT".to_owned(),
                    max_items.to_string(),
                ]
            } else {
                vec![
                    "XRANGE".to_owned(),
                    req.key.clone(),
                    start_bound.to_owned(),
                    end_bound.to_owned(),
                    "COUNT".to_owned(),
                    max_items.to_string(),
                ]
            };
            let (val, was_trunc) = match run_redis_noraw(
                ctx,
                &tokens,
                step_timeout(deadline),
                MAX_DB_QUERY_OUTPUT_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            match parse_redis_stream_entries(val, max_items, |s| ctx.scrub(s)) {
                Ok((parsed_entries, parse_trunc)) => {
                    stream_entries = parsed_entries;
                    truncated = was_trunc
                        || parse_trunc
                        || (total_items > stream_entries.len() as u64
                            && stream_entries.len() >= max_items);
                }
                Err(msg) => {
                    return AgentResponse::Error {
                        code: ErrorCode::UnprocessableEntity,
                        message: truncate_utf8_bytes(&ctx.scrub(&msg), 512),
                    };
                }
            }
            if total_items == 0 {
                total_items = stream_entries.len() as u64;
            }
        }
        RedisKeyType::None | RedisKeyType::Other => {}
    }

    AgentResponse::RedisKeyValue(Box::new(RedisGetKeyResult {
        key: req.key.clone(),
        key_type,
        exists: true,
        ttl_secs,
        pttl_ms,
        memory_bytes,
        total_items,
        next_cursor,
        list_offset,
        string_value,
        list_values,
        hash_entries,
        zset_entries,
        stream_entries,
        truncated,
        duration_ms: elapsed_ms(started),
    }))
}

/// Executes a strictly typed 16-verb Redis mutation (`-x` stdin for single values, strict hex-escaped stdin for `XADD`).
/// Caller MUST enforce `AGENT_ALLOW_DB_MUTATIONS=true` before invoking.
pub(crate) async fn mutate_key(ctx: &DbExecCtx<'_>, req: &RedisMutateKeyRequest) -> AgentResponse {
    let started = Instant::now();
    let reply = match req.action {
        RedisMutateAction::Set => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Set requires value");
            };
            let tokens = if let Some(ttl) = req.ttl_secs {
                vec!["SETEX".to_owned(), req.key.clone(), ttl.to_string()]
            } else {
                vec!["SET".to_owned(), req.key.clone()]
            };
            run_redis_noraw_stdin_x(
                ctx,
                &tokens,
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Delete => {
            run_redis_noraw(
                ctx,
                &["DEL".to_owned(), req.key.clone()],
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Expire => {
            let Some(ttl) = req.ttl_secs else {
                return invalid_resp("RedisMutateAction::Expire requires ttl_secs");
            };
            run_redis_noraw(
                ctx,
                &["EXPIRE".to_owned(), req.key.clone(), ttl.to_string()],
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Persist => {
            run_redis_noraw(
                ctx,
                &["PERSIST".to_owned(), req.key.clone()],
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Hset => {
            let (Some(field), Some(val)) = (&req.field, &req.value) else {
                return invalid_resp("RedisMutateAction::Hset requires field and value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["HSET".to_owned(), req.key.clone(), field.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Hdel => {
            let Some(ref field) = req.field else {
                return invalid_resp("RedisMutateAction::Hdel requires field");
            };
            run_redis_noraw(
                ctx,
                &["HDEL".to_owned(), req.key.clone(), field.clone()],
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Lpush => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Lpush requires value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["LPUSH".to_owned(), req.key.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Rpush => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Rpush requires value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["RPUSH".to_owned(), req.key.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Lset => {
            let (Some(idx), Some(val)) = (req.index, &req.value) else {
                return invalid_resp("RedisMutateAction::Lset requires index and value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["LSET".to_owned(), req.key.clone(), idx.to_string()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Lrem => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Lrem requires value");
            };
            let cnt = req.count.unwrap_or(1);
            run_redis_noraw_stdin_x(
                ctx,
                &["LREM".to_owned(), req.key.clone(), cnt.to_string()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Sadd => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Sadd requires value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["SADD".to_owned(), req.key.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Srem => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Srem requires value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["SREM".to_owned(), req.key.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Zadd => {
            let (Some(score), Some(val)) = (&req.score, &req.value) else {
                return invalid_resp("RedisMutateAction::Zadd requires score and value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["ZADD".to_owned(), req.key.clone(), score.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Zrem => {
            let Some(ref val) = req.value else {
                return invalid_resp("RedisMutateAction::Zrem requires value");
            };
            run_redis_noraw_stdin_x(
                ctx,
                &["ZREM".to_owned(), req.key.clone()],
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
        RedisMutateAction::Xadd => {
            let Some(ref fields) = req.stream_fields else {
                return invalid_resp("RedisMutateAction::Xadd requires stream_fields");
            };
            let stream_id = req.stream_id.as_deref().unwrap_or("*");
            let mut tokens: Vec<&[u8]> = Vec::with_capacity(3 + fields.len() * 2);
            tokens.push(b"XADD");
            tokens.push(req.key.as_bytes());
            tokens.push(stream_id.as_bytes());
            for entry in fields {
                tokens.push(entry.field.as_bytes());
                tokens.push(entry.value.expose_secret().as_bytes());
            }
            let stdin_line = match encode_redis_cli_stdin_line(&tokens) {
                Ok(line) => line,
                Err(msg) => return invalid_resp(&msg),
            };
            run_redis_noraw_stdin_line(ctx, &stdin_line, DB_OPS_QUERY_TIMEOUT, 4096).await
        }
        RedisMutateAction::Xdel => {
            let Some(ref sid) = req.stream_id else {
                return invalid_resp("RedisMutateAction::Xdel requires stream_id");
            };
            run_redis_noraw(
                ctx,
                &["XDEL".to_owned(), req.key.clone(), sid.clone()],
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
        }
    };

    let (val, _) = match reply {
        Ok(v) => v,
        Err(resp) => return *resp,
    };

    let mut stream_entry_id = None;
    let (applied, affected_count, ttl_secs) = match req.action {
        RedisMutateAction::Set => {
            let ok = val
                .as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("OK"));
            (
                ok,
                u64::from(ok),
                req.ttl_secs.and_then(|t| i64::try_from(t).ok()),
            )
        }
        RedisMutateAction::Lset => {
            let ok = val
                .as_str()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case("OK"));
            (ok, u64::from(ok), None)
        }
        RedisMutateAction::Expire => {
            let count = val.as_u64().unwrap_or(0);
            (
                count > 0,
                count,
                if count > 0 {
                    req.ttl_secs.and_then(|t| i64::try_from(t).ok())
                } else {
                    None
                },
            )
        }
        RedisMutateAction::Persist => {
            let count = val.as_u64().unwrap_or(0);
            (count > 0, count, (count > 0).then_some(-1))
        }
        RedisMutateAction::Hset | RedisMutateAction::Zadd => {
            let count = val.as_u64().unwrap_or(0);
            (true, count, None)
        }
        RedisMutateAction::Xadd => {
            let Some(id_str) = val
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            else {
                return AgentResponse::Error {
                    code: ErrorCode::UnprocessableEntity,
                    message: "Redis XADD did not return a valid stream entry ID".to_owned(),
                };
            };
            if validate_redis_stream_id(&id_str, false).is_err() {
                return AgentResponse::Error {
                    code: ErrorCode::UnprocessableEntity,
                    message: "Redis XADD returned malformed stream entry ID".to_owned(),
                };
            }
            stream_entry_id = Some(id_str);
            (true, 1, None)
        }
        RedisMutateAction::Delete
        | RedisMutateAction::Hdel
        | RedisMutateAction::Lpush
        | RedisMutateAction::Rpush
        | RedisMutateAction::Lrem
        | RedisMutateAction::Sadd
        | RedisMutateAction::Srem
        | RedisMutateAction::Zrem
        | RedisMutateAction::Xdel => {
            let count = val.as_u64().unwrap_or(0);
            (count > 0, count, None)
        }
    };

    AgentResponse::RedisKeyMutated(RedisMutateKeyResult {
        key: req.key.clone(),
        action: req.action,
        applied,
        affected_count,
        ttl_secs,
        stream_entry_id,
        duration_ms: elapsed_ms(started),
    })
}

/// Inspects Redis/Valkey `INFO` server/memory/clients/stats/keyspace metrics plus bounded `SLOWLOG GET <= 128`.
pub(crate) async fn inspect_diagnostics(
    ctx: &DbExecCtx<'_>,
    req: &RedisInspectDiagnosticsRequest,
) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;
    let clamped_slowlog = req
        .slowlog_count
        .clamp(1, MAX_REDIS_DIAGNOSTICS_SLOWLOG_COUNT);

    let info_raw = match run_redis_noraw_info_text(
        ctx,
        deadline.saturating_duration_since(Instant::now()),
        MAX_DB_QUERY_OUTPUT_BYTES,
    )
    .await
    {
        Ok(raw) => raw,
        Err(resp) => return *resp,
    };
    let info = parse_redis_diagnostics_info(&info_raw);

    let mut slowlog_entries = Vec::new();
    let mut slowlog_truncated = false;
    let slow_rem = deadline.saturating_duration_since(Instant::now());
    if slow_rem >= DB_OPS_INSPECT_MIN_REMAINING
        && let Ok((slow_val, was_trunc)) = run_redis_noraw_raw(
            ctx,
            &[
                "SLOWLOG".to_owned(),
                "GET".to_owned(),
                clamped_slowlog.to_string(),
            ],
            slow_rem.min(DB_OPS_QUERY_TIMEOUT),
            MAX_DB_QUERY_OUTPUT_BYTES,
        )
        .await
    {
        match slow_val {
            RedisCliVal::Error(_) | RedisCliVal::Nil => {}
            other => {
                if let Ok((entries, parse_trunc)) =
                    parse_redis_slowlog_entries(other, usize::from(clamped_slowlog), |s| {
                        ctx.scrub(s)
                    })
                {
                    slowlog_entries = entries;
                    slowlog_truncated = was_trunc || parse_trunc;
                }
            }
        }
    }

    AgentResponse::RedisDiagnostics(Box::new(RedisDiagnosticsResult {
        server_version: info.server_version,
        uptime_secs: info.uptime_secs,
        used_memory_bytes: info.used_memory_bytes,
        used_memory_peak_bytes: info.used_memory_peak_bytes,
        used_memory_rss_bytes: info.used_memory_rss_bytes,
        maxmemory_bytes: info.maxmemory_bytes,
        mem_fragmentation_ratio: info.mem_fragmentation_ratio,
        connected_clients: info.connected_clients,
        blocked_clients: info.blocked_clients,
        instantaneous_ops_per_sec: info.instantaneous_ops_per_sec,
        keyspace_hits: info.keyspace_hits,
        keyspace_misses: info.keyspace_misses,
        evicted_keys: info.evicted_keys,
        expired_keys: info.expired_keys,
        total_keys: info.total_keys,
        slowlog_entries,
        slowlog_truncated,
        captured_at: Utc::now(),
        duration_ms: elapsed_ms(started),
    }))
}

async fn fetch_card(ctx: &DbExecCtx<'_>, cmd: &str, key: &str, timeout: Duration) -> u64 {
    run_redis_noraw(ctx, &[cmd.to_owned(), key.to_owned()], timeout, 256)
        .await
        .ok()
        .and_then(|(v, _)| v.as_u64())
        .unwrap_or(0)
}

fn invalid_resp(msg: &str) -> AgentResponse {
    AgentResponse::Error {
        code: ErrorCode::InvalidInput,
        message: msg.to_owned(),
    }
}
