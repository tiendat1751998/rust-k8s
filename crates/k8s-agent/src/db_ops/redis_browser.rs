//! Stage 6 Track 3B interactive Redis 8 workbench: cursor-based `SCAN MATCH` browser (never `KEYS *`),
//! typed capped/redacted key viewer (`GET`/`HGETALL`/`LRANGE`/`SMEMBERS`/`ZRANGE`), and strictly typed mutations.

use std::collections::BTreeMap;
use std::time::Instant;

use common::{
    AgentResponse, ErrorCode, MAX_DB_QUERY_OUTPUT_BYTES, MAX_REDIS_BROWSE_COUNT,
    MAX_REDIS_GET_ITEMS, MAX_REDIS_GET_VALUE_BYTES, RedisBrowseKeysRequest, RedisBrowseKeysResult,
    RedisGetKeyRequest, RedisGetKeyResult, RedisKeyPreviewDto, RedisKeyType, RedisMutateAction,
    RedisMutateKeyRequest, RedisMutateKeyResult, RedisScoredMemberDto,
};
use secrecy::ExposeSecret;

use crate::config::db_ops::{
    DB_OPS_INSPECT_MIN_REMAINING, DB_OPS_INSPECT_TIMEOUT, DB_OPS_QUERY_TIMEOUT,
};
use crate::docker_ops::truncate_utf8_bytes;

use super::redis::{parse_scan_output, run_redis_cmd, run_redis_cmd_with_stdin};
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

    let (scan_out, scan_trunc) = match run_redis_cmd(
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

    let (next_cursor_raw, raw_keys) = parse_scan_output(&scan_out);
    let next_cursor = next_cursor_raw.parse::<u64>().unwrap_or(0);
    let mut truncated = scan_trunc || raw_keys.len() > usize::from(clamped_count);
    let mut keys = Vec::with_capacity(raw_keys.len().min(usize::from(clamped_count)));

    for key in raw_keys.into_iter().take(usize::from(clamped_count)) {
        let step_rem = deadline.saturating_duration_since(Instant::now());
        if step_rem < DB_OPS_INSPECT_MIN_REMAINING {
            truncated = true;
            break;
        }
        let key_type = run_redis_cmd(ctx, &["TYPE".to_owned(), key.clone()], step_rem, 256)
            .await
            .map(|(s, _)| truncate_utf8_bytes(s.trim(), 32))
            .unwrap_or_else(|_| "unknown".to_owned());

        let ttl_rem = deadline.saturating_duration_since(Instant::now());
        if ttl_rem < DB_OPS_INSPECT_MIN_REMAINING {
            truncated = true;
            break;
        }
        let ttl_secs = run_redis_cmd(ctx, &["TTL".to_owned(), key.clone()], ttl_rem, 256)
            .await
            .ok()
            .and_then(|(s, _)| s.trim().parse::<i64>().ok())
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

/// Inspects a single Redis key by dispatching on `TYPE` (`GET`/`HGETALL`/`LRANGE`/`SMEMBERS`/`ZRANGE`/`XRANGE`),
/// strictly capping items (`<= 200`) and value bytes (`<= 64 KiB`), and redacting all returned values.
pub(crate) async fn get_key(ctx: &DbExecCtx<'_>, req: &RedisGetKeyRequest) -> AgentResponse {
    let started = Instant::now();
    let deadline = started + DB_OPS_INSPECT_TIMEOUT;
    let max_items = usize::from(req.max_items.clamp(1, MAX_REDIS_GET_ITEMS));

    let (raw_type, _) = match run_redis_cmd(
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

    let key_type = RedisKeyType::from_redis_type(&raw_type);
    if key_type == RedisKeyType::None {
        return AgentResponse::RedisKeyValue(Box::new(RedisGetKeyResult {
            key: req.key.clone(),
            key_type,
            exists: false,
            ttl_secs: -2,
            total_items: 0,
            string_value: None,
            list_values: Vec::new(),
            hash_entries: BTreeMap::new(),
            zset_entries: Vec::new(),
            truncated: false,
            duration_ms: elapsed_ms(started),
        }));
    }

    let ttl_secs = run_redis_cmd(
        ctx,
        &["TTL".to_owned(), req.key.clone()],
        deadline
            .saturating_duration_since(Instant::now())
            .min(DB_OPS_QUERY_TIMEOUT),
        256,
    )
    .await
    .ok()
    .and_then(|(s, _)| s.trim().parse::<i64>().ok())
    .unwrap_or(-1);

    let mut total_items: u64 = 0;
    let mut string_value = None;
    let mut list_values = Vec::new();
    let mut hash_entries = BTreeMap::new();
    let mut zset_entries = Vec::new();
    let mut truncated = false;

    let rem = deadline
        .saturating_duration_since(Instant::now())
        .min(DB_OPS_QUERY_TIMEOUT);

    match key_type {
        RedisKeyType::String => {
            let (raw, was_trunc) = match run_redis_cmd(
                ctx,
                &["GET".to_owned(), req.key.clone()],
                rem,
                MAX_REDIS_GET_VALUE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            let cleaned = ctx.scrub(raw.trim_end_matches(['\r', '\n']));
            let bounded = truncate_utf8_bytes(&cleaned, MAX_REDIS_GET_VALUE_BYTES);
            truncated = was_trunc || bounded.len() < cleaned.len();
            total_items = 1;
            string_value = Some(bounded);
        }
        RedisKeyType::Hash => {
            total_items = fetch_card(ctx, "HLEN", &req.key, rem).await;
            let (raw, was_trunc) = match run_redis_cmd(
                ctx,
                &[
                    "HSCAN".to_owned(),
                    req.key.clone(),
                    "0".to_owned(),
                    "COUNT".to_owned(),
                    max_items.to_string(),
                ],
                rem,
                MAX_REDIS_GET_VALUE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            let (next_cur, scan_items) = parse_scan_output(&raw);
            truncated = was_trunc || next_cur != "0" || total_items > max_items as u64;
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for pair in scan_items.chunks(2) {
                if hash_entries.len() >= max_items {
                    truncated = true;
                    break;
                }
                let Some(field) = pair.first() else {
                    break;
                };
                if field.is_empty() && pair.len() == 1 {
                    continue;
                }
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
            let end_idx = max_items.saturating_sub(1).to_string();
            let (raw, was_trunc) = match run_redis_cmd(
                ctx,
                &[
                    "LRANGE".to_owned(),
                    req.key.clone(),
                    "0".to_owned(),
                    end_idx,
                ],
                rem,
                MAX_REDIS_GET_VALUE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            truncated = was_trunc || total_items > max_items as u64;
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for line in raw.lines().map(|l| l.trim_end_matches('\r')) {
                if list_values.len() >= max_items {
                    truncated = true;
                    break;
                }
                let clean = truncate_utf8_bytes(&ctx.scrub(line), 4096);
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
        RedisKeyType::Set => {
            total_items = fetch_card(ctx, "SCARD", &req.key, rem).await;
            let (raw, was_trunc) = match run_redis_cmd(
                ctx,
                &[
                    "SSCAN".to_owned(),
                    req.key.clone(),
                    "0".to_owned(),
                    "COUNT".to_owned(),
                    max_items.to_string(),
                ],
                rem,
                MAX_REDIS_GET_VALUE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            let (next_cur, scan_items) = parse_scan_output(&raw);
            truncated = was_trunc || next_cur != "0" || total_items > max_items as u64;
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for member in scan_items {
                if member.is_empty() {
                    continue;
                }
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
            let end_idx = max_items.saturating_sub(1).to_string();
            let (raw, was_trunc) = match run_redis_cmd(
                ctx,
                &[
                    "ZRANGE".to_owned(),
                    req.key.clone(),
                    "0".to_owned(),
                    end_idx,
                    "WITHSCORES".to_owned(),
                ],
                rem,
                MAX_REDIS_GET_VALUE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            truncated = was_trunc || total_items > max_items as u64;
            let lines: Vec<&str> = raw.lines().map(|l| l.trim_end_matches('\r')).collect();
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for pair in lines.chunks(2) {
                if zset_entries.len() >= max_items {
                    truncated = true;
                    break;
                }
                let Some(member_raw) = pair.first() else {
                    break;
                };
                if member_raw.is_empty() && pair.len() == 1 {
                    continue;
                }
                let score_raw = pair.get(1).copied().unwrap_or("0");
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
        }
        RedisKeyType::Stream => {
            total_items = fetch_card(ctx, "XLEN", &req.key, rem).await;
            let (raw, was_trunc) = match run_redis_cmd(
                ctx,
                &[
                    "XRANGE".to_owned(),
                    req.key.clone(),
                    "-".to_owned(),
                    "+".to_owned(),
                    "COUNT".to_owned(),
                    max_items.to_string(),
                ],
                rem,
                MAX_REDIS_GET_VALUE_BYTES,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            };
            truncated = was_trunc || total_items > max_items as u64;
            let mut budget = MAX_REDIS_GET_VALUE_BYTES;
            for line in raw.lines().map(|l| l.trim_end_matches('\r')) {
                if list_values.len() >= max_items {
                    truncated = true;
                    break;
                }
                let clean = truncate_utf8_bytes(&ctx.scrub(line), 4096);
                if clean.len() > budget {
                    truncated = true;
                    break;
                }
                budget = budget.saturating_sub(clean.len());
                list_values.push(clean);
            }
        }
        RedisKeyType::None | RedisKeyType::Other => {}
    }

    AgentResponse::RedisKeyValue(Box::new(RedisGetKeyResult {
        key: req.key.clone(),
        key_type,
        exists: true,
        ttl_secs,
        total_items,
        string_value,
        list_values,
        hash_entries,
        zset_entries,
        truncated,
        duration_ms: elapsed_ms(started),
    }))
}

/// Executes a strictly typed Redis mutation (`Set`, `Delete`, `Expire`).
/// Caller MUST enforce `AGENT_ALLOW_DB_MUTATIONS=true` before invoking.
pub(crate) async fn mutate_key(ctx: &DbExecCtx<'_>, req: &RedisMutateKeyRequest) -> AgentResponse {
    let started = Instant::now();
    let (raw, _) = match req.action {
        RedisMutateAction::Set => {
            let Some(ref val) = req.value else {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "RedisMutateAction::Set requires value".to_owned(),
                };
            };
            // Pass value strictly via `redis-cli -x` stdin so secret values never appear in argv.
            let tokens = if let Some(ttl) = req.ttl_secs {
                vec!["SETEX".to_owned(), req.key.clone(), ttl.to_string()]
            } else {
                vec!["SET".to_owned(), req.key.clone()]
            };
            match run_redis_cmd_with_stdin(
                ctx,
                &tokens,
                val.expose_secret().as_bytes(),
                DB_OPS_QUERY_TIMEOUT,
                4096,
            )
            .await
            {
                Ok(o) => o,
                Err(resp) => return *resp,
            }
        }
        RedisMutateAction::Delete => {
            let tokens = vec!["DEL".to_owned(), req.key.clone()];
            match run_redis_cmd(ctx, &tokens, DB_OPS_QUERY_TIMEOUT, 4096).await {
                Ok(o) => o,
                Err(resp) => return *resp,
            }
        }
        RedisMutateAction::Expire => {
            let Some(ttl) = req.ttl_secs else {
                return AgentResponse::Error {
                    code: ErrorCode::InvalidInput,
                    message: "RedisMutateAction::Expire requires ttl_secs".to_owned(),
                };
            };
            let tokens = vec!["EXPIRE".to_owned(), req.key.clone(), ttl.to_string()];
            match run_redis_cmd(ctx, &tokens, DB_OPS_QUERY_TIMEOUT, 4096).await {
                Ok(o) => o,
                Err(resp) => return *resp,
            }
        }
    };

    let trimmed = raw.trim();
    let (applied, affected_count, ttl_secs) = match req.action {
        RedisMutateAction::Set => {
            let ok = trimmed.eq_ignore_ascii_case("OK");
            (
                ok,
                u64::from(ok),
                req.ttl_secs.and_then(|t| i64::try_from(t).ok()),
            )
        }
        RedisMutateAction::Delete => {
            let count = trimmed.parse::<u64>().unwrap_or(0);
            (count > 0, count, None)
        }
        RedisMutateAction::Expire => {
            let count = trimmed.parse::<u64>().unwrap_or(0);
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
    };

    AgentResponse::RedisKeyMutated(RedisMutateKeyResult {
        key: req.key.clone(),
        action: req.action,
        applied,
        affected_count,
        ttl_secs,
        duration_ms: elapsed_ms(started),
    })
}

async fn fetch_card(
    ctx: &DbExecCtx<'_>,
    cmd: &str,
    key: &str,
    timeout: std::time::Duration,
) -> u64 {
    run_redis_cmd(ctx, &[cmd.to_owned(), key.to_owned()], timeout, 256)
        .await
        .ok()
        .and_then(|(s, _)| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}
