//! Strict PostgreSQL single-statement read-only SQL lexer and 19-command Redis allowlist validator.

#![forbid(unsafe_code)]

use crate::error::DomainError;

use super::{
    MAX_DB_QUERY_BYTES, MAX_REDIS_COLLECTION_ITEMS, MAX_REDIS_SCAN_COUNT, MAX_REDIS_SLOWLOG_COUNT,
    RedisReadOnlyCommand,
};

const MAX_REDIS_ARGS: usize = 16;
const MAX_REDIS_ARG_BYTES: usize = 4096;

/// Validated PostgreSQL read-only SQL classification returned by [`validate_pg_readonly_sql`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPgReadOnlySql {
    pub cleaned_sql: String,
    pub wrappable_in_subquery: bool,
}

fn bad_in(msg: impl Into<String>) -> DomainError {
    DomainError::InvalidInput(msg.into())
}

const FORBIDDEN_PG_KEYWORDS: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "MERGE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "VACUUM",
    "REINDEX",
    "CLUSTER",
    "LOCK",
    "LISTEN",
    "NOTIFY",
    "UNLISTEN",
    "DISCARD",
    "RESET",
    "SET",
    "CALL",
    "DO",
    "EXECUTE",
    "PREPARE",
    "DEALLOCATE",
    "COPY",
    "LOAD",
    "CHECKPOINT",
    "IMPORT",
    "REFRESH",
    "REASSIGN",
    "COMMENT",
    "BEGIN",
    "COMMIT",
    "ROLLBACK",
    "SAVEPOINT",
    "RELEASE",
    "MOVE",
    "FETCH",
    "CLOSE",
    "DECLARE",
    "CURSOR",
    "INTO",
    "UESCAPE",
];

fn is_forbidden_pg_function(name_lower: &str) -> bool {
    const EXACT: &[&str] = &[
        "pg_stat_file",
        "pg_terminate_backend",
        "pg_cancel_backend",
        "set_config",
        "pg_reload_conf",
        "pg_rotate_logfile",
        "pg_switch_wal",
        "pg_create_restore_point",
        "pg_promote",
        "pg_sleep",
        "pg_sleep_for",
        "pg_sleep_until",
        "pg_start_backup",
        "pg_stop_backup",
        "pg_drop_replication_slot",
        "pg_notify",
        "crosstab",
        "pg_stat_statements_reset",
        "pg_log_backend_memory_contexts",
        "pg_log_standby_snapshot",
        "pg_export_snapshot",
        "pg_sync_replication_slots",
    ];
    const PREFIXES: &[&str] = &[
        "dblink",
        "lo_",
        "pg_read_",
        "pg_ls_",
        "pg_file_",
        "pg_advisory_",
        "pg_try_advisory_",
        "pg_replication_",
        "pg_logical_slot_",
        "pg_backup_",
        "pg_wal_replay_",
        "pg_stat_reset",
    ];
    EXACT.contains(&name_lower)
        || PREFIXES.iter().any(|p| name_lower.starts_with(p))
        || name_lower.contains("_to_xml")
        || name_lower.ends_with("_replication_slot")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlTok {
    Ident(String),
    QuotedIdent(String),
    LParen,
    RParen,
    Other,
}

/// Strict single-statement PostgreSQL read-only SQL lexer rejecting `;` smuggling, `\` psql
/// meta-commands, non-read-only verbs, `FOR UPDATE`/`FOR SHARE`, `INTO`, `COPY`, and dangerous functions.
pub fn validate_pg_readonly_sql(sql: &str) -> Result<ValidatedPgReadOnlySql, DomainError> {
    if sql.is_empty() || sql.len() > MAX_DB_QUERY_BYTES || sql.contains('\0') {
        return Err(bad_in(format!(
            "SQL must be 1..={MAX_DB_QUERY_BYTES} bytes without NUL"
        )));
    }
    let (tokens, semi_pos) = lex_pg_sql(sql)?;
    let Some(SqlTok::Ident(first_raw)) = tokens.first() else {
        return Err(bad_in(
            "SQL must start with SELECT, WITH, EXPLAIN, SHOW, TABLE, or VALUES",
        ));
    };
    let first_upper = first_raw.to_ascii_uppercase();
    let wrappable_in_subquery = match first_upper.as_str() {
        "SELECT" | "WITH" | "TABLE" | "VALUES" => true,
        "EXPLAIN" | "SHOW" => false,
        other => {
            return Err(bad_in(format!(
                "SQL verb '{other}' is forbidden; only read-only SELECT/WITH/EXPLAIN/SHOW/TABLE/VALUES are allowed"
            )));
        }
    };
    if first_upper == "EXPLAIN" {
        validate_explain_inner(&tokens[1..])?;
    }
    for (idx, tok) in tokens.iter().enumerate() {
        match tok {
            SqlTok::Ident(raw) => {
                let upper = raw.to_ascii_uppercase();
                if FORBIDDEN_PG_KEYWORDS.contains(&upper.as_str()) {
                    return Err(bad_in(format!("forbidden SQL keyword '{upper}'")));
                }
                if upper == "FOR"
                    && let Some(SqlTok::Ident(next_raw)) = tokens.get(idx + 1)
                {
                    let next_up = next_raw.to_ascii_uppercase();
                    if matches!(next_up.as_str(), "UPDATE" | "SHARE" | "NO" | "KEY") {
                        return Err(bad_in(format!(
                            "locking clause 'FOR {next_up}' is forbidden"
                        )));
                    }
                }
                let lower = raw.to_ascii_lowercase();
                if is_forbidden_pg_function(&lower) {
                    return Err(bad_in(format!("forbidden PostgreSQL function '{lower}'")));
                }
            }
            SqlTok::QuotedIdent(raw) => {
                let lower = raw.to_ascii_lowercase();
                if is_forbidden_pg_function(&lower) {
                    return Err(bad_in(format!("forbidden PostgreSQL function '{lower}'")));
                }
            }
            SqlTok::LParen | SqlTok::RParen | SqlTok::Other => {}
        }
    }
    let cleaned_sql = match semi_pos {
        Some(pos) => sql[..pos].trim().to_owned(),
        None => sql.trim().to_owned(),
    };
    Ok(ValidatedPgReadOnlySql {
        cleaned_sql,
        wrappable_in_subquery,
    })
}

/// Strict target-SQL validator for `EXPLAIN ([ANALYZE, ]BUFFERS, FORMAT JSON) <sql>`.
///
/// Requires `validate_pg_readonly_sql` with `wrappable_in_subquery == true` (`SELECT`/`WITH`/`TABLE`/`VALUES`
/// only, rejecting `EXPLAIN`, `SHOW`, DDL/DML, writable CTEs, `FOR UPDATE`/`SHARE`, and dangerous functions)
/// and additionally rejects bare `\r`, `psql` variable interpolations (`:'...'`, `:"..."`, `:VAR`), and
/// odd-backslash escapes inside standard `'...'` string literals.
pub fn validate_pg_explain_target_sql(sql: &str) -> Result<String, DomainError> {
    let validated = validate_pg_readonly_sql(sql)?;
    if !validated.wrappable_in_subquery {
        return Err(bad_in(
            "EXPLAIN target SQL must start with SELECT, WITH, TABLE, or VALUES",
        ));
    }
    validate_pg_explain_psql_parity(sql)?;
    Ok(validated.cleaned_sql)
}

fn validate_pg_explain_psql_parity(sql: &str) -> Result<(), DomainError> {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut prev_ident_char = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\r' {
            if bytes.get(i + 1) != Some(&b'\n') {
                return Err(bad_in(
                    "bare carriage return (\\r without \\n) is forbidden in EXPLAIN SQL",
                ));
            }
            prev_ident_char = false;
            i += 2;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                if bytes[i] == b'\r' {
                    if bytes.get(i + 1) != Some(&b'\n') {
                        return Err(bad_in(
                            "bare carriage return (\\r without \\n) is forbidden in EXPLAIN SQL",
                        ));
                    }
                    i += 2;
                    break;
                }
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            prev_ident_char = false;
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            let end = skip_nested_block_comment(bytes, start)?;
            let mut k = start + 2;
            while k < end {
                if bytes[k] == b'\r' && bytes.get(k + 1) != Some(&b'\n') {
                    return Err(bad_in(
                        "bare carriage return (\\r without \\n) is forbidden in EXPLAIN SQL",
                    ));
                }
                k += 1;
            }
            prev_ident_char = false;
            i = end;
            continue;
        }
        let is_e_str =
            !prev_ident_char && matches!(b, b'e' | b'E') && bytes.get(i + 1) == Some(&b'\'');
        if is_e_str {
            i = skip_single_quoted(bytes, i, true)?;
            prev_ident_char = false;
            continue;
        }
        if b == b'\'' {
            i = skip_standard_single_quoted_strict(bytes, i)?;
            prev_ident_char = false;
            continue;
        }
        if b == b'"' {
            let (next_i, _) = read_double_quoted(bytes, i)?;
            i = next_i;
            prev_ident_char = false;
            continue;
        }
        if b == b'$'
            && !prev_ident_char
            && let Some((tag_end, tag)) = parse_dollar_tag(bytes, i)?
        {
            i = skip_dollar_quoted(bytes, tag_end, tag)?;
            prev_ident_char = false;
            continue;
        }
        if b == b':' {
            match bytes.get(i + 1) {
                Some(b':' | b'=') => {
                    prev_ident_char = false;
                    i += 2;
                    continue;
                }
                Some(b'\'' | b'"') => {
                    return Err(bad_in(
                        "psql quoted variable interpolation (:'...' / :\"...\") is forbidden in EXPLAIN SQL",
                    ));
                }
                Some(&next) if next.is_ascii_alphabetic() || next == b'_' || next >= 0x80 => {
                    return Err(bad_in(
                        "psql variable interpolation (:VAR) is forbidden in EXPLAIN SQL",
                    ));
                }
                _ => {
                    prev_ident_char = false;
                    i += 1;
                    continue;
                }
            }
        }
        prev_ident_char = b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80;
        i += 1;
    }
    Ok(())
}

fn skip_standard_single_quoted_strict(bytes: &[u8], start: usize) -> Result<usize, DomainError> {
    let mut i = start + 1;
    let mut odd_backslashes = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            odd_backslashes = !odd_backslashes;
            i += 1;
            continue;
        }
        if b == b'\'' {
            if odd_backslashes {
                return Err(bad_in(
                    "ambiguous odd-backslash escape before quote is forbidden in EXPLAIN SQL",
                ));
            }
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        odd_backslashes = false;
        i += 1;
    }
    Err(bad_in("unterminated SQL string literal"))
}

fn is_pg_whitespace(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b
}

fn skip_pg_ws_and_comments(bytes: &[u8], start: usize) -> Result<usize, DomainError> {
    let mut k = start;
    while k < bytes.len() {
        let b = bytes[k];
        if is_pg_whitespace(b) {
            k += 1;
            continue;
        }
        if b == b'-' && bytes.get(k + 1) == Some(&b'-') {
            k += 2;
            while k < bytes.len() && bytes[k] != b'\n' && bytes[k] != b'\r' {
                k += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(k + 1) == Some(&b'*') {
            k = skip_nested_block_comment(bytes, k)?;
            continue;
        }
        break;
    }
    Ok(k)
}

fn skip_pg_numeric_literal(bytes: &[u8], start: usize) -> usize {
    let mut i = start;
    if bytes[i] == b'0'
        && matches!(
            bytes.get(i + 1),
            Some(b'x' | b'X' | b'o' | b'O' | b'b' | b'B')
        )
    {
        i += 2;
        while i < bytes.len() && (bytes[i].is_ascii_hexdigit() || bytes[i] == b'_') {
            i += 1;
        }
        return i;
    }
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
        i += 1;
    }
    if bytes.get(i) == Some(&b'.') && bytes.get(i + 1) != Some(&b'.') {
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
            i += 1;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        let mut exp_i = i + 1;
        if matches!(bytes.get(exp_i), Some(b'+' | b'-')) {
            exp_i += 1;
        }
        if bytes.get(exp_i).is_some_and(u8::is_ascii_digit) {
            i = exp_i + 1;
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'_') {
                i += 1;
            }
        }
    }
    i
}

fn lex_pg_sql(sql: &str) -> Result<(Vec<SqlTok>, Option<usize>), DomainError> {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();
    let mut semi_pos = None;

    while i < bytes.len() {
        let b = bytes[i];
        if is_pg_whitespace(b) {
            i += 1;
            continue;
        }
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i = skip_nested_block_comment(bytes, i)?;
            continue;
        }
        if semi_pos.is_some() {
            return Err(bad_in("multi-statement SQL is forbidden"));
        }
        if b == b';' {
            semi_pos = Some(i);
            i += 1;
            continue;
        }
        if b == b'\\' {
            return Err(bad_in("psql backslash meta-commands are forbidden"));
        }
        if matches!(b, b'u' | b'U') && bytes.get(i + 1) == Some(&b'&') {
            return Err(bad_in("PostgreSQL Unicode escape syntax U& is forbidden"));
        }
        let is_e_str = matches!(b, b'e' | b'E') && bytes.get(i + 1) == Some(&b'\'');
        if b == b'\'' || is_e_str {
            i = skip_single_quoted(bytes, i, is_e_str)?;
            if is_e_str {
                let next_k = skip_pg_ws_and_comments(bytes, i)?;
                if bytes.get(next_k) == Some(&b'\'') {
                    return Err(bad_in(
                        "continued escape string literal E'...' '...' is forbidden",
                    ));
                }
            }
            tokens.push(SqlTok::Other);
            continue;
        }
        if b == b'"' {
            let (next_i, ident) = read_double_quoted(bytes, i)?;
            i = next_i;
            tokens.push(SqlTok::QuotedIdent(ident));
            continue;
        }
        if b == b'$' {
            if let Some((tag_end, tag)) = parse_dollar_tag(bytes, i)? {
                i = skip_dollar_quoted(bytes, tag_end, tag)?;
                tokens.push(SqlTok::Other);
                continue;
            }
            tokens.push(SqlTok::Other);
            i += 1;
            continue;
        }
        if b == b'(' {
            tokens.push(SqlTok::LParen);
            i += 1;
        } else if b == b')' {
            tokens.push(SqlTok::RParen);
            i += 1;
        } else if b.is_ascii_digit() {
            i = skip_pg_numeric_literal(bytes, i);
            tokens.push(SqlTok::Other);
        } else if b.is_ascii_alphabetic() || b == b'_' || b >= 0x80 {
            let start = i;
            i += 1;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric()
                    || bytes[i] == b'_'
                    || bytes[i] == b'$'
                    || bytes[i] >= 0x80)
            {
                i += 1;
            }
            tokens.push(SqlTok::Ident(sql[start..i].to_owned()));
        } else {
            tokens.push(SqlTok::Other);
            i += 1;
        }
    }
    Ok((tokens, semi_pos))
}

fn skip_nested_block_comment(bytes: &[u8], start: usize) -> Result<usize, DomainError> {
    let mut i = start + 2;
    let mut depth: usize = 1;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    if depth != 0 {
        return Err(bad_in("unterminated SQL block comment"));
    }
    Ok(i)
}

fn skip_single_quoted(bytes: &[u8], start: usize, c_escape: bool) -> Result<usize, DomainError> {
    let mut i = start + if c_escape { 2 } else { 1 };
    while i < bytes.len() {
        if c_escape && bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return Ok(i + 1);
        }
        i += 1;
    }
    Err(bad_in("unterminated SQL string literal"))
}

fn read_double_quoted(bytes: &[u8], start: usize) -> Result<(usize, String), DomainError> {
    let mut i = start + 1;
    let mut ident = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            return Err(bad_in(
                "backslash escape inside quoted SQL identifier is forbidden",
            ));
        }
        if bytes[i] == b'"' {
            if bytes.get(i + 1) == Some(&b'"') {
                ident.push('"');
                i += 2;
                continue;
            }
            return Ok((i + 1, ident));
        }
        ident.push(bytes[i] as char);
        i += 1;
    }
    Err(bad_in("unterminated double-quoted SQL identifier"))
}

fn parse_dollar_tag(bytes: &[u8], start: usize) -> Result<Option<(usize, &[u8])>, DomainError> {
    if bytes.get(start + 1) == Some(&b'$') {
        return Ok(Some((start + 2, &bytes[start..start + 2])));
    }
    let Some(&first) = bytes.get(start + 1) else {
        return Ok(None);
    };
    if first >= 0x80 {
        return Err(bad_in("non-ASCII dollar-quote tag is forbidden"));
    }
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Ok(None);
    }
    let mut j = start + 2;
    while j < bytes.len() {
        if j - start > 64 {
            return Err(bad_in("dollar-quote tag exceeds 64 bytes"));
        }
        let ch = bytes[j];
        if ch == b'$' {
            return Ok(Some((j + 1, &bytes[start..=j])));
        }
        if ch >= 0x80 {
            return Err(bad_in("non-ASCII dollar-quote tag is forbidden"));
        }
        if !(ch.is_ascii_alphanumeric() || ch == b'_') {
            return Ok(None);
        }
        j += 1;
    }
    Ok(None)
}

fn skip_dollar_quoted(bytes: &[u8], start: usize, tag: &[u8]) -> Result<usize, DomainError> {
    let mut i = start;
    while i + tag.len() <= bytes.len() {
        if &bytes[i..i + tag.len()] == tag {
            return Ok(i + tag.len());
        }
        i += 1;
    }
    Err(bad_in("unterminated dollar-quoted SQL literal"))
}

fn validate_explain_inner(rest: &[SqlTok]) -> Result<(), DomainError> {
    let mut idx = 0;
    if matches!(rest.first(), Some(SqlTok::LParen)) {
        let mut depth: usize = 0;
        while idx < rest.len() {
            match &rest[idx] {
                SqlTok::LParen => depth += 1,
                SqlTok::RParen => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        idx += 1;
                        break;
                    }
                }
                SqlTok::Ident(s) | SqlTok::QuotedIdent(s)
                    if s.eq_ignore_ascii_case("ANALYZE") || s.eq_ignore_ascii_case("ANALYSE") =>
                {
                    return Err(bad_in("EXPLAIN ANALYZE is forbidden"));
                }
                SqlTok::QuotedIdent(_) => {
                    return Err(bad_in("quoted EXPLAIN option identifiers are forbidden"));
                }
                _ => {}
            }
            idx += 1;
        }
    } else if matches!(
        rest.first(),
        Some(SqlTok::Ident(s) | SqlTok::QuotedIdent(s))
            if s.eq_ignore_ascii_case("ANALYZE") || s.eq_ignore_ascii_case("ANALYSE")
    ) {
        return Err(bad_in("EXPLAIN ANALYZE is forbidden"));
    }
    while matches!(rest.get(idx), Some(SqlTok::Ident(opt)) if opt.eq_ignore_ascii_case("VERBOSE")) {
        idx += 1;
    }
    match rest.get(idx) {
        Some(SqlTok::Ident(v))
            if matches!(
                v.to_ascii_uppercase().as_str(),
                "SELECT" | "WITH" | "TABLE" | "VALUES"
            ) =>
        {
            Ok(())
        }
        _ => Err(bad_in("EXPLAIN target must be SELECT/WITH/TABLE/VALUES")),
    }
}

/// Validates arguments for an allowlisted [`RedisReadOnlyCommand`], blocking `\r`/`\n`/`\0` and unbounded scans.
pub fn validate_redis_readonly_command(
    cmd: RedisReadOnlyCommand,
    args: &[String],
) -> Result<(), DomainError> {
    if args.len() > MAX_REDIS_ARGS {
        return Err(bad_in(format!("redis args exceed max {MAX_REDIS_ARGS}")));
    }
    for arg in args {
        if arg.len() > MAX_REDIS_ARG_BYTES
            || arg.contains('\r')
            || arg.contains('\n')
            || arg.contains('\0')
        {
            return Err(bad_in("redis arg contains CR/LF/NUL or exceeds 4096 bytes"));
        }
    }
    match cmd {
        RedisReadOnlyCommand::DbSize => {
            if !args.is_empty() {
                return Err(bad_in("DBSIZE takes no arguments"));
            }
        }
        RedisReadOnlyCommand::Ping => {
            if args.len() > 1 {
                return Err(bad_in("PING takes at most 1 optional argument"));
            }
        }
        RedisReadOnlyCommand::Info => {
            if args.len() > 1 {
                return Err(bad_in("INFO takes at most 1 optional section"));
            }
            if let Some(sec) = args.first()
                && (sec.is_empty()
                    || sec.len() > 32
                    || !sec.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                return Err(bad_in("invalid INFO section"));
            }
        }
        RedisReadOnlyCommand::Type
        | RedisReadOnlyCommand::Ttl
        | RedisReadOnlyCommand::Pttl
        | RedisReadOnlyCommand::Get
        | RedisReadOnlyCommand::StrLen
        | RedisReadOnlyCommand::HGetAll
        | RedisReadOnlyCommand::HKeys
        | RedisReadOnlyCommand::HLen
        | RedisReadOnlyCommand::LLen
        | RedisReadOnlyCommand::SMembers
        | RedisReadOnlyCommand::SCard
        | RedisReadOnlyCommand::ZCard => {
            if args.len() != 1 || args[0].is_empty() {
                return Err(bad_in(format!("{cmd:?} requires exactly 1 non-empty key")));
            }
        }
        RedisReadOnlyCommand::LRange => {
            if args.len() != 3 || args[0].is_empty() {
                return Err(bad_in("LRANGE requires [key, start, stop]"));
            }
            validate_bounded_redis_range(&args[1], &args[2], "LRANGE")?;
        }
        RedisReadOnlyCommand::ZRange => {
            if !(3..=4).contains(&args.len()) || args[0].is_empty() {
                return Err(bad_in("ZRANGE requires [key, start, stop, ?WITHSCORES]"));
            }
            validate_bounded_redis_range(&args[1], &args[2], "ZRANGE")?;
            if let Some(opt) = args.get(3)
                && !opt.eq_ignore_ascii_case("WITHSCORES")
            {
                return Err(bad_in("ZRANGE 4th arg may only be WITHSCORES"));
            }
        }
        RedisReadOnlyCommand::Scan => validate_redis_scan_args(args)?,
        RedisReadOnlyCommand::SlowlogGet => {
            if args.len() > 1 {
                return Err(bad_in("SLOWLOG GET takes at most 1 count"));
            }
            if let Some(raw_n) = args.first() {
                let n = raw_n
                    .parse::<u16>()
                    .map_err(|_| bad_in("SLOWLOG GET count must be an integer"))?;
                if !(1..=MAX_REDIS_SLOWLOG_COUNT).contains(&n) {
                    return Err(bad_in(format!(
                        "SLOWLOG GET count must be 1..={MAX_REDIS_SLOWLOG_COUNT}"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn validate_bounded_redis_range(
    start_s: &str,
    stop_s: &str,
    label: &str,
) -> Result<(), DomainError> {
    let start = start_s
        .parse::<i64>()
        .map_err(|_| bad_in(format!("{label} start must be an integer")))?;
    let stop = stop_s
        .parse::<i64>()
        .map_err(|_| bad_in(format!("{label} stop must be an integer")))?;
    if start < 0 || stop < start {
        return Err(bad_in(format!(
            "{label} requires 0 <= start <= stop (negative ranges forbidden)"
        )));
    }
    if stop.saturating_sub(start).saturating_add(1) > MAX_REDIS_COLLECTION_ITEMS as i64 {
        return Err(bad_in(format!(
            "{label} range exceeds max {MAX_REDIS_COLLECTION_ITEMS} items"
        )));
    }
    Ok(())
}

fn validate_redis_scan_args(args: &[String]) -> Result<(), DomainError> {
    if args.is_empty() || args.len() > 5 || args.len().is_multiple_of(2) {
        return Err(bad_in("SCAN requires [cursor] with optional MATCH/COUNT"));
    }
    args[0]
        .parse::<u64>()
        .map_err(|_| bad_in("SCAN cursor must be non-negative integer"))?;
    let (mut seen_match, mut seen_count, mut idx) = (false, false, 1);
    while idx + 1 < args.len() {
        let opt = args[idx].to_ascii_uppercase();
        let val = &args[idx + 1];
        match opt.as_str() {
            "MATCH" if !seen_match && !val.is_empty() && val.len() <= 256 => seen_match = true,
            "COUNT" if !seen_count => {
                let n = val
                    .parse::<u16>()
                    .map_err(|_| bad_in("SCAN COUNT must be integer"))?;
                if !(1..=MAX_REDIS_SCAN_COUNT).contains(&n) {
                    return Err(bad_in(format!(
                        "SCAN COUNT must be 1..={MAX_REDIS_SCAN_COUNT}"
                    )));
                }
                seen_count = true;
            }
            _ => return Err(bad_in(format!("invalid or duplicate SCAN option '{opt}'"))),
        }
        idx += 2;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn pg_lexer_accepts_safe_readonly_and_blocks_all_smuggling_vectors() {
        for ok_sql in [
            "SELECT id, name FROM users WHERE note = 'a; DROP TABLE x' ; -- ok",
            "WITH cte AS (SELECT 1 AS n) SELECT * FROM cte",
            "SELECT $$semi; inside dollar$$ AS s",
            "SELECT /* nested /* ; comment */ */ 1",
            "EXPLAIN SELECT 1",
            "SHOW server_version",
            "TABLE public.widgets",
            "VALUES (1, 'a')",
        ] {
            let parsed = validate_pg_readonly_sql(ok_sql).unwrap();
            assert!(!parsed.cleaned_sql.ends_with(';'));
        }
        for bad_sql in [
            "SELECT 1; DROP TABLE users",
            "SELECT 1;;",
            "\\! id",
            "\\copy users TO PROGRAM 'id'",
            "SELECT 1 \\! id",
            "INSERT INTO t VALUES (1)",
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t FOR SHARE",
            "SELECT * INTO evil FROM t",
            "COPY t TO '/tmp/x'",
            "EXPLAIN ANALYZE SELECT 1",
            "EXPLAIN (ANALYZE) SELECT 1",
            "EXPLAIN (\"analyze\") SELECT 1",
            "EXPLAIN (\"analyse\" true) SELECT 1",
            "SELECT 1 -- comment\rDROP TABLE users",
            "SELECT * FROM t FOR\x0bSHARE",
            "EXPLAIN SELECT E'a'\n'\\''; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; -- '",
            "EXPLAIN SELECT E'a' -- c\n'\\''; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; -- '",
            "EXPLAIN SELECT 1 AS é$a$; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; -- $a$",
            "EXPLAIN SELECT $é$'$é$; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; -- '",
            "SELECT $aé$test$aé$",
            "SELECT U&\"pg_read_\\0066ile\"('/etc/passwd')",
            "SELECT U&\"pg_read_!0066ile\" UESCAPE '!' ('/etc/passwd')",
            "SELECT \"pg_read_\\0066ile\"('/etc/passwd')",
            "SELECT query_to_xml_and_xmlschema('SELECT 1', true, false, '')",
            "SELECT database_to_xml(true, false, '')",
            "SELECT schema_to_xmlschema('public', true, false, '')",
            "SELECT pg_file_write('/tmp/x', 'y', false)",
            "SELECT pg_try_advisory_lock(1)",
            "SELECT pg_notify('chan', 'msg')",
            "SELECT crosstab('SELECT 1')",
            "SELECT pg_create_physical_replication_slot('slot1')",
            "SELECT pg_logical_slot_get_changes('slot1', NULL, NULL)",
            "SELECT pg_backup_start('lbl')",
            "SELECT pg_wal_replay_pause()",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_catalog.\"pg_read_binary_file\"('/etc/shadow')",
            "SELECT pg_ls_dir('.')",
            "SELECT pg_stat_file('/etc/passwd')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT lo_export(1234, '/tmp/pwn')",
            "SELECT dblink('host=127.0.0.1', 'SELECT 1')",
            "SELECT pg_terminate_backend(1)",
            "SELECT pg_cancel_backend(1)",
            "SELECT set_config('log_statement', 'none', false)",
            "SELECT pg_reload_conf()",
            "SELECT 'unterminated",
            "SELECT /* unterminated",
        ] {
            assert!(
                validate_pg_readonly_sql(bad_sql).is_err(),
                "must reject: {bad_sql}"
            );
        }
        // 65-char ASCII dollar-quote tag overflow must fail closed (never fall back to Ok(None))!
        let long_tag = "a".repeat(65);
        let overflow_sql = format!(
            "EXPLAIN SELECT ${long_tag}$'${long_tag}$; COMMIT; SET default_transaction_read_only = off; DROP TABLE users; -- '"
        );
        assert!(validate_pg_readonly_sql(&overflow_sql).is_err());
    }

    #[test]
    fn redis_validator_enforces_bounds_and_blocks_resp_smuggling() {
        assert!(validate_redis_readonly_command(RedisReadOnlyCommand::Ping, &[]).is_ok());
        assert!(
            validate_redis_readonly_command(
                RedisReadOnlyCommand::Scan,
                &[
                    "0".into(),
                    "MATCH".into(),
                    "user:*".into(),
                    "COUNT".into(),
                    "100".into()
                ]
            )
            .is_ok()
        );
        assert!(
            validate_redis_readonly_command(
                RedisReadOnlyCommand::LRange,
                &["jobs".into(), "0".into(), "199".into()]
            )
            .is_ok()
        );
        assert!(
            validate_redis_readonly_command(
                RedisReadOnlyCommand::ZRange,
                &[
                    "scores".into(),
                    "0".into(),
                    "10".into(),
                    "WITHSCORES".into()
                ]
            )
            .is_ok()
        );
        assert!(
            validate_redis_readonly_command(RedisReadOnlyCommand::SlowlogGet, &["50".into()])
                .is_ok()
        );
        // Rejections:
        assert!(
            validate_redis_readonly_command(RedisReadOnlyCommand::Get, &["k\r\nFLUSHALL".into()])
                .is_err()
        );
        assert!(
            validate_redis_readonly_command(
                RedisReadOnlyCommand::Scan,
                &["0".into(), "COUNT".into(), "101".into()]
            )
            .is_err()
        );
        assert!(
            validate_redis_readonly_command(
                RedisReadOnlyCommand::LRange,
                &["jobs".into(), "0".into(), "-1".into()]
            )
            .is_err()
        );
        assert!(
            validate_redis_readonly_command(
                RedisReadOnlyCommand::LRange,
                &["jobs".into(), "0".into(), "200".into()]
            )
            .is_err()
        );
        assert!(
            validate_redis_readonly_command(RedisReadOnlyCommand::SlowlogGet, &["51".into()])
                .is_err()
        );
    }

    #[test]
    fn pg_explain_target_sql_enforces_strict_readonly_and_psql_parity() {
        for ok_sql in [
            "SELECT id, name::text FROM users WHERE status = '12:30:00' ;",
            "WITH cte AS (SELECT 1 AS n) SELECT * FROM cte",
            "TABLE public.widgets",
            "VALUES (1, 'a''b')",
            "SELECT arr[1:2], fn(arg := 42) FROM items",
            "SELECT 'ok\\\\' AS trailing_even_bs",
            "SELECT 1\r\nFROM dual",
        ] {
            let cleaned = validate_pg_explain_target_sql(ok_sql).unwrap();
            assert!(!cleaned.ends_with(';'));
        }
        for bad_sql in [
            "EXPLAIN SELECT 1",
            "EXPLAIN (ANALYZE) SELECT 1",
            "SHOW server_version",
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET a = 1",
            "DELETE FROM t",
            "DROP TABLE t",
            "CALL my_proc()",
            "DO $$ BEGIN END $$",
            "COPY t TO STDOUT",
            "SET statement_timeout = 0",
            "BEGIN",
            "COMMIT",
            "ROLLBACK",
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t FOR SHARE",
            "SELECT pg_read_file('/etc/passwd')",
            "SELECT pg_stat_reset()",
            "SELECT pg_stat_reset_shared('bgwriter')",
            "SELECT pg_stat_statements_reset()",
            "SELECT pg_log_backend_memory_contexts(pg_backend_pid())",
            "SELECT pg_log_standby_snapshot()",
            "SELECT pg_export_snapshot()",
            "SELECT pg_sync_replication_slots()",
            "SELECT pg_copy_physical_replication_slot('s1', 's2')",
            "SELECT pg_copy_logical_replication_slot('s1', 's2')",
            "SELECT dblink('host=127.0.0.1', 'SELECT 1')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT 1\rFROM t",
            "SELECT 1 -- comment\rSELECT 2",
            "SELECT :'var'",
            "SELECT :\"ident\"",
            "SELECT :USER",
            "SELECT :custom_var",
            "SELECT 'odd_backslash\\'",
            "SELECT 'three_bs\\\\\\'",
            "SELECT 1; SELECT 2",
            "SELECT 1 \\! id",
        ] {
            assert!(
                validate_pg_explain_target_sql(bad_sql).is_err(),
                "validate_pg_explain_target_sql must reject: {bad_sql:?}"
            );
        }
    }
}
