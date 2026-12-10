//! Pure parsers for `psql` inspect tables, active queries, and RFC 4180 `--csv` result sets.

use common::{MAX_DB_INSPECT_QUERIES, MAX_DB_INSPECT_TABLES, PgActiveQueryDto, PgTableStatDto};

use crate::docker_ops::truncate_utf8_bytes;

use super::DbExecCtx;

pub(crate) fn parse_pg_overview(stdout: &str) -> Result<(String, u64, u32, u32), String> {
    let line = stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .find(|l| !l.trim().is_empty())
        .ok_or_else(|| "psql inspect returned empty overview".to_owned())?;
    let cols: Vec<&str> = line.split('|').collect();
    if cols.len() < 4 {
        return Err(format!("malformed psql overview row ({} cols)", cols.len()));
    }
    Ok((
        truncate_utf8_bytes(cols[0].trim(), 256),
        cols[1].trim().parse::<u64>().unwrap_or(0),
        cols[2].trim().parse::<u32>().unwrap_or(0),
        cols[3].trim().parse::<u32>().unwrap_or(0),
    ))
}

pub(crate) fn parse_pg_tables(stdout: &str) -> Vec<PgTableStatDto> {
    stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .take(MAX_DB_INSPECT_TABLES)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('|').collect();
            (cols.len() >= 4).then(|| PgTableStatDto {
                schema: truncate_utf8_bytes(cols[0].trim(), 128),
                name: truncate_utf8_bytes(cols[1].trim(), 128),
                row_estimate: cols[2].trim().parse::<i64>().unwrap_or(0).max(0),
                total_bytes: cols[3].trim().parse::<u64>().unwrap_or(0),
            })
        })
        .collect()
}

pub(crate) fn parse_pg_active_queries(ctx: &DbExecCtx<'_>, stdout: &str) -> Vec<PgActiveQueryDto> {
    stdout
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty())
        .take(MAX_DB_INSPECT_QUERIES)
        .filter_map(|line| {
            let cols: Vec<&str> = line.splitn(5, '|').collect();
            (cols.len() >= 5).then(|| PgActiveQueryDto {
                pid: cols[0].trim().parse::<i32>().unwrap_or(0),
                username: truncate_utf8_bytes(cols[1].trim(), 128),
                state: truncate_utf8_bytes(cols[2].trim(), 64),
                duration_ms: cols[3].trim().parse::<u64>().unwrap_or(0),
                query_preview: truncate_utf8_bytes(&ctx.scrub(cols[4].trim()), 256),
            })
        })
        .collect()
}

/// Parses RFC 4180 CSV emitted by `psql --csv` into `(columns, rows)`.
pub fn parse_rfc4180_csv(input: &str) -> (Vec<String>, Vec<Vec<Option<String>>>) {
    let mut records: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(ch);
            }
        } else {
            match ch {
                '"' if field.is_empty() => in_quotes = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\r' | '\n' => {
                    if ch == '\r' && chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    row.push(std::mem::take(&mut field));
                    if !(row.len() == 1 && row[0].is_empty() && records.is_empty()) {
                        records.push(std::mem::take(&mut row));
                    } else {
                        row.clear();
                    }
                }
                other => field.push(other),
            }
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        records.push(row);
    }
    if records.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let columns: Vec<String> = records.remove(0).into_iter().take(256).collect();
    let max_cols = columns.len().max(1);
    let rows = records
        .into_iter()
        .map(|r| {
            r.into_iter()
                .take(max_cols)
                .map(|c| (!c.is_empty()).then_some(c))
                .collect()
        })
        .collect();
    (columns, rows)
}

pub(crate) fn sanitize_filename_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "postgres".to_owned()
    } else {
        cleaned
    }
}
