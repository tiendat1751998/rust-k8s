//! Deterministic UTC partition pre-creation and instant `DROP TABLE` retention pruning.

#[cfg(test)]
#[path = "partition_tests.rs"]
mod tests;

use chrono::{DateTime, Datelike, Days, Duration, Months, NaiveDate, TimeZone, Utc};
use sqlx::PgPool;

use crate::config::RetentionConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PartitionTable {
    NodeMetricsRaw,
    NodeMetrics1m,
    AuditEvents,
}

impl PartitionTable {
    pub(crate) const ALL: [Self; 3] =
        [Self::NodeMetricsRaw, Self::NodeMetrics1m, Self::AuditEvents];

    pub(crate) const fn table_name(self) -> &'static str {
        match self {
            Self::NodeMetricsRaw => "node_metrics_raw",
            Self::NodeMetrics1m => "node_metrics_1m",
            Self::AuditEvents => "audit_events",
        }
    }

    pub(crate) const fn retention_days(self, retention: &RetentionConfig) -> i64 {
        match self {
            Self::NodeMetricsRaw => retention.raw_metrics_days,
            Self::NodeMetrics1m => retention.metrics_1m_days,
            Self::AuditEvents => retention.audit_events_days,
        }
    }

    const fn is_daily(self) -> bool {
        matches!(self, Self::NodeMetricsRaw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PartitionSpec {
    pub(crate) parent: PartitionTable,
    pub(crate) child_name: String,
    pub(crate) from_utc: String,
    pub(crate) to_utc: String,
}

fn date_err(msg: &str) -> sqlx::Error {
    sqlx::Error::Protocol(msg.to_owned())
}

fn is_valid_partition_ident(ident: &str) -> bool {
    let bytes = ident.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn format_utc_midnight(d: NaiveDate) -> String {
    format!("{:04}-{:02}-{:02}T00:00:00Z", d.year(), d.month(), d.day())
}

pub(crate) fn build_upcoming_partitions(
    now: DateTime<Utc>,
    retention: &RetentionConfig,
) -> Result<Vec<PartitionSpec>, sqlx::Error> {
    let today = now.date_naive();
    let base_month = NaiveDate::from_ymd_opt(today.year(), today.month(), 1)
        .ok_or_else(|| date_err("invalid UTC base month"))?;

    let mut specs = Vec::with_capacity(
        usize::try_from(retention.raw_upcoming_days + 1).unwrap_or(4)
            + (usize::try_from(retention.monthly_upcoming_months + 1).unwrap_or(3) * 2),
    );

    for offset in 0..=retention.raw_upcoming_days {
        let day = today
            .checked_add_days(Days::new(offset))
            .ok_or_else(|| date_err("daily partition date overflow"))?;
        let next_day = day
            .checked_add_days(Days::new(1))
            .ok_or_else(|| date_err("daily partition end date overflow"))?;
        specs.push(PartitionSpec {
            parent: PartitionTable::NodeMetricsRaw,
            child_name: format!(
                "node_metrics_raw_{:04}_{:02}_{:02}",
                day.year(),
                day.month(),
                day.day()
            ),
            from_utc: format_utc_midnight(day),
            to_utc: format_utc_midnight(next_day),
        });
    }

    for table in [PartitionTable::NodeMetrics1m, PartitionTable::AuditEvents] {
        for offset in 0..=retention.monthly_upcoming_months {
            let month = base_month
                .checked_add_months(Months::new(offset))
                .ok_or_else(|| date_err("monthly partition date overflow"))?;
            let next_month = month
                .checked_add_months(Months::new(1))
                .ok_or_else(|| date_err("monthly partition end date overflow"))?;
            specs.push(PartitionSpec {
                parent: table,
                child_name: format!(
                    "{}_{:04}_{:02}",
                    table.table_name(),
                    month.year(),
                    month.month()
                ),
                from_utc: format_utc_midnight(month),
                to_utc: format_utc_midnight(next_month),
            });
        }
    }

    Ok(specs)
}

pub(crate) fn format_create_partition_sql(spec: &PartitionSpec) -> Result<String, sqlx::Error> {
    if !is_valid_partition_ident(&spec.child_name) {
        return Err(date_err("invalid generated partition identifier"));
    }
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {} PARTITION OF {} FOR VALUES FROM ('{}') TO ('{}')",
        spec.child_name,
        spec.parent.table_name(),
        spec.from_utc,
        spec.to_utc
    ))
}

fn parse_ascii_digits_u32(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

fn parse_partition_bounds(
    table: PartitionTable,
    child_name: &str,
) -> Option<(String, DateTime<Utc>)> {
    let prefix = format!("{}_", table.table_name());
    let suffix = child_name.strip_prefix(&prefix)?;

    if table.is_daily() {
        let bytes = suffix.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'_' || bytes[7] != b'_' {
            return None;
        }
        let year = i32::try_from(parse_ascii_digits_u32(&suffix[0..4])?).ok()?;
        let month = parse_ascii_digits_u32(&suffix[5..7])?;
        let day = parse_ascii_digits_u32(&suffix[8..10])?;
        if !(1970..=9999).contains(&year) {
            return None;
        }
        let start = NaiveDate::from_ymd_opt(year, month, day)?;
        let end_day = start.checked_add_days(Days::new(1))?;
        let end_utc = Utc.from_utc_datetime(&end_day.and_hms_opt(0, 0, 0)?);
        let canonical = format!(
            "{}_{:04}_{:02}_{:02}",
            table.table_name(),
            start.year(),
            start.month(),
            start.day()
        );
        is_valid_partition_ident(&canonical).then_some((canonical, end_utc))
    } else {
        let bytes = suffix.as_bytes();
        if bytes.len() != 7 || bytes[4] != b'_' {
            return None;
        }
        let year = i32::try_from(parse_ascii_digits_u32(&suffix[0..4])?).ok()?;
        let month = parse_ascii_digits_u32(&suffix[5..7])?;
        if !(1970..=9999).contains(&year) {
            return None;
        }
        let start = NaiveDate::from_ymd_opt(year, month, 1)?;
        let end_month = start.checked_add_months(Months::new(1))?;
        let end_utc = Utc.from_utc_datetime(&end_month.and_hms_opt(0, 0, 0)?);
        let canonical = format!(
            "{}_{:04}_{:02}",
            table.table_name(),
            start.year(),
            start.month()
        );
        is_valid_partition_ident(&canonical).then_some((canonical, end_utc))
    }
}

pub(crate) fn parse_expired_partition_ident(
    table: PartitionTable,
    child_name: &str,
    now: DateTime<Utc>,
    retention: &RetentionConfig,
) -> Option<String> {
    let (canonical, end_utc) = parse_partition_bounds(table, child_name)?;
    let cutoff = now - Duration::days(table.retention_days(retention));
    (end_utc <= cutoff).then_some(canonical)
}

pub(crate) fn format_drop_partition_sql(valid_ident: &str) -> Result<String, sqlx::Error> {
    if !is_valid_partition_ident(valid_ident) {
        return Err(date_err("invalid drop partition identifier"));
    }
    Ok(format!("DROP TABLE IF EXISTS {valid_ident}"))
}

pub(crate) fn format_revoke_child_sqls(child_name: &str) -> Result<[String; 2], sqlx::Error> {
    if !is_valid_partition_ident(child_name) {
        return Err(date_err(
            "invalid partition identifier for privilege revoke",
        ));
    }
    Ok([
        format!("REVOKE ALL ON {child_name} FROM PUBLIC"),
        format!(
            "DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN EXECUTE 'REVOKE ALL ON {child_name} FROM app_user'; END IF; END $$;"
        ),
    ])
}

/// Pre-creates upcoming UTC daily and monthly range partitions idempotently from [`RetentionConfig`].
#[tracing::instrument(skip(pool, retention), fields(now = %now))]
pub async fn ensure_upcoming_partitions(
    pool: &PgPool,
    now: DateTime<Utc>,
    retention: &RetentionConfig,
) -> Result<(), sqlx::Error> {
    let specs = build_upcoming_partitions(now, retention)?;
    for spec in &specs {
        let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
            .bind(&spec.child_name)
            .fetch_one(pool)
            .await?;
        if exists {
            continue;
        }
        let ddl = format_create_partition_sql(spec)?;
        sqlx::query(&ddl).execute(pool).await?;
        for revoke_sql in format_revoke_child_sqls(&spec.child_name)? {
            sqlx::query(&revoke_sql).execute(pool).await?;
        }
    }
    Ok(())
}

/// Drops expired child partitions strictly older than configured [`RetentionConfig`] days.
#[tracing::instrument(skip(pool, retention), fields(now = %now))]
pub async fn prune_expired_partitions(
    pool: &PgPool,
    now: DateTime<Utc>,
    retention: &RetentionConfig,
) -> Result<u64, sqlx::Error> {
    let mut dropped = 0_u64;

    for table in PartitionTable::ALL {
        let children: Vec<String> = sqlx::query_scalar(
            "SELECT child.relname \
             FROM pg_inherits inh \
             JOIN pg_class parent ON parent.oid = inh.inhparent \
             JOIN pg_class child ON child.oid = inh.inhrelid \
             JOIN pg_namespace ns ON ns.oid = child.relnamespace \
             WHERE parent.relname = $1 \
               AND parent.relnamespace = ns.oid \
               AND ns.nspname = current_schema() \
             ORDER BY child.relname",
        )
        .bind(table.table_name())
        .fetch_all(pool)
        .await?;

        for child_name in children {
            let Some(valid_ident) =
                parse_expired_partition_ident(table, &child_name, now, retention)
            else {
                continue;
            };
            let ddl = format_drop_partition_sql(&valid_ident)?;
            sqlx::query(&ddl).execute(pool).await?;
            dropped += 1;
        }
    }

    Ok(dropped)
}

const EPHEMERAL_GC_BATCH_SIZE: i64 = 5_000;
const EPHEMERAL_GC_MAX_BATCHES: usize = 10;

/// Prunes expired rows from `UNLOGGED` tables (`ephemeral_tokens`, `auth_rate_limits`) in bounded batches.
/// Returns `(deleted_ephemeral_tokens, deleted_rate_limit_buckets)`.
#[tracing::instrument(skip(pool), fields(rate_limit_window_secs = rate_limit_window.as_secs()))]
pub async fn prune_expired_ephemeral_and_rate_limits(
    pool: &PgPool,
    rate_limit_window: std::time::Duration,
) -> Result<(u64, u64), sqlx::Error> {
    let window_secs = rate_limit_window.as_secs_f64().max(1.0);
    let mut deleted_tokens = 0_u64;
    for _ in 0..EPHEMERAL_GC_MAX_BATCHES {
        let res = sqlx::query(
            "DELETE FROM ephemeral_tokens \
             WHERE token_hash IN ( \
                 SELECT token_hash FROM ephemeral_tokens \
                 WHERE expires_at <= now() \
                 LIMIT $1 \
             )",
        )
        .bind(EPHEMERAL_GC_BATCH_SIZE)
        .execute(pool)
        .await?;
        let rows = res.rows_affected();
        deleted_tokens = deleted_tokens.saturating_add(rows);
        if rows < EPHEMERAL_GC_BATCH_SIZE as u64 {
            break;
        }
    }

    let mut deleted_limits = 0_u64;
    for _ in 0..EPHEMERAL_GC_MAX_BATCHES {
        let res = sqlx::query(
            "DELETE FROM auth_rate_limits \
             WHERE bucket_key IN ( \
                 SELECT bucket_key FROM auth_rate_limits \
                 WHERE window_start <= now() - make_interval(secs => $1) \
                 LIMIT $2 \
             )",
        )
        .bind(window_secs)
        .bind(EPHEMERAL_GC_BATCH_SIZE)
        .execute(pool)
        .await?;
        let rows = res.rows_affected();
        deleted_limits = deleted_limits.saturating_add(rows);
        if rows < EPHEMERAL_GC_BATCH_SIZE as u64 {
            break;
        }
    }

    Ok((deleted_tokens, deleted_limits))
}
