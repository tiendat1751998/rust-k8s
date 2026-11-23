//! Deterministic UTC partition pre-creation and instant `DROP TABLE` retention pruning.

use chrono::{DateTime, Datelike, Days, Duration, Months, NaiveDate, TimeZone, Utc};
use sqlx::PgPool;

pub(crate) const RAW_RETENTION_DAYS: i64 = 7;
pub(crate) const METRICS_1M_RETENTION_DAYS: i64 = 90;
pub(crate) const AUDIT_RETENTION_DAYS: i64 = 365;
const RAW_UPCOMING_DAYS: u64 = 3;
const MONTHLY_UPCOMING_MONTHS: u32 = 2;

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

    pub(crate) const fn retention_days(self) -> i64 {
        match self {
            Self::NodeMetricsRaw => RAW_RETENTION_DAYS,
            Self::NodeMetrics1m => METRICS_1M_RETENTION_DAYS,
            Self::AuditEvents => AUDIT_RETENTION_DAYS,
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
) -> Result<Vec<PartitionSpec>, sqlx::Error> {
    let today = now.date_naive();
    let base_month = NaiveDate::from_ymd_opt(today.year(), today.month(), 1)
        .ok_or_else(|| date_err("invalid UTC base month"))?;

    let mut specs = Vec::with_capacity(
        usize::try_from(RAW_UPCOMING_DAYS + 1).unwrap_or(4)
            + (usize::try_from(MONTHLY_UPCOMING_MONTHS + 1).unwrap_or(3) * 2),
    );

    for offset in 0..=RAW_UPCOMING_DAYS {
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
        for offset in 0..=MONTHLY_UPCOMING_MONTHS {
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
) -> Option<String> {
    let (canonical, end_utc) = parse_partition_bounds(table, child_name)?;
    let cutoff = now - Duration::days(table.retention_days());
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

/// Pre-creates upcoming UTC daily (`+3d`) and monthly (`+2mo`) range partitions idempotently.
#[tracing::instrument(skip(pool), fields(now = %now))]
pub async fn ensure_upcoming_partitions(
    pool: &PgPool,
    now: DateTime<Utc>,
) -> Result<(), sqlx::Error> {
    let specs = build_upcoming_partitions(now)?;
    for spec in &specs {
        // Check catalog existence first so already-created partitions acquire ZERO parent locks.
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

/// Drops expired child partitions strictly older than 7d (`node_metrics_raw`), 90d (`node_metrics_1m`), and 365d (`audit_events`).
#[tracing::instrument(skip(pool), fields(now = %now))]
pub async fn prune_expired_partitions(
    pool: &PgPool,
    now: DateTime<Utc>,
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
            let Some(valid_ident) = parse_expired_partition_ident(table, &child_name, now) else {
                continue;
            };
            let ddl = format_drop_partition_sql(&valid_ident)?;
            sqlx::query(&ddl).execute(pool).await?;
            dropped += 1;
        }
    }

    Ok(dropped)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn upcoming_partition_specs_cover_horizons_year_rollover_and_leap_day() {
        let nye = Utc.with_ymd_and_hms(2026, 12, 30, 23, 30, 0).unwrap();
        let specs = build_upcoming_partitions(nye).unwrap();
        assert_eq!(specs.len(), 10);

        let raw_names: Vec<&str> = specs
            .iter()
            .filter(|s| s.parent == PartitionTable::NodeMetricsRaw)
            .map(|s| s.child_name.as_str())
            .collect();
        assert_eq!(
            raw_names,
            vec![
                "node_metrics_raw_2026_12_30",
                "node_metrics_raw_2026_12_31",
                "node_metrics_raw_2027_01_01",
                "node_metrics_raw_2027_01_02",
            ]
        );
        assert_eq!(specs[1].from_utc, "2026-12-31T00:00:00Z");
        assert_eq!(specs[1].to_utc, "2027-01-01T00:00:00Z");

        let m1_names: Vec<&str> = specs
            .iter()
            .filter(|s| s.parent == PartitionTable::NodeMetrics1m)
            .map(|s| s.child_name.as_str())
            .collect();
        assert_eq!(
            m1_names,
            vec![
                "node_metrics_1m_2026_12",
                "node_metrics_1m_2027_01",
                "node_metrics_1m_2027_02",
            ]
        );

        let audit_names: Vec<&str> = specs
            .iter()
            .filter(|s| s.parent == PartitionTable::AuditEvents)
            .map(|s| s.child_name.as_str())
            .collect();
        assert_eq!(
            audit_names,
            vec![
                "audit_events_2026_12",
                "audit_events_2027_01",
                "audit_events_2027_02",
            ]
        );

        let leap_eve = Utc.with_ymd_and_hms(2028, 2, 28, 10, 0, 0).unwrap();
        let leap_specs = build_upcoming_partitions(leap_eve).unwrap();
        let leap_raw: Vec<&str> = leap_specs
            .iter()
            .filter(|s| s.parent == PartitionTable::NodeMetricsRaw)
            .map(|s| s.child_name.as_str())
            .collect();
        assert_eq!(
            leap_raw,
            vec![
                "node_metrics_raw_2028_02_28",
                "node_metrics_raw_2028_02_29",
                "node_metrics_raw_2028_03_01",
                "node_metrics_raw_2028_03_02",
            ]
        );

        let ddl = format_create_partition_sql(&leap_specs[1]).unwrap();
        assert_eq!(
            ddl,
            "CREATE TABLE IF NOT EXISTS node_metrics_raw_2028_02_29 PARTITION OF node_metrics_raw FOR VALUES FROM ('2028-02-29T00:00:00Z') TO ('2028-03-01T00:00:00Z')"
        );
    }

    #[test]
    fn partition_expiration_respects_strict_7d_90d_365d_boundaries() {
        let now_midnight = Utc.with_ymd_and_hms(2026, 11, 23, 0, 0, 0).unwrap();
        // Daily: cutoff = 2026-11-16T00:00:00Z.
        // 2026_11_15 covers [Nov 15, Nov 16) -> end == cutoff -> expired (strictly < 7d old)
        assert_eq!(
            parse_expired_partition_ident(
                PartitionTable::NodeMetricsRaw,
                "node_metrics_raw_2026_11_15",
                now_midnight
            )
            .as_deref(),
            Some("node_metrics_raw_2026_11_15")
        );
        // 2026_11_16 covers [Nov 16, Nov 17) -> end > cutoff -> retained
        assert_eq!(
            parse_expired_partition_ident(
                PartitionTable::NodeMetricsRaw,
                "node_metrics_raw_2026_11_16",
                now_midnight
            ),
            None
        );

        let now_noon = Utc.with_ymd_and_hms(2026, 11, 23, 12, 0, 0).unwrap();
        // 90d cutoff from 2026-11-23T12:00Z is 2026-08-25T12:00Z
        // 2026_07 ends 2026-08-01T00:00Z <= cutoff -> expired
        assert_eq!(
            parse_expired_partition_ident(
                PartitionTable::NodeMetrics1m,
                "node_metrics_1m_2026_07",
                now_noon
            )
            .as_deref(),
            Some("node_metrics_1m_2026_07")
        );
        // 2026_08 ends 2026-09-01T00:00Z > cutoff -> retained
        assert_eq!(
            parse_expired_partition_ident(
                PartitionTable::NodeMetrics1m,
                "node_metrics_1m_2026_08",
                now_noon
            ),
            None
        );

        // 365d cutoff from 2026-11-23T12:00Z is 2025-11-23T12:00Z
        // 2025_10 ends 2025-11-01T00:00Z <= cutoff -> expired
        assert_eq!(
            parse_expired_partition_ident(
                PartitionTable::AuditEvents,
                "audit_events_2025_10",
                now_noon
            )
            .as_deref(),
            Some("audit_events_2025_10")
        );
        // 2025_11 ends 2025-12-01T00:00Z > cutoff -> retained
        assert_eq!(
            parse_expired_partition_ident(
                PartitionTable::AuditEvents,
                "audit_events_2025_11",
                now_noon
            ),
            None
        );
    }

    #[test]
    fn partition_parser_rejects_malformed_and_injection_names() {
        let now = Utc.with_ymd_and_hms(2026, 11, 23, 12, 0, 0).unwrap();
        for bad in [
            "node_metrics_raw_2025_01_01; DROP TABLE users;--",
            "node_metrics_raw_2025_02_30",
            "node_metrics_raw_2025_01_01_extra",
            "node_metrics_raw_2025_01",
            "node_metrics_1m_2025_01_01",
            "audit_events_2025_13",
            "node_metrics_raw_+202_01_01",
            "unrelated_table_2020_01_01",
        ] {
            assert_eq!(
                parse_expired_partition_ident(PartitionTable::NodeMetricsRaw, bad, now),
                None,
                "expected `{bad}` to be rejected for raw"
            );
            assert_eq!(
                parse_expired_partition_ident(PartitionTable::NodeMetrics1m, bad, now),
                None,
                "expected `{bad}` to be rejected for 1m"
            );
            assert_eq!(
                parse_expired_partition_ident(PartitionTable::AuditEvents, bad, now),
                None,
                "expected `{bad}` to be rejected for audit"
            );
        }

        assert_eq!(
            format_drop_partition_sql("node_metrics_raw_2026_11_15").unwrap(),
            "DROP TABLE IF EXISTS node_metrics_raw_2026_11_15"
        );
        assert!(format_drop_partition_sql("bad;drop").is_err());

        let revokes = format_revoke_child_sqls("audit_events_2026_11").unwrap();
        assert_eq!(revokes[0], "REVOKE ALL ON audit_events_2026_11 FROM PUBLIC");
        assert!(revokes[1].contains("REVOKE ALL ON audit_events_2026_11 FROM app_user"));
        assert!(format_revoke_child_sqls("audit_events_2026_11;drop").is_err());
    }
}
