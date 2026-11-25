#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn test_retention() -> RetentionConfig {
    RetentionConfig {
        raw_metrics_days: 7,
        metrics_1m_days: 90,
        audit_events_days: 365,
        raw_upcoming_days: 3,
        monthly_upcoming_months: 2,
    }
}

#[test]
fn upcoming_partition_specs_cover_horizons_year_rollover_and_leap_day() {
    let retention = test_retention();
    let nye = Utc.with_ymd_and_hms(2026, 12, 30, 23, 30, 0).unwrap();
    let specs = build_upcoming_partitions(nye, &retention).unwrap();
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
    let leap_specs = build_upcoming_partitions(leap_eve, &retention).unwrap();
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
fn partition_expiration_respects_configured_retention_boundaries() {
    let retention = test_retention();
    let now_midnight = Utc.with_ymd_and_hms(2026, 11, 23, 0, 0, 0).unwrap();
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::NodeMetricsRaw,
            "node_metrics_raw_2026_11_15",
            now_midnight,
            &retention,
        )
        .as_deref(),
        Some("node_metrics_raw_2026_11_15")
    );
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::NodeMetricsRaw,
            "node_metrics_raw_2026_11_16",
            now_midnight,
            &retention,
        ),
        None
    );

    let now_noon = Utc.with_ymd_and_hms(2026, 11, 23, 12, 0, 0).unwrap();
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::NodeMetrics1m,
            "node_metrics_1m_2026_07",
            now_noon,
            &retention,
        )
        .as_deref(),
        Some("node_metrics_1m_2026_07")
    );
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::NodeMetrics1m,
            "node_metrics_1m_2026_08",
            now_noon,
            &retention,
        ),
        None
    );
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::AuditEvents,
            "audit_events_2025_10",
            now_noon,
            &retention,
        )
        .as_deref(),
        Some("audit_events_2025_10")
    );
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::AuditEvents,
            "audit_events_2025_11",
            now_noon,
            &retention,
        ),
        None
    );

    let custom = RetentionConfig {
        raw_metrics_days: 1,
        ..retention
    };
    assert_eq!(
        parse_expired_partition_ident(
            PartitionTable::NodeMetricsRaw,
            "node_metrics_raw_2026_11_21",
            now_midnight,
            &custom,
        )
        .as_deref(),
        Some("node_metrics_raw_2026_11_21")
    );
}

#[test]
fn partition_parser_rejects_malformed_and_injection_names() {
    let retention = test_retention();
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
            parse_expired_partition_ident(PartitionTable::NodeMetricsRaw, bad, now, &retention),
            None,
        );
        assert_eq!(
            parse_expired_partition_ident(PartitionTable::NodeMetrics1m, bad, now, &retention),
            None,
        );
        assert_eq!(
            parse_expired_partition_ident(PartitionTable::AuditEvents, bad, now, &retention),
            None,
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
