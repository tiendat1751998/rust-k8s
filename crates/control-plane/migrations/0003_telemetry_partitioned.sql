-- 7. node_metrics_raw (Daily range partitioned on recorded_at; 7-day retention via DROP TABLE)
CREATE TABLE node_metrics_raw (
  workspace_id       UUID NOT NULL,
  node_id            UUID NOT NULL,
  recorded_at        TIMESTAMPTZ NOT NULL,
  checked_at         TIMESTAMPTZ NOT NULL,
  cpu_pct            REAL NOT NULL,
  mem_used_bytes     BIGINT NOT NULL,
  mem_total_bytes    BIGINT NOT NULL,
  disk_used_bytes    BIGINT NOT NULL,
  disk_total_bytes   BIGINT NOT NULL,
  net_rx_bytes_sec   BIGINT NOT NULL DEFAULT 0,
  net_tx_bytes_sec   BIGINT NOT NULL DEFAULT 0,
  load_1m            REAL NOT NULL DEFAULT 0,
  dropped_logs_total BIGINT NOT NULL DEFAULT 0,
  PRIMARY KEY (workspace_id, node_id, recorded_at)
) PARTITION BY RANGE (recorded_at);

CREATE INDEX idx_node_metrics_raw_node ON node_metrics_raw (node_id, recorded_at DESC);

-- 8. node_metrics_1m (Monthly range partitioned on bucket_at; 90-day retention via DROP TABLE)
CREATE TABLE node_metrics_1m (
  workspace_id   UUID NOT NULL,
  node_id        UUID NOT NULL,
  bucket_at      TIMESTAMPTZ NOT NULL,
  cpu_avg_pct    REAL NOT NULL,
  cpu_max_pct    REAL NOT NULL,
  mem_avg_bytes  BIGINT NOT NULL,
  mem_max_bytes  BIGINT NOT NULL,
  disk_max_bytes BIGINT NOT NULL,
  sample_count   INTEGER NOT NULL,
  PRIMARY KEY (workspace_id, node_id, bucket_at)
) PARTITION BY RANGE (bucket_at);

CREATE INDEX idx_node_metrics_1m_node ON node_metrics_1m (node_id, bucket_at DESC);

-- Initial child partitions covering today..+3 days (raw) and this_month..+2 months (1m) in UTC
DO $$
DECLARE
  base_day   DATE := (now() AT TIME ZONE 'UTC')::date;
  base_month DATE := date_trunc('month', now() AT TIME ZONE 'UTC')::date;
  d          DATE;
  next_d     DATE;
  m          DATE;
  next_m     DATE;
  part_name  TEXT;
  from_ts    TEXT;
  to_ts      TEXT;
BEGIN
  FOR offset_day IN 0..3 LOOP
    d := base_day + offset_day;
    next_d := d + 1;
    part_name := format('node_metrics_raw_%s', to_char(d, 'YYYY_MM_DD'));
    from_ts := to_char(d, 'YYYY-MM-DD') || 'T00:00:00Z';
    to_ts := to_char(next_d, 'YYYY-MM-DD') || 'T00:00:00Z';
    EXECUTE format(
      'CREATE TABLE IF NOT EXISTS %I PARTITION OF node_metrics_raw FOR VALUES FROM (%L) TO (%L)',
      part_name,
      from_ts,
      to_ts
    );
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part_name);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
      EXECUTE format('REVOKE ALL ON %I FROM app_user', part_name);
    END IF;
  END LOOP;

  FOR offset_month IN 0..2 LOOP
    m := (base_month + make_interval(months => offset_month))::date;
    next_m := (m + interval '1 month')::date;
    part_name := format('node_metrics_1m_%s', to_char(m, 'YYYY_MM'));
    from_ts := to_char(m, 'YYYY-MM-DD') || 'T00:00:00Z';
    to_ts := to_char(next_m, 'YYYY-MM-DD') || 'T00:00:00Z';
    EXECUTE format(
      'CREATE TABLE IF NOT EXISTS %I PARTITION OF node_metrics_1m FOR VALUES FROM (%L) TO (%L)',
      part_name,
      from_ts,
      to_ts
    );
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part_name);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
      EXECUTE format('REVOKE ALL ON %I FROM app_user', part_name);
    END IF;
  END LOOP;
END
$$;
