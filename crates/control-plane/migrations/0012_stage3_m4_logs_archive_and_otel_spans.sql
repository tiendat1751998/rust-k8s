-- Stage 3 Milestone M4-A: Cold S3 Log Archive Index + Daily Range-Partitioned OTel Spans
-- Adds `log_archives` and partitioned `otel_spans` (26 -> 28 logical tables, 19 FORCE-RLS tables).

SET LOCAL lock_timeout = '5s';

CREATE TABLE log_archives (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    workspace_id     UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    node_id          UUID NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    source           TEXT NOT NULL CHECK (char_length(btrim(source)) BETWEEN 1 AND 512),
    bucket           TEXT NOT NULL CHECK (char_length(btrim(bucket)) BETWEEN 1 AND 255),
    object_key       TEXT NOT NULL CHECK (char_length(btrim(object_key)) BETWEEN 1 AND 1024),
    codec            TEXT NOT NULL CHECK (codec IN ('gzip', 'zstd')),
    min_ts           TIMESTAMPTZ NOT NULL,
    max_ts           TIMESTAMPTZ NOT NULL CHECK (max_ts >= min_ts),
    line_count       BIGINT NOT NULL CHECK (line_count >= 0),
    raw_bytes        BIGINT NOT NULL CHECK (raw_bytes >= 0),
    compressed_bytes BIGINT NOT NULL CHECK (compressed_bytes >= 0),
    sha256_hex       TEXT NOT NULL CHECK (char_length(sha256_hex) = 64),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workspace_id, bucket, object_key)
);

CREATE INDEX idx_log_archives_ws_node_max_ts
    ON log_archives (workspace_id, node_id, max_ts DESC);

CREATE TABLE otel_spans (
    started_at      TIMESTAMPTZ NOT NULL,
    trace_id        TEXT NOT NULL CHECK (char_length(trace_id) = 32),
    span_id         TEXT NOT NULL CHECK (char_length(span_id) = 16),
    parent_span_id  TEXT CHECK (parent_span_id IS NULL OR char_length(parent_span_id) = 16),
    workspace_id    UUID NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
    service_name    TEXT NOT NULL CHECK (char_length(btrim(service_name)) BETWEEN 1 AND 128),
    span_name       TEXT NOT NULL CHECK (char_length(btrim(span_name)) BETWEEN 1 AND 256),
    http_method     TEXT,
    http_route      TEXT,
    http_status     SMALLINT,
    status_code     TEXT NOT NULL DEFAULT 'unset' CHECK (status_code IN ('unset', 'ok', 'error')),
    duration_us     BIGINT NOT NULL CHECK (duration_us >= 0),
    attributes      JSONB NOT NULL DEFAULT '{}'::jsonb,
    PRIMARY KEY (started_at, trace_id, span_id)
) PARTITION BY RANGE (started_at);

CREATE INDEX idx_otel_spans_ws_started
    ON otel_spans (workspace_id, started_at DESC);

CREATE INDEX idx_otel_spans_ws_trace_started
    ON otel_spans (workspace_id, trace_id, started_at ASC);

-- Bootstrap UTC daily child partitions (today through +3 days; maintained by `db::partitions`).
DO $$
DECLARE
  base_day   DATE := (now() AT TIME ZONE 'UTC')::date;
  d          DATE;
  next_d     DATE;
  part_name  TEXT;
  from_ts    TEXT;
  to_ts      TEXT;
BEGIN
  FOR offset_day IN 0..3 LOOP
    d := base_day + offset_day;
    next_d := d + 1;
    part_name := format('otel_spans_%s', to_char(d, 'YYYY_MM_DD'));
    from_ts := to_char(d, 'YYYY-MM-DD') || 'T00:00:00Z';
    to_ts := to_char(next_d, 'YYYY-MM-DD') || 'T00:00:00Z';
    EXECUTE format(
      'CREATE TABLE IF NOT EXISTS %I PARTITION OF otel_spans FOR VALUES FROM (%L) TO (%L)',
      part_name,
      from_ts,
      to_ts
    );
    EXECUTE format('REVOKE ALL ON %I FROM PUBLIC', part_name);
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
      EXECUTE format('REVOKE ALL ON %I FROM app_user', part_name);
    END IF;
  END LOOP;
END $$;

ALTER TABLE log_archives ENABLE ROW LEVEL SECURITY;
ALTER TABLE log_archives FORCE ROW LEVEL SECURITY;
CREATE POLICY log_archives_ws_isolation ON log_archives
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

ALTER TABLE otel_spans ENABLE ROW LEVEL SECURITY;
ALTER TABLE otel_spans FORCE ROW LEVEL SECURITY;
CREATE POLICY otel_spans_ws_isolation ON otel_spans
  USING (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid))
  WITH CHECK (workspace_id = (SELECT NULLIF(current_setting('app.workspace_id', true), '')::uuid));

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_user') THEN
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      log_archives,
      otel_spans
    TO app_user;
  END IF;
END $$;
