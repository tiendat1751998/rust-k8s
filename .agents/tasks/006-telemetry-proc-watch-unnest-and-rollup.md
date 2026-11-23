# T006: Telemetry (`/proc` Watch, `UNNEST` Batch Insert & `1m` Rollup)

- **Task ID**: `T006`
- **Status**: `PENDING`
- **Wave**: `Wave 4A`
- **Depends On**: [005-agent-outbound-tunnel-and-node-registry.md](./005-agent-outbound-tunnel-and-node-registry.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `performance-engineer`
- **Branch**: `feat/T006-telemetry-proc-unnest-rollup`

## 1. (a) Goal & Business Purpose

Deliver accurate, low-overhead infrastructure telemetry across `1–200` nodes: zero-allocation `/proc` & `statvfs` collection on `k8s-agent` via `tokio::sync::watch`, high-throughput PostgreSQL 16 `UNNEST` batch ingestion every `15s` into daily partitioned `node_metrics_raw`, background `60s` downsampling into monthly partitioned `node_metrics_1m`, and honest query endpoints returning explicit `null` (`--` in UI) when nodes are offline or unmeasured.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- Tables `node_metrics_raw` (7d daily) & `node_metrics_1m` (90d monthly): [database-schema.md](../context/database-schema.md#L105-L143)
- Group 5 Telemetry API (`/api/v1/metrics/overview`, `/api/v1/metrics/nodes/{id}`): [api-contracts.md](../context/api-contracts.md#L136-L141)
- `/proc` `watch`, `200`-node sizing & `DROP TABLE` retention: [performance-budgets.md](../context/performance-budgets.md#L18-L19), [performance-budgets.md](../context/performance-budgets.md#L65-L71)
- From `T002`/`T005`: `begin_workspace_tx`, `ensure_upcoming_partitions`, `prune_expired_partitions`, `TunnelHub`

### Target Files (`< 500` LOC each)
- `crates/k8s-agent/src/telemetry_proc.rs` — Reusable-buffer `/proc/{stat,meminfo,net/dev,loadavg}` + `statvfs` collector publishing `NodeMetricsSample` over `tokio::sync::watch`.
- `crates/control-plane/src/telemetry/mod.rs` — Mounts `/api/v1/metrics/*` router and spawns ingest + rollup workers bound to `CancellationToken`.
- `crates/control-plane/src/telemetry/ingest.rs` — Bounded `mpsc::channel(1024)` ingest buffer flushing `TunnelFrame::MetricsBatch` via PostgreSQL `UNNEST`.
- `crates/control-plane/src/telemetry/rollup.rs` — `60s` background worker aggregating `node_metrics_raw -> node_metrics_1m` + invoking partition pre-create/prune (`DROP TABLE`).
- `crates/control-plane/src/telemetry/handlers.rs` — `GET /api/v1/metrics/overview` and `GET /api/v1/metrics/nodes/{id}?range=...`.
- `crates/control-plane/tests/telemetry_pipeline.rs` — Real PG16 + `/proc` parser + API integration tests.

### Produces
```rust
#[derive(Debug, Clone, serde::Serialize)]
pub struct NodeMetricsSummary {
    pub node_id: NodeId,
    pub hostname: String,
    pub status: String,                  // "online" | "degraded" | "offline"
    pub cpu_pct: Option<f32>,            // None -> UI renders "--"
    pub mem_used_bytes: Option<i64>,
    pub mem_total_bytes: Option<i64>,
    pub disk_used_bytes: Option<i64>,
    pub disk_total_bytes: Option<i64>,
    pub checked_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct OverviewMetricsResponse {
    pub total_nodes: i64,
    pub online_nodes: i64,
    pub degraded_nodes: i64,
    pub offline_nodes: i64,
    pub avg_cpu_pct: Option<f32>,        // None when zero online nodes have metrics
    pub total_mem_used_bytes: Option<i64>,
    pub checked_at: Option<chrono::DateTime<chrono::Utc>>,
    pub nodes: Vec<NodeMetricsSummary>,
}
```
- Endpoints (`viewer+`): `GET /api/v1/metrics/overview` and `GET /api/v1/metrics/nodes/{id}?range=15m|1h|6h|24h|7d|30d`.
- Partitioned metrics query helper `query_node_window(pool, workspace_id, node_id, window_secs)` consumed by `T010` (`alerts` evaluator & 30d SLO calculator) and `T014` (`/` Overview & `/hosts`).

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Zero-Heap-Churn `/proc` Collector (`telemetry_proc.rs`)**:
   - Allocates fixed reusable `String` scratch buffers (`with_capacity(4096)`) once at agent startup; clears (`buf.clear()`) and reuses file descriptors/buffers every `15s` inside `spawn_blocking`.
   - Parses `/proc/stat` aggregate `cpu` jiffies (`user + nice + system + idle + iowait + irq + softirq + steal`), calculating delta CPU % clamped to `0.0..=100.0` (returns `0.0` safely on boot tick or `total_delta == 0`).
   - Parses `/proc/meminfo` (`MemTotal`, `MemAvailable` with `MemFree + Buffers + Cached` fallback), `/proc/net/dev` (excluding `lo`), `/proc/loadavg`, and root/data filesystem `statvfs` (`disk_used_bytes`, `disk_total_bytes`).
   - Publishes through `tokio::sync::watch::channel`: if the tunnel disconnects temporarily, newer samples overwrite old slots cleanly without queueing unbounded backlog in agent RAM.
2. **PostgreSQL `UNNEST` Bulk Ingestion (`ingest.rs`)**:
   - Drains incoming `MetricsBatch` items up to `200` samples or `1s` flush ticker from bounded `mpsc::channel(1024)`.
   - Groups or executes parameterized `INSERT INTO node_metrics_raw (workspace_id, node_id, recorded_at, checked_at, cpu_pct, mem_used_bytes, mem_total_bytes, disk_used_bytes, disk_total_bytes, net_rx_bytes_sec, net_tx_bytes_sec, load_1m, dropped_logs_total) SELECT * FROM UNNEST($1::uuid[], ...)` inside `begin_workspace_tx` (never holding a TX across network waits).
3. **`60s` Rollup & Partition Retention (`rollup.rs`)**:
   - Every `60s`, summarizes completed 1-minute buckets from `node_metrics_raw` into `node_metrics_1m` (`date_trunc('minute', recorded_at)`) using `ON CONFLICT (workspace_id, node_id, bucket_at) DO UPDATE` so retries remain strictly idempotent.
   - Invokes `T002`'s `ensure_upcoming_partitions` (`+3d` daily / `+2mo` monthly) and `prune_expired_partitions` (`DROP TABLE` beyond `7d` raw / `90d` 1m / `365d` audit).
4. **Range Routing & Honest Null Sentinels (`handlers.rs`)**:
   - `GET /api/v1/metrics/nodes/{id}?range=...` routes strictly by time window:

| `range` Param | Target PG16 Table | Bucket Granularity | Order / Limit |
| :--- | :--- | :--- | :--- |
| `15m`, `1h`, `6h` | `node_metrics_raw` | `15s` raw samples | Ascending `recorded_at`, `<= 1440` points |
| `24h`, `7d`, `30d` | `node_metrics_1m` | `1m` rollups (avg + max) | Ascending `bucket_at`, downsampled cleanly |
| Anything else | — | Rejected (`400 INVALID_INPUT`) | — |

   - `GET /api/v1/metrics/overview`: computes fleet averages strictly across `online` nodes with fresh metrics; any `offline` node or unmeasured workspace emits explicit JSON `null` (`Option<f32>`, `Option<i64>`, `Option<DateTime<Utc>>`)—NEVER synthetic `0.0` or `100.0` metrics!
   - **Edge Cases**:
     - `/proc/stat` counter wrap or identical tick -> clamp CPU `%` safely to `0.0..=100.0`, zero division-by-zero panic.
     - Single offline node in a 5-node workspace -> `online_nodes = 4`, `offline_nodes = 1`, offline row returns `cpu_pct: null` (UI renders `--`) while online averages exclude offline rows.
     - `200`-node peak load (`~13.3` batches/sec, `~1.15M` rows/day) must complete `UNNEST` flushes in `< 15 ms` p99.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Returning synthetic `100%`, random values, or `0%` defaults when `nodes` are `offline` or `node_metrics_raw` is empty.
- Inserting telemetry samples in a row-by-row N+1 `INSERT` loop instead of `UNNEST(...)`.
- Allocating new `String` buffers or `Vec<String>` line splits every `15s` on `/proc` reads or queuing metrics in an unbounded channel.
- Querying `node_metrics_raw` for `24h`/`7d`/`30d` ranges instead of routing `> 6h` to `node_metrics_1m`.
- Using `DELETE FROM` instead of `T002` `DROP TABLE` partition cleanup.

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Unit tests verify `/proc/stat`, `/proc/meminfo`, `/proc/net/dev`, and `/proc/loadavg` fixture parsing, zero-delta CPU edge case, and `lo` interface exclusion.
- [ ] Integration test ingests multi-node telemetry via `UNNEST` into `node_metrics_raw` partitioned table, runs `rollup` twice verifying idempotent `ON CONFLICT` output in `node_metrics_1m`, and checks partition pruning.
- [ ] API test asserts `range=1h` reads `node_metrics_raw`, `range=7d` reads `node_metrics_1m`, and `range=invalid` returns `400 INVALID_INPUT`.
- [ ] API test asserts `GET /api/v1/metrics/overview` returns `null` CPU/RAM/disk fields and `checked_at` for offline/unmeasured nodes.
