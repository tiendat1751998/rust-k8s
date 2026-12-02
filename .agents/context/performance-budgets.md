# Performance Budgets — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Honest Physical SLAs for `1–200` Nodes (`Bare-Metal Linux` + `Standalone Docker` + `Docker Swarm` + `Kubernetes`).
> Grounded against [architecture.md](./architecture.md), [database-schema.md](./database-schema.md), [coding-standards.md](./coding-standards.md), and `frontend-vue/src/assets/css/tokens.css`.

---

## 1. Design Principle: Hardware & Network Physics First

Every SLA below reflects real LAN RTT (`0.2–2 ms`), PostgreSQL 16 NVMe/SSD I/O, Argon2id memory/CPU hardness, and Linux RSS constraints across **3 crates / 2 binaries** (`crates/common`, `crates/control-plane :8080`, `crates/k8s-agent 127.0.0.1:9100`).

---

## 2. `crates/k8s-agent` Edge Daemon Budgets (`127.0.0.1:9100` + Outbound WSS)

| Metric | Target / Steady State | Hard Ceiling | Enforcement Mechanism |
| :--- | :--- | :--- | :--- |
| **Runtime & RSS** | **`8–14 MiB`** (`current_thread`) | **`< 20 MiB`** | `#[tokio::main(flavor = "current_thread")]`, static `musl` binary, fixed slabs, zero unbounded caches. |
| **Idle CPU Usage** | **`< 0.5%`** (1 vCPU) | `< 2.0%` active burst | `tokio::sync::watch` `/proc` sampler (`15s` cadence) + `inotify` event-driven log tailing; zero busy loops. |
| **Log Ring Buffer Slab** | **`4 MiB` pre-allocated** | Fixed `4 MiB` | Single `Box<[u8; 4 * 1024 * 1024]>` circular byte slab allocated once at boot; zero per-line heap allocation. |
| **Log Chunk Scan (`memchr`)** | **`8 KB` reverse chunks** | `5–10 GB/s` SIMD scan | `memchr::memmem` AVX2/NEON scanning + inline `InStreamRedactor` + `[repeated xN]` burst coalescing. |
| **Producer Backpressure** | Bounded `mpsc::channel(512)` | Zero OOM under flood | **`try_send()`** only ([coding-standards.md](./coding-standards.md)); drops excess frames cleanly and increments `dropped_logs_total`. |
| **Tunnel Frame Max Size** | `<= 64 KiB` typical | `1 MiB` hard cap | Prevents head-of-line blocking on multiplexed `TunnelFrame` WSS stream. |

---

## 3. `crates/control-plane` (`:8080`) Server & Database Budgets

| Metric | Target | Hard Limit | Notes |
| :--- | :--- | :--- | :--- |
| **Control Plane RSS (Idle)** | **`40–120 MiB`** | **`512 MiB` limit** | Includes embedded Vue 3 SPA (`rust-embed`) + concurrent 64 MiB Argon2id KDF lanes (`MemoryMax=512M` in `systemd`). |
| **Cold Start Time** | **`< 500 ms`** | `1000 ms` | Process launch -> `sqlx::migrate!` -> PgPool init -> `:8080` bind -> background 10s probe started. |
| **PostgreSQL 16 Pool** | `min = 5`, `max = 25` | `acquire_timeout = 3s` | Zero HTTP/RPC calls inside open DB transactions ([coding-standards.md](./coding-standards.md)). |
| **Slow Query Warning** | `> 100 ms` | Logged via `tracing::warn!` | Logs query label + `request_id`; never logs bound secret parameters. |
| **Partition Retention** | `node_metrics_raw` (7d daily), `otel_spans` (`OTEL_SPAN_RETENTION_DAYS=7`) | `node_metrics_1m` (90d monthly), `audit_events` (365d monthly) | Instant `DROP TABLE` on expired partitions ([database-schema.md](./database-schema.md)); `SKIP LOCKED` scheduler claims jobs lock-free. |

---

## 4. API & Network Latency SLAs (p50 / p99)

| Operation | p50 | p99 | Timeout / Failure Policy |
| :--- | :--- | :--- | :--- |
| **`GET /healthz`** | **`< 1 ms`** | **`< 5 ms`** | Pure in-memory Axum handler; zero DB/network calls. |
| **`GET /readyz`** | **`< 1 ms`** | **`< 5 ms`** | Reads lock-free watch snapshot refreshed every **`10s`** (`READINESS_PROBE_INTERVAL_SECS`; stale cutoff `max(interval * 3, 30s)`) by background probe worker (zero per-request blocking; zero fake masks). |
| **PG16 Point Read (`PK`/`UUID` + RLS)** | **`< 3 ms`** | **`< 15 ms`** | Indexed lookup on LAN PostgreSQL 16 (`SELECT NULLIF(current_setting(...))` evaluated once per query). |
| **PG16 Filtered List (`LIMIT <= 100`)** | **`< 10 ms`** | **`< 40 ms`** | Keyset cursor pagination + composite `(workspace_id, ...)` indexes. |
| **Argon2id Login (`64 MiB`, `t=3`, `p=1`)** | **`50–150 ms`** | **`< 250 ms`** | Offloaded to `spawn_blocking` + semaphore concurrency guard to protect executor & RAM. |
| **LAN K8s API / Tunnel RPC** | **`< 5–35 ms`** | `< 150 ms` | **`800 ms` TCP/dial fail-fast**; `5s` total RPC deadline (`15s` baseline drift check, `5s` Cert Radar probe `<= 8` concurrent; `AGENT_UNREACHABLE` / `UPSTREAM_TIMEOUT`). |
| **Backup Stream (`zstd` + `AES-256-GCM`)** | Wire-speed | Bounded I/O | Streaming `64 KB` chunks directly to `s3_worm` / `local_nfs`; zero full-dump RAM buffering. |

---

## 5. Streaming & Frontend UI Performance Budgets

| Surface / Subsystem | Budget | Engineering Guardrail |
| :--- | :--- | :--- |
| **WS Log Stream Batching** | **`100 ms` micro-batch**, **`<= 200` lines/batch** | Coalesces rapid bursts on `control-plane` before pushing to browser WS; preserves `dropped` count. |
| **Log Terminal (`VirtualWindow`)** | **`60 FPS` (`<= 16.6 ms`/frame)** | Virtualized DOM renders only visible rows + overscan (`~40–60` rows) across `10,000+` buffered entries. |
| **First Contentful Render** | `< 800 ms` LAN | Embedded via `rust-embed`, route-level async code-splitting across 9 routes, zero 3D shaders. |
| **CSS & Render Hygiene** | `< 350` lines/CSS layer | Grounded in `tokens.css`: zero `backdrop-filter: blur()`, zero `transition: all`, zero continuous ambient `pulse`/`bounce` animations. |
| **Table Row Budget** | `<= 100` rows/page | API hard cap `limit <= 100` prevents DOM/memory stalls on `1–200` node inventories. |

---

## 6. 200-Node Fleet Sizing Baseline

At Phase 1 ceiling (`200` nodes):
- **Metric Ingestion**: `200 nodes / 15s` = `~13.3` batch inserts/sec (`~1.15M` raw rows/day; 7-day daily partitions pruned via instant `DROP TABLE`).
- **WSS Control Connections**: `200` persistent outbound TLS WebSockets (`~12–16 MiB` Tokio socket/task state on `control-plane`, safely inside the `512 MiB` container/systemd limit).
- **Recommended Host Specs (Control Plane + PG16)**: `2 vCPU`, `1–2 GiB RAM`, NVMe SSD.
