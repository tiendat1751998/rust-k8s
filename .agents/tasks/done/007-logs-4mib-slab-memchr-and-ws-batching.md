# T007: Logs (`4 MiB` Ring Slab, `inotify`, `memchr` Scan & `100ms` WS Batching)

- **Task ID**: `T007`
- **Status**: `PENDING`
- **Wave**: `Wave 4A`
- **Depends On**: [005-agent-outbound-tunnel-and-node-registry.md](./005-agent-outbound-tunnel-and-node-registry.md)
- **Assigned Specialist**: `rust-backend-coder`
- **Mandatory Review Gates**: `reviewer`, `performance-engineer`, `security-engineer`
- **Branch**: `feat/T007-logs-4mib-slab-memchr-ws`

## 1. (a) Goal & Business Purpose

Build a bounded-memory, OOM-proof log tailing and historical search pipeline spanning `crates/k8s-agent` and `crates/control-plane`: a single `4 MiB` `dmesg`-style circular byte slab on each edge host with `inotify` logrotate protection, `[repeated xN]` burst coalescing, inline `InStreamRedactor`, `8 KB` `memchr::memmem` reverse chunk scanning, k-way min-heap merge, and `100 ms` / `<= 200`-line WebSocket micro-batching.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

### Consumes (Verified SSoT)
- Group 6 Logs API & `100 ms` batch WS frame: [api-contracts.md](../context/api-contracts.md#L142-L148), [api-contracts.md](../context/api-contracts.md#L180)
- `4 MiB` byte slab, `8 KB` `memchr`, `mpsc::channel(512)` `try_send`: [performance-budgets.md](../context/performance-budgets.md#L20-L23), [performance-budgets.md](../context/performance-budgets.md#L57)
- `InStreamRedactor` scrubbing contract: [security-policies.md](../context/security-policies.md#L110)
- From `T001`/`T004`/`T005`: `InStreamRedactor`, `AgentCommand::{StreamLogs, QueryLogs, QueryLogHistogram}`, `AgentResponse::{LogQueryResult, LogHistogramResult}`, `LogBatchItem`, `consume_ws_ticket` (`WsScope::Logs`), `TunnelHub`

### Target Files (`< 500` LOC each)
- `crates/k8s-agent/src/logs_ring.rs` — `LogRingSlab` (`Box<[u8; 4_194_304]>`), `inotify` logrotate drain, `[repeated xN]` coalescer, `8 KB` `memchr` reverse chunk scan, k-way min-heap merge, `mpsc::channel(512)` `try_send`.
- `crates/control-plane/src/logs/mod.rs` — Mounts `/api/v1/logs/{query,histogram,stream}`.
- `crates/control-plane/src/logs/query.rs` — `GET /api/v1/logs/query` (`limit <= 100`) & `GET /api/v1/logs/histogram`.
- `crates/control-plane/src/logs/ws_stream.rs` — `GET /api/v1/logs/stream` WS authenticated strictly via single-use `ws-ticket` (`WsScope::Logs`), flushing `100 ms` / `<= 200`-line batches.
- `crates/control-plane/tests/logs_ring_and_ws.rs` — Ring wraparound, logrotate drain, storm coalescing, `try_send` drop counter, reverse scan, and WS batching tests.

### Produces
- `LogRingSlab` (`4_194_304` bytes allocated once at agent boot; zero per-line heap allocation on ingest).
- Endpoints (`viewer+`):
  - `GET /api/v1/logs/query?node_id=...&source=...&q=...&limit=50` (`limit <= 100`)
  - `GET /api/v1/logs/histogram?node_id=...` (`ERROR`, `WARN`, `INFO` time buckets)
  - `GET /api/v1/logs/stream` (WebSocket emitting `{"type":"log_batch","seq":u64,"dropped":u64,"items":[...]}`)

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **Fixed `4 MiB` `dmesg`-Style Circular Byte Slab (`logs_ring.rs`)**:
   - Allocates `Box<[u8; 4_194_304]>` once at startup. Every written record writes a compact length/header + scrubbed line directly into the ring slice.
   - When write `head` catches read `tail`, advances `tail` to the start of the next intact record so reading never returns truncated half-lines. Zero per-line `String` / `Vec` heap allocation on ingestion.
2. **`inotify` File Watching & `logrotate` Inode Swap**:
   - Watches OS-rotated `/var/log/pods`, Docker container JSON logs, and `journald` streams via `notify` (`inotify` backend on Linux).
   - **Truncation**: if current file length `< tracked_offset`, reset `tracked_offset = 0`.
   - **Rotation (`logrotate`)**: when path `MetadataExt::ino()` changes, **drain all remaining unread bytes from the old open `File` descriptor first** before closing it and opening the new inode at offset `0`—guaranteeing crash lines immediately preceding rotation are never dropped.
3. **Inline Redaction, Storm Coalescing & `try_send` Backpressure**:
   - Reads in `8 KB` (`8192`-byte) reusable chunk buffers -> passes through `InStreamRedactor` (`T001`) **before** storing in `LogRingSlab` or forwarding to tunnel.
   - Consecutive identical log lines within a `2s` burst window collapse into `<line> [repeated xN]` (`N >= 2`), flushed upon distinct line arrival or `1s` coalesce timeout.
   - Producer forwards live lines into **`tokio::sync::mpsc::channel(512)` using `try_send()` ONLY**. When full (`TrySendError::Full`), increments `AtomicU64` `dropped_logs_total` (surfaced in `/metrics`, `TunnelFrame`, and WS `dropped` field) without blocking or OOMing.
4. **SIMD `8 KB` Reverse Chunk Scan & K-Way Merge**:
   - Historical `GET /api/v1/logs/query` reads active/rotated sources backward in `8 KB` (`8192`-byte) chunks using `memchr::memmem` / `memrchr` to locate newline boundaries without loading whole files into RAM.
   - Multi-source queries merge pre-sorted reverse streams via `std::collections::BinaryHeap` (`Reverse<(DateTime<Utc>, usize)>`) k-way min-heap, stopping cleanly at clamped `limit <= 100`.
   - `GET /api/v1/logs/histogram` aggregates `ERROR`, `WARN`, and `INFO` counts per time bucket across the agent's `4 MiB` slab window (`<= 240` buckets).

| Log Source / Event | Agent Action | Bound / Invariant |
| :--- | :--- | :--- |
| `/var/log/pods`, Docker JSON, `journald` | `inotify` watch + `8 KB` chunk read | `InStreamRedactor` before `LogRingSlab` |
| File truncated (`size < offset`) | Reset offset to `0` | Zero stall or panic |
| `logrotate` inode swap | Drain old FD tail -> open new inode | Zero lost lines at rotation |
| Burst duplicate lines (`<= 2s`) | Coalesce `<line> [repeated xN]` | Flush on distinct line or `1s` tick |
| Producer queue full (`512` cap) | `try_send()` -> drop + `dropped_logs_total += 1` | Zero OOM / zero blocking |

5. **`100 ms` / `<= 200`-Line WS Micro-Batching (`ws_stream.rs`)**:
   - Authenticates browser WS **exclusively** via single-use `30s` `ws-ticket` (`consume_ws_ticket(state, ticket, WsScope::Logs, workspace_id)` from `T004`)—zero header/subprotocol JWT fallback and zero `?token=` JWT in URL query strings.
   - Verifies target `node_id` belongs to the ticket's `WorkspaceId` before subscribing to agent stream.
   - Buffers incoming lines in `control-plane` and emits `log_batch` whenever **`100 ms` elapses OR `200` lines accumulate**, whichever happens first, shutting down cleanly on client disconnect or `CancellationToken`:

```json
{
  "type": "log_batch",
  "seq": 1042,
  "dropped": 0,
  "items": [
    { "ts": "2026-11-23T08:30:00.124Z", "node": "edge-01", "source": "docker:api", "level": "WARN", "line": "... [REDACTED]" }
  ]
}
```

   - **Slow Client Edge Case**: Slow browser WS clients use bounded per-subscriber `mpsc::channel(256)` + `try_send()` incrementing `dropped` in the next `log_batch`, protecting `TunnelHub` and sibling viewers.

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Calling `std::fs::read_to_string` or buffering entire log files into `Vec<String>` during query or tailing.
- Using `mpsc::unbounded_channel` or blocking `.send().await` on log producer paths.
- Closing old file descriptors on `logrotate` inode change without draining unread tail bytes first.
- Writing unredacted tokens/passwords into `LogRingSlab` or forwarding single unbatched WS frames per log line during bursts.
- Accepting JWTs directly in URL query parameters (`?jwt=...`) or WS subprotocol headers instead of scoped single-use `ws-ticket` (`WsScope::Logs`).

## 5. (e) Verification Gate (Definition of Done)

Run from `D:\project\k8sagents-rust`:
```bash
cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets
```

- [ ] Slab wraparound test writes `> 8 MiB` into `Box<[u8; 4_194_304]>` and confirms zero corrupt partial lines and bounded allocation.
- [ ] `logrotate` simulation test appends to file A, renames A -> A.1, creates B, appends to B, and verifies both tail bytes of A and all bytes of B appear in order.
- [ ] Storm & backpressure test emits 2,000 duplicate lines (`[repeated xN]`) and floods `mpsc::channel(512)` verifying `try_send` increments `dropped_logs_total` without stalling.
- [ ] `8 KB` reverse chunk scan + k-way min-heap merge test verifies accurate chronological ordering across 3 rotated files with inline `InStreamRedactor` masking and `limit <= 100`.
- [ ] WS integration test authenticates via `ws-ticket` and confirms `100 ms` / `<= 200`-line micro-batches + `dropped` propagation.
