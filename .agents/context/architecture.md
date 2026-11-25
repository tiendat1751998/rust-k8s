# System Architecture Context

> Technical deep-dive for `k8sagents-rust` subagents. Covers crate boundaries, runtime flows, tunnel framing, agent memory bounds, and encrypted backup mechanics.

## 1. Cargo Workspace & Dependency Flow (3 Crates, 2 Binaries)

```text
crates/control-plane (:8080, binary) ──┐
                                       ├──▶ crates/common (library, zero runtime deps)
crates/k8s-agent (127.0.0.1:9100, bin) ┘
```

- **`crates/common`**: Pure Rust 2024 crate (`serde`, `thiserror`, `uuid`, `chrono`). Defines domain ID newtypes (`WorkspaceId`, `NodeId`, `ClusterId`, `UserId`), typed `AgentCommand` / `AgentResponse` / `TunnelFrame` enums, `InStreamRedactor`, shared `common::s3` canonicalization/validation (`aws_pct_encode`, `validate_s3_key`, `parse_s3_uri_parts`, `build_s3_object_url`), and canonical error codes. Zero `axum`, `sqlx`, `kube`, `bollard`, or `tokio` dependencies.
- **`crates/control-plane` (`:8080`)**: Runs `axum` + `tower` / `tower-http`, PostgreSQL 16 (`sqlx` + `rustls` + `sqlx::migrate!`), `Option<kube::Client>` for direct LAN `:6443` K8s API access, Outbound Agent Tunnel Hub, `SKIP LOCKED` scheduler, and `rust-embed` Vue 3 SPA (`frontend-vue`, dev `:3000`).
- **`crates/k8s-agent` (`127.0.0.1:9100` loopback health only)**: Static `musl` Linux binary on `#[tokio::main(flavor = "current_thread")]` targeting `< 20 MiB` RSS and `< 0.5%` idle CPU with **zero external listening ports**.

## 2. Outbound Agent Tunnel & Telemetry Runtime Flow

```mermaid
sequenceDiagram
  participant A as k8s-agent (current_thread)
  participant C as control-plane (:8080 Tunnel Hub)
  participant DB as PostgreSQL 16 (RLS + Partitions)
  participant UI as Vue 3 SPA (Browser)

  A->>C: Outbound Keep-Alive WSS/TLS (/api/v1/agents/tunnel)
  C->>DB: Validate node token + update nodes.last_heartbeat_at
  loop Every 15s (watch channel)
    A->>C: TunnelFrame::MetricsBatch (/proc + bollard stats)
    C->>DB: Batch INSERT node_metrics_raw (checked_at = now())
  end
  UI->>C: GET /api/v1/logs/stream (WS) or /workloads/pods/logs (SSE)
  C->>A: AgentCommand::StreamLogs (memchr 8 KB reverse scan)
  loop Every 100ms (<= 200 lines/tick)
    A->>C: TunnelFrame::LogBatch (InStreamRedactor + [repeated xN])
    C->>UI: Push micro-batched log lines
  end
```

## 3. Exact 8 Phase-1 Backend Domain Modules

1. **`auth`**: Argon2id password verification, short-lived JWT + rotating refresh tokens (`auth_sessions`), TOTP MFA & step-up verification (`totp-rs`), workspace-scoped API keys, RBAC (`admin`, `operator`, `viewer`).
2. **`inventory`**: Workspaces (`workspaces`, initial row seeded by migration `0001` / bootstrap config; strict explicit `X-Workspace-Id` or API-key workspace binding on all tenant routes with zero silent runtime fallback), bare-metal `nodes`, Tunnel Hub connection registry, typed `systemd`/disk/process `AgentCommand` RPCs, opt-in TOTP Host PTY (`AGENT_ENABLE_HOST_SHELL=false` default), K8s & Swarm `clusters`.
3. **`workloads`**:
   - **Kubernetes (`Option<kube::Client>` direct LAN `:6443`)**: Deployments, StatefulSets, DaemonSets, Pods, Jobs, Services, Ingress, ConfigMaps, PVCs; Scale/Restart/Rollback; Node Cordon/Drain; Pod SSE Logs & WS Exec. If no LAN cluster is configured, returns explicit unconfigured state (`None`).
   - **Docker & Swarm (`bollard` over `/var/run/docker.sock` via tunnel)**: Containers, Swarm Services, and Swarm Nodes mapped through typed `AgentCommand` / `AgentResponse` frames.
4. **`telemetry`**:
   - Agent samples `/proc` + Docker stats into a `tokio::sync::watch` snapshot; `control-plane` batch-inserts every `15s` into `node_metrics_raw` and rolls up `1m` buckets into `node_metrics_1m`.
   - `10s` background health probe checks cluster/node reachability and stamps explicit `checked_at` timestamps; stale/disconnected nodes render `--` instead of synthetic metrics.
5. **`logs`**:
   - **Agent Ring**: Pre-allocated `Box<[u8; 4 * 1024 * 1024]>` (`4 MiB` `dmesg`-style circular byte slab). Zero per-line heap allocation on ingest.
   - **Sources & Scanner**: `inotify` (`notify`) watches OS-rotated `/var/log/pods`, Docker container logs, and `journald`. History tailing uses SIMD `8 KB` reverse chunk scan via `memchr::memmem`.
   - **Storm & Backpressure Guard**: Identical burst lines coalesce into `[repeated xN]`; bounded `mpsc::channel(512)` uses `try_send` and increments `dropped_logs_total` instead of blocking or OOMing.
   - **Redaction & Stream**: `InStreamRedactor` masks secrets before `100ms` WS micro-batching (`<= 200` lines/tick).
6. **`alerts`**: Threshold evaluation over latest metrics/health probes, rule silences (`silenced_until`), deduplicated `incidents` grouping/triage, and async Webhook + Telegram delivery.
7. **`backups`**:
   - **5 Drivers & Dual Transport (`postgres`, `mysql`, `mongodb`, `valkey`, `volume_dir`)**: Executed on `k8s-agent` via Host CLI or `bollard` Docker Exec (`docker:<container>/...`) with `rustix::fs::statvfs` preflight guard, optional `bwlimit_kbps` throttling, replica-lag checks, and pure-Rust Valkey RDB CRC-64/Jones + AOF-aware stop-swap auto-rollback.
   - **Secret Isolation**: Policies store Agent-Local Secret Refs (`env:PG_BACKUP_DSN`, etc.) passed via `PGPASSWORD`/`MYSQL_PWD`/`REDISCLI_AUTH` env vars (`mongodump` uses ephemeral `0600` YAML config, `mongosh` reads `process.env.MONGODB_URI` via stdin); the control plane never handles target DB credentials.
   - **Zero-Trust Crypto & Live Progress**: Streaming `zstd` -> ephemeral `AES-256-GCM` DEK -> DEK wrapped with one-way `X25519` public key -> uploaded with `SHA-256` manifest to S3 Write-Only/WORM (`<= 3600s` pre-signed GET TTL matched to `policy.timeout_secs`) or Local/NFS, emitting `FrameKind::BackupProgress = 8` heartbeats.
   - **Async Scheduling, Safe DR & Alerting**: `control-plane` claims due `backup_policies` with PostgreSQL `FOR UPDATE SKIP LOCKED`, enforces GFS + count retention, returns `202 Accepted` on trigger (`ApiEnvelope<BackupRunDto>`) and restore/rollback (`ApiEnvelope<RestoreRunResponse>`), supports automatic `pre_restore` snapshots + `auto_verify` + cross-node/clone restore + deduplicated Critical incident alerting (`backup_policy_failed:<policy_id>`), and requires TOTP step-up (`30s`) + user-supplied `X25519` private key for `restore` and `rollback`.
8. **`automation`**: Event-trigger matcher (`incidents`, node events, schedules) dispatching compiled typed `AgentCommand` actions, pre-approved runbooks, workspace settings, and immutable append-only `audit_events`.

## 4. Database, API & Frontend Parity

- **14 PostgreSQL 16 Core Tables**: `workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`.
- **9 Canonical `/api/v1/*` Route Groups**: `/api/v1/auth`, `/api/v1/agents/tunnel`, `/api/v1/hosts` & `/api/v1/clusters`, `/api/v1/workloads`, `/api/v1/metrics`, `/api/v1/logs`, `/api/v1/alerts` & `/api/v1/incidents`, `/api/v1/backups`, and `/api/v1/automation` / `/api/v1/settings` / `/api/v1/workspaces/members` / `/api/v1/audit` (plus `/healthz`, `/readyz`, and `/metrics`).
- **9 Frontend Routes**: `/login` + **8 Operational Sidebar Screens** (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`).

## 5. Phase 1 Core vs Phase 2.1 Active & Roadmap

- **Phase 1 Core (Implemented Baseline)**: All 3 crates (2 binaries), 8 modules, 14 tables, 9 frontend routes, and `PostgreSQL` + `Volume/Directory` encrypted backups.
- **Phase 2.1 Active Spec (Enterprise Multi-DB Backup & DR)** — see [`2026-11-25-phase2-1-enterprise-multidb-backup-dr-design.md`](../../docs/superpowers/specs/2026-11-25-phase2-1-enterprise-multidb-backup-dr-design.md):
  - Adds `mysql` (`mariadb-dump`/`mysqldump`), `mongodb`, and `valkey` (pure-Rust RDB CRC-64/Jones + AOF-aware swap rollback) drivers, `docker:<container>/...` `bollard` Exec transport, `rustix::fs::statvfs` disk guard, `bwlimit_kbps` throttling, async `202 Accepted` + `FrameKind::BackupProgress = 8` lease heartbeat, 3-layer safe rollback (`pre_restore_run_id`), GFS retention, `auto_verify`, and deduplicated failure alerting.
- **Phases 2.2–2.5 Future Roadmap**:
  - **Phase 2.2**: Giant-file (`50 GB+`) `O(log N)` binary-search timestamp seek, multi-path glob discovery, `.gz`/`.zst` rotated reader, and S3 `.zst` cold archive (`> 200` nodes).
  - **Phase 2.3**: Live edge static `musl` rollout (`10.10.10.133`), DB replication topology discovery, lag monitoring, and Step-Up failover console.
  - **Phase 2.4**: DevSecOps TLS certificate expiry scanner, listening-port/config drift audit, and zero-downtime `AGENT_AUTH_TOKEN` rotation.
  - **Phase 2.5**: K8s-over-Tunnel NAT relay, Helm v3 Release UI/API, async LLM Incident RCA assistant, and GitOps auto-PR + interactive Telegram Step-Up callback approvals.
