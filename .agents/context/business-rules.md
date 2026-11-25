# Business Rules & Domain State Machines — `k8sagents-rust`

> Binding functional invariants, state transitions, Gherkin acceptance criteria, and anti-toy red flags across all **8 Phase-1 backend domain modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`).

## 0. Cross-Cutting Platform Invariants

1. **PostgreSQL 16 RLS, Zero-Fallback Tenant Scope & Short Transactions**: Runtime pools connect exclusively as **`app_user` (`NOBYPASSRLS`)**. Every workspace-scoped HTTP route and WebSocket stream requires an explicit `X-Workspace-Id` (or bound API-key scope), rejecting missing/blank headers with `400 INVALID_INPUT` (**zero** silent fallback to `00000000-0000-0000-0000-000000000001`), verifies `workspace_members` access, and executes `SELECT set_config('app.workspace_id', $1, true)` inside an explicit short transaction (`tx.begin() ... tx.commit()`). **NEVER** hold an open DB transaction across HTTP, WebSocket, `kube-rs`, or agent `TunnelFrame` network I/O.
2. **Bounded Keyset Pagination**: List endpoints accept `?cursor=<opaque_base64>&limit=<1..100>` (default `50`). Requests with `limit < 1` or `limit > 100` fail fast with `400 INVALID_INPUT`.
3. **Mandatory `30s` Step-Up TOTP (`X-Step-Up-Token`)**: Single-use `30s` step-up verification (`auth_sessions.totp_verified_at`) is strictly enforced on: **(a) Restore Backup**, **(b) Rollback Backup**, **(c) Delete Cluster/Node**, **(d) Drain Node**, and **(e) Host PTY**.
4. **Immutable Append-Only Audit**: Security and mutating actions append to `audit_events` (`REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;`).

---

## 1. `auth` — Authentication, Refresh Rotation, TOTP & Last-Admin Guard

- **State Machines & Legal Transitions**:
  - **Login, Refresh & `/me` Membership Resolution**: `/api/v1/auth/{login,login/mfa,refresh,logout,me}` resolve active workspace membership directly from `workspace_members` in PostgreSQL (`403 FORBIDDEN` when a user has zero memberships; Argon2id runs via `tokio::task::spawn_blocking` under concurrency semaphore; `/me` scopes `profile.workspaces` when called with a workspace-scoped API key).
  - **Refresh Rotation & Reuse Detection**: `active_refresh -> rotated` (`revoked_at = now()`, new row inserted). Presenting any previously revoked `refresh` token hash **immediately revokes all active `'refresh'` rows** for `(user_id, workspace_id)` and inserts a critical `audit_events` row.
  - **TOTP Enrollment, Session Enforcement & Anti-Replay**: `/api/v1/auth/totp/{enroll,verify}` require interactive user session JWTs (`session_id.is_some()`) and reject API-key / non-session callers with `403 FORBIDDEN`. `totp_enabled` remains `false` (pending) until `/api/v1/auth/totp/verify` validates a live 6-digit code and writes `recovery_codes_hash JSONB`. Every verification checks `step > COALESCE(users.totp_last_step, -1)` and updates `users.totp_last_step` atomically to block `30s` replay.
  - **Last-Admin Protection**: Deleting or demoting a `workspace_members` row with `role = 'admin'` runs `SELECT ... FOR UPDATE` on workspace admins and rejects with `409 CONFLICT` if `count <= 1`.
- **Gherkin Acceptance Criteria**:
  - *Given* a previously rotated refresh cookie, *When* a client replays `POST /api/v1/auth/refresh`, *Then* `control-plane` returns `401`, revokes all active `'refresh'` sessions for `(user_id, workspace_id)`, and writes a critical `audit_events` row.
  - *Given* a workspace with one `admin`, *When* that admin attempts self-demotion or removal, *Then* `SELECT ... FOR UPDATE` locks the admin set and returns `409 CONFLICT`.
- **Anti-Toy Red Flags**: In-transaction plaintext JWT/TOTP logging, accepting `alg=none`, omitting `spawn_blocking` on Argon2id, or allowing TOTP code reuse within the same 30s window.

---

## 2. `inventory` — Nodes, Outbound Tunnel Hub & Clusters

- **State Machines & Legal Transitions**:
  - **Node Lifecycle (`nodes.status`)**: `POST /api/v1/agents/tokens` inserts a pending `'offline'` row with SHA-256 `agent_token_hash`. Tunnel handshake transitions `offline -> online | degraded`; `45s` missed heartbeat transitions `online | degraded -> offline` **while preserving `last_heartbeat_at`**.
  - **Duplicate Tunnel Conflict**: A second live WSS connection presenting an already-connected `node_id` is rejected with `409 TUNNEL_ALREADY_ACTIVE` without silently hijacking the active tunnel.
  - **Cluster Lifecycle (`clusters.status`)**: `unknown -> healthy | degraded | unreachable` via `10s` background probe or `POST /api/v1/clusters/{id}/test` (`800 ms` dial timeout). Transitioning to `unreachable` **MUST NOT** unlink `nodes.cluster_id` or fabricate `node_count = 0`.
  - **Host PTY Gate**: `AGENT_ENABLE_HOST_SHELL=false` by default; `GET /api/v1/hosts/{id}/pty` fails with `403 HOST_SHELL_DISABLED` unless enabled on the edge node AND authorized by `admin` + `30s` `X-Step-Up-Token`.
- **Gherkin Acceptance Criteria**:
  - *Given* an online edge node whose tunnel drops for `> 45s`, *When* the heartbeat monitor sweeps, *Then* `nodes.status` becomes `'offline'` and `last_heartbeat_at` keeps its exact last ping timestamp.
  - *Given* an unreachable K8s cluster with 3 linked nodes, *When* the `10s` probe times out at `800 ms`, *Then* `clusters.status` becomes `'unreachable'`, `checked_at` updates, and all 3 `nodes.cluster_id` links remain intact.
- **Anti-Toy Red Flags**: Masking `401`/timeout as `healthy`, wiping `last_heartbeat_at`, or spawning inbound TCP listeners on edge agents.

---

## 3. `workloads` — Direct LAN K8s (`:6443`) & Tunneled Docker/Swarm

- **State Machines & Legal Transitions**:
  - **Optional K8s Client (`Option<kube::Client>`)**: When no Kubernetes cluster is configured in the workspace (`None`), workload/explorer queries return an honest unconfigured empty state rather than dummy deployments/pods.
  - **Runtime Routing**: K8s operations run directly over LAN `:6443` (`800 ms` dial fail-fast, `5s` deadline); Docker Standalone & Swarm run via `bollard` over `/var/run/docker.sock` inside typed `AgentCommand` / `AgentResponse` frames.
  - **Secret Redaction on Inspect**: `GET /api/v1/workloads/{runtime}/{id}` masks sensitive `env` / Secret data values before returning JSON/YAML.
  - **Stream Cancellation**: SSE pod logs and WS exec bind a `CancellationToken` to client socket close so `kube-rs` streams and agent exec pipes abort immediately with zero orphaned tasks.
- **Gherkin Acceptance Criteria**:
  - *Given* `Option<kube::Client> = None`, *When* an operator opens `/workloads`, *Then* the API returns `k8s_configured: false` with empty K8s arrays while Docker/Swarm workloads continue rendering normally.
  - *Given* an active `/api/v1/workloads/k8s/pods/{ns}/{pod}/logs` SSE client disconnects, *When* the socket closes, *Then* the `CancellationToken` cancels the upstream `kube-rs` stream within `1s`.
- **Anti-Toy Red Flags**: Hardcoded fake pods/deployments, leaking `Secret` or container env passwords on inspect, or unbounded Exec/log forwarding tasks after disconnect.

---

## 4. `telemetry` — Partitioned Metrics, Retention & `/readyz`

- **State Machines & Legal Transitions**:
  - **Offline Truthfulness**: Offline or unmeasured nodes return `null` metric fields (`checked_at` preserved) and render `--` in UI — never `0` as measured or `100.0%` fallback.
  - **Query Tier Routing (`GET /api/v1/metrics/nodes/{id}`)**: Windows `<= 6h` (`15m`, `1h`, `6h`) query `node_metrics_raw`; windows `> 6h` (`24h`, `7d`, `30d`) query `node_metrics_1m`.
  - **Partition Maintenance**: Background scheduler pre-creates child partitions **3 days** (`node_metrics_raw`) and **2 months** (`node_metrics_1m`, `audit_events`) ahead, and prunes expired windows (`7d`, `90d`, `365d`) via instant `DROP TABLE`.
  - **Lock-Free `/readyz`**: A background Tokio loop (`READINESS_PROBE_INTERVAL_SECS=10` default; dynamic stale threshold `max(interval * 3, 30s)`) probes PostgreSQL 16 + Tunnel Hub and updates a lock-free watch snapshot; `GET /readyz` reads memory without blocking per HTTP call.
- **Gherkin Acceptance Criteria**:
  - *Given* a query for `range=24h`, *When* `telemetry` builds the SQL query, *Then* it reads exclusively from `node_metrics_1m` inside an `app.workspace_id` RLS transaction.
  - *Given* an offline node with no samples in the window, *When* `/api/v1/metrics/overview` responds, *Then* saturation metrics are `null` (rendered as `--`) with the node's real `checked_at`.
- **Anti-Toy Red Flags**: Synthetic sine-wave/`Math.random()` CPU graphs, `100%` uptime on empty tables, or blocking DB round-trips inside `/healthz` or `/readyz`.

---

## 5. `logs` — `4 MiB` Circular Slab, `memchr` SIMD & Backpressure

- **State Machines & Legal Transitions**:
  - **Fixed Memory Ring**: `k8s-agent` pre-allocates one `Box<[u8; 4_194_304]>` (`4 MiB`) `dmesg`-style byte slab at startup with zero per-line heap allocations on ingest.
  - **Watcher & Rotation (`inotify`)**: Tailers detect file truncation (`size < cursor`) and inode swap (`logrotate` / CRI container log rotation), seamlessly reopening the new FD without losing the old tail.
  - **Chunk Scan & Boundary Redaction**: History & tail read `8 KB` chunks via `memchr::memmem` with an overlap window across adjacent `8 KB` boundaries so `InStreamRedactor` masks split JWTs, URIs, and PEM secrets cleanly.
  - **Storm Coalescing & Channel Bound**: Repeated identical lines collapse into `[repeated xN]`; forwarder sends through `mpsc::channel(512)` using `try_send()` only, incrementing `dropped_logs_total` under overflow.
  - **WS Micro-Batching**: `control-plane` flushes `/api/v1/logs/stream` every **`100 ms`** or **`<= 200` lines**, whichever triggers first.
- **Gherkin Acceptance Criteria**:
  - *Given* a secret Bearer token spanning an `8 KB` read boundary, *When* `k8s-agent` scans and streams logs, *Then* the boundary-overlap buffer allows `InStreamRedactor` to redact the full token before slab/WS emission.
  - *Given* a container emitting `100,000 lines/s` filling the `512`-slot channel, *When* `try_send()` hits full capacity, *Then* the agent drops excess lines non-blockingly, increments `dropped_logs_total`, and keeps RSS `< 20 MiB`.
- **Anti-Toy Red Flags**: `mpsc::unbounded_channel`, blocking `send().await` stalling `/proc` telemetry, or raw secret leaks across chunk boundaries.

---

## 6. `alerts` — Hysteresis, Fingerprint Dedup & SSRF-Safe Webhooks

- **State Machines & Legal Transitions**:
  - **Sustained Hysteresis**: `alert_rules` trigger an incident only after breaching `threshold` continuously for `window_secs` (ignoring single-tick jitter).
  - **Storm Deduplication**: Inserting into `incidents` targets `idx_incidents_open_fp` (`UNIQUE (workspace_id, fingerprint) WHERE status <> 'resolved'`), updating existing open/acknowledged incidents instead of spawning 15s alert floods.
  - **Incident Lifecycle**: `open -> acknowledged -> resolved`. **`resolved` is immutable terminal** (requires `resolved_at = now()`); any future recurrence creates a fresh incident row.
  - **SSRF Egress Guard & Dynamic SLO Settings**: `NotifierClient::from_config` consumes `AppConfig` directly (no hidden `env` reads or `::default()` wiring; `TELEGRAM_API_BASE_URL` must be `https://` unless compiled with `test-support`). Outbound Webhook and Telegram dispatchers validate resolved DNS IPs against private/loopback/link-local CIDRs (unless `ALLOW_PRIVATE_WEBHOOK_CIDRS=true`), pin the validated IP at connect time, and disable redirects (`redirect::Policy::none()`). `GET /api/v1/alerts/slos` uses workspace `slo_target_pct` and `slo_window_days` (`GET/PUT /api/v1/settings`, falling back to `AppConfig.slo` `99.9` / `30`).
- **Gherkin Acceptance Criteria**:
  - *Given* a rule with `window_secs = 60` and a single `15s` CPU spike, *When* the evaluator ticks, *Then* no incident is created until `60s` of sustained breach.
  - *Given* an incident in `resolved` status, *When* a client attempts to transition it back to `open` or `acknowledged`, *Then* the API rejects with `409 CONFLICT`.
- **Anti-Toy Red Flags**: Auto-resolving incidents silently without `resolved_at`, following HTTP `302` redirects to `169.254.169.254`, or creating duplicate open rows every `15s`.

---

## 7. `backups` — Multi-DB Secret Refs, `X25519` Streaming, Safe Rollback & S3 Auditor Verify

- **State Machines & Legal Transitions**:
  - **5 Drivers, Target Syntax & Dual Transport**: Supports `postgres`, `mysql`, `mongodb`, `valkey`, and `volume_dir` over Host CLI or `docker:<container>/...` `bollard` Exec (`postgres|mysql|mongodb`: `<db>` or `docker:<container>/<db>`; `volume_dir`: `<abs_dir>`; `valkey`: `[systemd:<unit>:]<abs_rdb_path>` or `docker:<container>:<container_rdb_path>`). Passwords/URIs live strictly in `env:*` (`/etc/k8s-agent/secrets.env` `chmod 0600`) and pass via `PGPASSWORD`, `MYSQL_PWD`, `REDISCLI_AUTH`, ephemeral `0600` Mongo YAML (or `upload_to_container` + cleanup guard for `mongodump`), or `MONGODB_URI` env + stdin JS (`mongosh --nodb --quiet`) — **zero credentials in `argv` / `/proc/<pid>/cmdline`**.
  - **Preflight `statvfs` Guard & Throttling**: Agent (`#[cfg(unix)]` `rustix::fs::statvfs`) checks `std::env::temp_dir()` (`S3Worm`), `dest_uri` (`LocalNfs`), or target RDB parent dir (`Valkey` restore), failing fast (`phase = 'preflight'`) if free disk `< max(min_free_bytes, 1 GiB)` or usage `>= 92%`; `bwlimit_kbps` enforces token-bucket rate limits over `64 KB` chunks.
  - **Replica-Safe Lag Check & Archive Containment**: When `prefer_replica = true`, `postgres` / `mysql` / `mongodb` check replica lag against `max_replica_lag_secs` and record binlog/GTID/oplog metadata; `volume_dir` rejects `..` traversal and escaping symlinks (Zip-Slip defense).
  - **Zero-Knowledge Stream & RDB CRC-64**: `k8s-agent` pipes `64 KB` chunks through `zstd -> AES-256-GCM (ephemeral DEK) -> X25519 public-key wrap`, computing `sha256_manifest` without holding full dumps in RAM or holding the offline `X25519` private key. `valkey` `dry_run = true` streams `"REDIS"` magic + `0xFF` EOF + CRC-64/Jones (`0xad93d23594c935a9`) verification; live `valkey` restore performs AOF-aware stop-quarantine-rename-start-`PING` (`15s`) with automatic `.pre-restore.<run_id>/` rollback (`phase = 'rolled_back'`).
  - **Async `202`, Shared `common::s3`, Lease Heartbeat & 3-Layer Safe DR**: Both `control-plane` and `k8s-agent` share `crates/common::s3` (`aws_pct_encode`, `validate_s3_key` traversal/backslash rejection, `parse_s3_uri_parts`, `build_s3_object_url`). Trigger returns `202 Accepted` `ApiEnvelope<BackupRunDto>`; `/restore` and `/rollback` return `202 Accepted` `ApiEnvelope<RestoreRunResponse>` (`run.status = 'queued'`, `run.phase = 'queued'`; S3 pre-signed `GET` TTL `<= 300s` in Phase 1 `s3_sigv4`, raised to `policy.timeout_secs.clamp(300, 3600)` in Phase 2.1 `T020`). `FrameKind::BackupProgress = 8` updates `phase`/`progress_bytes`/`throughput_bps` and renews `backup_policies.locked_until`. Live overwrites take an automatic `trigger_kind = 'pre_restore'` snapshot (`pre_restore_run_id`), preserve `RestoreRequest.secret_ref`, persist `effective_target_path_or_db` and `effective_secret_ref` in `run_metadata`, and allow Step-Up `POST /api/v1/backups/runs/{id}/rollback` (`rollback.rs` accepting `source_run.trigger_kind == 'pre_restore'`).
  - **Auto-Verify, GFS Retention & Failure Alerting**: `auto_verify = true` triggers `control-plane` Read-Only S3 Auditor (`s3:HeadObject` / range `s3:GetObject`, explicit `Deny` `Put*`/`Delete*`) or `local_nfs` verification, stamping `verified_at`. GFS retention preserves daily/weekly/monthly buckets and `>= 1` `succeeded` snapshot. Failed `cron`/`manual` dumps open a deduplicated critical `Incident` (`rule_id = NULL`, `fingerprint = "backup_policy_failed:<policy_id>"`) notifying via `workspaces.settings` + `NotifierClient::dispatch_pending`, auto-resolved on the next `succeeded` run.
- **Gherkin Acceptance Criteria**:
  - *Given* a backup tar entry containing `../../etc/shadow` or a disk below `min_free_bytes` / `>= 92%` usage, *When* `volume_dir` or preflight executes, *Then* the run aborts (`status = 'failed'`) and opens a deduplicated `backup_policy_failed:<policy_id>` incident.
  - *Given* a `valkey` live restore where `PING` fails within `15s`, *When* swap verification fails, *Then* the agent restores `.pre-restore.<run_id>/`, restarts Valkey, and marks `phase = 'rolled_back'`.
  - *Given* `POST /api/v1/backups/runs/{id}/verify` (or `auto_verify`), *When* `control-plane` audits an `s3_worm` run, *Then* it records `trigger_kind = 'verify'`, stamps `verified_at`, and edge agents retain strictly Write-Only credentials.
- **Anti-Toy Red Flags**: Passing DB passwords on CLI flags, skipping `pre_restore` snapshot or `valkey` CRC-64/auto-rollback, blocking HTTP handlers for `300s`, granting `s3:DeleteObject` to agents, or skipping Step-Up TOTP on restore/rollback.

---

## 8. `automation` — Pre-Approved Playbooks & Typed Command Guard

- **State Machines & Legal Transitions**:
  - **Eligibility & Cooldown**: Scheduled/event playbooks claim via `FOR UPDATE SKIP LOCKED` ONLY when `enabled = true`, `pre_approved = true`, and `(last_triggered_at IS NULL OR now() - last_triggered_at >= cooldown)`.
  - **Closed Compiled Allowlist**: `automation_playbooks.compiled_command` deserializes with `#[serde(deny_unknown_fields)]` directly into `crates/common::AgentCommand` AND **explicitly forbids** `OpenHostPty`, `RunRestore`, and `DrainNode` variants inside automated playbooks.
- **Gherkin Acceptance Criteria**:
  - *Given* a playbook JSON payload containing `"OpenHostPty"`, `"RunRestore"`, `"DrainNode"`, or an unknown field, *When* validated on `POST /api/v1/automation/playbooks`, *Then* Axum rejects it with `400 INVALID_INPUT` via `#[serde(deny_unknown_fields)]` and policy checks.
  - *Given* a playbook triggered `10s` ago with a `300s` cooldown, *When* a duplicate incident fires, *Then* the cooldown guard suppresses execution and avoids an infinite restart loop.
- **Anti-Toy Red Flags**: Executing shell strings (`sh -c`), running unapproved playbooks (`pre_approved = false`), or allowing `automation` to bypass `30s` Step-Up TOTP on `DrainNode` / `RunRestore` / `OpenHostPty`.
