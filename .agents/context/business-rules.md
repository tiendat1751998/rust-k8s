# Business Rules & Domain State Machines — `k8sagents-rust`

> Binding functional invariants, state transitions, Gherkin acceptance criteria, and anti-toy red flags across all **8 Core Domain Modules** (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`) plus Stage-1 **`approvals`**, **`ha`**, **`aws`**, **`crypto`**, **`observability`** (`24` PG16 tables across migrations `0001..0008`).

## 0. Cross-Cutting Platform Invariants

1. **PostgreSQL 16 RLS, Zero-Fallback Tenant Scope & Short Transactions**: Runtime pools connect exclusively as **`app_user` (`NOBYPASSRLS`)**. Every workspace-scoped HTTP route and WebSocket stream requires an explicit `X-Workspace-Id` (or bound API-key scope), rejecting missing/blank headers with `400 INVALID_INPUT` (**zero** silent fallback to `00000000-0000-0000-0000-000000000001`), verifies `workspace_members` access (plus optional `allowed_namespaces` / `allowed_cluster_ids`), and executes `SELECT set_config('app.workspace_id', $1, true)` inside an explicit short transaction (`tx.begin() ... tx.commit()` across all **15 workspace-scoped RLS tables**). **NEVER** hold an open DB transaction across HTTP, WebSocket, `kube-rs`, AWS SigV4, or agent `TunnelFrame` network I/O.
2. **Bounded Keyset Pagination**: List endpoints accept `?cursor=<opaque_base64>&limit=<1..100>` (default `50`). Requests with `limit < 1` or `limit > 100` fail fast with `400 INVALID_INPUT`.
3. **Mandatory `30s` Step-Up TOTP (`X-Step-Up-Token`) & 4-Eyes Approval (`X-Approval-Request-Id`)**: Single-use `30s` step-up verification (`ephemeral_tokens` / `auth_sessions.totp_verified_at`) is strictly enforced on: **(a) Restore Backup** (+ optional 4-Eyes), **(b) Rollback Backup** `(Stage 3 M1 Target — migration 0009+, superseding Phase 2.1)`, **(c) Delete Backup Policy** (+ optional 4-Eyes), **(d) Delete Cluster/Node**, **(e) Drain Node** (+ optional 4-Eyes), **(f) Revoke Host Cert**, **(g) Toggle Host Shell Approval** (+ optional 4-Eyes), **(h) Host PTY & Container Exec WS / `ws-ticket`** (`host.pty` + optional 4-Eyes / `workload.exec`), **(i) Issue Agent Enroll Token**, **(j) Security-Downgrade Workspace Settings** (`settings.security_downgrade` + optional 4-Eyes), and **(k) Add / Promote / Invite Workspace `admin`** (+ optional 4-Eyes). When `APP_REQUIRE_FOUR_EYES_DEFAULT=true` (or workspace 4-Eyes enabled), sensitive mutations additionally require an approved `change_requests` row via `X-Approval-Request-Id` (`approved_by <> requested_by`, payload SHA-256 bound, `0007` check `status NOT IN ('approved','consumed') OR approved_by IS NOT NULL`).
4. **Tamper-Evident Append-Only Audit & Per-Workspace SIEM Retention**: Security and mutating actions append to `audit_events` (`REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM app_user;`) linked into a contiguous per-workspace `HMAC-SHA256` hash chain (`audit_chain_state`, verified via `GET /api/v1/audit/verify-chain`; `DELETE`/`TRUNCATE` revoked from `app_user`) and exported asynchronously via `siem_last_seq` (`0008`) to S3 Object Lock NDJSON (`AUDIT_SIEM_S3_URI`), with `automation/audit_siem.rs` setting S3 Object Lock `retain_until` from each workspace's effective Tier-3 `audit_retention_days` (`retain_days.max(1)`).
5. **3-Tier Config Hierarchy & Security-Downgrade Gate (`ADR-010`)**: Protocol/crypto invariants (`1 MiB` frame cap, `MAX_BACKUP_PRESIGN_SECS=3600`, `15s`/`30s` DB fencing ticks) stay Tier-1 `const`; `20` cluster/agent operational bounds & defaults (`config/{auth,ops}.rs`, `k8s-agent/src/config/mod.rs`, incl. pre-workspace `AUTH_LOCKOUT_*`) live in Tier-2 `AppConfig`/`AgentConfig`; `12` numeric workspace policy fields live in Tier-3 `workspaces.settings` via `EffectiveWorkspacePolicy::resolve` (`automation/settings.rs`). Relaxing any of the `12` security-sensitive settings (`require_four_eyes=false`, `require_mfa=false`, or the `10` security-sensitive Tier-3 numeric fields: increasing any of the `9` security TTLs/timeouts or lowering `audit_retention_days`) requires Step-Up (`settings.security_downgrade`) + 4-Eyes when enabled; `approval_ttl_secs` & `playbook_default_cooldown_secs` are operational (`downgradeOn: 'none'`).

---

## 1. `auth` — Authentication, OIDC SSO, Refresh Rotation, Lockout, TOTP & Last-Admin Guard

- **State Machines & Legal Transitions**:
  - **Login, OIDC SSO, Lockout & `/me` Membership Resolution**: `/api/v1/auth/{login,login/mfa,refresh,logout,me}` resolve active workspace membership directly from `workspace_members` in PostgreSQL (`403 FORBIDDEN` when a user has zero memberships; Argon2id runs via `tokio::task::spawn_blocking` under concurrency semaphore; `/me` scopes `profile.workspaces` when called with a workspace-scoped API key). Login reserves an attempt slot (`lockout.rs`: `>= 5` failures -> `15m` `users.locked_until`) and enforces `UNLOGGED` `auth_rate_limits`. PKCE OIDC SSO (`/api/v1/auth/oidc/{providers,{provider}/{start,callback}}`) links `user_identities` (`issuer`, `subject`). JWTs support asymmetric `EdDSA` (`JWT_SIGNING_KEY_PEM` / `JWT_VERIFYING_KEYS_JSON`) + `HS256` fallback; scoped API keys support `max_role` & `allowed_cidrs`.
  - **Refresh Rotation, Reuse Detection & Distributed HA WS/PTY Fencing**: `active_refresh -> rotated` (`revoked_at = now()`, new row inserted). Presenting any previously revoked `refresh` token hash **immediately revokes all active `'refresh'` rows** for `(user_id, workspace_id)` and inserts a critical `audit_events` row. Both interactive JWT sessions and API keys bind `AuthUser::ws_session_id()` into `ActiveWsRegistry`; session/API-key/member/host-shell/cert revocation triggers local stream cancellation + `SystemEvent` broadcast; `spawn_ws_revocation_listener` reconciles `RecvError::Lagged` against PG16; `DELETE /api/v1/sessions/terminals/{stream_id}` fans out `:8081 POST /internal/ws/terminate` across active and draining HA peers (`503` fail-closed if unreachable when not found locally); and active Log/PTY/Exec relays fence against PG16 every **`15s`**.
  - **TOTP Enrollment, Session Enforcement & Anti-Replay**: `/api/v1/auth/totp/{enroll,verify}` require interactive user session JWTs (`session_id.is_some()`) and reject API-key / non-session callers with `403 FORBIDDEN`. `totp_enabled` remains `false` (pending) until `/api/v1/auth/totp/verify` validates a live 6-digit code and writes `recovery_codes_hash JSONB`. Every verification checks `step > COALESCE(users.totp_last_step, -1)` and updates `users.totp_last_step` atomically to block `30s` replay.
  - **Last-Admin Protection**: Deleting or demoting a `workspace_members` row with `role = 'admin'` runs `SELECT ... FOR UPDATE` on workspace admins and rejects with `409 CONFLICT` if `count <= 1`.
- **Gherkin Acceptance Criteria**:
  - *Given* a previously rotated refresh cookie, *When* a client replays `POST /api/v1/auth/refresh`, *Then* `control-plane` returns `401`, revokes all active `'refresh'` sessions for `(user_id, workspace_id)`, and writes a critical `audit_events` row.
  - *Given* a workspace with one `admin`, *When* that admin attempts self-demotion or removal, *Then* `SELECT ... FOR UPDATE` locks the admin set and returns `409 CONFLICT`.
- **Anti-Toy Red Flags**: In-transaction plaintext JWT/TOTP logging, accepting `alg=none`, omitting `spawn_blocking` on Argon2id, or allowing TOTP code reuse within the same 30s window.

---

## 2. `inventory` — Nodes, Outbound Tunnel Hub, mTLS PKI/CRL, HA Mesh & Clusters

- **State Machines & Legal Transitions**:
  - **Node Lifecycle (`nodes.status`), `30s` CRL Fencing & Atomic Edge mTLS Commit**: `POST /api/v1/hosts/enroll-tokens` (Step-Up) mints `k8se_` tokens (`ENROLL_TOKEN_TTL_SECS=900` default, workspace-overridable, `enroll_tokens`), `POST /api/v1/agents/enroll` signs ECDSA P-256 SPIFFE leaf certs (`node_certificates`), and `/api/v1/agents/renew` rotates at `AGENT_MTLS_RENEW_RATIO_PCT=50`% TTL; `k8s-agent/src/mtls.rs` commits bundles atomically via `staging/READY -> backup/READY -> staging/COMMITTING` with non-symlink checks and startup roll-forward/rollback. `POST /api/v1/agents/tokens` supports legacy `k8sa_` pending `'offline'` rows (`agent_token_hash`). Tunnel handshake (`:8443` direct mTLS or fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off` default behind `TRUSTED_PROXY_CIDRS` + PG CRL check) transitions `offline -> online | degraded`, runs a **`30s`** PG16 node-existence & CRL fence (`tunnel_session.rs`), and `45s` missed heartbeat transitions `online | degraded -> offline` **while preserving `last_heartbeat_at`**. `POST /api/v1/hosts/{id}/revoke-cert` revokes `node_certificates` and evicts active tunnels across replicas (`node_tunnel_routes` + `:8081` mesh).
  - **Duplicate Tunnel Conflict**: A second live WSS connection presenting an already-connected `node_id` is rejected with `409 TUNNEL_ALREADY_ACTIVE` without silently hijacking the active tunnel (or fenced by monotonic `tunnel_generation_seq` in `HA_MODE=cluster`).
  - **Cluster Lifecycle (`clusters.status`)**: `unknown -> healthy | degraded | unreachable` via `10s` background probe or `POST /api/v1/clusters/{id}/test` (`800 ms` dial timeout; supports `kubeconfig` and `eks_sts`). Transitioning to `unreachable` **MUST NOT** unlink `nodes.cluster_id` or fabricate `node_count = 0`.
  - **Triple-Gated Host PTY & Fail-Closed Agent Policies**: `AGENT_ENABLE_HOST_SHELL=false` by default AND `nodes.host_shell_approved=false` by default (`PATCH /api/v1/hosts/{id}/shell-approval`); `GET /api/v1/hosts/{id}/pty` fails with `403 HOST_SHELL_DISABLED` unless both host env and DB node approval are `true` AND `admin` presents `30s` `X-Step-Up-Token` (plus optional `.cast.gz.enc` S3 recording). `AGENT_ALLOWED_VOLUME_ROOTS`, `AGENT_ALLOWED_LOCAL_NFS_ROOTS`, and `AGENT_ALLOWED_SYSTEMD_UNITS` default empty (fail-closed).
- **Gherkin Acceptance Criteria**:
  - *Given* an online edge node whose tunnel drops for `> 45s`, *When* the heartbeat monitor sweeps, *Then* `nodes.status` becomes `'offline'` and `last_heartbeat_at` keeps its exact last ping timestamp.
  - *Given* an unreachable K8s cluster with 3 linked nodes, *When* the `10s` probe times out at `800 ms`, *Then* `clusters.status` becomes `'unreachable'`, `checked_at` updates, and all 3 `nodes.cluster_id` links remain intact.
- **Anti-Toy Red Flags**: Masking `401`/timeout as `healthy`, wiping `last_heartbeat_at`, trusting forwarded mTLS headers when `AGENT_MTLS_PROXY_HEADER_MODE=off`, or spawning inbound TCP listeners on edge agents.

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
  - **Lock-Free `/readyz`, `SIGTERM` Drain & Fail-Closed `/metrics`**: A background Tokio loop (`READINESS_PROBE_INTERVAL_SECS=10` default; dynamic stale threshold `max(interval * 3, 30s)`) probes PostgreSQL 16 + Tunnel Hub and updates a lock-free watch snapshot; `GET /readyz` reads memory without blocking per HTTP call and returns `503` while `draining` (`DRAIN_READY_GRACE_SECS=25`, `DRAIN_TUNNEL_STAGGER_SECS=5`). `GET /metrics` fails closed (`401`) unless presenting `Bearer <METRICS_SCRAPE_TOKEN>` (or explicit `METRICS_PUBLIC_ALLOW=true`).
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
  - **SSRF Egress Guard & Dynamic SLO Settings**: `NotifierClient::from_config` consumes `AppConfig` directly (no hidden `env` reads or `::default()` wiring; `TELEGRAM_API_BASE_URL` must be `https://` unless compiled with `test-support`). Outbound Webhook and Telegram dispatchers validate resolved DNS IPs against private/loopback/link-local CIDRs (unless matched by `ALLOW_PRIVATE_WEBHOOK_CIDRS`), pin the validated IP at connect time, and disable redirects (`redirect::Policy::none()`). `GET /api/v1/alerts/slos` uses workspace `slo_target_pct` and `slo_window_days` (`GET/PUT /api/v1/settings`, falling back to `AppConfig.slo` `99.9` / `30`).
- **Gherkin Acceptance Criteria**:
  - *Given* a rule with `window_secs = 60` and a single `15s` CPU spike, *When* the evaluator ticks, *Then* no incident is created until `60s` of sustained breach.
  - *Given* an incident in `resolved` status, *When* a client attempts to transition it back to `open` or `acknowledged`, *Then* the API rejects with `409 CONFLICT`.
- **Anti-Toy Red Flags**: Auto-resolving incidents silently without `resolved_at`, following HTTP `302` redirects to `169.254.169.254`, or creating duplicate open rows every `15s`.

---

## 7. `backups` — Secret Refs, `X25519` Streaming, S3 Auditor Verify & Stage 3 `M1` Multi-DB DR

- **LIVE on `HEAD` (Stage 1 Baseline)**:
  - **2 Drivers (`postgres`, `volume_dir`), Fail-Closed Jails, `env:*` & Shared `common::s3`**: Policies reference Agent-Local secrets via `env:*` (`/etc/k8s-agent/secrets.env` `0600`) passed via `PGPASSWORD` (zero credentials in `argv`/`cmdline`), while `volume_dir` and `local_nfs` enforce fail-closed `AGENT_ALLOWED_VOLUME_ROOTS` / `AGENT_ALLOWED_LOCAL_NFS_ROOTS` (empty default = rejected). Both crates share `common::s3` (`aws_pct_encode`, `validate_s3_key`, `parse_s3_uri_parts`, `build_s3_object_url`); `S3AuditorClient` and `sigv4` reject userinfo/query/fragment and enforce `https://` when signing/constructing S3 operations unless `test-support` is enabled.
  - **Zero-Knowledge Stream, WORM Guard & Synchronous Verify/Restore**: `k8s-agent` pipes `64 KB` chunks through `zstd -> AES-256-GCM (ephemeral DEK) -> X25519 public-key wrap` + `sha256_manifest` without holding the offline `X25519` private key. `/trigger` and `/restore` return synchronous `200 OK`, `/verify` uses `control-plane` Read-Only S3 Auditor (`s3:HeadObject` / range `s3:GetObject`) or `local_nfs`, `backup_runs.status` supports `'archived'` (`0006`), `backup_runs.policy_id` enforces `ON DELETE RESTRICT` (`0008` WORM guard), `backups/s3_auditor.rs` caps pre-signed `GET` URLs at `MAX_BACKUP_PRESIGN_SECS = 3600` (`backups/restore.rs` requests `300s` on `HEAD`), and live restores honor 4-Eyes when enabled.
- **Stage 3 `M1` Extensions `(Stage 3 M1 Target — migration 0009+, superseding Phase 2.1, PENDING)`**:
  - **5 Drivers & Dual Transport (`T017`–`T019`)**: Adds `mysql`, `mongodb`, and `valkey` over Host CLI or `docker:<container>/...` `bollard` Exec (`MYSQL_PWD`, `REDISCLI_AUTH`, ephemeral `0600` Mongo YAML config + `upload_to_container` cleanup guard, or `MONGODB_URI` env + `mongosh --nodb --quiet` stdin JS), `#[cfg(unix)]` `rustix::fs::statvfs` disk guard (`< max(min_free_bytes, 1 GiB)` or `>= 92%` fails `phase = 'preflight'`), `bwlimit_kbps` token-bucket throttling, replica-lag checks (`max_replica_lag_secs`), and pure-Rust Valkey RDB CRC-64/Jones (`0xad93d23594c935a9`) + AOF-aware stop-swap `.pre-restore.<run_id>/` rollback (`15s` `PING`).
  - **Async `202`, Progress Leases, 3-Layer DR, GFS & Failure Alerts (`T020`)**: Converts `/trigger`, `/restore`, and new `/rollback` to async `202 Accepted`; adds `FrameKind::BackupProgress = 8` lease renewal (`locked_until`), pre-signed `GET` TTL `policy.timeout_secs.clamp(300, 3600)`, automatic `pre_restore` snapshots + `effective_target_path_or_db` / `effective_secret_ref` rollback, `auto_verify` stamping `verified_at`, GFS retention, and deduplicated Critical incident alerts (`rule_id = NULL`, `backup_policy_failed:<policy_id>`) auto-resolved on recovery.
- **Gherkin Acceptance Criteria**:
  - *Given* `POST /api/v1/backups/runs/{id}/verify`, *When* `control-plane` audits an `s3_worm` run (`LIVE on HEAD`), *Then* it executes `HEAD`/`GET` via `S3AuditorClient` while edge agents retain strictly Write-Only credentials.
  - *Given* `(Stage 3 M1 Target — migration 0009+, superseding Phase 2.1)` a `valkey` live restore where `PING` fails within `15s`, or a tar traversal / disk below `min_free_bytes`, *When* executed, *Then* Valkey restores `.pre-restore.<run_id>/` (`phase = 'rolled_back'`) and failed scheduled runs open a deduplicated `backup_policy_failed:<policy_id>` incident.
- **Anti-Toy Red Flags**: Passing DB passwords on CLI flags, skipping Step-Up TOTP on restore/rollback, granting `s3:DeleteObject` to agents, leaving `AGENT_ALLOWED_VOLUME_ROOTS` fail-open, or skipping `pre_restore` / CRC-64 / auto-rollback guarantees in Stage 3 `M1`.

---

## 8. `automation` — Pre-Approved Playbooks & Typed Command Guard

- **State Machines & Legal Transitions**:
  - **Eligibility & Cooldown**: Scheduled/event playbooks claim via `FOR UPDATE SKIP LOCKED` ONLY when `enabled = true`, `pre_approved = true`, and `(last_triggered_at IS NULL OR now() - last_triggered_at >= cooldown)`.
  - **Closed Compiled Allowlist**: `automation_playbooks.compiled_command` deserializes with `#[serde(deny_unknown_fields)]` directly into `crates/common::AgentCommand` AND **explicitly forbids** `OpenHostPty`, `RunRestore`, and `DrainNode` variants inside automated playbooks.
- **Gherkin Acceptance Criteria**:
  - *Given* a playbook JSON payload containing `"OpenHostPty"`, `"RunRestore"`, `"DrainNode"`, or an unknown field, *When* validated on `POST /api/v1/automation/playbooks`, *Then* Axum rejects it with `400 INVALID_INPUT` via `#[serde(deny_unknown_fields)]` and policy checks.
  - *Given* a playbook triggered `10s` ago with a `300s` cooldown, *When* a duplicate incident fires, *Then* the cooldown guard suppresses execution and avoids an infinite restart loop.
- **Anti-Toy Red Flags**: Executing shell strings (`sh -c`), running unapproved playbooks (`pre_approved = false`), or allowing `automation` to bypass `30s` Step-Up TOTP on `DrainNode` / `RunRestore` / `OpenHostPty`.
