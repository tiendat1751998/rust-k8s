# API Contracts — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Control Plane (`crates/control-plane :8080`, `rust-embed` Vue 3 SPA; dev `:3000`), Edge Agent (`crates/k8s-agent 127.0.0.1:9100`), Shared Wire Types (`crates/common`).
> Grounded against [architecture.md](./architecture.md), [database-schema.md](./database-schema.md), and [coding-standards.md](./coding-standards.md).

---

## 1. Transport, Base URLs & Scope

- **Control Plane HTTP/WS**: `http(s)://<control-plane-host>:8080/api/v1/*`
- **Agent Local Loopback**: `http://127.0.0.1:9100/{healthz,metrics}` (strictly `127.0.0.1`; zero public/LAN listening ports on managed nodes).
- **8 Backend Domain Modules** (`crates/control-plane`): `auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`.
- **14 PostgreSQL 16 Core Tables**: `workspaces`, `users`, `workspace_members`, `auth_sessions`, `clusters`, `nodes`, `node_metrics_raw`, `node_metrics_1m`, `alert_rules`, `incidents`, `backup_policies`, `backup_runs`, `automation_playbooks`, `audit_events`.

---

## 2. Standard Headers, Envelopes & Pagination

### Required & Contextual Headers
| Header | Required | Default / Semantics |
| :--- | :--- | :--- |
| `Authorization` | Yes (`/api/v1/*`, except `/auth/login`, `/auth/refresh`, `/agents/tunnel` handshake) | `Bearer <short-lived-jwt>` (`15m` TTL) or `Bearer <api_key>` (`auth_sessions`) |
| `X-Workspace-Id` | Required on tenant routes | Explicit UUID (zero silent fallback to `00000000-0000-0000-0000-000000000001`; missing or blank header fails fast with `400 INVALID_INPUT`). Scoped API keys validate against their bound `workspace_id`. Verified against `workspace_members`, then applied via `SELECT set_config('app.workspace_id', $1, true)`. |
| `X-Step-Up-Token` | Conditional (`403 STEP_UP_REQUIRED` if missing) | Single-use `30s` TOTP verification token (`totp_verified_at` window) required for `Restore Backup`, `Rollback Backup`, `Delete Cluster/Node`, `Drain Node`, and `Host PTY`. |
| `X-Request-Id` | Optional | Client UUID echoed back; generated server-side if omitted. |

### Success Response Envelope
```json
{
  "data": { "...": "..." },
  "meta": {
    "request_id": "01935a7b-4f10-7000-8000-000000000042",
    "next_cursor": "eyJpZCI6IjAxOTM1YTdiIn0=",
    "has_more": true,
    "limit": 50
  }
}
```
- **Cursor/Limit Pagination**: Query params `?cursor=<opaque_base64>&limit=<1..100>`.
  - Default `limit = 50`; **hard ceiling `limit <= 100`** (see [coding-standards.md](./coding-standards.md)). Requests with `limit < 1` or `limit > 100` fail fast with `400 INVALID_INPUT`.

### Sanitized Error Envelope
Axum `AppError` implements `IntoResponse`; internal SQLx/filesystem causes are logged via `tracing::error!` and NEVER exposed (see [coding-standards.md](./coding-standards.md)):
```json
{
  "error": {
    "code": "STEP_UP_REQUIRED",
    "message": "Fresh 30s TOTP verification required for this operation.",
    "request_id": "01935a7b-4f10-7000-8000-000000000042",
    "details": { "action": "restore_backup" }
  }
}
```
| HTTP Status | Canonical `error.code` | Retryable |
| :--- | :--- | :--- |
| `400` | `INVALID_INPUT`, `INVALID_CURSOR` | No |
| `401` | `UNAUTHORIZED`, `TOKEN_EXPIRED`, `MFA_REQUIRED` | Re-auth |
| `403` | `FORBIDDEN`, `STEP_UP_REQUIRED`, `HOST_SHELL_DISABLED` | After step-up |
| `404` | `NOT_FOUND` | No |
| `409` | `CONFLICT`, `TUNNEL_ALREADY_ACTIVE` | No |
| `429` | `RATE_LIMITED` | After `Retry-After` |
| `502`/`504` | `AGENT_UNREACHABLE`, `UPSTREAM_TIMEOUT` | Yes (backoff) |
| `500` | `INTERNAL_ERROR` | No |

---

## 3. Unauthenticated Probes (Zero Per-Request Blocking)

| Endpoint | Behavior & Payload | SLA |
| :--- | :--- | :--- |
| `GET /healthz` | Process event-loop liveness only (`200 OK`). Zero DB or network calls. `{"status":"ok","service":"control-plane","version":"0.1.0"}` | `< 1 ms` p50 / `< 5 ms` p99 |
| `GET /readyz` | Reads lock-free watch snapshot updated by a background Tokio probe loop (`READINESS_PROBE_INTERVAL_SECS=10` default; dynamic stale cutoff `max(interval * 3, 30s)`, checking `postgres` + `tunnel_hub`). Zero per-request DB blocking. Returns `200` or `503`. | `< 1 ms` p50 / `< 5 ms` p99 |
| `GET /metrics` | Prometheus text exposition (`crates/control-plane` on `:8080`, `crates/k8s-agent` on `127.0.0.1:9100`). | `< 5 ms` |

Example `/readyz` response:
```json
{
  "status": "ready",
  "checks": { "postgres": "ok", "tunnel_hub": "ok" },
  "checked_at": "2026-11-23T08:30:00Z",
  "stale": false
}
```

---

## 4. Nine Canonical `/api/v1/*` Route Groups

### Group 1 — `auth` (`auth` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/login` | Public | Verify email + Argon2id password; resolves active workspace from `workspace_members` in PostgreSQL (`403 FORBIDDEN` if zero memberships); returns JWT+Refresh or `mfa_challenge_token`. |
| `POST` | `/api/v1/auth/login/mfa` | `mfa_challenge` | Verify 6-digit TOTP or recovery code; resolves workspace from `workspace_members` (`403 FORBIDDEN` if none); issues JWT + rotating refresh cookie. |
| `POST` | `/api/v1/auth/refresh` | Refresh Cookie | Constant-time SHA-256 session lookup + atomic token rotation in `auth_sessions` using DB-bound `workspace_id`. |
| `POST` | `/api/v1/auth/logout` | Any auth | Revoke `auth_sessions` row (`revoked_at = now()`) & clear refresh cookie (`APP_COOKIE_SECURE`-aware). |
| `GET` | `/api/v1/auth/me` | Any auth | Current user profile, active workspace resolved from DB (`workspace_members`) or explicit `X-Workspace-Id`, role (`admin|operator|viewer`), TOTP status; scoped API keys narrow `profile.workspaces` strictly to the key's bound workspace. |
| `POST` | `/api/v1/auth/totp/enroll` | Session auth only | Generate encrypted `totp_secret_enc` (`otpauth://`) + hashed recovery codes. Scoped API keys / non-session callers fail with `403 FORBIDDEN`. |
| `POST` | `/api/v1/auth/totp/verify` | Session auth only | Confirm TOTP enrollment or disable (`password + totp_code`). Scoped API keys / non-session callers fail with `403 FORBIDDEN`. |
| `POST` | `/api/v1/auth/step-up` | Any auth | Verify fresh 6-digit TOTP; stamps `totp_verified_at` and issues **`30s`** `X-Step-Up-Token`. |
| `POST` | `/api/v1/auth/ws-ticket` | Any auth | Issue single-use `30s` WebSocket ticket (prevents JWT in URL logs). |
| `GET` | `/api/v1/auth/api-keys` | `admin` | List workspace-scoped API keys (`auth_sessions` `token_kind = 'api_key'`, masked metadata only). |
| `POST` | `/api/v1/auth/api-keys` | `admin` | Issue scoped API key (`label`, `expires_at`); returns secret **once**, stores `SHA-256(token)`. |
| `DELETE` | `/api/v1/auth/api-keys/{id}` | `admin` | Revoke scoped API key (`revoked_at = now()`). |

### Group 2 — `agents/tunnel` (`inventory` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/agents/tunnel` | Agent Token (WSS) | Outbound Keep-Alive WSS/TLS tunnel carrying multiplexed `TunnelFrame` RPCs. |
| `POST` | `/api/v1/agents/tokens` | `admin` | Issue single-use node enrollment token for `{"hostname": "...", "runtime_kind": "bare_metal\|docker\|docker_swarm\|kubernetes", "cluster_id": null}`; creates the pending `'offline'` row in `nodes` with SHA-256 `agent_token_hash`. |
| `GET` | `/api/v1/agents` | `viewer+` | List active tunnel sessions, runtime kind (`bare_metal|docker|docker_swarm|kubernetes`), RTT, `dropped_logs_total`. |

### Group 3 — `hosts` & `clusters` (`inventory` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/hosts` | `viewer+` | Cursor list of `nodes`; filter by `status` (`online|degraded|offline`), `runtime_kind`, `q`. |
| `GET` | `/api/v1/hosts/{id}` | `viewer+` | Node hardware metadata, `os_arch`, `agent_version`, `last_heartbeat_at`, `checked_at`. |
| `POST` | `/api/v1/hosts/{id}/drain` | `operator+` + **Step-Up 30s** | Cordon/drain K8s (`kube-rs`) or Swarm node via typed `AgentCommand`. |
| `DELETE` | `/api/v1/hosts/{id}` | `admin` + **Step-Up 30s** | Revoke agent tunnel and remove `nodes` row from workspace. |
| `GET` | `/api/v1/hosts/{id}/pty` | `admin` + **Step-Up 30s** (WS) | Interactive host PTY; fails `403 HOST_SHELL_DISABLED` unless `AGENT_ENABLE_HOST_SHELL=true`. |
| `GET`/`POST` | `/api/v1/clusters` | `viewer+` / `admin` | List or register `kubernetes` / `docker_swarm` clusters (`kubeconfig_enc` encrypted AES-256-GCM). |
| `POST` | `/api/v1/clusters/{id}/test` | `operator+` | Direct LAN `:6443` / Swarm probe (`800 ms` dial timeout, `5s` deadline), stamps `checked_at`. |
| `DELETE` | `/api/v1/clusters/{id}` | `admin` + **Step-Up 30s** | Remove cluster registration and encrypted credentials. |

### Group 4 — `workloads` (`workloads` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/workloads` | `viewer+` | Unified cursor list across K8s (`Option<kube::Client>` `:6443`) & Docker/Swarm (`bollard` via tunnel). |
| `GET` | `/api/v1/workloads/{runtime}/{id}` | `viewer+` | Inspect workload spec, conditions, endpoints, and sanitized YAML/JSON. |
| `POST` | `/api/v1/workloads/{runtime}/{id}/scale` | `operator+` | Scale K8s Deployment or Docker Swarm service (`0..500`). |
| `POST` | `/api/v1/workloads/{runtime}/{id}/restart` | `operator+` | Rolling restart (K8s) or Docker container restart via `AgentCommand`. |
| `POST` | `/api/v1/workloads/k8s/{id}/rollback` | `operator+` | Roll back K8s Deployment to target `revision`. |
| `POST` | `/api/v1/workloads/k8s/apply` | `operator+` | Apply validated K8s YAML manifest (`800 ms` dial fail-fast). |
| `GET` | `/api/v1/workloads/k8s/pods/{ns}/{pod}/logs` | `viewer+` (SSE) | Direct LAN K8s Pod log SSE stream via `kube-rs`. |
| `GET` | `/api/v1/workloads/{runtime}/{id}/exec` | `operator+` (WS) | Interactive Pod (`kube-rs`) or Container (`bollard` + `TunnelFrame`) exec WebSocket. |

### Group 5 — `metrics` (`telemetry` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/metrics/overview` | `viewer+` | Workspace fleet summary (online/total nodes, CPU/RAM/disk totals, recent trends, `checked_at`; offline nodes render `--`). |
| `GET` | `/api/v1/metrics/nodes/{id}` | `viewer+` | Time-series query (`range=15m|1h|6h|24h|7d|30d`); routes `<= 6h` to `node_metrics_raw`, `> 6h` to `node_metrics_1m`. |

### Group 6 — `logs` (`logs` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/logs/query` | `viewer+` | Query agent `4 MiB` circular byte slab (`memchr::memmem` `8 KB` reverse scan), `limit <= 100`. |
| `GET` | `/api/v1/logs/histogram` | `viewer+` | Time-bucketed log counts (`ERROR`, `WARN`, `INFO`) from agent ring window. |
| `GET` | `/api/v1/logs/stream` | `viewer+` (WS) | Real-time `100 ms` micro-batched tail (`<= 200` lines/batch), scrubbed by `InStreamRedactor` + `[repeated xN]`. |

### Group 7 — `alerts` & `incidents` (`alerts` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/alerts/rules` (`/{id}`) | `viewer+` / `operator+` | Manage `alert_rules` (`window_secs` validated `15..=86400` at API boundary, `severity IN ('info','warning','critical')`, `silenced_until`, `notify_channels`). |
| `GET` | `/api/v1/alerts/slos` | `viewer+` | Error-budget & availability rollups (`SloSummary[]`: `{ target_id, target_pct, window_days, actual_pct, error_budget_remaining_pct, measured_samples }`) computed from `incidents` + `node_metrics_1m` using effective workspace `slo_target_pct` and `slo_window_days` (`workspaces.settings` overriding `AppConfig` `SLO_DEFAULT_TARGET_PCT=99.9` / `SLO_WINDOW_DAYS=30`). |
| `GET` | `/api/v1/incidents` (`/{id}`) | `viewer+` | Cursor-paginated `incidents` filtered by `status` (`open|acknowledged|resolved`), `severity`. |
| `POST` | `/api/v1/incidents/{id}/{ack,resolve}` | `operator+` | Transition `incidents.status` (`open -> acknowledged -> resolved`) + `audit_events` entry. |

### Group 8 — `backups` (`backups` module)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/backups/policies` (`/{id}`) | `viewer+` / `admin` | **LIVE on `HEAD`**: CRUD `backup_policies` (`driver IN ('postgres','volume_dir')`, `secret_ref LIKE 'env:%'`, `dest_kind IN ('s3_worm','local_nfs')`, `retention_count`). **`(Phase 2.1 Target: T017–T022)`**: adds `mysql`, `mongodb`, `valkey`, `timeout_secs`, `bwlimit_kbps`, `auto_verify`, `retention_policy`, `driver_options`, and `docker:<container>/...` / `[systemd:<unit>:]...` targets. |
| `POST` | `/api/v1/backups/policies/{id}/trigger` | `operator+` | **LIVE on `HEAD`**: Synchronous `200 OK` `ApiEnvelope<BackupRunDto>` awaiting `AgentCommand::RunBackup`. **`(Phase 2.1 Target: T020)`**: async **`202 Accepted`** `ApiEnvelope<BackupRunDto>` (`status = 'queued'`, `phase = 'queued'`). |
| `GET` | `/api/v1/backups/runs` (`/{id}`) | `viewer+` | **LIVE on `HEAD`**: Cursor ledger of `backup_runs` (`trigger_kind IN ('cron','manual','verify','restore')`, `status IN ('queued','running','succeeded','failed')`, `artifact_uri`, `sha256_manifest`, `bytes_*`). **`(Phase 2.1 Target: T017/T020)`**: adds `pre_restore`, `phase`, `progress_bytes`, `throughput_bps`, `verified_at`, `source_run_id`, `pre_restore_run_id`, `run_metadata`. |
| `POST` | `/api/v1/backups/runs/{id}/verify` | `operator+` | **LIVE on `HEAD`**: `control-plane` uses dedicated read-only S3 auditor credential (`S3_AUDITOR_ACCESS_KEY_ID` + `S3_AUDITOR_SECRET_ACCESS_KEY` + mandatory `S3_AUDITOR_REGION`, validated via shared `common::s3`) or `local_nfs` reader to verify object lock, `X25519` header, and `sha256_manifest`. **`(Phase 2.1 Target: T020)`**: stamps `verified_at` and runs `auto_verify`. |
| `POST` | `/api/v1/backups/runs/{id}/restore` | `admin` + **Step-Up 30s** | **LIVE on `HEAD`**: Synchronous `200 OK` `ApiEnvelope<RestoreRunResponse>` (`{ run, dry_run, message, detail }`) using single-object pre-signed S3 `GET` URL (`<= 300s` in `s3_sigv4.rs:90`). **`(Phase 2.1 Target: T020)`**: async **`202 Accepted`**, `target_node_id`, `target_path_or_db_override`, `create_pre_restore_snapshot`, and presigned TTL `policy.timeout_secs.clamp(300, 3600)`. |
| `POST` | `/api/v1/backups/runs/{id}/rollback` | `admin` + **Step-Up 30s** | **`(Phase 2.1 Target: T020 — not yet mounted on HEAD)`**: Returns **`202 Accepted`** `ApiEnvelope<RestoreRunResponse>`; restores linked `pre_restore_run_id` (`trigger_kind = 'pre_restore'`) onto persisted `effective_target_path_or_db` & `effective_secret_ref`. |
| `GET` | `/api/v1/backups/storage/summary` | `viewer+` | **`(Phase 2.1 Target: T020 — not yet mounted on HEAD)`**: Aggregated storage telemetry per `dest_kind` (`s3_worm`, `local_nfs`): compressed bytes, snapshot counts, verified ratio, and `last_verified_at`. |

### Group 9 — `automation` & `settings`/`audit` (`automation` & `auth` modules)
| Method | Path | Role Gate | Description |
| :--- | :--- | :--- | :--- |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/v1/automation/playbooks` (`/{id}`) | `viewer+` / `admin` | Manage `automation_playbooks` (`trigger_kind IN ('incident','node_offline','cron')`, typed `compiled_command`). |
| `POST` | `/api/v1/automation/playbooks/{id}/trigger` | `operator+` | Execute typed `AgentCommand` playbook on target node and record in `audit_events`. |
| `GET`/`PUT` | `/api/v1/settings` | `admin` | Manage `workspaces.settings` JSONB (retention, raw 32-byte `X25519` backup public key, `slo_target_pct` in `(0.0, 100.0]`, `slo_window_days` in `1..=365`, Webhook & Telegram channels). |
| `POST` | `/api/v1/settings/channels/test` | `admin` | Send synthetic test alert to configured Webhook or Telegram bot channel. |
| `GET`/`POST`/`PATCH`/`DELETE` | `/api/v1/workspaces/members` (`/{user_id}`) | `admin` | Manage `workspace_members` RBAC (`admin`, `operator`, `viewer`) & workspace `api_key` tokens. |
| `GET` | `/api/v1/audit` | `admin` | Cursor-paginated immutable `audit_events` (`actor_user_id`, `action`, `target_type`, `metadata`, `occurred_at`). |

---

## 5. WebSocket & Multiplexed `TunnelFrame` Contracts

- **Log Stream `100 ms` Batch (`/api/v1/logs/stream`)**: Emits `{"type":"log_batch","seq":1042,"dropped":0,"items":[{"ts":"...","node":"edge-01","source":"docker:api","level":"WARN","line":"... [REDACTED]"}]}` every **`100 ms`** or **`200` lines**, whichever comes first.
- **Exec & Step-Up Host PTY WS**: Client sends `{"type":"stdin","data_b64":"..."}` / `{"type":"resize","cols":120,"rows":36}`; server emits `stdout`/`stderr`/`exit`. Idle timeouts: `15m` (Exec), `30m` max (`Host PTY`).
- **`crates/common::TunnelFrame` (`/api/v1/agents/tunnel`)**: **LIVE on `HEAD`**: Multiplexes `Heartbeat = 1` (`15s` Ping/Pong, `45s` offline timeout), `MetricsBatch = 2`, `LogBatch = 3`, `RpcRequest = 4`, `RpcResponse = 5`, `StreamData = 6`, and `StreamClose = 7` (`<= 1 MiB` frame cap). **`(Phase 2.1 Target: T017/T020)`**: adds `BackupProgress = 8` (`BackupProgressFrame { run_id, phase, bytes_processed, throughput_bps, log_line }` scrubbed by `InStreamRedactor`, renewing `backup_policies.locked_until`).
