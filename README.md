# k8sagents-rust — Zero-SSH Infrastructure Control Plane

Self-hosted infrastructure control plane and ultra-lightweight edge agent for bare-metal Linux hosts, Docker (Standalone & Swarm), and Kubernetes clusters (designed for 1–200 nodes).

> **Operational Runbook**: For step-by-step installation, PostgreSQL least-privilege provisioning, TLS/systemd hardening, and 3 AM troubleshooting, see [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

---

## Architecture (Cargo Workspace, Rust 2024)

```
crates/
├── common/          # Shared DTOs, ID newtypes (WorkspaceId, NodeId, ClusterId, UserId),
│                    # TunnelFrame / AgentCommand / AgentResponse codecs, InStreamRedactor, common::s3
├── control-plane/   # Central Axum (:8080) API, SQLx PostgreSQL 16 (14 core tables + RLS),
│                    # Outbound WSS Tunnel Hub, kube-rs direct LAN client, embedded Vue 3 SPA (rust-embed)
└── k8s-agent/       # Static musl Linux daemon (< 20 MiB RSS target), zero public inbound ports,
                     # loopback health on 127.0.0.1:9100, persistent outbound WSS/TLS tunnel
frontend-vue/        # Vue 3 + TypeScript operational UI (embedded at compile time in release builds)
```

### Security & Zero-Fallback Tenant Isolation Model

- **Zero Public Inbound Agent Ports**: `k8s-agent` exposes only `127.0.0.1:9100` (`/healthz`) on loopback and initiates an outbound Keep-Alive `wss://` tunnel (`ws://` permitted strictly for loopback development) to `:8080/api/v1/agents/tunnel` using workspace-scoped enrollment tokens (`k8sa_<workspace_uuid>_<secret>`).
- **Host PTY Disabled by Default**: `AGENT_ENABLE_HOST_SHELL=false` by default; host shell access requires explicit host opt-in and TOTP step-up verification. Session-based user auth (`totp_enroll` / `totp_verify`) rejects API-key callers with `403 FORBIDDEN`.
- **PostgreSQL 16 RLS with Zero Silent Workspace Fallbacks**:
  - Tenant-scoped `/api/v1/*` routes and WebSocket streams require an explicit `X-Workspace-Id` header (or scoped API key binding) and return `400 INVALID_INPUT` when missing or blank—there is **no** runtime fallback to `00000000-0000-0000-0000-000000000001`.
  - Auth lifecycle endpoints (`/api/v1/auth/login`, `/login/mfa`, `/refresh`, `/logout`, `/me`) resolve active workspace membership directly from `workspace_members` in PostgreSQL (filtering `profile.workspaces` when authenticated via workspace-scoped API keys).
  - Every tenant query runs inside a transaction after `SELECT set_config('app.workspace_id', $1, true)` against a `NOBYPASSRLS` application role.
- **Zero-Knowledge Backups & S3 Least Privilege**:
  - Backups stream through one-way `X25519 + AES-256-GCM` encryption on the agent; only the raw 32-byte (64-hex or base64) X25519 **public key** is stored in workspace settings/policies, while the private recovery key stays strictly offline.
  - Edge hosts use write-only S3 IAM credentials (`s3:PutObject`, `s3:AbortMultipartUpload`, `s3:ListBucketMultipartUploads` only); `control-plane` uses separate read-only `S3_AUDITOR_*` IAM credentials (`s3:HeadObject`, range `s3:GetObject`) for backup verification and pre-signed restores.

---

## PostgreSQL 16 Least-Privilege Database Roles

Run SQLx migrations with a schema-owner role (`MIGRATOR_DATABASE_URL`) and run the HTTP/tunnel server with an unprivileged RLS-enforced role (`DATABASE_URL`):

| Role | Env Variable | Privileges | Purpose |
| :--- | :--- | :--- | :--- |
| `k8sagents_migrator` | `MIGRATOR_DATABASE_URL` | `NOSUPERUSER NOCREATEDB NOCREATEROLE`, owns target database/schema | Runs `sqlx migrate` / startup migrations only; optional in runtime env if migrations are applied separately |
| `app_user` | `DATABASE_URL` | `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE`, DML (`SELECT/INSERT/UPDATE/DELETE`) | Mandatory application pool role subject to PostgreSQL Row-Level Security |

---

## Environment Configuration Matrix

All runtime configuration is parsed at startup in `crates/control-plane/src/config/` and `crates/k8s-agent/src/config/` with fail-fast validation.

### Control Plane (`AppConfig` — `crates/control-plane/src/config/`)

#### Required in Production

| Variable | Validation / Format | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | Non-empty PostgreSQL DSN | Runtime `app_user` (`NOBYPASSRLS`) connection pool |
| `JWT_SECRET` | Non-empty, `>= 32` bytes | HS256 JWT signing/verification secret |
| `MASTER_ENCRYPTION_KEY` | Exactly 64 hex chars (32 bytes) | AES-256-GCM key encrypting TOTP secrets, notifier secrets, cluster credentials, and backup configs at rest |

#### Core Server, TLS Cookies, CORS & S3 Auditor

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `MIGRATOR_DATABASE_URL` | `None` (skips startup DDL) | Dedicated schema-owner DSN for startup `sqlx` migrations & upcoming partition pre-creation; when unset/blank, `control-plane` skips startup migrations & partition DDL (does NOT fall back to `DATABASE_URL`) |
| `CONTROL_PLANE_ADDR` | `0.0.0.0:8080` | Bind `SocketAddr` for HTTP/WS API and embedded SPA |
| `PUBLIC_CONTROL_PLANE_URL` | `None` | Public origin (`http(s)://` or `ws(s)://`) used to derive enrollment `wss://` tunnel URLs behind reverse proxies |
| `APP_COOKIE_SECURE` | `true` | Sets `Secure` flag on refresh cookie (`false` ONLY for plain-HTTP local dev) |
| `APP_HSTS_ENABLED` | `true` | Emits `Strict-Transport-Security` header (`false` ONLY for plain-HTTP local dev) |
| `APP_CORS_ORIGINS` | `""` (same-origin) | Comma-separated origin allowlist; `*` is rejected at startup |
| `RUST_LOG` | `info,control_plane=info` | `tracing-subscriber` env filter |
| `S3_AUDITOR_ACCESS_KEY_ID` | `None` | Optional read-only S3 IAM access key; must pair with `S3_AUDITOR_SECRET_ACCESS_KEY` and `S3_AUDITOR_REGION` |
| `S3_AUDITOR_SECRET_ACCESS_KEY` | `None` | Paired read-only S3 IAM secret key |
| `S3_AUDITOR_REGION` | `None` | **Mandatory** whenever `S3_AUDITOR_*` keys are configured (startup fails fast if omitted) |
| `S3_AUDITOR_ENDPOINT_URL` | `None` | Custom S3-compatible endpoint (clean URL checked at startup; userinfo/query/fragment rejected and `https://` enforced when constructing `S3AuditorClient` unless `test-support` is enabled) |
| `TELEGRAM_API_BASE_URL` | `https://api.telegram.org` | Telegram Bot API base (`https://` enforced at `AppConfig` startup unless built with `test-support`) |
| `ALLOW_PRIVATE_WEBHOOK_CIDRS` | `""` (empty) | Comma-separated IP/CIDR allowlist for private webhook targets (e.g. `10.0.0.0/8,192.168.0.0/16`); **NOT** a boolean (setting `false` fails startup `IpCidr::parse`) |

#### Bootstrap, Pools, JWT, Rate Limits, Retention, SLO & Background Intervals

| Group | Variables & Defaults |
| :--- | :--- |
| **Bootstrap** | `BOOTSTRAP_ADMIN_EMAIL` (opt), `BOOTSTRAP_ADMIN_PASSWORD` (req `>= 12` chars if email set), `BOOTSTRAP_ADMIN_NAME` (`Platform Administrator`), `BOOTSTRAP_WORKSPACE_SLUG` (`default`), `BOOTSTRAP_WORKSPACE_NAME` (`Default Workspace`) |
| **DB Pool** | `DB_POOL_MIN_CONNECTIONS` (`5`), `DB_POOL_MAX_CONNECTIONS` (`25`), `DB_POOL_ACQUIRE_TIMEOUT_SECS` (`3`), `DB_POOL_IDLE_TIMEOUT_SECS` (`600`), `DB_POOL_MAX_LIFETIME_SECS` (`1800`), `DB_MIGRATOR_MAX_CONNECTIONS` (`2`) |
| **Auth & JWT** | `JWT_ISSUER` (`k8sagents-control-plane`), `TOTP_ISSUER` (`k8sagents-rust`), `JWT_ACCESS_TTL_SECS` (`900`), `JWT_REFRESH_TTL_SECS` (`86400`), `JWT_REFRESH_REMEMBER_TTL_SECS` (`2592000`) |
| **Auth Rate Limits** | `AUTH_RATE_LIMIT_LOGIN_IP_MAX` (`20`), `AUTH_RATE_LIMIT_LOGIN_EMAIL_MAX` (`10`), `AUTH_RATE_LIMIT_MFA_MAX` (`6`), `AUTH_RATE_LIMIT_STEP_UP_MAX` (`6`), `AUTH_RATE_LIMIT_WINDOW_SECS` (`60`) |
| **Retention & Partitions** | `METRICS_RAW_RETENTION_DAYS` (`7`), `METRICS_1M_RETENTION_DAYS` (`90`), `AUDIT_RETENTION_DAYS` (`365`), `PARTITION_RAW_UPCOMING_DAYS` (`3`), `PARTITION_MONTHLY_UPCOMING_MONTHS` (`2`) |
| **SLO & HTTP Timeouts** | `SLO_DEFAULT_TARGET_PCT` (`99.9`), `SLO_WINDOW_DAYS` (`30`), `HTTP_REQUEST_TIMEOUT_SECS` (`15`), `HTTP_LONG_OPS_TIMEOUT_SECS` (`300`) |
| **Probes & Loops** | `READINESS_PROBE_INTERVAL_SECS` (`10`; stale cutoff = `max(interval * 3, 30s)`), `HEARTBEAT_PING_INTERVAL_SECS` (`15`), `HEARTBEAT_DEGRADED_AFTER_SECS` (`30`), `HEARTBEAT_OFFLINE_AFTER_SECS` (`45`), `METRICS_ROLLUP_INTERVAL_SECS` (`60`), `PARTITION_MAINTENANCE_INTERVAL_SECS` (`3600`), `ALERT_EVALUATION_INTERVAL_SECS` (`15`), `BACKUP_SCHEDULER_INTERVAL_SECS` (`30`), `AUTOMATION_RUNNER_INTERVAL_SECS` (`15`) |

### Edge Agent (`AgentConfig` — `crates/k8s-agent/src/config/`)

| Variable | Default | Notes |
| :--- | :--- | :--- |
| `CONTROL_PLANE_URL` | **Required** | `wss://.../api/v1/agents/tunnel` (`ws://` permitted strictly for loopback hosts) |
| `AGENT_AUTH_TOKEN` | **Required** | `k8sa_<workspace_uuid>_<secret>` enrollment token generated via `POST /api/v1/agents/tokens` |
| `AGENT_HEALTH_BIND` | `127.0.0.1:9100` | Must be a loopback `SocketAddr` (rejects non-loopback binds at startup) |
| `AGENT_ENABLE_HOST_SHELL` | `false` | Opt-in host PTY gate (off by default) |
| `AGENT_HOSTNAME` | Auto-detected | Fallback chain: `AGENT_HOSTNAME` -> `HOSTNAME` -> `COMPUTERNAME` -> `/proc/sys/kernel/hostname` -> `/etc/hostname` |
| `AGENT_SECRETS_ENV_PATH` | `/etc/k8s-agent/secrets.env` | Unix `0600` local env-file resolved for `env:<VAR>` backup DSN references |
| `AWS_ACCESS_KEY_ID` | `None` | Write-only S3 IAM key for streaming backups |
| `AWS_SECRET_ACCESS_KEY` | `None` | Paired S3 IAM secret key |
| `AWS_REGION` | `None` | **Mandatory** whenever `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` are set |
| `AWS_ENDPOINT_URL` | `None` | Optional custom S3 endpoint (`S3_ENDPOINT_URL` alias; userinfo/query/fragment rejected and `https://` enforced when signing S3 requests unless `test-support` is enabled) |
| `AGENT_LOG_PATHS` | `/var/log/syslog,/var/log/messages` | Comma-separated paths or `<source>=<path>` entries |
| `AGENT_DOCKER_SOCK` | `/var/run/docker.sock` | Docker Engine / Swarm socket path |
| `AGENT_PROC_ROOT` | `/proc` | Linux procfs mount root |
| `AGENT_ROOT_MOUNT` | `/` | Root filesystem mount for disk telemetry |
| `AGENT_OS_RELEASE_PATH` | `/etc/os-release` | Host OS identification file |
| `AGENT_OS_PAGE_SIZE` | Dynamic (`/proc/self/auxv`) | Power-of-two `>= 4096` override (default: Linux `/proc/self/auxv` `AT_PAGESZ`; non-Linux test builds: `4096`) |
| `AGENT_METRICS_INTERVAL_SECS` | `15` | `/proc` telemetry sampling interval |
| `AGENT_HEARTBEAT_INTERVAL_SECS` | `15` | Tunnel heartbeat cadence |
| `AGENT_SERVER_SILENCE_TIMEOUT_SECS` | `45` | Server silence reconnect trigger |
| `AGENT_CONNECT_TIMEOUT_SECS` | `10` | WebSocket handshake/connect timeout |
| `AGENT_MAX_BACKOFF_SECS` | `30` | Maximum exponential reconnect backoff |
| `RUST_LOG` | `info,k8s_agent=info` | Agent log filter |

---

## Build & Verification

### Production Release Builds (Zero `test-support` Feature)

Release binaries MUST compile **without** `--all-features` or `test-support` so zero test-only overrides or SSRF/TLS relaxations exist in production:

```bash
# 1. Build static Vue 3 UI (control-plane release build fails if frontend-vue/dist/index.html is missing)
npm --prefix frontend-vue ci
npm --prefix frontend-vue run build

# 2. Build production control-plane binary (NO test-support)
cargo build --release --bin control-plane

# 3. Cross-compile static musl k8s-agent binary (NO test-support)
cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent
```

### Mandatory Full Workspace Verification Gate

```bash
cargo fmt --all -- --check && \
  cargo clippy --workspace --lib --bins -- -D warnings && \
  cargo clippy --workspace --all-targets --all-features -- -D warnings && \
  cargo test --workspace --all-targets --all-features
```

For frontend checks:

```bash
npm --prefix frontend-vue run build && npm --prefix frontend-vue test
```

### Local Plain-HTTP Development UI (`:3000` -> `:8080`)

For local browser dev on `http://localhost:3000` (Vite proxies `/api` and `/ws` to `:8080`):
1. Set `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, and `APP_CORS_ORIGINS=http://localhost:3000` on `control-plane` (development only — never in production).
2. Run `cargo run -p control-plane` and `npm --prefix frontend-vue run dev`.
