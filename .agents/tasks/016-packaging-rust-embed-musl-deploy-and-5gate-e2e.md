# T016: `rust-embed` Packaging, Static `musl` `./deploy-agent.sh` & 5-Gate E2E Sweep

- **Task ID**: `T016`
- **Status**: `PENDING`
- **Wave**: `Wave 5B`
- **Depends On**:
  - [009-kubernetes-clusters-and-workloads-ops.md](./009-kubernetes-clusters-and-workloads-ops.md)
  - [010-alerts-hysteresis-incidents-and-notifiers.md](./010-alerts-hysteresis-incidents-and-notifiers.md)
  - [011-backups-x25519-streaming-verify-and-restore.md](./011-backups-x25519-streaming-verify-and-restore.md)
  - [012-automation-playbooks-settings-and-audit.md](./012-automation-playbooks-settings-and-audit.md)
  - [014-vue3-operations-views-overview-hosts-workloads-logs.md](./014-vue3-operations-views-overview-hosts-workloads-logs.md)
  - [015-vue3-governance-views-alerts-backups-automation-settings.md](./015-vue3-governance-views-alerts-backups-automation-settings.md)
- **Assigned Specialist**: `devops`, `rust-backend-coder` (`crates/control-plane/src/spa.rs`), `qa-test-engineer` (5-Gate E2E)
- **Mandatory Review Gates**: `reviewer`, `security-engineer`, `performance-engineer`, `qa-test-engineer`
- **Branch**: `feat/T016-packaging-deploy-5gate-e2e`

## 1. (a) Goal & Business Purpose

Assemble the production deliverables: embed the compiled Vue 3 UI inside `control-plane :8080` via `rust-embed` (`crates/control-plane/src/spa.rs`), cross-compile the static `x86_64-unknown-linux-musl` `k8s-agent` binary, ship canonical `./deploy-agent.sh` and hardened `systemd`/`docker-compose.yml` manifests (`k8sagents_migrator` + `app_user`), and pass the full **5-Gate Zero-Theater E2E Sweep** live against `:8080` + PostgreSQL 16.

## 2. (b) Exact File Scope & Cross-Task Interfaces (`Consumes` / `Produces`)

- **Consumes (Verified SSoT)**:
  - Packaging, `k8sagents_migrator`/`app_user`, `musl`, `./deploy-agent.sh`, `systemd`: [DEPLOYMENT.md](../../docs/DEPLOYMENT.md)
  - Ops reality & QA evidence location: [03-ops-and-deploy-reality.md](../rules/03-ops-and-deploy-reality.md)
  - 5-Gate E2E QA protocol: [02-pipeline-and-quality-gates.md](../rules/02-pipeline-and-quality-gates.md)
  - Physical performance ceilings (`< 20 MiB` RSS, `< 0.5%` CPU, `< 500 ms` start): [performance-budgets.md](../context/performance-budgets.md)
  - From `T001`..`T015`: Complete Rust workspace (`control-plane`, `k8s-agent`) + `frontend-vue/dist` + `AppConfig` (`T003`).
- **Target Files (`< 500` LOC each)**:
  - `crates/control-plane/src/spa.rs` — `rust-embed` SPA asset handler wired into `build_router` (`T003`).
  - `deploy-agent.sh` — Canonical Phase 1 rollout script (`cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`, `/tmp` staging cleanup, remote `/etc/k8s-agent/secrets.env` `chmod 0600` preservation, `systemctl restart k8s-agent`, `127.0.0.1:9100/healthz` verify).
  - `deploy/systemd/{k8s-control-plane,k8s-agent}.service` — Hardened units (`NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=true`, `MemoryMax=64M`, `AGENT_ENABLE_HOST_SHELL=false`).
  - `docker-compose.yml`, `deploy/postgres/init-roles.sh`, `.env.example`, `Dockerfile` — Multi-stage Node 20 + Rust release container + PG16 bootstrap creating `k8sagents_migrator` and `app_user` (`NOBYPASSRLS`) with zero external caches/brokers.
  - `docs/qa-evidence/<YYYY-MM-DD>/phase1-e2e/` — Unblurred E2E screenshots (`1440x900`, `768x1024`, `375x812`, Dark & Light), inspected on main thread via `read_file`.
- **Produces**:

| Artifact | Purpose & Gate |
| :--- | :--- |
| `crates/control-plane/src/spa.rs` | Single-binary Vue 3 SPA serving + `404` API/asset parity |
| `deploy-agent.sh` + `deploy/systemd/*.service` | Canonical static `musl` rollout preserving `0600` secrets & `127.0.0.1:9100` bind |
| `docker-compose.yml` + `Dockerfile` + `init-roles.sh` | Zero-external-broker PG16 (`k8sagents_migrator` + `app_user`) + `:8080` stack |
| `docs/qa-evidence/<YYYY-MM-DD>/phase1-e2e/*.png` | Complete 5-Gate E2E evidence across all 9/9 routes, 3 viewports, Dark & Light |

### `crates/control-plane/src/spa.rs` HTTP Routing & Cache Matrix
| Incoming Path | Matched Embedded File? | Status & `Cache-Control` |
| :--- | :--- | :--- |
| `/api/*`, `/ws/*`, `/healthz`, `/readyz`, `/metrics` | Bypassed (API router owns) | Standard JSON/Prometheus/WS (`404 NOT_FOUND` if missing API route) |
| `/assets/<hashed-file>.{js,css,woff2}` | Yes | `200 OK`, `Cache-Control: public, max-age=31536000, immutable` |
| `/assets/<missing>` | No | `404 Not Found` (NEVER returns `index.html` for missing JS/CSS chunks) |
| `/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`, `/login` | Fallback to `index.html` | `200 OK`, `Cache-Control: no-cache` |

### `./deploy-agent.sh` Canonical Execution Flow (`docs/DEPLOYMENT.md`)
1. Run `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent` and confirm static linkage via `file` / `ldd`.
2. Clean legacy temporary staging files under remote `/tmp` and upload compressed artifact to `/tmp/k8s-agent.new`.
3. Atomically install `/usr/local/bin/k8s-agent` (`chmod 0755`) while **never overwriting** `/etc/k8s-agent/secrets.env` (`chmod 0600`).
4. Reload/restart `k8s-agent.service` and assert `ss -tulpn` listens **only** on `127.0.0.1:9100`, `curl http://127.0.0.1:9100/healthz` returns `200`, and `ps` RSS `< 20 MiB`.

### 5-Gate Live E2E Sweep Matrix (`qa-test-engineer`)
| Route | Dark `1440x900` | Light `1440x900` | Tablet `768x1024` | Mobile `375x812` | Stateful `F5` Check |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `/login` | Step 1 + Step 2 MFA | Contrast `>= 4.5:1` | Centered `420px` card | `44px` cmd bar, no X-scroll | Session persists across `F5` |
| `/`, `/hosts`, `/workloads`, `/logs` | All `?tab=` views | Dual-theme tokens | HUD search `36px` | 5-tab bottom bar + cards | `?tab=` & theme survive `F5` |
| `/alerts`, `/backups`, `/automation`, `/settings` | Drawers & Step-Up modal | Dual-theme tokens | Tables scroll cleanly | Modals hide bottom bar | PG16 writes survive `F5` |

### `docker-compose.yml` & PG16 Role Bootstrap (`init-roles.sh`)
```yaml
# Services strictly limited to PostgreSQL 16 + control-plane (zero external cache/broker containers)
services:
  postgres: # image: postgres:16-alpine — runs init-roles.sh creating k8sagents_migrator + app_user (NOBYPASSRLS)
  control-plane:
    ports: ["8080:8080"]
    environment:
      DATABASE_URL: "postgres://app_user:${APP_USER_PASSWORD}@postgres:5432/k8sagents"
      CONTROL_PLANE_ADDR: "0.0.0.0:8080"
      JWT_SECRET: "${JWT_SECRET:?must be >= 32 bytes}"
      MASTER_ENCRYPTION_KEY: "${MASTER_ENCRYPTION_KEY:?must be 64 hex chars}"
```

## 3. (c) Business Rules, State Machines & Mandatory Edge Cases

1. **`rust-embed` SPA Fallback & Error Parity (`crates/control-plane/src/spa.rs`)**:
   - Unmatched UI paths (`GET /hosts`, `/workloads`, `/backups`, `/settings`) return embedded `index.html` (`200 OK`, `Cache-Control: no-cache`) so hard browser `F5` refreshes load cleanly.
   - Hashed `/assets/*` files serve `Cache-Control: public, max-age=31536000, immutable` with proper MIME types.
   - Missing `/api/*`, `/ws/*`, `/healthz`, `/readyz`, `/metrics`, or missing `/assets/*.js` files MUST return `404` (`NOT_FOUND` JSON for `/api/*`), NEVER `200 index.html`.
2. **PostgreSQL 16 Least-Privilege Roles (`init-roles.sh`, `docker-compose.yml`)**:
   - Migrations execute strictly under `k8sagents_migrator`; `control-plane` runtime `DATABASE_URL` connects strictly as **`app_user`** (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`) enforcing `FORCE ROW LEVEL SECURITY` and append-only `audit_events`. Fail-fast `JWT_SECRET` and `MASTER_ENCRYPTION_KEY` are required env vars in `docker-compose.yml` (`T003` parity).
3. **Static `musl` Binary & `./deploy-agent.sh` Idempotency**:
   - `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent` builds a static binary (`ldd` reports `statically linked` / `not a dynamic executable`).
   - `./deploy-agent.sh` validates build output before transfer, purges stale `/tmp` artifacts, preserves existing remote `/etc/k8s-agent/secrets.env` (`chmod 0600`), restarts `k8s-agent`, and checks `ss -tulpn` confirms ONLY `127.0.0.1:9100` (`0` public ports) + `< 20 MiB` RSS.
4. **5-Gate Zero-Theater E2E Verification (`qa-test-engineer`)**:
   - **Gate 1**: Zero `fs.readFileSync` regex-theater tests; real Axum + PG16 + mounted Vue execution only.
   - **Gate 2**: Run live `:8080` + PG16 and sweep **all 9/9 routes + all `?tab=` sub-views**: `/login`, `/`, `/hosts?tab=hosts|clusters`, `/workloads?tab=deployments|containers|explorer`, `/logs`, `/alerts?tab=incidents|rules|slo`, `/backups?tab=snapshots|policies|storage`, `/automation?tab=playbooks|history`, `/settings?tab=general|access|channels|audit` with `0` uncaught JS errors, `0` unexpected `4xx/5xx`, and `scrollWidth <= clientWidth`.
   - **Gate 3**: Execute real mutations (create alert rule, toggle playbook, save settings/theme) and press **`F5` hard reload** verifying PG16 persistence.
   - **Gate 4**: Capture unblurred screenshots across **`1440x900`**, **`768x1024`**, and **`375x812`** in **both Dark & Light modes**, inspect every PNG via `read_file` on main thread, and **reset viewport to `1440x900` (`isMobile: false`, `deviceScaleFactor: 1`)** at finish.
   - **Gate 5**: Store screenshots strictly under `docs/qa-evidence/<YYYY-MM-DD>/phase1-e2e/` (copied to artifact directory for final embed).

## 4. (d) Anti-Toy Red Flags (Automatic Reviewer Rejection)

- Returning `200 index.html` for missing `/api/*` or missing `/assets/*` paths.
- Running `control-plane` with `DATABASE_URL` as `k8sagents_migrator` or `postgres` superuser, or omitting `JWT_SECRET`/`MASTER_ENCRYPTION_KEY` in `docker-compose.yml`.
- Overwriting `/etc/k8s-agent/secrets.env` in `./deploy-agent.sh` or exposing `0.0.0.0:9100` on edge nodes.
- Skipping `F5` reload checks, testing only Dark Mode or only `1440x900`, using mock APIs, or leaving loose PNGs in repo root / `.agents/`.

## 5. (e) Verification Gate (Definition of Done)

- [ ] `cd frontend-vue && npm ci && npm run build && cd .. && cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0`.
- [ ] `cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent` builds static binary; `performance-engineer` verifies `< 20 MiB` RSS, `< 0.5%` idle CPU, `control-plane` `< 500 ms` cold start, `/healthz` & `/readyz` `< 5 ms` p99.
- [ ] `docker-compose.yml` boots PG16 (`k8sagents_migrator` + `app_user` `NOBYPASSRLS`) and `control-plane :8080` serving embedded SPA cleanly (`curl /healthz`, `/readyz`, `/hosts` -> `200`, `/api/v1/nonexistent` -> `404`).
- [ ] `qa-test-engineer` passes all 5 E2E Gates across **9/9 routes**, **3 viewports**, **Dark & Light**, **`F5` persistence**, viewport reset to `1440x900`, and main-thread PNG inspection under `docs/qa-evidence/<YYYY-MM-DD>/phase1-e2e/`.
