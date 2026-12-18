# Working Memory — `k8sagents-rust`

> Last Updated: `2026-12-18` | Active Branch: `main` (`8ccacd1` + Stage 12 closeout) | Active Milestone: **Stage 12 Full DevSecOps & DevOps Command Suite (`DEC-036`) — 100% COMPLETE & LIVE VERIFIED**

## Done
- **Stage 12 Full DevSecOps & DevOps Command Suite (`44521fe`, `8ccacd1`, `DEC-036`, `LES-039`)**:
  - **0 New Dependencies / 0 New Migrations / 0 IAM Enum Churn**: Preserved `28` SQLx migrations (`0001..0028`), `51` logical PG16 tables (`42` `ENABLE+FORCE` RLS + `9` global non-RLS), `36 Capability` / `8 ResourceKind` / `2 GrantEffect` / `12 NodeLeaseCapability`.
  - **14 Canonical Frontend Routes (`13` Operational Sidebar Screens in 3 Groups)**:
    - `Operations`: `/`, `/hosts`, `/workloads`, **`/networking`**, **`/databases`**, `/logs`
    - `DevOps & Delivery`: `/github`, **`/cicd`**, `/automation` (+ **`FleetSysOpsTab`**)
    - `DevSecOps & Governance`: **`/security`**, `/alerts`, `/backups` (`/backups?tab=db-ops` redirects cleanly to `/databases`), `/settings`
  - **Verification Gates (`0` errors, `0` warnings)**:
    - Shared wire golden vectors expanded `21 -> 23` (`v01..v23`, adding `v22` IP Banlist & `v23` PG16 PID Terminate).
    - `60/60` Vitest suites (`501/501` tests), `vue-tsc --noEmit`, `vite build` (`1,451` modules), `secret-scan.py --all`, `hardcode-guard.py`.
    - Linux Rust `1.95.0`: `0` clippy warnings across `--lib --bins`, `--all-targets` (default features), and `--all-targets --all-features`; `20/20` real Linux `k8s-agent` Stage 11–12 tests passed.
    - Double Audit: `reviewer` **`APPROVED`** + `security-engineer` **`SECURITY_CLEARED`** (`0` P0/P1/P2).
  - **Live 3-Server Fleet Rollout & 5-Gate Zero-SSH E2E PASS (`https://10.10.10.133/`)**:
    - `.133` `control-plane` (`ffb92a40...`, `assets/index-KSbjSgJ9.js`, `/readyz` `200 OK`, `:8765`/`:2375` externally DROPped).
    - `3/3` static-PIE `musl` `k8s-agent` (`20a000e8...`, `BUILDER=musl ./deploy-agent.sh`, RSS `.133: 14.41 MiB`, `.80: 17.59 MiB`, `.60: 16.64 MiB` < `20 MiB`, `127.0.0.1:9100` ONLY, `3/3` SPIFFE mTLS `:8443` `ESTAB`).
    - **Live Zero-SSH Feature Proof**: Fleet CIS (`70/60/70`, `50` checks, K8s PSS & RBAC, `3/3` HIDS/FIM), 1-Click Zero-SSH IP Quarantine (`198.51.100.77` head-pinned at `INPUT 1`/`DOCKER-USER 1`, `0600 /var/lib/k8s-agent/ip_banlist.json`, survived `systemctl restart k8s-agent` + `F5` reload, anti-lockout `400`, clean unban `0` DROP rules), Multi-Node Mesh Probe `3/3` Reachable (`10.10.10.60:6443`, `10.10.10.133:5000`), live PG16 `PgActivityPanel` + `db_stats` KPI strip (`3.80 GiB`, `99.6%` cache hit, `150,851/1` commits/rollbacks, `23` sessions) via Vault + JIT lease, live `.133:5000` Private Registry v2 (`55` repos + `tiki/gateway:latest` manifest) via mTLS relay, Fleet SysOps `docker.service` status + `k8s-agent.service` anti-brick `403`, `512/512` audit hash-chain verified (`broken_at_seq: null`), `14/14` routes `0` overflow/console/CSP/HTTP>=400 across 4 viewports Dark & Light (`1920x1080` Dark restored), `14/14` main-thread inspected PNGs in `docs/qa-evidence/2026-12-18/stage12-command-suite/`, pristine teardown (`totp_enabled: false`, K8s `2/2 Ready` & `14/14 Running`, `0` leftover QA state).

## In-Progress
- None (Stage 12 100% complete).

## Blocked
- None.

## Next
- Optional future P2 CSS polish: adjust nested 5-card `KpiTelemetryRibbon` spacing inside `PgActivityPanel.vue` (`L112-152`) so `COMMITS / ROLLBACKS` and `CONNECTIONS` labels never crowd inside narrower split-pane columns, and optional `seenCursors` Set guard in `listAllWorkspaceHosts` (`hosts.ts:371`) if callers ever raise `maxPages >= 3`.
