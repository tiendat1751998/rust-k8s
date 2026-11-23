# Product Specification — `k8sagents-rust`

> **Single Source of Truth (Slice 3)** — Zero-SSH Self-Hosted Infrastructure Control Plane (`1–200` Nodes).
> **Canonical Counts**: `3` Crates (`2` binaries) · `8` Backend Domain Modules · `14` PostgreSQL 16 Core Tables · `9` Frontend Routes (`/login` + `8` Sidebar Screens).

---

## 1. Product Vision & Scope

`k8sagents-rust` is a lightweight, security-first self-hosted control plane for managing **`1–200` hybrid nodes** across **Bare-Metal Linux Hosts**, **Standalone Docker**, **Docker Swarm**, and **Kubernetes** clusters—without opening inbound SSH or agent ports on any managed machine.

### Architectural Pillars
1. **3-Crate Rust 2024 Core (`2` Binaries)**:
   - `crates/common`: Shared DTOs, ID newtypes, `TunnelFrame` multiplexed RPC, compiled `AgentCommand`/`AgentResponse` enums, `InStreamRedactor`.
   - `crates/control-plane` (`:8080`): Axum API/WS server, 8 domain modules (`auth`, `inventory`, `workloads`, `telemetry`, `logs`, `alerts`, `backups`, `automation`), 14-table PG16 store with RLS & `SKIP LOCKED`, direct LAN `:6443` `Option<kube::Client>`, embedded Vue 3 SPA (`rust-embed`).
   - `crates/k8s-agent` (`127.0.0.1:9100` loopback + Outbound WSS): Static `musl` binary (`8–14 MiB` RSS, `< 20 MiB` hard cap), `4 MiB` circular log slab, `8 KB` `memchr` SIMD scanner, local `env:*` backup execution (`postgres` + `volume_dir`), `zstd` + `X25519` + `AES-256-GCM`.
2. **Zero-SSH Outbound Tunnel**: Managed nodes run only an outbound Keep-Alive WSS/TLS tunnel; interactive troubleshooting uses audited `Container Exec WS` or default-disabled (`AGENT_ENABLE_HOST_SHELL=false`), `admin` + `30s` Step-Up TOTP-gated `Host PTY WS`.
3. **Calm Operational UI**: High-density dark/light dual-theme console with `6px` healthy status dots, warning/critical-only color pills, and `VirtualWindow` 60 FPS log streaming.

---

## 2. Target User Personas & RBAC Mapping (`admin | operator | viewer`)

| Persona | Canonical Role | Fleet Size | Primary Goals & Workflows |
| :--- | :--- | :--- | :--- |
| **Solo Self-Hoster / Platform Owner** | `admin` | `1–15` nodes | Deploy single binary + PG16 in 5 minutes; enroll VPS/homelab nodes; configure encrypted `postgres` & `volume_dir` backups to S3 WORM or NFS; manage users & Host PTY. |
| **DevOps / SRE Lead** | `admin` | `15–200` nodes | Isolate environments via PostgreSQL RLS workspaces (`default: 00000000-0000-0000-0000-000000000001`); enforce TOTP 2FA & 30s Step-Up gates; manage alert rules, playbooks, and audit exports. |
| **On-Call Engineer** | `operator` | `1–200` nodes | Triage active incidents (`ack`/`resolve`); inspect live `100 ms` micro-batched logs; scale/restart/rollback K8s & Docker workloads; drain nodes (with Step-Up); run Container Exec WS. |
| **Auditor / Read-Only Reviewer** | `viewer` | `1–200` nodes | Inspect overview telemetry, host health, workload status, logs, alert history, and backup verification ledger without mutation permissions. |

---

## 3. Canonical Zero-SSH Workflow

1. **Control Plane Boot**: Admin starts PostgreSQL 16 + `control-plane :8080` (`< 500 ms` cold start) and signs in at `/login` (Argon2id + TOTP 2FA).
2. **Agent Enrollment**: In `/hosts`, `admin` issues a short-lived hashed enrollment token (`POST /api/v1/agents/tokens`) and installs `k8s-agent` on Linux/Docker/K8s nodes.
3. **Outbound Connection**: `k8s-agent` binds only `127.0.0.1:9100` (zero open edge ports) and establishes an outbound WSS tunnel to `/api/v1/agents/tunnel`, streaming telemetry (`15s`) and scrubbed `memchr` logs (`4 MiB` slab).
4. **Daily Operations**: Operators monitor `/` (`Overview`), inspect `/workloads` & `/logs`, respond to `/alerts`, schedule encrypted `/backups`, and run `/automation` typed playbooks (`FOR UPDATE SKIP LOCKED`).
5. **Step-Up Privilege Gate**: High-risk actions (**Restore Backup**, **Delete Cluster/Node**, **Drain Node**, **Host PTY**) require fresh `30s` TOTP confirmation (`StepUpTotpModal`) and log an immutable `audit_events` record.

---

## 4. Canonical 9 Frontend Routes & Acceptance Criteria

| # | Route | Group | Core Acceptance Criteria |
| :--- | :--- | :--- | :--- |
| 1 | `/login` | Public | Email/password (`Argon2id`) + Step-2 TOTP/Recovery MFA; redirects unauthenticated routes to `/login?redirect=...`. |
| 2 | `/` | Operations | `CompactSummaryStrip`, 5-min saturation trends, sorted host/node table (unhealthy first; offline nodes render `--`), `NodeDiagnosticsDrawer`. |
| 3 | `/hosts` | Operations | `?tab=hosts\|clusters`; agent enrollment modal; outbound tunnel status & RTT; `StepUpTotpModal` on `Drain Node`, `Delete`, and `Host PTY`. |
| 4 | `/workloads` | Operations | `?tab=deployments\|containers\|explorer`; K8s Deployments/Pods/Explorer (`:6443`) + Standalone Docker & Swarm (`bollard`); scale/restart/rollback/YAML apply + Exec WS + Pod SSE logs. |
| 5 | `/logs` | Operations | `100 ms` micro-batch WS stream (`<= 200` lines/batch), `VirtualWindow` 60 FPS scroll, `InStreamRedactor` + `[repeated xN]`, `journalctl` + ring history query, dropped-frame alert banner. |
| 6 | `/alerts` | Governance | `?tab=incidents\|rules\|slo`; `info`/`warning`/`critical` incident triage (`open -> acknowledged -> resolved`), alert threshold rules & silences, 30d SLO error-budget rollup. |
| 7 | `/backups` | Governance | `?tab=snapshots\|policies\|storage`; `postgres` (`pg_dump`) & `volume_dir` (`.tar.zst`) via agent-local `env:*` refs, `zstd`+`X25519`+`AES-256-GCM`, `s3_worm`/`local_nfs`, Step-Up TOTP restore. |
| 8 | `/automation` | Governance | `?tab=playbooks\|history`; `incident`/`node_offline`/`cron` triggers bound strictly to compiled `AgentCommand` enum variants (zero arbitrary shell scripts); execution output drawer. |
| 9 | `/settings` | Governance | `?tab=general\|access\|channels\|audit`; workspace prefs, TOTP 2FA setup, X25519 public key config, RBAC (`admin|operator|viewer`), Webhook/Telegram channels, `audit_events` ledger. |

---

## 5. Strict Phase Separation: Phase 1 Core vs. Phase 2 Backlog

### Phase 1 Core (Locked Implementation Scope)
- **Crates & Modules**: All 3 crates (2 binaries), 8 backend domain modules, 14 PostgreSQL 16 tables with RLS & `SKIP LOCKED`, 9 frontend routes (`rust-embed` Vue 3 SPA).
- **Runtimes**: Bare-Metal Linux hosts (`systemd`/`journalctl` + `/proc`), Standalone Docker, Docker Swarm, Direct LAN Kubernetes API (`:6443`).
- **Security**: Argon2id, short-lived JWT + rotating SHA-256 refresh tokens (`auth_sessions`), TOTP 2FA + `30s` Step-Up TOTP, compiled `AgentCommand` allowlist, `AGENT_ENABLE_HOST_SHELL=false` default, `InStreamRedactor`, agent-local `env:*` secret refs, `zstd + X25519 + AES-256-GCM`, S3 Write-Only/WORM + Local/NFS.
- **Backups**: `postgres` (`pg_dump`/`pg_restore`) + `volume_dir` (`.tar.zst`) streaming encrypted backups.

### Phase 2 Future Backlog (Explicitly Deferred — Not in Phase 1 API or UI)
1. **Additional Database Backup Drivers**: `MySQL/MariaDB, MongoDB, and Valkey (in-memory RDB snapshot) backup drivers on the shared zstd + X25519 + AES-256-GCM streaming pipeline` alongside PostgreSQL 16.
2. **Helm v3 UI / API**: Curated chart repository browsing, values diffing, release upgrade/rollback UI under `/workloads?tab=helm`.
3. **Async LLM Root-Cause Analysis (RCA)**: Background worker synthesizing correlated incident logs + metrics into postmortem drafts without blocking alert hot paths.
4. **GitOps Auto-PRs & Telegram Interactive Callbacks**: Automated remediation pull requests to Git repositories and signed interactive Telegram approval callbacks for Step-Up workflows.
5. **S3 `.zst` Cold Log Archive & K8s-over-Tunnel Relay**: Compressing aged logs beyond the `4 MiB` agent ring slab into S3 cold storage (`> 200` nodes) and relaying K8s API traffic across NATted clusters without direct LAN `:6443`.
