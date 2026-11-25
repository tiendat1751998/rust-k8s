# 03 — Operational & Deployment Reality

> Physical topology, cross-compilation, secret boundaries, and canonical rollout rules.

## 1. Physical Deployment Reality (CRITICAL)
- **NO Auto CI/CD**: Editing local Rust or Vue code does NOT automatically compile, bundle, or deploy binaries to remote Linux hosts.
- **Canonical Agent Rollout**: ALWAYS use the repository root script `./deploy-agent.sh`:
  - Remote Linux nodes: `./deploy-agent.sh <user>@<ip-1> <user>@<ip-2>`
  - Local Linux host: `./deploy-agent.sh`
  - **Rule**: NEVER invent manual multi-line `scp`/`ssh` deployment snippets when `./deploy-agent.sh` is the canonical pipeline.

## 2. Static `musl` Build & Runtime Topology
- **Production Release Builds (Zero `test-support`)**: Compile `control-plane` (`npm --prefix frontend-vue run build && cargo build --release --bin control-plane`) and cross-compile static `crates/k8s-agent` (`cargo zigbuild --release --target x86_64-unknown-linux-musl --bin k8s-agent`) **without** `--all-features` or `test-support` so zero test-only TLS/SSRF relaxations ship in release artifacts.
- **Central Control Plane (`crates/control-plane`)**:
  - Listens on `:8080` (`axum` + `tower` + `sqlx` PostgreSQL 16 + `kube-rs` direct LAN `:6443` + Outbound Agent Tunnel Hub + `rust-embed` static Vue 3 UI).
  - Dev Frontend UI (Vite) runs on `:3000` and proxies `/api` and `/ws` to `:8080` (requires explicit dev-only `APP_COOKIE_SECURE=false`, `APP_HSTS_ENABLED=false`, `APP_CORS_ORIGINS=http://localhost:3000`; prod defaults to secure cookies, HSTS enabled, same-origin CORS, and `PUBLIC_CONTROL_PLANE_URL` for enrollment URLs).
  - Separates `MIGRATOR_DATABASE_URL` (`k8sagents_migrator`, optional in runtime when migrations run out-of-band) from `DATABASE_URL` (`app_user`, `NOBYPASSRLS`), and requires `S3_AUDITOR_REGION` whenever `S3_AUDITOR_*` keys are configured.
- **Edge Node Agent (`crates/k8s-agent`)**:
  - **Zero public inbound ports**: binds ONLY loopback `127.0.0.1:9100` for local health checks.
  - Maintains a persistent Outbound Keep-Alive WSS/TLS tunnel to `control-plane :8080/api/v1/agents/tunnel`.
  - Resource budget: `#[tokio::main(flavor = "current_thread")]`, `< 20 MiB` RSS, `< 0.5%` idle CPU.
  - Capabilities: `/proc` metrics via `tokio::sync::watch`, Docker Standalone & Swarm via `bollard` (`/var/run/docker.sock`), `4 MiB` `dmesg`-style byte-ring + `inotify` + `memchr` SIMD `8 KB` log scanner + `mpsc::channel(512)` `try_send`.

## 3. Hardened `systemd`, Secret Refs & Backup Security
- **`systemd` Hardening**: Run `k8s-agent` with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and `/etc/k8s-agent/secrets.env` (`chmod 0600`, holding `AGENT_AUTH_TOKEN`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_ENDPOINT_URL`, `AGENT_HOSTNAME`, `AGENT_DOCKER_SOCK`, `AGENT_LOG_PATHS`, and `env:*` backup secrets).
- **Opt-In Host Shell Off by Default**: Keep `AGENT_ENABLE_HOST_SHELL=false` by default; host PTY access requires explicit opt-in config plus TOTP verification.
- **Agent-Local Secret Refs (`LES-004`)**: Sensitive backup credentials (such as `PG_BACKUP_DSN`) live ONLY in `/etc/k8s-agent/secrets.env` (`chmod 0600`) on the edge host and are referenced declaratively as `env:PG_BACKUP_DSN` — never persisted in PostgreSQL or transmitted to `control-plane`.
- **Zero-Knowledge Backup & S3 WORM**:
  - Generate an `X25519` keypair offline; configure ONLY the raw 32-byte (64-hex or base64) public key per workspace in `/settings` (`PUT /api/v1/settings`) or backup policy (never via nonexistent env file vars) for one-way `X25519 + AES-256-GCM` streaming backup encryption, keeping the private recovery key strictly offline.
  - Provision S3 backup credentials with Write-Only IAM (`s3:PutObject` without `s3:DeleteObject`) and enable S3 Object Lock (WORM) retention on the target bucket.

## 4. QA Evidence Hygiene
- Store all E2E browser screenshots and visual audit evidence under `docs/qa-evidence/<YYYY-MM-DD>/<task-name>/`.
- NEVER leave loose `.png` files in the repository root, frontend directory, or `.agents/`.
