# Project State — Stage 1 Complete (`Waves 1.1–1.5`), Wave 1.6 Verification Next -> Stage 2 UI/UX v2 & Stage 3 `M1–M6`

> Last Updated: `2026-11-26` | Branch: `main` (`64c77c2`) | Phase: **Stage 1 (`Waves 1.1–1.5`) Code & AWS IaC Merged -> Wave 1.6 Integrated Verification Next -> Stage 2 UI/UX v2 & Stage 3 (`M1–M6`) Queued**

## 1. Current Workspace & Database State
- **Phase 1 Baseline (`16/16`) + ADR-009 (`DEC-010`) + Stage 1 (`Waves 1.1–1.5`, `DEC-011`) Merged on `main` (`64c77c2`)**:
  - **Wave 1.1 (`e6e1dbf`)**: Shared `common` SSRF/SigV4/RunRestore primitives & PostgreSQL migrations `0006` + `0007` (`change_requests` approver constraint).
  - **Wave 1.2 (`7def682`)**: Edge agent fail-closed root jails (`AGENT_ALLOWED_VOLUME_ROOTS`, `AGENT_ALLOWED_LOCAL_NFS_ROOTS`), `AGENT_ALLOWED_SYSTEMD_UNITS` + permanent denylist, pure-Rust AWS credential chain, and ECDSA P-256 mTLS PKI enrollment (`k8se_`) + 50% TTL renewal + `Close(1001)` reconnect.
  - **Wave 1.3A (`d0bc041`) & Wave 1.3B (`903444f`)**: Pure-Rust AWS KMS/Secrets Manager/STS/RDS IAM clients, Envelope Crypto v2 (`CRYPTO_BACKEND=kms|master_key`, `ENCRYPTION_KEYRING_JSON`), `EdDSA` JWT + `JWT_VERIFYING_KEYS_JSON`, PKCE OIDC SSO, `>= 5` failure lockout, `4-Eyes` `change_requests` + `X-Approval-Request-Id`, scoped RBAC/invitations, live WS kill switch, audit HMAC chain + migration `0008` + S3 Object Lock NDJSON SIEM exporter, and `METRICS_SCRAPE_TOKEN` fail-closed `/metrics`.
  - **Wave 1.4A (`f68e73b`) & Wave 1.4B (`467a540`)**: Multi-AZ HA advisory leader, `LISTEN/NOTIFY` event bus, `:8081` HMAC replica mesh, WS pings & `SIGTERM` graceful drain (`DRAIN_READY_GRACE_SECS=25`, `DRAIN_TUNNEL_STAGGER_SECS=5`); mTLS PKI/CRL + optional `:8443` direct listener, `asciinema v2` `.cast.gz.enc` PTY S3 recordings, RDS `verify-full` + IAM refresh, EKS STS, `LOG_FORMAT=json` + pure-Rust OTLP/HTTP JSON trace exporter.
  - **Wave 1.5A (`e781a2e`), Wave 1.5D (`fd0b520`), & Wave 1.5B (`64c77c2`)**: `control-plane --migrate-only` (`MigratorCliConfig`), `--healthcheck` on both `control-plane` & `k8s-agent`, fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off`, 6-key `ALLOWED_SECRET_OVERLAY_KEYS` (incl. `METRICS_SCRAPE_TOKEN`), Distroless `nonroot` (`65532:65532`) Dockerfiles (`Dockerfile` with SHA-256 verified `/etc/ssl/rds/global-bundle.pem` + `deploy/docker/Dockerfile.agent`), TLS Compose PG16 entrypoint, 6-module AWS Terraform (`deploy/terraform/aws/`), EKS Helm charts (`deploy/helm/k8sagents-{control-plane,agent}/`), `deny.toml` supply-chain ban list, and SHA-pinned GitHub Actions CI/Release workflows.
- **Database Schema (`0001..0008`, `24` PostgreSQL 16 Tables)**:
  - **14 Phase-1 core tables** (`0001..0005`) + **10 Stage-1 HA/Zero-Trust tables** (`0006`: `7` logged [`control_plane_replicas`, `user_identities`, `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`] + `3` `UNLOGGED` [`node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`]) with `FORCE ROW LEVEL SECURITY` and least-privilege `k8sagents_migrator` vs `app_user` (`NOBYPASSRLS`) role separation.

## 2. Verification & Gate Status
- **Baseline Pre-Stage-1 (`bb702e1`)**: `148/148` Rust tests and `24/24` Vitest + `27/27` 5-Gate E2E (`docs/qa-evidence/2026-11-25/`) passed prior to Stage 1 merges.
- **Wave 1.6 Integrated Verification (PENDING — Next Step)**:
  - Wave 1.1–1.5 code & IaC changes are merged on `main` (`64c77c2`), and Wave 1.5C documentation sync (`feat/stage1-docs`) is ready; **Wave 1.6** will run the full workspace verification gate (`cargo fmt`, `cargo clippy --lib --bins`, `cargo clippy --all-targets --all-features`, `cargo test --workspace --all-targets --all-features` against PG16 `0001..0008`), `cargo deny` / `cargo audit`, Helm/Terraform validation, Distroless builds, and live 5-Gate E2E verification before claiming Stage 1 runtime sign-off.

## 3. Queued Roadmap (Stage 2 -> Stage 3 `M1–M6`)
- **Stage 2 (NEXT — Pending)**: **Enterprise UI/UX v2 Overhaul** (`@fontsource-variable/inter` + `@fontsource-variable/jetbrains-mono`, `lucide-vue-next`, `uplot`, persistent multi-tab `@xterm/xterm` bottom dock, WCAG 2.2 AA 4-tier `tokens.css`, single workspace switcher, Notification Center popover, dynamic `Ctrl+K`, Onboarding Checklist, Master-Detail Alerts workbench, 2-column Settings, SSO Login buttons, delete orphan `OperationalHubStubView.vue`, 5-Gate Live E2E Dark/Light).
- **Stage 3 (QUEUED — Supersedes & Organizes `Phase 2.1–2.5` Starting at Migration `0009`)**:
  - **`M1`**: Multi-DB Async Backups (`PostgreSQL`/`MySQL`/`MariaDB`/`MongoDB`/`Valkey`, `202 Accepted` jobs, pre-restore/rollback, GFS — maps `T017–T022` from `0009`).
  - **`M2`**: Docker Compose/Stacks, Volumes, Networks & Container Registry Manager.
  - **`M3`**: K8s/EKS YAML Editor, Helm v3 Release Manager, Service Topology & RBAC Inspector (maps `Phase 2.5`).
  - **`M4`**: Multi-Path `50 GB` `O(log N)` Logs, S3 Cold Archive & OTel Traces UI (maps `Phase 2.2`).
  - **`M5`**: DevSecOps Cert Expiry Radar, Drift Detection & Automated Rotation (maps `Phase 2.4`).
  - **`M6`**: DB Replication HA & Incident RCA Automation (maps `Phase 2.3` + `2.5`).
