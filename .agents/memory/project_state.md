# Project State — Stage 1 Complete (`Waves 1.1–1.6` + `ADR-010 / DEC-015`) -> Stage 2 UI/UX v2 Next & Stage 3 `M1–M6`

> Last Updated: `2026-11-27` | Branch: `main` (`f67f036`) | Phase: **Stage 1 (`Waves 1.1–1.6` + `ADR-010 / DEC-015`) Complete & Live-Verified -> Stage 2 UI/UX v2 Next -> Stage 3 (`M1–M6`) Queued at Migration `0009`**

## 1. Current Workspace & Database State
- **Phase 1 Baseline (`16/16`) + ADR-009 (`DEC-010`) + Stage 1 (`Waves 1.1–1.6`, `DEC-011`) + ADR-010 (`DEC-015`) Merged on `main` (`f67f036`)**:
  - **Wave 1.1 (`e6e1dbf`)**: Shared `common` SSRF/SigV4/RunRestore primitives & PostgreSQL migrations `0006` + `0007` (`change_requests` approver constraint).
  - **Wave 1.2 (`7def682`)**: Edge agent fail-closed root jails (`AGENT_ALLOWED_VOLUME_ROOTS`, `AGENT_ALLOWED_LOCAL_NFS_ROOTS`), `AGENT_ALLOWED_SYSTEMD_UNITS` + permanent denylist, pure-Rust AWS credential chain, and ECDSA P-256 mTLS PKI enrollment (`k8se_`) + 50% TTL renewal + `Close(1001)` reconnect.
  - **Wave 1.3A (`d0bc041`) & Wave 1.3B (`903444f`)**: Pure-Rust AWS KMS/Secrets Manager/STS/RDS IAM clients, Envelope Crypto v2 (`CRYPTO_BACKEND=kms|master_key`, `ENCRYPTION_KEYRING_JSON`), `EdDSA` JWT + `JWT_VERIFYING_KEYS_JSON`, PKCE OIDC SSO, `>= 5` failure lockout, `4-Eyes` `change_requests` + `X-Approval-Request-Id`, scoped RBAC/invitations, live WS kill switch, audit HMAC chain + migration `0008` + S3 Object Lock NDJSON SIEM exporter, and `METRICS_SCRAPE_TOKEN` fail-closed `/metrics`.
  - **Wave 1.4A (`f68e73b`) & Wave 1.4B (`467a540`)**: Multi-AZ HA advisory leader, `LISTEN/NOTIFY` event bus, `:8081` HMAC replica mesh, WS pings & `SIGTERM` graceful drain (`DRAIN_READY_GRACE_SECS=25`, `DRAIN_TUNNEL_STAGGER_SECS=5`); mTLS PKI/CRL + optional `:8443` direct listener, `asciinema v2` `.cast.gz.enc` PTY S3 recordings, RDS `verify-full` + IAM refresh, EKS STS, `LOG_FORMAT=json` + pure-Rust OTLP/HTTP JSON trace exporter.
  - **Wave 1.5A (`e781a2e`), Wave 1.5D (`fd0b520`), & Wave 1.5B (`64c77c2`)**: `control-plane --migrate-only` (`MigratorCliConfig`), `--healthcheck` on both `control-plane` & `k8s-agent`, fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off`, 6-key `ALLOWED_SECRET_OVERLAY_KEYS` (incl. `METRICS_SCRAPE_TOKEN`), Distroless `nonroot` (`65532:65532`) Dockerfiles (`Dockerfile` with SHA-256 verified `/etc/ssl/rds/global-bundle.pem` + `deploy/docker/Dockerfile.agent`), TLS Compose PG16 entrypoint, 6-module AWS Terraform (`deploy/terraform/aws/`), EKS Helm charts (`deploy/helm/k8sagents-{control-plane,agent}/`), `deny.toml` supply-chain ban list, and SHA-pinned GitHub Actions CI/Release workflows.
  - **Wave 1.6 & ADR-010 Merge Chain (`0f89132`, `13d9e92`, `be0cc1f`, `cae874d`, `66a5140`, `f67f036`, `DEC-015`)**:
    - **Wave 1B (`0f89132`) — Frontend**: Exposed `12` Tier-3 `workspaces.settings` policy fields in `GeneralSecurityTab.vue` / `api/settings.ts` with Step-Up/4-Eyes security-downgrade handling and removed orphan `OperationalHubStubView.vue`.
    - **Wave 1A (`13d9e92`) — `common` & `k8s-agent`**: Consolidated single-subject cohesion modules (`crates/common/src/{pki,redactor,s3,tunnel}.rs`, `crates/k8s-agent/src/{config/mod.rs,dispatcher.rs,host_ops.rs,logs_query.rs,logs_watcher.rs,mtls.rs,tunnel_client.rs,backup/*}`), externalized `AgentConfig` knobs, and implemented crash-safe atomic `k8s-agent` mTLS disk commit (`staging/READY -> backup/READY -> staging/COMMITTING`).
    - **Wave 2 (`be0cc1f`) — `control-plane`**: Enforced 3-Tier Config Hierarchy (`const` protocol invariants vs `20` Tier-2 `AppConfig`/`AgentConfig` env vars vs `12` Tier-3 `workspaces.settings` JSONB policy fields with Step-Up/4-Eyes security-downgrade gate + SIEM per-workspace `audit_retention_days` in `automation/audit_siem.rs`), consolidated `control-plane` cohesion modules (`<= 1,600` prod / `<= 1,200` UI / `<= 2,400` test lines), wired distributed HA WS/PTY revocation & fencing (`:8081 POST /internal/ws/terminate` incl. draining peers + fail-closed `503`, `RecvError::Lagged` PG16 reconciliation, `15s` WS + `30s` agent tunnel DB fencing), and isolated `test-support` DB fallbacks out of release builds.
    - **Wave 3B (`cae874d`) — Docs & Roadmap Sync**: Synchronized architecture specs, `.env.example` env catalog, memory, and Stage 3 `M1–M6` task plans starting at migration `0009`.
    - **Wave 3A (`66a5140`) — Zero-Toy / Zero-Skip PG16 + 2-Replica HA Tests**: Eliminated all silent `DATABASE_URL` test skips and internal mocks (`MockExecAgent`, `MockPgDatabaseError`, `connect_lazy`), consolidated split test suites, and added Tier-3 settings/SIEM `< 365d` Object Lock and 2-replica HA WS/PTY fencing + lag reconciliation suites.
    - **Wave 4 (`f67f036`) — Audit Blocker Fixes**: Enforced `is_active = true` for non-superadmin WS fencing (`ws_registry.rs`) and `RecvError::Lagged` reconciliation (`shell_approval.rs`), hardened `pg_test_helpers::teardown_lifo` with fail-closed error assertions, and scoped replica/rate-limit cleanup in integration tests (`wave13a_crypto_and_proxy.rs`, `wave14a_ha_security.rs`).
- **Database Schema (`0001..0008`, `24` PostgreSQL 16 Tables)**:
  - **14 Phase-1 core tables** (`0001..0005`) + **10 Stage-1 HA/Zero-Trust tables** (`0006`: `7` logged [`control_plane_replicas`, `user_identities`, `workspace_invitations`, `change_requests`, `enroll_tokens`, `node_certificates`, `audit_chain_state`] + `3` `UNLOGGED` [`node_tunnel_routes`, `ephemeral_tokens`, `auth_rate_limits`]) with `FORCE ROW LEVEL SECURITY` and least-privilege `k8sagents_migrator` vs `app_user` (`NOBYPASSRLS`) role separation. Migrations `0007` (4-Eyes approver constraint) and `0008` (audit chain/FK constraints incl. `backup_runs.policy_id ON DELETE RESTRICT`) keep the table count at **`24`**.

## 2. Verification & Gate Status
- **Final Stage 1 (`Waves 1.1–1.6`) + `ADR-010` Gate Results on `main` (`f67f036`, `2026-11-27`)**:
  - **Frontend**: `vue-tsc --noEmit` (`0` errors), `vitest run` (`7/7` files, `33/33` tests passed, `0` skipped), `vite build` (`208` modules).
  - **Rust, Supply Chain & PG16**:
    - `cargo fmt --all -- --check` passed.
    - Both `cargo clippy --workspace --lib --bins -- -D warnings` and `cargo clippy --workspace --all-targets --all-features -- -D warnings` passed (`0` warnings).
    - `cargo build --release --bin control-plane --bin k8s-agent` passed; `cargo tree --locked -e features,no-dev -p control-plane -p k8s-agent` confirmed `0` `test-support` features and `0` banned `deny.toml` crates.
    - `cargo test --workspace --all-targets --all-features -- --test-threads=1` passed against real PG16 (`56` suites / `271` passed, `0` failed, `0` ignored, `0` skipped — `common` `6/36`, `control-plane` `42/188`, `k8s-agent` `8/47`).
    - `control-plane.exe --migrate-only` exited `0`; CI line-limit audit passed (`303` files, `0` violations).
  - **Live 5-Gate E2E (`2026-11-27`, release binary `127.0.0.1:8080` + PG 16.14)**:
    - `--healthcheck` exited `0`; `/healthz=200`, `/readyz=200`, `/metrics` `401`/`200`; structured JSON logs verified (`8` lines, `INVALID_JSON=0`, `SECRET_LEAK_HITS=0`).
    - `54/54` matrix passed (`/login` + `8/8` operational screens across `1440x900`, `768x1024`, `375x812` Dark & Light, `0` console/CSP/HTTP/overflow errors).
    - Tier-3 `playbook_default_cooldown_secs` (`300 -> 420`) verified across `F5` reload + PG16 `workspaces.settings` JSONB persistence; security downgrade `audit_retention_days` (`365 -> 180`) rejected with `403 STEP_UP_REQUIRED` + `StepUpTotpModal`.
    - *(Pre-Stage-1 UI/E2E baseline evidence remains archived in `docs/qa-evidence/2026-11-25/` ahead of Stage 2 UI/UX v2 overhaul.)*

## 3. Queued Roadmap (Stage 2 -> Stage 3 `M1–M6`)
- **Stage 2 (NEXT — Pending)**: **Enterprise UI/UX v2 Overhaul** (`@fontsource-variable/inter` + `@fontsource-variable/jetbrains-mono`, `lucide-vue-next`, `uplot`, persistent multi-tab `@xterm/xterm` bottom dock, WCAG 2.2 AA 4-tier `tokens.css`, single workspace switcher, Notification Center popover, dynamic `Ctrl+K`, Onboarding Checklist, Master-Detail Alerts workbench, 2-column Settings, SSO Login buttons, 5-Gate Live E2E Dark/Light).
- **Stage 3 (QUEUED — Supersedes & Organizes `Phase 2.1–2.5` Starting at Migration `0009`)**:
  - **`M1`**: Multi-DB Async Backups (`PostgreSQL`/`MySQL`/`MariaDB`/`MongoDB`/`Valkey`, `202 Accepted` jobs, pre-restore/rollback, GFS — maps `T017–T022` starting at `0009_stage3_m1_enterprise_backups.sql`, preserving the `24` PG16 tables).
  - **`M2`**: Docker Compose/Stacks, Volumes, Networks & Container Registry Manager.
  - **`M3`**: K8s/EKS YAML Editor, Helm v3 Release Manager, Service Topology & RBAC Inspector (maps `Phase 2.5`).
  - **`M4`**: Multi-Path `50 GB` `O(log N)` Logs, S3 Cold Archive & OTel Traces UI (maps `Phase 2.2`).
  - **`M5`**: DevSecOps Cert Expiry Radar, Drift Detection & Automated Rotation (maps `Phase 2.4`).
  - **`M6`**: DB Replication HA & Incident RCA Automation (maps `Phase 2.3` + `2.5`).
