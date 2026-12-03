# 02 — Pipeline & 5-Gate Quality Gates

> Binding agent routing, pre-merge Rust verification, supply-chain/IaC CI gates, and 5-Gate Zero-Theater QA standards.

## 1. Exclusive Rust Routing, Principal Pre-Flight & Anti-Bureaucracy Tiers
- **Mandatory Rust Isolation**: Every task touching `Cargo.toml` or `.rs` MUST be dispatched **EXCLUSIVELY** to `rust-backend-coder`. Never route Rust tasks to generic non-Rust backend coding agents.
- **Mandatory `architect` Mini-ADR System Design Gate**: Before dispatching any coder subagent for tasks touching DB schemas/transactions/RLS, concurrency/channels, tunnel/network protocols, HA mesh/drain, or auth/crypto, invoke **`architect`** to emit a concise Mini-ADR defining the 5 `[SYSTEM_MODEL]` axes and `const` vs `AppConfig`/`AgentConfig` vs runtime DB boundaries.
- **Principal 5-Axis `[SYSTEM_MODEL]` Dispatch Gate (`systemModelDispatchGate`, `epistemic-guard v3.1.0`)**: Every `invoke_subagent` prompt to `rust-backend-coder`, `backend-coder`, `frontend-coder`, `database-engineer`, or `devops` MUST contain a `[SYSTEM_MODEL]` block explicitly covering `Topology` (HA/state locality), `Failure` (crash/partial-failure atomicity), `Concurrency`/Backpressure/Timeouts, Blast-Radius/Tenancy, and `Real-Boundary` 3-Class Testing — or `[FAST_TRACK_TRIVIAL]` solely for `< 50`-line pure docs, renames, or file splits. Enforced mechanically via `PreToolUse` (`MISSING_PRINCIPAL_SYSTEM_MODEL`).
- **Tiered Execution**:
  - **Tier 0 (Q&A / Discovery / Architecture / Planning)**: Direct answer or read-only specialists (`research`, `architect`, `planner`).
  - **Tier 1 (Rust Backend / Agent / Database / Infra / Docs)**:
    - `architect` Mini-ADR (when structural/concurrent/DB/auth/HA) -> `rust-backend-coder` / `database-engineer` / `devops` / `technical-writer` (`Workspace: "branch"`, `Model: "pro"`, `[SYSTEM_MODEL]`) -> `reviewer` (+ `security-engineer` for auth/crypto/tunnel/RBAC/backups/IaC, `performance-engineer` for hot-path/SLA) -> Merge + Post-merge check.
    - *Fast-Track*: Pure `< 50`-line docs, renames, or file splits use `[FAST_TRACK_TRIVIAL]` (`coder -> reviewer`) directly.
  - **Tier 2 (Frontend / Full-Stack UI)**:
    - `frontend-coder` / `rust-backend-coder` (`Workspace: "branch"`, `Model: "pro"`, `[SYSTEM_MODEL]`) -> `reviewer` -> `qa-test-engineer` (5-Gate live `chrome-devtools-mcp`) -> Merge.

## 2. Git Branching, Test-Before-Push Gate & Worktree Hygiene
- **Protected Default Branch**: NEVER commit or push unverified changes directly to `main` (remote `origin` uses `main` as sole default branch). Every fix or feature MUST be developed on a dedicated branch (`fix/<name>`, `feat/<name>`, or `docs/<name>`).
- **Mandatory Test-Before-Push Gate**: Before pushing any change to `origin` (`https://github.com/tiendat1751998/rust-k8s.git`), ALL relevant verification gates for the touched scope MUST pass with verbatim evidence (Rust fmt/clippy/test in §3, frontend Vitest/Vite build, and live 5-Gate E2E in §4 for UI/full-stack changes; manual diff inspection for pure docs/rules). Never push failing or untested code.
- **Immediate Cleanup After Merge**:
  ```powershell
  git branch -d <branch>
  git worktree prune
  ```
- Before closing any parallel wave, run `git worktree list` and `git branch --no-merged` to ensure zero completed subagent branches remain stranded.

## 3. Mandatory Pre-Merge Rust, Supply-Chain & IaC Gates
Every Rust PR/handoff MUST pass this exact local verification gate before `reviewer` sign-off (production `--release` binaries compile separately **without** `test-support`):
```bash
cargo fmt --all -- --check && cargo clippy --workspace --lib --bins -- -D warnings && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo test --workspace --all-targets --all-features
```
Automated CI ([`.github/workflows/ci.yml`](../../.github/workflows/ci.yml)) & Release ([`.github/workflows/release.yml`](../../.github/workflows/release.yml)) additionally enforce:
1. **Runaway Monolith Safety Gate**: Production `.rs`/`.ts` `<= 1,600` lines (excl. inline `#[cfg(test)]`), `.vue`/`.css` `<= 1,200` lines, and test suites (`tests/**`, `*.spec.ts`, total `.rs` with inline tests) `<= 2,400` lines.
2. **Supply-Chain Policy (`deny.toml`)**: `cargo audit --ignore RUSTSEC-2023-0071`, `cargo deny check` (denying `openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys`), and `npm audit --audit-level=high`.
3. **IaC & Container Linting**: `helm lint` + `helm template` (`k8sagents-control-plane` default + `values-prod.yaml` and `k8sagents-agent`), `terraform fmt -check -recursive` + `terraform validate`, `shellcheck`, and `hadolint` (`Dockerfile` + `deploy/docker/Dockerfile.agent`).
4. **Release Attestation**: Multi-arch (`amd64`/`arm64`) ECR push, CycloneDX SBOMs, Trivy `CRITICAL,HIGH` fail gate, keyless Cosign signing/attestation, and dual-arch static `musl` binaries.

`reviewer` audits every diff for:
1. Zero production `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `let _ = fallible()`, or unjustified `unsafe`.
2. Async soundness (no `std::sync::MutexGuard` across `.await`, bounded `mpsc::channel(cap)` — zero `unbounded_channel()`, `CancellationToken` graceful shutdown, no blocking Tokio threads).
3. Parameterized `sqlx` queries, `workspace_id` RLS isolation (`app_user` `NOBYPASSRLS`), crash/partial-failure atomicity, and zero secrets in code/logs/scratch.
4. `ponytail` syntax-only scope (concrete structs/plain functions, zero speculative traits/macros — NEVER overriding HA state locality, atomicity, backpressure, RLS, or 3-Class real-boundary testing) and single-subject cohesion (P1 block on multi-struct/multi-class/`utils` grab-bag files at ANY line count AND artificial `foo_part2` splits; single cohesive modules up to ~`1,500` prod lines allowed; emergency ceilings `<= 1,600` prod `.rs`/`.ts`, `<= 1,200` `.vue`/`.css`, `<= 2,400` tests).
5. Zero fake/mock/seed-theater code (`--` for offline nodes, explicit unmeasured sentinels), zero internal mocks (`MockRepo`/`mockall`/`#[automock]`), and zero silent `DATABASE_URL` test skips (`antiToyEditGate`, `LES-008`).
6. Configuration & feature isolation (`LES-007`): zero `std::env::var` outside `config/`, zero orphaned `::default()` production wiring, zero silent `00000000-0000-0000-0000-000000000001` tenant fallbacks (`400 INVALID_INPUT` on missing `X-Workspace-Id`), fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off` / `METRICS_PUBLIC_ALLOW=false` / agent root jails, and all test-only HTTP/TLS/SSRF overrides gated behind `#[cfg(any(test, feature = "test-support"))]`.

## 4. 5-Gate Zero-Theater E2E QA & 3-Class Test Matrix (`LES-002`, `LES-003`, `LES-008`)
A passing unit test suite NEVER suffices to declare a UI or Full-Stack task done. Systems changes require **3-Class Real-Boundary Testing** (Class 1: Pure Domain Invariants, Class 2: Real PG16 `app_user` `NOBYPASSRLS` + LIFO cleanup, Class 3: Real Loopback/Wire/Live E2E) and every UI/Full-Stack task MUST pass all 5 gates:
1. **Zero Static-Regex, Mock, or Silent-Skip Test Theater (`antiToyEditGate`)**: Using `fs.readFileSync` regex-matching against `.vue`, `.ts`, `.css`, or `.rs` source text, internal `MockRepo`/`#[automock]` mocks, or silent `env::var("DATABASE_URL").is_err() { return; }` test skips is **FORBIDDEN**. Tests MUST execute real Axum handlers, real PG16 `sqlx` queries (`app_user` `NOBYPASSRLS` with clean LIFO `run_with_lifo_cleanup`), agent functions, or real mounted Vue components/composables.
2. **Real Backend & 100% Route/Sub-Tab Coverage**: NEVER spawn scratch mock API servers. Test live against `control-plane` on `:8080` + live PostgreSQL 16. Visit every affected route and sub-tab; platform sweeps MUST cover all **8/8** operational screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`) plus `/login` with `0` unexpected HTTP `4xx/5xx`, `0` uncaught JS console errors, and `scrollWidth <= clientWidth`.
3. **Stateful Mutation + `F5` Reload Persistence**: Verify every write operation (`Create` / `Update` / `Toggle` / `Resolve` / `Delete`) survives a full browser `F5` hard reload, proving PostgreSQL 16 persistence and session continuity.
4. **3-Viewport, Dual-Theme & Main-Thread Visual Inspection**: Capture unblurred screenshots across Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`) in BOTH Dark Mode and Light Mode. Reset browser emulation to Desktop `1440x900` (`isMobile: false`, `deviceScaleFactor: 1`) as the final QA step, and personally inspect every PNG on the main thread via `read_file` BEFORE sign-off.
5. **Direct Inline Chat Proof & Evidence Hygiene**: Store screenshots under `docs/qa-evidence/<YYYY-MM-DD>/<task-name>/`, copy proof PNGs into `<appDataDir>/brain/<conversation-id>/`, and embed `![caption](...)` + `[filename](file:///...)` directly in the final chat summary.
