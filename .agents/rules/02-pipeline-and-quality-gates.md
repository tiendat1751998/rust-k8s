# 02 — Pipeline & 5-Gate Quality Gates

> Binding agent routing, pre-merge Rust verification, supply-chain/IaC CI gates, and 5-Gate Zero-Theater QA standards.

## 1. Exclusive Rust Routing & Anti-Bureaucracy Tiers
- **Mandatory Rust Isolation**: Every task touching `Cargo.toml` or `.rs` MUST be dispatched **EXCLUSIVELY** to `rust-backend-coder`. Never route Rust tasks to generic non-Rust backend coding agents.
- **Tiered Execution**:
  - **Tier 0 (Q&A / Discovery / Architecture / Planning)**: Direct answer or read-only specialists (`research`, `architect`, `planner`).
  - **Tier 1 (Rust Backend / Agent / Database / Infra / Docs)**:
    - `rust-backend-coder` / `database-engineer` / `devops` / `technical-writer` (`Workspace: "branch"`, `Model: "pro"`) -> `reviewer` (+ `security-engineer` for auth/crypto/tunnel/RBAC/backups/IaC, `performance-engineer` for hot-path/SLA) -> Merge + Post-merge check.
    - *Fast-Track*: Pure documentation, config, or `< 50`-line file splits use `coder -> reviewer` directly.
  - **Tier 2 (Frontend / Full-Stack UI)**:
    - `frontend-coder` / `rust-backend-coder` (`Workspace: "branch"`, `Model: "pro"`) -> `reviewer` -> `qa-test-engineer` (5-Gate live `chrome-devtools-mcp`) -> Merge.

## 2. Git Branching & Worktree Hygiene
- **Protected Default Branch**: NEVER commit or push directly to `main` or `master`. Work on `feat/<name>` or `fix/<name>`.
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
1. **Line-Limit Gate**: All `.rs`, `.vue`, `.ts`, and `.css` files strictly `< 500` lines.
2. **Supply-Chain Policy (`deny.toml`)**: `cargo audit --ignore RUSTSEC-2023-0071`, `cargo deny check` (denying `openssl*`, `aws-lc-*`, `aws-sdk-*`, `aws-config`, `libz-sys`, `miniz-sys`), and `npm audit --audit-level=high`.
3. **IaC & Container Linting**: `helm lint` + `helm template` (`k8sagents-control-plane` default + `values-prod.yaml` and `k8sagents-agent`), `terraform fmt -check -recursive` + `terraform validate`, `shellcheck`, and `hadolint` (`Dockerfile` + `deploy/docker/Dockerfile.agent`).
4. **Release Attestation**: Multi-arch (`amd64`/`arm64`) ECR push, CycloneDX SBOMs, Trivy `CRITICAL,HIGH` fail gate, keyless Cosign signing/attestation, and dual-arch static `musl` binaries.

`reviewer` audits every diff for:
1. Zero production `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `let _ = fallible()`, or unjustified `unsafe`.
2. Async soundness (no `std::sync::MutexGuard` across `.await`, bounded channels, `CancellationToken` graceful shutdown, no blocking Tokio threads).
3. Parameterized `sqlx` queries, `workspace_id` RLS isolation, and zero secrets in code/logs/scratch.
4. `ponytail` simplicity (concrete structs/plain functions, zero speculative traits/macros) and `< 500 lines/file` (`<= 450` `.vue`).
5. Zero fake/mock/seed-theater code (`--` for offline nodes, explicit unmeasured sentinels).
6. Configuration & feature isolation (`LES-007`): zero `std::env::var` outside `config/`, zero orphaned `::default()` production wiring, zero silent `00000000-0000-0000-0000-000000000001` tenant fallbacks (`400 INVALID_INPUT` on missing `X-Workspace-Id`), fail-closed `AGENT_MTLS_PROXY_HEADER_MODE=off` / `METRICS_PUBLIC_ALLOW=false` / agent root jails, and all test-only HTTP/TLS/SSRF overrides gated behind `#[cfg(any(test, feature = "test-support"))]`.

## 4. 5-Gate Zero-Theater E2E QA Definition of Done (`LES-002`, `LES-003`)
A passing unit test suite NEVER suffices to declare a UI or Full-Stack task done. Every UI/Full-Stack task MUST pass all 5 gates:
1. **Zero Static-Regex Test Theater**: Using `fs.readFileSync` regex-matching against `.vue`, `.ts`, `.css`, or `.rs` source text as acceptance proof is **FORBIDDEN**. Tests MUST execute real Axum handlers, `sqlx` queries (against PG16 with clean LIFO `t.Cleanup`), agent functions, or real mounted Vue components/composables.
2. **Real Backend & 100% Route/Sub-Tab Coverage**: NEVER spawn scratch mock API servers. Test live against `control-plane` on `:8080` + live PostgreSQL 16. Visit every affected route and sub-tab; platform sweeps MUST cover all **8/8** operational screens (`/`, `/hosts`, `/workloads`, `/logs`, `/alerts`, `/backups`, `/automation`, `/settings`) plus `/login` with `0` unexpected HTTP `4xx/5xx`, `0` uncaught JS console errors, and `scrollWidth <= clientWidth`.
3. **Stateful Mutation + `F5` Reload Persistence**: Verify every write operation (`Create` / `Update` / `Toggle` / `Resolve` / `Delete`) survives a full browser `F5` hard reload, proving PostgreSQL 16 persistence and session continuity.
4. **3-Viewport, Dual-Theme & Main-Thread Visual Inspection**: Capture unblurred screenshots across Desktop (`1440x900`), Tablet (`768x1024`), and Mobile (`375x812`) in BOTH Dark Mode and Light Mode. Reset browser emulation to Desktop `1440x900` (`isMobile: false`, `deviceScaleFactor: 1`) as the final QA step, and personally inspect every PNG on the main thread via `read_file` BEFORE sign-off.
5. **Direct Inline Chat Proof & Evidence Hygiene**: Store screenshots under `docs/qa-evidence/<YYYY-MM-DD>/<task-name>/`, copy proof PNGs into `<appDataDir>/brain/<conversation-id>/`, and embed `![caption](...)` + `[filename](file:///...)` directly in the final chat summary.
