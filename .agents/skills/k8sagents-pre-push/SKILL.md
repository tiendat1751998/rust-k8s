---
name: k8sagents-pre-push
description: >-
  Use before committing, merging, or pushing changes in k8sagents-rust to run
  scoped Rust/PG16, Vue 3, secret-scan, hardcode-guard, memory, and worktree
  cleanup gates.
---

# `k8sagents-rust` Pre-Push & Verification Gate

Run all verification commands relevant to the modified scope with zero raw secrets,
zero internal mocks, and zero silent test skips.

## 1. Prerequisites (Once per Clone + Live PG16 Env)

1. Confirm version-controlled Git hooks are active:
   ```bash
   git config --get core.hooksPath   # must output: .githooks
   ```
   If unset, run `git config core.hooksPath .githooks`.
2. Ensure live PG16 env vars (`DATABASE_URL` as `app_user` `NOBYPASSRLS`,
   `MIGRATOR_DATABASE_URL` as `k8sagents_migrator`) are exported from `.env` or
   shell (`${VAR}` / `<PLACEHOLDER>` only — never inline raw passwords).

## 2. Rust & PostgreSQL 16 Gate (When `crates/` or `Cargo.*` Changed)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --lib --bins -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features -- --test-threads=1
```

## 3. Frontend Gate (When `frontend-vue/` Changed)

```bash
npm --prefix frontend-vue run type-check   # vue-tsc --noEmit
npx --prefix frontend-vue vitest run
npm --prefix frontend-vue run build        # vite build (assetsInlineLimit: 0)
```

## 4. Secret-Scan, Hardcode-Guard & Diff Hygiene (Always Required)

```bash
git diff --check
python -B scripts/secret-scan.py --staged
python -B scripts/secret-scan.py --all
python -B scripts/hardcode-guard.py --staged
python -B scripts/secret-scan.py --push
python -B scripts/hardcode-guard.py --push
```

- For range audits against `origin/main`, also run `--range origin/main..HEAD` on
  both `scripts/secret-scan.py` and `scripts/hardcode-guard.py`.
- When `scripts/`, `.githooks/`, or `.github/` changed, run
  `python -B scripts/test_secret_scan.py` and `python -B scripts/hardcode_guard_test.py`.
- When `deploy/` or `Cargo.toml`/`deny.toml` changed, run scoped `helm lint`,
  `terraform -chdir=deploy/terraform/aws validate`, and `cargo deny check`.

## 5. Memory Checkpoint & Post-Merge Cleanup

1. Update `.agents/memory/working_memory.md` (`<= 55` lines, target `<= 900` chars)
   with verified status, active worktrees, and remaining blockers.
2. Append `DEC-XXX` to `.agents/memory/decision_log.jsonl` for architectural/harness changes.
3. After merging feature/subagent branches to `main`, prune immediately:
   ```powershell
   git branch -d <branch>
   git worktree prune
   git worktree list
   git branch --no-merged
   ```
