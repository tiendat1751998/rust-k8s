# Project Memory Guide (3-Tier Memory Loop v3.4.0)

Active memory across `.agents/memory/` and out-of-tree local episodic storage keeps short-term wave context, recurring pitfalls, architectural decisions, and baseline state synchronized across sessions and subagents.

## 3-Tier Memory Architecture

1. **Tier 1 — Short-Term Working Memory (`working_memory.md`)**:
   - [`working_memory.md`](working_memory.md) (`<= 55` lines, target `<= 900` chars so `SessionStart` `[MEMORY_BRIEFING]` renders untruncated).
   - Tracks `## Active Goal`, `## Recently Completed`, `## In-Progress / Parallel Worktrees`, `## Blocked / Pending Before Push`, and `## Next Actions`.
   - `memory_loop.ps1` injects it into main-thread `[MEMORY_BRIEFING]` (`<= 2,400` chars) and reminds once on `Stop` (`[MEMORY_CHECKPOINT_REQUIRED]`) if active turns did not update it.
2. **Tier 2 — Out-of-Tree Episodic Telemetry (`C:\Users\datdt\.gemini\config\memory\episodic\`)**:
   - `<repo>.jsonl` and `global_episodic.jsonl` live strictly outside git (zero dirty trees or merge conflicts across worktrees).
   - Auto-populated with secret-scrubbed (`<= 140` chars), mutex-serialized, 200-entry capped records on `GATE_DENY` (`epistemic_guard.ps1`) and `PostToolUse` `TOOL_ERROR` (`memory_loop.ps1`); `>= 2` occurrences emit `[PROMOTE_TO_LESSONS]`.
3. **Tier 3 — Long-Term Workspace & Global Memory**:
   - [`project_state.md`](project_state.md) — Current baseline, workspace/DB inventory, parallel worktrees, and verified gate outputs. Update at major phase/slice milestones.
   - [`decision_log.jsonl`](decision_log.jsonl) — Append-only JSONL ledger of non-trivial architectural, schema, API, security, and harness decisions (`DEC-XXX`).
   - [`lessons.jsonl`](lessons.jsonl) — Append-only JSONL ledger of workspace defect root causes and concrete prevention rules (`LES-XXX`).
   - `C:\Users\datdt\.gemini\config\memory\global_lessons.jsonl` — Cross-project global lessons (`GLES-XXX`).

## Subagent `[MEMORY_CONTEXT]` & `[MEMORY_DELTA]` Handoff
- Subagent `SessionStart` and `PreInvocation` immediately return `{}` (Cortex crash guard, `GLES-005`).
- Instead, `PreToolUse(invoke_subagent)` injects a `<= 1,200`-char `[MEMORY_CONTEXT]` digest (`Focus`, `Recent Pitfalls`, `Lessons`) and requires subagents to end with:
  ```text
  [MEMORY_DELTA]
  - DONE: <concise verified outcome>
  - MISTAKES_OR_BLOCKS: <gate blocks/bugs caught or none>
  - LESSONS_CANDIDATE: <reusable rule if >=2 retries or P0/HIGH, else none>
  - NEXT_OR_FOLLOWUP: <remaining debt/next step or none>
  ```

## JSONL Formatting Rules (Strict)
- **One valid JSON object per line** (LF endings only, no multi-line objects, no trailing commas, no comments, no blank lines).
- **Append-only**: Never edit or delete historical entries; supersede an old decision by appending a new `DEC-XXX` entry referencing the prior ID.
- **Zero Secrets**: Never store DSNs, passwords, tokens, or private keys in any memory file.
- **Archive Isolation**: If `.agents/memory/archive/` is created later, NEVER load it during routine tasks or session boot; reserve it strictly for deep historical forensics.

## Schemas

### `decision_log.jsonl`
```json
{"id":"DEC-001","ts":"2026-11-23T08:35:00Z","decision":"short title","context":"prompting problem","options":["A","B"],"choice":"B","reason":"why B won","consequences":["cost or trade-off"],"status":"accepted","author":"architect"}
```

### `lessons.jsonl`
```json
{"date":"2026-11-23","lesson_id":"LES-001","category":"SHORT_CATEGORY","root_cause":"observed failure mechanism","prevention_rule":"concrete enforceable rule"}
```
