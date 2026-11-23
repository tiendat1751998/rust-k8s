# Project Memory Guide

Active context files in `.agents/memory/` keep architectural decisions, operational lessons, and project state synchronized across agent sessions.

## Files
1. [`project_state.md`](project_state.md) — Current baseline, workspace inventory, active tasks, and latest verification results. Update at major phase/slice milestones.
2. [`decision_log.jsonl`](decision_log.jsonl) — Append-only JSONL ledger of non-trivial architectural, schema, API, security, and dependency decisions.
3. [`lessons.jsonl`](lessons.jsonl) — Append-only JSONL ledger of recurring defect root causes and concrete prevention rules.

## JSONL Formatting Rules (Strict)
- **One valid JSON object per line** (no multi-line objects, no trailing commas, no comments, no blank lines).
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
