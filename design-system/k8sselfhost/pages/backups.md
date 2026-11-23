# Page Spec: `/backups` — Encrypted Backup Vault

> **Route**: `/backups` (Sidebar Group: **Governance & Admin**, Role: `viewer+` read, `operator+` trigger/verify, `admin` policy CRUD & Step-Up restore)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `backups` (`/api/v1/backups/*`)

---

## 1. Header, Security Posture & Tabs

- **Page Header**:
  - Title: `Backups`
  - Subtitle: `PostgreSQL (pg_dump) & Volume/Directory (.tar.zst) backups with env:* secret refs, X25519+AES-256-GCM, and S3 WORM / NFS targets.`
  - Actions: `New Policy` (`.btn-primary.btn-sm`, on `?tab=policies`, `admin`) + `Sync Vault` (`.btn-secondary.btn-sm`).
- **`CompactSummaryStrip` (`42px`)**: `Succeeded Runs` (`succeeded / total`), `Active Policies` (`enabled / total`), `Destinations` (`s3_worm` / `local_nfs`), `Total Compressed`.
- **`UnderlineTabs` (`?tab=`)**:
  - `?tab=snapshots` (default): `Snapshots (<count>)` (`backup_runs`)
  - `?tab=policies`: `Policies (<count>)` (`backup_policies`)
  - `?tab=storage`: `Targets & X25519 Keys`

---

## 2. Sub-View Specifications

### `?tab=snapshots` (`backup_runs` Ledger)
- **Filter Toolbar (`42px`)**: Search by run ID, policy, or node; Status pills (`All`, `succeeded`, `running`, `queued`, `failed`).
- **Operational Table Columns**:
  | Column | Formatting & Security Rules |
  | :--- | :--- |
  | `Run / Started` | Run ID (`--font-mono`) + `started_at` UTC timestamp |
  | `Policy & Node` | Policy name + target edge node (`secret_ref: env:*` badge — plaintext DSN NEVER shown) |
  | `Driver & Dest` | `postgres` / `volume_dir` · `s3_worm` / `local_nfs` + `zstd+X25519+AES-256-GCM` |
  | `Size` | `bytes_compressed` / `bytes_uncompressed` (`tabular-nums`) |
  | `SHA-256` | Truncated `sha256_manifest` (`12 chars...`) + copy button |
  | `Status` | `6px` green dot + `Succeeded` OR `.badge-amber` `Queued`/`Running` / `.badge-rose` `Failed` |
  | `Actions` | `Verify` (`POST .../verify` via `control-plane` read-only S3 auditor role), `Dry-Run Restore`, `Execute Restore` (`admin` + **`StepUpTotpModal`**) |

### `?tab=policies` (`backup_policies`)
- **Operational Table Columns**: `Policy Name`, `Target Node`, `Driver` (`postgres` / `volume_dir`), `Secret Ref` (`env:*`), `Cron Schedule` (`--font-mono`), `Retention` (`retention_count` snapshots), `Dest` (`s3_worm` / `local_nfs`), `Enabled` switch, `Actions` (`Trigger Now`, `Edit`, `Delete`).

### `?tab=storage` (`s3_worm` / `local_nfs` & `X25519` Key Status)
- **Cards/KV View**: Displays configured `dest_kind` (`s3_worm` with edge-node write-only `s3:PutObject` / `AbortMultipartUpload` / `ListBucketMultipartUploads` IAM + explicit `Deny` on `GetObject`/`Delete*`/`PutObjectRetention` + S3 Object Lock WORM, alongside `control-plane` read-only S3 auditor verify posture; or `local_nfs` mount path) and active **`x25519_public_key` fingerprint** (noting the `X25519` private key remains offline).

---

## 3. Drawers, Restore Gate (`<Teleport to="body">`) & States

- **`BackupPolicyDrawer` (`SlideOverDrawer`, `540px`)**: Policy `name`, `node_id`, `driver` (`postgres` | `volume_dir`), `target_path_or_db`, **Secret Ref** (`env:[A-Z0-9_]+`, helper: *"Resolved from `/etc/k8s-agent/secrets.env` (`0600`) on target node; never paste passwords here"*), `dest_kind` (`s3_worm` | `local_nfs`), `dest_uri`, `cron_expr`, `retention_count`, and `x25519_public_key`.
- **`RestoreBackupModal` + `StepUpTotpModal`**:
  1. `Execute Restore` opens `RestoreBackupModal` (`Dry-Run` vs `Live Restore`, target node, `secret_ref`, and transient `X25519` private key input held strictly in-memory for the stream and never persisted).
  2. Live Restore requires **`admin`** + **`StepUpTotpModal`** (`30s` fresh 6-digit TOTP) before `POST /api/v1/backups/runs/{id}/restore` dispatches.
- **Loading / Empty / Mobile (`375x812`)**: Running runs poll every `3s`; empty state prompts `Create First Backup Policy`; mobile renders snapshot cards with `SHA-256` copy & `Verify` / `Restore`.
