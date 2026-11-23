# Page Spec: `/settings` — Workspace, RBAC, Channels & Audit

> **Route**: `/settings` (Sidebar Group: **Governance & Admin**, Role: `admin`; all authenticated users may manage their own TOTP 2FA enrollment)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Modules**: `auth`, `alerts`, `automation` (`/api/v1/settings/*`, `/api/v1/workspaces/members/*`, `/api/v1/auth/totp/*`, `/api/v1/auth/api-keys*`, `/api/v1/audit`)

---

## 1. Header & Tabs

- **Page Header**:
  - Title: `Settings`
  - Subtitle: `Workspace configuration, TOTP 2FA enrollment, RBAC members, notification channels, and immutable audit ledger.`
  - Actions: `Sync` (`.btn-secondary.btn-sm`) + `Save Changes` (`.btn-primary.btn-sm`, on `?tab=general` when dirty).
- **`UnderlineTabs` (`?tab=`)**:
  - `?tab=general` (default): `General & Security`
  - `?tab=access`: `Users & RBAC` (`workspace_members` + `api_key` tokens)
  - `?tab=channels`: `Notification Channels`
  - `?tab=audit`: `Audit Ledger` (`audit_events`)

---

## 2. Sub-View Specifications

### `?tab=general` (Workspace Preferences, 2FA & Backup Public Key)
- **Workspace Defaults Form** (`max-width: 560px`, `.setting-row` stacked label + description + control):
  - Workspace Name & Default ID (`00000000-0000-0000-0000-000000000001` read-only copyable).
  - Partition Retention Summary (`node_metrics_raw`: `7d` daily, `node_metrics_1m`: `90d` monthly, `audit_events`: `365d` monthly).
  - **Workspace `X25519` Backup Public Key**: Displays active public key fingerprint + rotate public key input (clarifying private key remains strictly offline).
- **Personal Security Card**:
  - **Two-Factor Authentication (TOTP)**: Status (`6px` green dot `Enabled` or `.badge-amber` `Not Enrolled`). `Enroll 2FA` opens inline QR SVG + manual base32 secret + 6-digit verify + one-time Recovery Codes card. `Disable 2FA` requires current password + valid TOTP code.

### `?tab=access` (`workspace_members` & Scoped API Keys)
- **Filter Toolbar (`42px`)**: Search email/display_name + Role filter (`All`, `admin`, `operator`, `viewer`) + `Invite Member` button + `Create API Key` (`POST /api/v1/auth/api-keys`, `auth_sessions.token_kind = 'api_key'`, revocable via `DELETE /api/v1/auth/api-keys/{id}`).
- **Operational Table Columns**: `User Email & Display Name`, `Role` selector (`admin`, `operator`, `viewer`), `2FA Status` (`6px` dot `Enrolled` / `.badge-amber` `Pending`), `Actions` (`Remove Member`).

### `?tab=channels` (Alert Notification Delivery)
- **Toolbar + Cards/Table**: Phase 1 supports **Webhook (HMAC-SHA256 signed)** and **Telegram (one-way alert delivery)** configured inside `workspaces.settings`. Each channel includes a `Test Delivery` button (`.btn-secondary.btn-xs`) showing live pass/fail latency. *(Interactive Telegram approval callbacks remain Phase 2.)*

### `?tab=audit` (Immutable `audit_events` Ledger)
- **Filter Toolbar (`42px`)**: Search by actor/action/`target_id` + Step-Up filter (`All`, `Step-Up Verified Only`) + Cursor pagination (`limit <= 100`).
- **Operational Table Columns**:
  `Occurred At (UTC)` (`--font-mono`) · `Actor` · `Action` (`e.g. backup.restore`, `host.drain`, `host.pty.open`) · `Target (type:id)` · `IP` (`ip_addr`) · `Actions` (`Inspect Metadata`).
- **`AuditDiffDrawer` (`SlideOverDrawer`, `540px`, `<Teleport to="body">`)**: Displays sanitized `metadata` JSONB payload, `request_id`, and `totp_verified_at` evidence.

---

## 3. States & Responsive Layout

- **Access Guard**: Non-`admin` users visiting `/settings` tabs other than personal 2FA setup are redirected to `/` by router guard or receive `403 FORBIDDEN`.
- **Mobile (`375x812`)**: Tabs scroll horizontally cleanly (`overflow-x: auto`); settings forms expand `100%` width; RBAC and Audit tables switch to `.mobile-only` structured cards (`scrollWidth <= clientWidth`).
