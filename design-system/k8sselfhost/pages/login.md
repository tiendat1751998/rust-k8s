# Page Spec: `/login` — Authentication & MFA

> **Route**: `/login` (Public; redirects authenticated sessions to `/` or `?redirect=...`)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `auth` (`POST /api/v1/auth/login`, `POST /api/v1/auth/login/mfa`)

---

## 1. Layout & Viewport Structure

`/login` renders outside the 2-column authenticated App Shell:
- **Desktop (`>= 1024px`)**: Centered two-column container (`max-width: 920px`, `gap: 32px`) on `--bg-canvas` (`#0b0f17` dark / `#f8fafc` light):
  - **Left Column (`380px`)**: Calm operational status panel (`k8sagents-rust` wordmark, Zero-SSH control plane summary: Outbound WSS Agents, RLS Multi-Workspace Isolation, Step-Up TOTP Governance, plus a live `GET /healthz` `6px` status dot indicator). Zero decorative neon glows or marketing hero text.
  - **Right Column (`420px`)**: Auth form card (`--bg-card`, `1px solid var(--color-border-subtle)`, `border-radius: var(--rounded-lg)`, `padding: 28px`).
- **Tablet (`768x1024`)**: Single centered `420px` auth card; left summary panel collapses into compact header badge.
- **Mobile (`375x812`)**: Sticky `44px` mobile command bar (`Enterprise Access` + `TLS 1.3` mono badge) + full-width auth card (`padding: 20px`), `scrollWidth <= clientWidth`.

---

## 2. Two-Step Authentication Flow

### Step 1 — Email & Password (`Argon2id`)
- **Fields**:
  - `Email / Username` (`id="username"`, `type="text"`, `autocomplete="username"`, height `38px`, `--color-surface-inset`)
  - `Password` (`id="password"`, `type="password"`, `autocomplete="current-password"`, show/hide toggle SVG button)
  - `Remember session` checkbox (selects persistent refresh cookie vs session-scoped)
- **Submit Button**: `.btn.btn-primary` full-width (`38px`), label `Sign In to Console`. Disabled while inputs empty or request in flight (`<span class="spinner"></span> Authenticating...` — expects `50–250 ms` Argon2id verification).

### Step 2 — TOTP 2FA / Recovery Code (`mfa_challenge_token`)
- Triggered automatically when Step 1 returns `401 MFA_REQUIRED` / `mfa_required: true`:
  - **TOTP Mode** (default): 6-digit numeric input (`inputmode="numeric"`, `maxlength="6"`, `autocomplete="one-time-code"`, monospace centered tracking) + `Verify Code` primary CTA + `Use backup recovery code` ghost link.
  - **Recovery Mode**: Single-use recovery code input + `Verify Recovery Code` + `Back to authenticator code` link.

---

## 3. States & Accessibility

| State | Visual & Interactive Behavior |
| :--- | :--- |
| **Validation / Auth Error** | Top inline alert (`role="alert"`, `--color-status-offline-bg`, `--color-status-offline-border`, `--color-status-offline` text). Never discloses whether email or password specifically failed (`Invalid credentials or expired code`). |
| **Rate Limited (`429`)** | Displays countdown / retry hint from `Retry-After` header; submit button disabled until cooldown clears. |
| **Loading** | Active `.spinner` inside primary button only; inputs disabled during Argon2id verification. |
| **Keyboard / A11y** | `Enter` submits active form step; `Escape` clears error or returns from Recovery mode to Step 1; all inputs bind `<label for>` + `:focus-visible` ring. |
