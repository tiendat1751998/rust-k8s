# Page Spec: `/login` — Authentication & MFA (UI v4)

> **Route**: `/login` (Public; redirects authenticated sessions to `/` or `?redirect=...`)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `auth` (`POST /api/v1/auth/login`, `POST /api/v1/auth/login/mfa`, `GET /api/v1/auth/oidc/providers`, `POST /api/v1/auth/totp/{enroll,verify}`)

---

## 1. Layout & Viewport Structure (Obsidian & Porcelain 2026)

`/login` renders outside the authenticated floating App Shell via a **`52% / 48%` Architectural Split** (`lg:grid-cols-[52%_48%]`, `min-h-dvh`):
- **Desktop (`>= 1024px`)**:
  - **Left Showcase Column (`52%`, `.login-showcase-panel`)**: Ambient `--bg-hero-glow` (Sky + Teal radial spotlight, zero purple/indigo) layered over `--bg-dot-grid` on `--surface-1`:
    - Top header: brand shield emblem pill (`k8sagents-rust`), live `GET /healthz` `StatusDot` pill (`--bg-card-translucent`), and dark/light theme toggle.
    - Bold display heading (`tracking-[-0.035em]`): `Zero-SSH Infrastructure Control Plane` with `Infrastructure Control Plane` pill eyebrow.
    - Elevated translucent **Live Infrastructure Posture Card** (`--bg-card-translucent`, `backdrop-blur-md`, `--shadow-elevated`, `aria-label="Live Control Plane Probes"`) displaying live `/healthz` + `/readyz` rows (`control-plane`, `postgres`, `tunnel_hub`) with reduced-motion-guarded `.probe-pulse` emerald dot animation.
    - Compact **2×2 capability pills**: `Zero-SSH WSS`, `PG16 FORCE-RLS`, `Pure-Rust Zero-C`, `K8s Node Rescue`.
    - Baseline footer: `TLS 1.3 · PG16 RLS · Pure-Rust Zero-C`.
  - **Right Auth Column (`48%`)**: Elevated floating Auth Card (`max-width: 430px`, `rounded-2xl`, `--bg-card`, `--color-border-strong`, `--shadow-drawer`, `padding: 24px/32px`) on `--bg-canvas`.
- **Tablet & Mobile (`< 1024px`)**: Showcase prose, probe card, capability pills, and footer collapse (`hidden lg:flex`), leaving only the compact top header bar above the elevated Auth Card so the primary `Sign In to Console` submit button stays comfortably above the fold (`< 600px`, `scrollWidth <= clientWidth`).

---

## 2. Two-Step Authentication, OIDC SSO & Forced TOTP Flow

### Step 1 — Email & Password (`Argon2id`) + OIDC Discovery
- **Fields**:
  - `Email / Username` (`id="username"`, `type="text"`, `autocomplete="username"`, leading `user` icon inside `36px` recessed `--bg-field` `.input`)
  - `Password` (`id="password"`, `type="password"`, `autocomplete="current-password"`, leading `lock` icon + trailing show/hide SVG button)
  - `Remember session` checkbox (selects persistent refresh cookie vs session-scoped)
- **Submit Button**: `.btn.btn-primary.btn-lg.btn-full`, label `Sign In to Console`. Disabled with intentional sky-tinted fill (`--bg-btn-primary-disabled`) while inputs empty, cooldown active, or request in flight (`<span class="spinner"></span> Authenticating...`).
- **OIDC SSO (`oidcProviders.length > 0`)**: Renders divider and `.btn.btn-secondary.btn-lg.btn-full` links to `/api/v1/auth/oidc/{slug}/start`.

### Step 2 — TOTP 2FA / Recovery Code (`mfa_challenge_token`) & OIDC TOTP Enrollment
- **MFA Challenge (`step === 'mfa'`)**: 6-digit numeric input (`id="mfa-code"`, `inputmode="numeric"`, `maxlength="6"`, monospace centered tracking) + `Verify Code` primary CTA + `Use backup recovery code` toggle (`id="recovery-code"`).
- **Forced TOTP Enrollment (`step === 'enroll'`)**: Consumes `#oidc_enroll=` fragment token, displays Base32 secret & one-time recovery codes with `<CopyButton>`, and activates via `id="enroll-totp-code"`.

---

## 3. States & Accessibility

| State | Visual & Interactive Behavior |
| :--- | :--- |
| **Validation / Auth Error** | Top inline alert (`#login-error-alert`, `role="alert"`, `--color-status-offline-bg`, `--color-status-offline-border`, `--color-status-offline` text). Never discloses whether email or password specifically failed (`Invalid credentials or expired code`). |
| **Rate Limited (`429`)** | Displays countdown / retry hint from `Retry-After` header; submit button disabled until cooldown clears. |
| **Loading** | Active `.spinner` inside primary button only; inputs disabled during Argon2id verification; `/healthz` + `/readyz` + OIDC probes abort via `AbortController` on unmount. |
| **Keyboard / A11y** | `Enter` submits active form step; `Escape` clears error, exits recovery mode, or returns to credentials; all inputs bind `<label for>`, `aria-invalid`, and `:focus-visible` ring + `--focus-halo`. |
