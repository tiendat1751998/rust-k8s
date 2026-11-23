# Page Spec: `/logs` — Real-Time Log Stream

> **Route**: `/logs` (Sidebar Group: **Operations**, Role: `viewer+`)
> **Overrides / Extends**: [MASTER.md](../MASTER.md) · **Backend Module**: `logs` (`GET /api/v1/logs/stream` WS, `GET /api/v1/logs/query`, `GET /api/v1/logs/histogram`)

---

## 1. Layout Geometry & Toolbar

`/logs` uses a viewport-locked flex workspace (`height: calc(100vh - 80px)`, `min-height: 500px`, `.route-logs` compact padding `12px 16px` defined in `frontend-vue/src/assets/css/shell.css`):
- **`LogStreamToolbar`** (compact single row on desktop, wrapping cleanly to 2 rows on tablet/mobile):
  1. **Mode Toggle** (`.segmented-control`): `Live Tail` (WS `100 ms` micro-batch) vs `Ring History` (queries agent `4 MiB` circular byte slab via `memchr::memmem` `8 KB` reverse scan at `/api/v1/logs/query`, `limit <= 100`).
  2. **Node Selector**: `All Nodes` or specific online/offline node (`?node=...`).
  3. **Source / Service Selector**: Discovered containers, K8s pods (`?app=...&namespace=...`), or `journalctl` (systemd units on Linux hosts).
  4. **Level Pills**: `ALL`, `ERROR`, `WARN`, `INFO`.
  5. **Keyword Filter**: Debounced `32px` search input (`?search=...`).
  6. **Controls**: `Histogram` toggle (`LogVolumeHistogram`), `Wrap` line wrap toggle, `Pause/Tail` toggle, `Clear`, `Export .txt`.

---

## 2. VirtualWindow Stream Canvas (`60 FPS`)

- **Surface**: `--bg-terminal` (`#0b0f17` dark / `#f8fafc` light), `1px solid var(--color-border-subtle)`, `--font-mono` `12px` (`line-height: 1.5`).
- **Batching & Virtualization**:
  - Consumes `log_batch` WS frames flushed every **`100 ms`** (`<= 200` lines/batch).
  - `VirtualWindow` renders only visible viewport rows + overscan (`~40–60` DOM nodes), maintaining **`60 FPS` (`<= 16.6 ms`/frame)** across `10,000+` buffered entries.
  - Hovering over the terminal when `hoverPauseEnabled` is active pauses auto-scroll cleanly without dropping incoming frames; displays floating `Resume Auto-Scroll (N new lines)` pill at bottom right.
- **Columns per Log Row** (tabular-aligned inline):
  `Timestamp (HH:MM:SS.mmm)` · `Level Badge` (`ERROR` rose, `WARN` amber, `INFO` neutral muted) · `Node / Service` (`click` filters by service) · `Scrubbed Message` (`InStreamRedactor` outputs literal `[REDACTED]` in muted chip styling).

---

## 3. Drawers, Banners & States

- **Congestion Alert Banner**: Displays when `dropped > 0` from agent `mpsc::channel(512)` `try_send` protection:
  `Stream buffer congested: <N> logs dropped. Switch to Ring History or narrow service filter.` + `Switch to History` CTA.
- **Offline Node Banner**: When selected node tunnel is `offline`, disables `Live Tail` and offers `Query Last Ring Buffer` / `Switch to History`.
- **`LogContextDrawer` (`SlideOverDrawer`, `540px`)**: Opens when clicking any log line; displays raw structured metadata (`node`, `source`, `stream`, `ts`), surrounding `-20 / +20` lines, and `Filter This Service` / `Copy Raw Line` buttons.
- **Empty / Error States**: Calm terminal empty state (`Awaiting log lines matching current filter...` or `Live stream disconnected — Reconnecting...`).
- **Responsive (`375x812`)**: Toolbar stacks cleanly into 2 compact rows; `Wrap Lines` defaults to `true` on `< 768px` so long log lines never force horizontal page overflow (`scrollWidth <= clientWidth`).
