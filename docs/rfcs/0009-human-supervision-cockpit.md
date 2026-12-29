# RFC 0009: Human Supervision, Fractal Atendimento Cockpit & Inline Workflow Activity Pills

- **Status:** Partly implemented: 9A (`#144`) and 9B (`#145`) merged 15 Dec 2026. Of 9C, a basic Practice start and "Ask Alex about this" exist; the live channel bridge, the SimWorld wiring and the outcome banner are open (`#188`).
- **Repository:** `automagik-si/alex` (100% generic, tenant-free, `0 B` diff in `crates/alex-harness` and `crates/alex-agentd`, `0` new Cargo dependencies)
- **Supersedes / Unifies:** Ad-hoc simulation screens, scattered background job badges, and single-thread-only home UI
- **Depends On:** RFC 0004 (immutable policy/skill promotion), RFC 0007 (identity repo, single-origin auth, jobs, palettes), RFC 0008 (Flight Recorder, self-diagnose workflow, observe-only terminal)

---

## 1. Problem & Human Mission

Modern contact centers have millions of real, everyday people answering phones, WhatsApp, website chat, and partner desks. When organizations deploy AI agents to handle live conversations, the default industry path replaces those workers with opaque dashboards built for engineers.

**Alex takes the opposite path:** turn every logged-in contact-center worker into a **human supervisor and coach** who keeps their job, catches edge cases in seconds, steps in effortlessly when a customer needs a human, and sees their everyday corrections make the AI measurably better over time.

### Two Non-Negotiable Constraints
1. **30-second Day-1 clarity for everyday workers:** A non-technical contact-center worker (zero AI, prompt, ontology, or engineering vocabulary) must be able to log in via Automagik ID, see **one familiar chat screen**, scan which live conversations need help, take over with one click, and coach the AI in plain language (`✓ Good` / `How I'd answer`) without ever touching prompts, rules, or technical logs.
2. **Full under-the-hood observability for authorized technical staff (`Training X-Ray`):** Trainers, QA engineers, and operators need live visibility into prompts, tool calls, voice waterfalls, DataGuard verdicts, model routing, and sandboxed diagnostic terminals — strictly gated behind an explicit `Training X-Ray` permission/toggle that is **OFF (and absent from UI)** for everyday workers.

---

## 2. Core UX Architecture

### 2.1 One Chat Screen + Collapsible Left `ConversationRail`
The home page remains **one clean chat canvas** — never a multi-panel enterprise maze. On the left sits a collapsible `ConversationRail` (desktop: `260px` collapsible to `0px` rail toggle; mobile: full-height slide-over drawer) organizing the **mother thread** and its **fractal child conversations**:

1. **Pinned Top — `Ask Alex` (Mother / Oracle Thread):**
   - The supervisor's main conversation with Alex (the mother of the fractal).
   - Used for daily questions, escalations, summaries, and context-pinned coaching (`Ask Alex about this` from any child conversation).
2. **`Needs help` (Live Escalations — Action Queue):**
   - Only real live conversations currently waiting for human attention (escalation trigger, negative sentiment, guard hold, low confidence, or customer requesting a human).
   - Sorted by wait time; shows **channel monochrome SVG icon** (Phone, WhatsApp, Website, Partner/Broker), customer display handle/masked label, 1-line plain reason (`"Asked for a human"`), and calm elapsed badge.
3. **`Other conversations` (Active & Recent Real Conversations):**
   - Ongoing and recently finished real AI conversations across all channels declared by the active agent ontology.
   - Quiet by default; searchable/filterable by channel icon.
4. **`Practice` (Simulated Conversations — Unified, Same Chat UI):**
   - Simulated conversations live in the **exact same chat interface** as real conversations ("pretending real people can" — zero separate confusing simulation dashboard to learn).
   - Visually unmistakable via a calm muted `"Practice"` ribbon + dashed surface tint so a worker can **never** mistake a practice session for a live customer.
   - **`+ Practice` (2-click launcher):** Click `+ Practice` → pick a channel (e.g., `WhatsApp`, `Phone`) and a plain-language scenario preset (or `"Random customer"`) → drops straight into a live simulated conversation.

### 2.2 Everyday Supervision Inside a Conversation
When a worker opens any real conversation from the left rail:
- **Read-only observation by default:** The composer is replaced by a calm single-action footer: `[ Take over ]` (plus `[ Ask Alex about this ]`). A worker can NEVER accidentally send a message to a real customer while just reading.
- **Atomic `[ Take over ]` lease:**
  - Clicking `[ Take over ]` acquires a server-side atomic takeover lease (`POST /_alex/conversations/:id/takeover`) with an explicit owner identity and TTL/heartbeat.
  - While leased, AI auto-replies on that conversation are paused server-side, the worker types/speaks directly in the familiar chat composer, and clicking `[ Hand back to Alex ]` atomically releases the lease (`POST /_alex/conversations/:id/handback`).
  - If another worker already holds the lease, the UI shows `"Being handled by <Name>"` and refuses dual-write (`409 Conflict`).
- **Inline 2-Button Coaching (Zero Rule/Prompt Editing):**
  - Every AI message in a real or practice conversation offers two quiet actions on hover/tap:
    - **`✓ Good`** — records positive reinforcement signal (`POST /_alex/conversations/:id/feedback`).
    - **`How I'd answer`** — opens a single plain-text box: *"Type how you would have answered this customer."*
  - **Safe, immutable learning loop:** Worker feedback NEVER mutates `SOUL.md`, prompts, or production rules directly. It writes a structured `CurationExampleV1` candidate into the immutable RFC 0004 review/replay queue. When a trainer approves and promotes an improvement (verified against replay benchmarks), the contributing worker receives quiet outcome credit (`"Your suggestion helped improve 14 conversations this week"`).

### 2.3 Progressive Disclosure: `Training X-Ray` Flag
- **Gated strictly by server-verified Automagik ID role/claim** (`trainer`, `operator`, or `owner` — NEVER client-only `localStorage` or spoofable header).
- **Invisible for everyday workers (`agent` / `curator` role):** Zero mention of X-Ray, tokens, prompts, waterfalls, or terminals anywhere in the DOM.
- **OFF by default even for authorized roles:** A quiet single toggle (`Training X-Ray`) in the top chrome / rail footer reveals:
  - Per-message telemetry micro-strip (model tier, TTFT, tok/s, DataGuard verdict, latency)
  - Inline 6-stage Voice Waterfall (`DiagnosticWaterfallCard` from RFC 0008)
  - Live observe-only sandbox terminal (`TerminalPane`) when inspecting diagnostic/agent runs
  - Tool call inputs/outputs, ontology route matched, and curation queue promotion status.

---

## 3. Inline Workflow Activity Pills (`[icon] • • •` → Click to Inspect)

Every background task or workflow kicked off in chat (`code.delegate`, `diagnose.incident`, `voice.train`, `pet.studio`, `simworld.eval`, `agent.install`, or any custom mounted workflow) follows **one calm, zero-clutter visual pattern**:

1. **Human prose first:** Alex immediately replies in natural conversation (*"Sure — I'm checking the logs and comparing both threads now."*).
2. **One compact clickable pill directly below the message:**
   - **Running:** `[svg-icon] • • •` (16px crisp monochrome stroke SVG + subtle 3-dot pulse; zero walls of logs, zero progress-bar clutter in the conversation stream).
   - **Awaiting human confirmation:** `[svg-icon] Ready to review` (quiet gold accent dot, e.g., RFC 0008 GitHub issue approval or curation promotion).
   - **Completed / Failed:** `[svg-icon] Done · 12s` or `[svg-icon] Needs attention` (stays compact and clickable in thread history).
3. **Click = Inspect (role-aware):**
   - **Everyday mode:** Clicking the pill opens a plain-language summary card (what Alex checked, outcome, or 1-click confirmation).
   - **`Training X-Ray` ON:** Clicking the exact same pill opens the full inspector (live observe-only xterm terminal, 6-stage waterfall, steps, GitHub issue gate, or raw job metadata).

### 3.1 Zero Emojis — Manifest-Driven Monochrome SVG Icons (Low Complexity, High Gains)
Icons are **never emojis** and are **separated by workflow type & channel type**, storable directly inside each workflow/channel folder manifest with a tiny built-in fallback set:

#### Folder / Manifest Convention (`workflow.json` or ontology `channels.json`)
```json
{
  "kind": "diagnose.incident",
  "ui": {
    "icon": "activity",
    "icon_file": "icon.svg",
    "label": "Self-diagnose",
    "inspect": "diagnostics"
  }
}
```

#### Two-Tier Icon Resolution (Zero XSS, Palette-Reactive)
1. **Built-in curated 16px monochrome stroke SVG set (`apps/web/src/components/icons/workflowIcons.tsx`):**
   - Workflows: `briefcase` (`code.delegate` / generic task), `activity` (`diagnose.incident`), `mic` (`voice.train`), `feather` (`pet.studio`), `compass` (`simworld.eval` / practice), `terminal` (`agent.install`).
   - Ontology Channels: `phone` (voice/SIP), `message-circle` (WhatsApp/chat), `globe` (website), `users` (partner/broker desk).
   - All render with `stroke="currentColor"`, `strokeWidth={1.6}`, `fill="none"`, guaranteeing WCAG 2.2 AA contrast in both Night and Day themes and custom RFC 0007 palettes.
2. **Optional custom folder `icon.svg` (confined & inert):**
   - If a workflow or ontology channel folder provides a local `icon.svg` (`<= 4 KiB`), `plugins/serve` opens it via FD-bound `O_NOFOLLOW` confinement inside `<workspace>/.alex/` or `<alex_dir>/repo/`, validates `<svg` root and absence of `<script`/`foreignObject`/`on*` attributes, and serves it at `GET /_alex/assets/icons/:kind` with:
     - `Content-Type: image/svg+xml`
     - `Content-Security-Policy: default-src 'none'; sandbox`
     - `X-Content-Type-Options: nosniff`
     - `Cache-Control: private, max-age=300`
   - The SPA renders custom icons strictly via **CSS `mask-image`** (`background-color: currentColor; mask: url(/_alex/assets/icons/<kind>) center / contain no-repeat;`) — making script execution / SVG DOM injection impossible while automatically tinting the icon to the active palette's `--text` / `--gold` token.

---

## 4. Backend Contracts (`plugins/serve`, Zero Core Bloat)

All new state and endpoints live strictly inside `plugins/serve/src/` (`0 B` diff in `crates/alex-harness`, `crates/alex-agentd`, and `Cargo.lock`):

### 4.1 Role & Permission Model (Server-Enforced)
Extends `CallerRole` / Automagik ID claims cleanly without widening `EndUser`:
- `EndUser` — customer-facing runtime only (`403` on all `/_alex/conversations*`, `/_alex/jobs*`, `/_alex/flight-recorder*`, `/_alex/diagnose*`).
- `Curator` (Everyday Contact-Center Worker) — can list/read authorized conversations, acquire/release atomic takeover leases, send replies on leased conversations, start `+ Practice` runs, submit `✓ Good` / `How I'd answer` coaching candidates, and view plain-language workflow pill summaries. **Cannot** read `FlightRecorder`, `DoctorBundle`, `Training X-Ray` payloads, raw terminals, or policy/GitHub gates (`403` fail-closed).
- `Trainer` / `Operator` / `Owner` — all `Curator` permissions PLUS `training_xray: true` capability flag on `GET /_alex/auth/me`, full access to `Training X-Ray` overlays, curation review/promotion queue, and RFC 0008 diagnostics (with Owner retaining exclusive policy mutation & GitHub approval authority).

### 4.2 HTTP & SSE Surface
| Method & Path | Scope | Purpose |
|---|---|---|
| `GET /_alex/auth/me` | Authenticated | Returns `{ role, display_name, capabilities: { supervise, practice, training_xray, diagnose, approve_issues } }` (authoritative UI gating) |
| `GET /_alex/channels` | `Curator+` | Returns ontology-defined channels (`id`, `label`, `icon`, `kind`) + workflow UI manifest icons |
| `GET /_alex/assets/icons/:kind` | `Curator+` | Serves FD-confined, CSP-sandboxed `icon.svg` (`<= 4 KiB`) for `mask-image` rendering |
| `GET /_alex/conversations` | `Curator+` | Lists `{ mother, needs_help, active, practice }` summaries (cursor-paginated, channel-filterable) |
| `GET /_alex/conversations/events` | `Curator+` | Monotonic SSE stream (`conversation.updated`, `needs_help.changed`, `lease.changed`, `message.added`) with cookie logout/expiry revocation & `boot_utc_ms` cursor |
| `GET /_alex/conversations/:id/messages` | `Curator+` | Message history + attached inline workflow activity pills (`job_id`, `kind`, `icon`, `status`, `elapsed_s`) |
| `POST /_alex/conversations/:id/takeover` | `Curator+` | Atomically acquires takeover lease (`409` if already held by another worker; pauses AI auto-reply) |
| `POST /_alex/conversations/:id/handback` | `Curator+` | Releases takeover lease (lease holder or `Owner`/`Operator` override) and resumes AI |
| `POST /_alex/conversations/:id/messages` | `Curator+` | Sends human reply strictly when caller holds active lease (or on `mother` / `practice` threads) |
| `POST /_alex/conversations/:id/feedback` | `Curator+` | Records immutable `CurationExampleV1` (`verdict: "good" \| "rewrite"`, optional `suggested_reply`) into `/alex/runtime/curation/` (NEVER mutates `repo/` directly) |
| `POST /_alex/practice/start` | `Curator+` | Launches a 2-click simulated conversation (`channel_id`, `scenario_id?`) backed by SimWorld, returning `conversation_id` |
| `GET /_alex/curation/impact` | `Curator+` | Returns calm outcome credit for the logged-in worker (`promoted_count`, `helped_conversations_7d`) |

### 4.3 Privacy & Durability Guarantees
- All curation candidates, leases, and conversation indexes persist strictly under `/alex/runtime/` (`0700` dirs, `0600` files, atomic confined writes) — never inside git-tracked `/alex/repo/`.
- `CurationExampleV1` passes DataGuard PII redaction before entering any replay dataset or promotion pipeline.
- Every SSE stream (`/conversations/events`, `/jobs/events`, `/flight-recorder/events`) enforces immediate termination on cookie logout or session expiry.

---

## 5. Three-PR Execution Plan (Stacked, Independently Shippable)

| Slice | Scope | Deliverables & Verification Gate |
|---|---|---|
| **PR 9A (Backend Contract & Icon Registry)** | `plugins/serve/src/` only (`0 B` Core/`Cargo.lock`) | `Curator`/`Trainer` capability model on `/_alex/auth/me`; ontology `channels` + workflow `ui` manifest loader + FD-confined CSP-sandboxed `/_alex/assets/icons/:kind`; `/_alex/conversations*` store, atomic takeover lease (`409` conflict), `/feedback` immutable `CurationExampleV1` ledger, and auth-revoked SSE stream. Full Linux + macOS `-D warnings` E2E tests proving `Curator` isolation (`403` on X-Ray/diagnostics) and dual-takeover `409`. |
| **PR 9B (Everyday Cockpit, `ConversationRail` & Inline Activity Pills)** | `apps/web/` only (`0 B` Rust) | Collapsible left `ConversationRail` (`Ask Alex` pinned → `Needs help` → `Other conversations` → `Practice`); read-only viewer + atomic `[ Take over ]` / `[ Hand back ]`; inline 2-button coaching (`✓ Good` / `How I'd answer`); zero-emoji **Inline Activity Pill (`[svg-icon] • • •` → click-to-inspect)** with built-in monochrome SVG set + CSS `mask-image` custom folder icon support; capability-gated `Training X-Ray` toggle (OFF by default, hidden for `Curator`). Bun unit tests + WCAG 2.2 AA (`>= 4.5:1`) night/day contrast tests + `1440x900` & `390x844` headless Chrome visual verification. |
| **PR 9C (`+ Practice` 2-Click Flow, `Ask Alex about this` & Curation Outcome Loop)** | `plugins/serve/src/` + `apps/web/` | 2-click `+ Practice` launcher wired to SimWorld inside the same chat UI (unmistakable `"Practice"` ribbon); `"Ask Alex about this"` context-pinned jump to mother thread; trainer review/promotion view inside `Training X-Ray` feeding RFC 0004 replay gate + quiet worker outcome-credit banner (`/_alex/curation/impact`). |

---

## 6. Release-Blocking Acceptance Tests

1. **Zero-Jargon Day-1 Gate:** A `Curator` session renders zero AI/engineering terms (`prompt`, `ontology`, `TTFT`, `KV`, `SSE`, `PTY`, `JSON`, `tokens`), zero emojis in workflow/channel pills, and zero `Training X-Ray` toggle in DOM.
2. **Read-Only & Atomic Takeover Gate:** Opening a live conversation never allows sending until `[ Take over ]` succeeds; concurrent second worker gets `409 Conflict` and cannot double-reply.
3. **Inline Activity Pill & Icon Security Gate:** Running job renders `[svg-icon] • • •` directly beneath Alex's reply; clicking opens plain summary for `Curator` and full inspector when `Training X-Ray` is ON; custom `icon.svg` with `<script>` or symlink escape is rejected fail-closed (`400`/`404`) and served with `Content-Security-Policy: default-src 'none'; sandbox`.
4. **Immutable Coaching Gate:** Submitting `How I'd answer` creates a `CurationExampleV1` under `/alex/runtime/curation/` with `0 B` diff in `/alex/repo/`.
5. **Auth Revocation & WCAG 2.2 AA Gate:** Logout/expiry terminates `/_alex/conversations/events` SSE immediately and clears client state; all text/pill/icon pairs pass `>= 4.5:1` contrast in both Night and Day themes.
