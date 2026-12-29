# RFC 0007: One Harness, Any Identity — Git Identity Repo, *Her* Metamorphosis & Self-Bootstrap

| Field | Value |
|---|---|
| **Status** | Slice 1 partly implemented: the parts in this repository are merged: PR 1 (`#120`), 2A (`#135`), 2D (`#122`), 3B (`#123`), 14 Dec 2026. The parts in other repositories and the final gate (PR 4) are not tracked here. |
| **Repository** | `automagik-si/alex` (`docs/rfcs/0007-identity-repo-and-self-bootstrap.md`) |
| **Principles** | **Corpo Leve** — thin core (`0 B` bloat in `alex-harness`/`alex-agentd`), flat over nested, Git as sole identity source of truth, zero wheel reinvention |
| **Supersedes Terminology** | Retires the biological "organ" metaphor in user-facing surfaces in favor of plain **Git-versioned Alex Identity Repos** |

---

## 1. Core Thesis & Slice 1 North Star

**Alex is the base harness that turns into any agentic system.**

Every Alex starts from the same calm, primordial beginning — the Alex owl, obsidian-and-gold *Her*-inspired opening, and `alex-talk`. At any chosen moment during onboarding or ongoing conversation, Alex can **metamorphose completely in-place into a distinct identity** — changing its name, soul, UI & living-orb color palette, Codex v2 animated pet, and trained voice — with every accepted change versioned automatically inside **one application-managed Git repository**.

**Slice 1 Acceptance Journey:** A person opens their personal **Arca** and says **`install alex`**, opens Alex over HTTPS, meets the owl, shapes their own identity, custom pet, and properly trained voice, then flips on the **Coding Agent Delegation Switch**, delegates a real Slice 2 improvement through their own Alex, and watches the coding agent work live inside Alex's streamed terminal.

Publishing an identity is `git push`. Resuming on another machine — or booting a fresh, working specialist agent inside an ephemeral serverless container — is `git clone` / shallow-fetch of a pinned commit. No separate identity registry. No custom sync protocol. No forks of `alex`.

---

## 2. The Fractal Roadmap (Know Where We Are Heading — Build Only Slice 1 Now)

> **Roadmap Discipline:** Slices 2 and 3 set the architectural horizon so Slice 1 never paints us into a corner. We do **not** build Automagik Bazaar storefronts, multi-Alex microVM orchestration, live round-robin traffic pools, or creator royalty settlement in Slice 1. Once Slice 1 lands, **Alex itself** (via its coding-agent delegation switch) drives Slices 2+ while leaving structured dogfood traces that improve both Alex and the improvement process.

```mermaid
flowchart LR
  S1["Slice 1: Personal Arca Self-Bootstrap<br/>'install alex' -> /alex Git Identity Repo<br/>3-Beat Her Onboarding + Custom Pet Studio<br/>Guided VoxCPM2 LoRA + Jobs + Live hc Terminal"]
  S2["Slice 2: Portable Everywhere<br/>Serverless Pinned-Commit Boot<br/>Multi-Voice Personas + Tested Consent Revocation<br/>TUI Accent Sync + Stronger Dogfood Eval Loop"]
  S3["Slice 3: Fractal Ecosystem<br/>Automagik Bazaar Publishing (RFC 0037)<br/>Alex-as-Bot in Isolated MicroVMs (RFC 0044)<br/>Real Human+Alex Populations<br/>Live Round-Robin Pools & Creator Attribution"]
  S1 --> S2 --> S3
```

### Horizon Invariants (Locked in Slice 1, Paid Off in Slices 2–3)
1. **Git IS the portable unit of identity:** Everything defining *who* an agent is lives in plain, diffable, versioned files under `/alex/repo/`.
2. **Portable identity is strictly separated from private runtime state & revocable voice rights:** Credentials, OAuth sessions, raw voice recordings, consent evidence, private conversations, customer PII, GPU weights, pet drafts, and logs **never** enter Git. Git commits store only opaque artifact digests (`sha256`) and consent references.
3. **One Pet Standard across Automagik + Alex:** `/alex/repo/pet/` is byte-compatible with Automagik's Codex v2 format (`pet.json`, `spritesheet.webp`, `sleep.webp`, `frames/*.png`), consumed identically by DSH, Herdr, and Alex.
4. **Structured dogfood traces:** Every real turn, delegated job, and user friction tag emits redacted local JSONL events under `/alex/runtime/traces/` to feed continuous self-improvement.

---

## 3. Slice 1 Technical Specification

### 3.1 Personal Arca Installation (`install alex`) & `/alex` Volume Contract

Ship `arca/templates/alex.json` (registered in `crates/arca/src/cmd_templates.rs::SHIPPED`) using Arca's existing by-digest service template and `service_update` upgrade path:

| Contract | Decision |
|---|---|
| **OCI Image** | `ghcr.io/automagik-si/alex@sha256:<digest>` (Debian slim, `alex-serve`, required Alex binaries, prebuilt `apps/web/dist`, Node 22+, Sharp, pet adapters, `git`, CA certificates) |
| **Network & Auth** | Internal port `7700`, `GET /_alex/healthz`, HTTPS edge proxy with WebSocket upgrade preservation (gives browser native HTTPS for `getUserMedia` mic + `WSS`). Single-origin SPA + authenticated APIs using owner-bound secure `HttpOnly` sessions (replacing Vite dev bearer proxy). Route `WSS /_alex/jobs/terminal/:id` explicitly before the generic Codex WS handler in `plugins/serve/src/daemon.rs`. |
| **Persistent Volume** | Single `/alex` volume (stable non-root UID/GID `1000`). Image upgrades (`service_update`) rebuild the root filesystem while preserving `/alex` intact; migrations stay backward-compatible for clean rollback, and interrupted jobs reconcile on boot. |
| **Outbound Egress** | HTTPS to pinned tool distribution sources, coding-agent OAuth/API endpoints, Alexandria, `llm.automagik.si`, `voice.automagik.si`, image-generation endpoint (via Alexandria), and Verda/Arca GPU job APIs. |

```text
/alex/
├── repo/                      # Git identity boundary (portable, user-owned)
│   ├── .git/
│   ├── .gitignore             # blocks secrets, raw audio, logs, private chats, weights
│   ├── identity.json          # name, tagline, Night/Day palette seeds, orb, tui accent, creator
│   ├── SOUL.md                # persona voice, thinking style, principles, boundaries
│   ├── pet/                   # standard Codex v2 pet folder (baked or Custom Pet Studio)
│   │   ├── pet.json
│   │   ├── spritesheet.webp
│   │   ├── sleep.webp
│   │   └── frames/*.png
│   ├── voice/
│   │   └── voice.json         # provider, base_model_sha, adapter_sha256, consent_ref, sample_rate_hz
│   ├── workflows/*.js
│   └── memory/*.md            # explicitly portable memory notes only
└── runtime/                   # Strictly outside Git; survives OCI upgrades
    ├── tools/                 # herdr-core (hc) + versioned coding CLIs
    ├── auth/<agent>/          # 0700 dirs / 0600 files; isolated per-CLI OAuth homes
    ├── jobs/                  # durable alex-jobs JSONL state + external job IDs
    ├── traces/                # redacted dogfood events + friction notes
    ├── voice-raw/             # private temporary recordings & consent receipts
    ├── pet-drafts/            # reference images & unapproved concepts
    └── daemon/                # Alex daemon runtime state
```

---

### 3.2 Identity Schema, WCAG Palette Engine & Unified Pet Studio

Keep `identity.json` minimal so humans or Alex can author it cleanly without settings bloat:

```json
{
  "schema": "alex.identity.v1",
  "name": "Alex",
  "tagline": "Open intelligence, shaped by you",
  "creator": { "handle": "owner" },
  "night": { "bg": "#0f0d0c", "fg": "#ebe6da", "accent": "#d9b45a" },
  "day":   { "bg": "#faf7f0", "fg": "#302820", "accent": "#805814" },
  "orb":   ["#e6c088", "#cf9478"],
  "tui":   "#d9b45a"
}
```

- **Contrast-Safe UI + Orb Recoloring:** Deterministically derive surfaces, borders, muted inks, and RGB channels, validating **WCAG 2.2 AA** (`>= 4.5:1` text, `>= 3.0:1` controls). Remove `AlexOrb.tsx`'s hardcoded `PALETTES` duplication so CSS tokens and the Canvas2D orb consume one resolved palette.
- **Zero Pet Wheel Reinvention:** Reuse Automagik's mature producers directly outside Rust core (`0 B` core bloat):
  - **Quick bake:** `automagik-pets bake <character>-<colour> --json` (33 characters × 19 inks).
  - **Custom Pet Studio (in Slice 1):** Headless export of `automagik/apps/bots-dsh/src/host/pet-studio/` (`prompts.js`, `compose.js`, `svg-draw.js`, `studio.js` + shared Codex v2 folder validator), backed by an Alexandria-authenticated image-generation provider so bespoke pet creation works from first boot without requiring coding-agent credentials.
  - Only the validated final Codex v2 `pet/` folder commits to `/alex/repo/`; drafts and reference uploads remain private under `/alex/runtime/pet-drafts/`.
- **Coordinated Metamorphosis Event:** Preload assets → crossfade owl to new pet, smoothly interpolate CSS tokens (`650ms`) and Canvas2D orb RGBs (`~1.2s`), and switch name + voice at the next utterance boundary without losing the conversation. Always preserve `?safe` / `git revert` undo.

---

### 3.3 Calm 3-Beat *Her* Onboarding + Guided VoxCPM2 LoRA Voice Cloning

Replace `App.tsx`'s static arrival with **three calm, resumable, skippable beats** (one question at a time — zero SaaS wizard feel):

1. **Beat 1 — "Who am I?"** Name, Soul (`SOUL.md`), and Color Palette. `AlexOrb` and the room shift color live as the person answers.
2. **Beat 2 — "How should I appear?"** Keep the Alex owl, pick an instant `automagik-pets` look, or craft a bespoke character via **Custom Pet Studio** (optional reference image → concept → refine → animated spritesheet preview; assembly runs in `alex-jobs`).
3. **Beat 3 — "How should I sound?"** Keep the default Apache-2.0 `openbmb/VoxCPM2` voice, or run the **Guided Voice Cloning** session (never shallow 3-second instant cloning):
   - Speaker verification + explicit consent receipt (stored privately under `/alex/runtime/voice-raw/`).
   - 5-second room-silence mic calibration.
   - 50–70 short prompts (~10–15 clean minutes: conversation, questions, numbers, names, empathy, energy) with live per-clip quality gates (SNR `>= 25 dB`, clipping `< 0.1%`, transcript match, single-speaker check, instant single-clip retake).
   - Launches an async **Verda/Arca GPU VoxCPM2 LoRA training job** in `alex-jobs` (note: upstream `voxcpm_finetune_lora.yaml` trains on **16 kHz** encoder input and synthesizes native **48 kHz** output; no artificial per-job dollar ceiling that aborts valid runs, paired with **mandatory automatic VM teardown** on completion, failure, cancellation, or heartbeat timeout so zero GPU idle waste occurs).
   - **Non-blocking:** User enters chat immediately on the default voice while training runs in the background. When ready, Alex notifies → owner auditions held-out prompts → explicit approval commits only `voice/voice.json` (pinned base SHA + encrypted adapter SHA-256 + opaque consent ref) and hot-activates.
   - *(Cleanup in Slice 1: replace stale Fish Audio credit in `apps/web/src/components/VoiceStage.tsx` with `openbmb/VoxCPM2 (Apache-2.0)`.)*

---

### 3.4 Unified `alex-jobs`, Remote-Sandbox OAuth & Live `hc` Terminal Inspection

#### One Generic Jobs Contract (`alex-jobs`)
Extract and reuse the JSONL replay + SSE pattern from `apps/web/server/extractStream.ts`:
- **Routes:** `POST /_alex/jobs`, `GET /_alex/jobs`, `GET /_alex/jobs/events` (SSE), `POST /_alex/jobs/:id/cancel`
- **States:** `queued → running → succeeded | failed | cancelled`
- **Kinds:** `agent.install`, `pet.studio`, `voice.train`, `code.delegate`, `simworld.eval`
- **UI Placement:** Quiet gold **`Jobs · N`** pill beside runtime status in `TopChrome.tsx` → opens a right-hand drawer (full-screen sheet on mobile) that expands into a **split view** when inspecting a live terminal — keeping the conversation mounted beside it.

#### Opt-In Coding-Agent Delegation Switch (Self-Contained in `/alex`)
- **Switch OFF (Default):** Alex's native `task` tool delegates to **Alex's own model routed via Alexandria**.
- **Switch ON:** Always offers **Claude Code**, **Codex**, and **Antigravity** (extensible later), including uninstalled agents.
- **On-Demand Setup Job (`agent.install`):** First pick runs a serialized, digest-verified setup job with measured download progress and named stages:
  `Checking runtime → Installing herdr-core (hc) → Installing agent → Sign in → Discovering models → Ready`
- **Remote-Sandbox OAuth (Works Over HTTPS Personal Arca):**

| Agent | Preferred Remote Login | Real Capability Discovery |
|---|---|---|
| **Codex** | `codex login --device-auth` | App-server `model/list` (real models + reasoning options) |
| **Claude Code** | Native interactive login (browser link + paste-code prompt inside unmodified native CLI; Alex never handles subscription tokens directly) | Native `/model` & effort controls |
| **Antigravity** | `agy login --no-browser` | `agy models` & model-specific `/effort` |

- **Loopback Fallback & Security:** When any CLI requires a loopback callback, allow a single-use paste of the browser's final redirect URL relayed ONLY to that pending CLI's exact registered loopback listener (validating state, port, path, and expiration — never a general URL forwarder), with a live terminal peek throughout. Each CLI uses an isolated home under `/alex/runtime/auth/<agent>/` (`0700`/`0600`); auth transcript persistence (`hc` history / CLI diagnostics) is disabled during sign-in so codes and callbacks never enter traces, jobs, or Git. Never invent model or effort options.
- **Live Terminal Inspection ("Watch Claude Code Work Live"):**
  Reuse Automagik's `apps/bots-dsh/src/host/code-core.js` attachment pattern:
  ```text
  xterm.js  ◄──▶  WSS /_alex/jobs/terminal/:id  ◄──▶  hc connect → terminal.attach
  ```
  - Defaults to `observe: true` (read-only live watch); explicit **"Take over"** enables interactive input and resize.
  - Closing the inspector detaches without killing the task; `herdr-core` owns PTYs, scrollback, and lifecycle.

---

## 4. Ordered Slice 1 Delivery Plan (Parallelizable Cross-Repo PRs)

```mermaid
flowchart TD
  P1["PR 1 · Alex<br/>RFC 0007 + /alex volume + Git Identity Repo<br/>+ alex-jobs SSE/JSONL + restart reconciliation"]
  P2A["PR 2A · Alex<br/>Single-origin SPA + owner HttpOnly auth<br/>+ /alex OCI Dockerfile"]
  P2B["PR 2B · Automagik<br/>Headless Pet Studio export<br/>+ shared Codex v2 validator"]
  P2C["PR 2C · Recipes + Alexandria<br/>Pinned VoxCPM2 LoRA recipe (16kHz->48kHz)<br/>+ GPU job API + digest adapter serving"]
  P2D["PR 2D · Alex<br/>hc Linux installer + 3 CLI adapters<br/>+ remote OAuth + WSS terminal.attach bridge"]
  P3A["PR 3A · Arca<br/>Shipped arca/templates/alex.json<br/>+ HTTPS/WS routing + upgrade test"]
  P3B["PR 3B · Alex Web<br/>3-Beat Her onboarding + Pet Studio + Recorder<br/>+ Delegation Switch + Jobs drawer + xterm.js"]
  P4["PR 4 · Dogfood Gate<br/>Fresh personal Arca 'install alex' dogfood<br/>+ upgrade rehearsal + friction trace"]

  P1 --> P2A & P2B & P2C & P2D
  P2A & P2B & P2D --> P3A
  P2A & P2B & P2C & P2D --> P3B
  P3A & P3B --> P4
```

### Top 3 Release Risks & Mandatory Early Proofs
1. **`herdr-core` (`hc`) Linux OCI packaging:** Prove clean `amd64`/`arm64` installation, PTY allocation, `hc connect → terminal.attach`, and detach/reconnect **inside the actual OCI image** before wiring the Web UI.
2. **Pet Studio image-gen bootstrap:** Wire an authenticated image-generation route through Alexandria from first boot and package Pet Studio's composer (WebP WASM or Sharp equivalent) so a real custom pet bakes cleanly in a fresh sandbox with zero coding-agent credentials.
3. **VoxCPM2 LoRA training economics & zero-waste teardown:** Benchmark one real dataset first (confirming 16 kHz encoder resample → 48 kHz output, wall time, VRAM, and Verda Spot actual cost) before promising duration in the UI; enforce **mandatory automatic VM teardown** on finish/failure/cancel/timeout (zero idle burn, no artificial dollar cap aborting valid training) and retention cleanup of temporary `/alex/runtime/voice-raw/` audio after approval/cancellation.

### Final Slice 1 Gate
Start from a fresh personal Arca, run **`install alex`**, open the HTTPS URL, transform the Alex owl into your own identity (name, palette, custom Pet Studio character, guided VoxCPM2 LoRA voice), survive an Arca `service_update` without losing identity/tools/auth, then **delegate the first Slice 2 improvement through your own Alex**, watch the coding agent live in `xterm.js`, and review the captured friction trace.

---

## 5. Explicit Non-Goals for Slice 1 (Deferred to Slices 2–3)
- Automagik Bazaar storefront, public discovery, and publishing marketplace.
- Multi-Alex isolated microVM fleet populations inside Automagik.
- Multi-persona live round-robin / adaptive traffic pools and creator royalty settlement.
- Any shallow/instant zero-consent voice cloning.
