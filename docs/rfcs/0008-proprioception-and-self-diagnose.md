# RFC 0008: Alex Proprioception — Flight Recorder, Autonomous Self-Diagnose Workflow, and Diagnostic UI Cards

- **Status:** Implemented (8A `#137`, 8B `#140`, 8C `#142`, merged 14–15 Dec 2026). Still open: voice turns on the Studio path are not recorded (`#187`).
- **Authors:** Alex Lead (pressure-tested by OpenAI `gpt-6.3-astra`)
- **Applies to:** `automagik-si/alex` (`plugins/serve`, `apps/web`)
- **Depends on:** RFC 0001 (Core & Plugins — `0 B` Core bloat), RFC 0002 (Dynamic Workflows as Tasks), RFC 0007 (Identity Repo, `/_alex/jobs`, `hc` Coding Agents & `TerminalPane`)

---

## 1. Problem Statement

When a user interacts with Alex — especially over live voice (`/v1/live`) — and experiences degradation (high latency, clipped audio, STT timeouts, TTS stuttering, gateway retries, or tool errors), Alex is currently blind to its own runtime health:

1. **No in-agent proprioception:** `alex-serve` computes `TelemetryState` (`/v1/status`) and `DoctorBundle` (`/_alex/doctor/bundle`), but only external HTTP callers with a Bearer token can read them. When asked *"Can you see your own telemetry?"*, Alex falls back to inspecting static workspace files.
2. **Missing voice & error telemetry:** In `plugins/serve/src/daemon.rs`, `DoctorBundle.last_errors` is currently hardcoded empty (`vec![]`), `system1_p95_ms` is `0.0`, and `live_voice` retains no per-turn audio waterfall (Mic/VAD → STT → DataGuard → LLM → TTS → Playback/WS).
3. **Manual debugging friction:** Correlating audio/LLM spans, isolating whether a defect belongs to the public harness (`automagik-si/alex`) or to the agent's own private repo, and filing a clean, deduplicated GitHub issue currently requires manual operator toil.

---

## 2. Architectural Laws & Security Invariants

1. **Zero Core Bloat (`0 B` in `crates/`):** All Flight Recorder, diagnostic workflow orchestration, GitHub publication, and UI cards live strictly inside `plugins/` and `apps/web/`.
2. **Zero KV-Cache Penalty on Healthy Turns:** Never inject dynamic timestamps or telemetry counters into the system prompt. On healthy turns, `0` extra bytes enter the prompt. Proactive fault awareness uses a compact 1-line `[runtime_fault]` turn notice (plus typed SSE events for late post-turn playback faults) **only** when a hard threshold trips.
3. **Single Source of Truth (Corpo Leve):** One bounded in-memory **Flight Recorder** (`~128 KiB` hard cap) feeds `GET /_alex/doctor/bundle` (v2), the `self_diagnose` tool, proactive fault detection, the `diagnose.incident` workflow, and the web UI cards.
4. **Strict Capability Matrix & Resource Isolation:** Every Flight Recorder record, incident, job, SSE subscription, and terminal stream is bound to `(principal_id, session_id)`. Active streams revoke immediately on auth change:

| Action | `Owner` (own session) | `Operator` (explicitly scoped) | `EndUser` (public / CX) |
|---|:---:|:---:|:---:|
| Receive `[runtime_fault]` / `self_diagnose` read | Allow (own session) | Allow (scoped sessions) | **DENY** |
| Run `self_diagnose(scope="probe")` | Allow (rate-limited) | Allow (rate-limited) | **DENY** |
| Trigger / observe `diagnose.incident` job | Allow | Allow (observe-only) | **DENY** |
| Approve or publish GitHub issue | Allow | **DENY** (Owner-only) | **DENY** |

5. **No Recursive Self-Diagnosis or Spend Amplification:** Every telemetry span carries `provenance: UserTurn | DiagnoseWorkflow { depth }`. `DiagnoseWorkflow` spans **never** trigger automatic fault notices or new diagnostic jobs (`max_depth = 1`). Host-side fingerprint deduplication, single-flight locking, and daily inference caps run **before** any LLM/coding-agent invocation.
6. **Host-Exclusive Publishing & Untrusted Model Output:** Coding agents (`claude`, `codex`, `agy`, or `alex-code`) run in a read-only sandbox with **zero inherited GitHub or host credentials**. Only `alex-serve` host code holds repo-allowlist policy, computes canonical fingerprints, checks repo visibility, enforces mode/approval, and talks to GitHub.
7. **Five-Boundary Disclosure Policy:** Privacy is enforced at **every boundary** via allowlisted structured schemas — never as a single post-hoc regex pass:
   - *Recorder ingestion:* numeric/enum/bounded-error-code fields only (zero raw audio, zero raw speech transcripts, zero PII).
   - *Model input:* allowlisted `IncidentSnapshot` JSON; external frontier providers require explicit owner provider-disclosure opt-in.
   - *Live terminal stream:* server-enforced `observe_only: true`, ANSI-sanitized, gated to authenticated Owner/Operator session.
   - *Local persistence:* `/alex/runtime/incidents/<id>/` (`0700`/`0600`, `O_NOFOLLOW`, 7-day TTL auto-purge + manual delete).
   - *GitHub publication:* allowlisted issue template + automated sanitization scan; `include_proposed_diff` defaults to `false` on public repos so proprietary source cannot leak via diffs.

---

## 3. Architecture Overview

```mermaid
flowchart TD
    LV["live_voice + Browser Client Stats (/v1/live)"] --> FR["Flight Recorder (Session-Scoped Ring ~128 KiB)"]
    LLM["Daemon LLM / Router / DataGuard / Mounts"] --> FR
    FR --> DOC["GET /_alex/doctor/bundle (v2)"]
    FR --> TOOL["self_diagnose Tool (Owner/Operator, Read-Only)"]
    FR --> DET["Host Fault Detector (provenance=UserTurn only, Pre-Inference Dedup)"]
    DET -->|Turn Fault| HINT["1-Line [runtime_fault] Notice (0 B when healthy)"]
    DET -->|Late Playback Fault| EVT["Typed SSE Fault Event"]
    DET -->|Budget & Single-Flight OK| JOB["/_alex/jobs kind='diagnose.incident'"]
    JOB --> ENG{"Sandboxed Read-Only Worker (0 GH Creds)"}
    ENG -->|Frontier Opt-In: claude/codex/agy| HC["hc PTY (Server-Enforced observe_only=true)"]
    ENG -->|Default Fallback| AC["alex-code PTY (Identical Read-Only Sandbox)"]
    HC --> REPORT["Untrusted alex.diagnose_report.v1 JSON"]
    AC --> REPORT
    REPORT --> MODE{"Gate 1: Host Mode Check (off / confirm / auto)"}
    MODE -->|off| LOC["Local /alex/runtime/incidents/<id>/report.md"]
    MODE -->|confirm| APPROVE["Single-Use Payload-Bound Owner Approval Token"]
    APPROVE --> PUB["Gate 2: Read-Only Dedup + Visibility + Sanitization Gate"]
    MODE -->|auto| PUB
    PUB -->|Harness + Public Verified| UP["Pinned Upstream Harness Repo (automagik-si/alex)"]
    PUB -->|Agent Repo + Private Verified| AG["Host-Pinned Private Agent Repo"]
    PUB -->|Sanitization Hit / Unknown Visibility| LOC
    FR --> UI["Diagnostic UI Cards (Overlapping Waterfall + Live Terminal Card + Issue Card)"]
    JOB --> UI
```

---

## 4. Flight Recorder (`alex.flight_recorder.v1`)

Bounded in-memory ring buffer owned by `alex-serve` (`~128 KiB` total cap across rings), partitioned by `(principal_id, session_id)` with monotonic clock anchor (`boot_monotonic_ms`) + wall-clock UTC `ts_ms` and monotonic `seq`:

| Ring | Capacity | Contents (Allowlisted Fields Only — Zero Raw Audio/Transcripts/PII) |
|---|---|---|
| `voice_turns` | Last 20 turns | Correlated by `(session_id, turn_id, seq)` with overlapping `[start_ms, end_ms]` stage intervals (`null` when unmeasured) |
| `llm_turns` | Last 20 turns | `turn_id`, `provenance`, `ttft_ms`, `total_ms`, `decode_tok_s`, `prompt_tokens`, `cached_tokens`, `kv_hit_rate`, `reasoning_tokens`, `model`, `base_model`, `route_tier`, `retries`, `http_status` |
| `errors` | Last 50 events | `{ seq, ts_ms, session_id, turn_id, provenance, subsystem, code, http_status, retries, message_redacted }` (populates `DoctorBundle.last_errors`) |
| `client_audio` | Last 30 samples | Optional opt-in browser metrics over `/v1/live` (`turn_id`, `client_seq`, `mic_rms_dbfs`, `noise_floor_dbfs`, `clip_pct`, `echo_gate_drops`, `playback_underruns`, `ws_rtt_ms`, `device_kind`) |
| `incidents` | Last 16 records | Frozen `IncidentSnapshot` keyed by host-computed `incident_id` + `fault_fingerprint` |

### 4.1 Six-Stage Overlapping Voice Waterfall Schema
Because streaming voice overlaps stages (e.g., LLM token generation overlaps TTS synthesis and browser playback), every stage records `[start_ms, end_ms]` relative to `turn_t0_monotonic_ms` (explicit `null` when unavailable — never synthetic `0`):
1. **`mic_vad`:** `start_ms`, `end_ms`, `rms_dbfs`, `snr_db`, `clip_pct`, `echo_gate_drops`, `vad_eos_wait_ms`, `false_barge_ins`, `measurement_source: "browser" | "server"`.
2. **`stt`:** `start_ms`, `end_ms`, `audio_ms`, `stt_ms`, `http_status`, `retries`, `empty_transcript`, `model_alias`.
3. **`dataguard`:** `start_ms`, `end_ms`, `system1_ms`, `verdict`, `blocked` (feeds real `DoctorBundle.system1_p95_ms` & `compliance_block_rate`).
4. **`llm`:** `start_ms`, `end_ms`, `ttft_ms`, `llm_ms`, `decode_tok_s`, `reasoning_tokens`, `kv_hit_rate`, `base_model`, `route_tier`, `http_status`, `retries`.
5. **`tts`:** `start_ms`, `end_ms`, `tts_ttfb_ms`, `tts_total_ms`, `audio_duration_ms`, `rtf`, `sample_rate_hz`, `model_alias`, `http_status`, `chunks_dropped`, `retries`.
6. **`transport`:** `ws_rtt_ms`, `playback_underruns`, `reconnects` (late playback faults arriving after turn completion emit a typed SSE `fault.late` event and update the stored turn record without mutating prior prompt history).

### 4.2 Proactive Fault Detection, Provenance Exclusion & Spend Budgets
- Only `provenance == UserTurn` spans can trip automatic faults (`DiagnoseWorkflow` spans are strictly excluded — `max_depth = 1`).
- Default fault triggers (host-configurable in `/alex/runtime/diagnose_policy.json`, outside the analyzed checkout):
  - `stt.stt_ms > 3500` or `stt.http_status >= 400` or `stt.retries >= 2`
  - `tts.rtf > 0.95` or `tts.tts_ttfb_ms > 3000` or `tts.http_status >= 400`
  - `llm.ttft_ms > 4000` or (`voice_turn` && `llm.reasoning_tokens > 250`)
  - `mic_vad.echo_gate_drops >= 3` or `mic_vad.clip_pct > 2.0` or `transport.playback_underruns >= 2`
  - `llm.http_status >= 500` or `tool.error_burst >= 3` in 60s
- **Host Canonical Fingerprint (Computed BEFORE Any Inference):**
  `fault_fingerprint = sha256(subsystem || primary_code || http_status_bucket || model_route || binary_sha256_short)`
- **Pre-Inference Spend & Loop Controls (Durable in `/alex/runtime/incidents/ledger.json`):**
  - At most **1 active `diagnose.incident` job per `fault_fingerprint`** (atomic single-flight lock).
  - Bounded total diagnostic queue (`<= 4` queued/running jobs); excess triggers record locally without spawning inference.
  - Separate **daily diagnostic inference budget** (`max_diagnose_runs_per_day`, default `6`) and **per-run caps** (`max_wall_s: 120`, `max_tokens: 32000`, hard kill on expiry) + circuit breaker (trips after 3 consecutive failed diagnostic runs for 30 min).
- **Proactive 1-Line Turn Notice (Owner/Operator only, `0 B` when healthy):**
  ```text
  [runtime_fault id=inc-7f3a fp=a1b2c3d4 subsystem=voice stt_ms=4820 tts_rtf=1.34 llm_ttft_ms=6100 retries=2]
  ```

---

## 5. In-Agent `self_diagnose` Tool (Read-Only, Session-Scoped)

Exposed via `DualToolDispatcher` strictly for `Owner` / scoped `Operator` callers (never registered in tool definitions for `EndUser` sessions):

```json
{
  "name": "self_diagnose",
  "description": "Inspect Alex's own redacted runtime telemetry, voice waterfall, recent errors, and diagnostic jobs for this authorized session.",
  "parameters": {
    "type": "object",
    "properties": {
      "scope": { "enum": ["summary", "voice", "llm", "errors", "health", "incident", "probe"] },
      "last_n": { "type": "integer", "minimum": 1, "maximum": 20, "default": 5 },
      "incident_id": { "type": "string" },
      "trigger_workflow": { "type": "boolean", "default": false }
    },
    "required": ["scope"],
    "additionalProperties": false
  }
}
```

- `scope: "probe"` executes lightweight synthetic health/latency probes against `alex-voice`, `alex-stt`, and `alex-tts` (`provenance: DiagnoseWorkflow { depth: 1 }`, rate-limited to 1 per 30s, never triggers auto-diagnosis).
- `trigger_workflow: true` enqueues a `diagnose.incident` job subject to the exact same single-flight, queue, and daily-run caps.

---

## 6. Autonomous Diagnostic Workflow (`kind: "diagnose.incident"`)

Extends RFC 0007's `JobKind` with `DiagnoseIncident` (`"diagnose.incident"`). Explicit job terminal states: `completed`, `awaiting_approval`, `cancelled`, `timed_out`, `privacy_blocked`, `approval_expired`, `publish_failed`.

### 6.1 Sandboxed Read-Only Worker & Engine Cascade
1. **Isolated Execution Environment (Identical for Frontier & Fallback Engines):**
   - Runs inside a managed `hc` PTY with **read-only filesystem mounts** for the inspected checkout(s), an isolated ephemeral scratch dir for `report.json`, an **explicit read-only tool allowlist** (no git write/push, no shell network exfil), **zero inherited host/GitHub credentials**, and server-enforced **`observe_only: true`** on `/_alex/jobs/terminal/:id` (rejecting client `take_over` / stdin writes).
2. **Engine Selection (`engine_preference` in host-owned `/alex/runtime/diagnose_policy.json`):**
   - If `allow_external_provider_analysis: true` AND an authenticated frontier coding agent (`claude`, `codex`, `agy` from RFC 0007 `coding_agents.rs`) is installed & signed in, launches that agent in the read-only `hc` sandbox.
   - Otherwise falls back to **native `alex` (`alex-code` via Alexandria)** under the **identical** read-only sandbox and `hc` PTY so live terminal rendering works uniformly across all engines.
3. **Untrusted Report Contract (`alex.diagnose_report.v1`):**
   - The worker emits a strict JSON schema (`suggested_scope: "harness" | "agent_repo" | "infra_or_network" | "ambiguous"`, `confidence`, `title`, `summary`, `suspected_locations`, `repro_steps`, `recommended_fix`, optional `proposed_diff <= 16 KiB`).
   - Host code treats the worker output strictly as **untrusted data** — never executing commands from it and never allowing it to override the host-computed `fault_fingerprint` or host-pinned repo allowlist.

### 6.2 Host-Controlled Gate Order (Zero External Calls Before Mode Authorization!)

Policy lives strictly in **host-owned** `/alex/runtime/diagnose_policy.json` (`0600`, outside `/alex/repo` so a repository checkout cannot redirect issue targets):

```json
{
  "schema": "alex.diagnose_policy.v1",
  "mode": "confirm",
  "proactive_fault_notice": true,
  "auto_trigger_workflow": false,
  "allow_external_provider_analysis": false,
  "browser_audio_telemetry_opt_in": false,
  "engine_preference": ["claude", "codex", "agy", "alex-code"],
  "pinned_harness_repo": "automagik-si/alex",
  "pinned_agent_repo": null,
  "include_proposed_diff_public": false,
  "include_proposed_diff_private": true,
  "max_diagnose_runs_per_day": 6,
  "max_issues_per_day": 3,
  "dedup_comment_cooldown_s": 3600
}
```

**Strict Host Gate Order (Executed Strictly in Sequence):**
1. **Gate 1 — Mode & Approval Gate (FIRST — Zero GitHub calls before this passes!):**
   - `mode == "off"`: Stop immediately; save report locally at `/alex/runtime/incidents/<id>/report.md` (`0600`). Zero GitHub reads or writes.
   - `mode == "confirm"`: Perform local sanitization + repo resolution, transition job to `awaiting_approval`, and mint a **single-use approval token** bound to `sha256(target_repo || operation || issue_number || sanitized_payload || expires_at_ms)` (15-min TTL). Only an authenticated **Owner** POSTing `/_alex/jobs/:id/approve` with matching token advances to Gate 2 (revalidating payload hash & expiry atomically under ledger lock; replay rejected with `409`).
   - `mode == "auto"` (explicit Owner opt-in for personal dogfood): Proceeds directly to Gate 2 under host ledger lock.
2. **Gate 2 — Target Repo Resolution, Visibility Verification & Sanitization Gate:**
   - **Repo routing:** Host maps `suggested_scope`: `"harness"` → `pinned_harness_repo`; `"agent_repo"` → `pinned_agent_repo`; `"ambiguous"` / `"infra_or_network"` → `pinned_agent_repo` if configured & verified private, else local-only.
   - **Visibility check:** Host queries GitHub repo metadata before every write (`GET /repos/<owner>/<repo>`). If targeting `pinned_agent_repo` and visibility is NOT `private` (or unknown/unreachable) → abort GitHub write and save locally.
   - **Allowlisted payload + sanitization scan:** Renders issue strictly from allowlisted fields (dropping `proposed_diff` on public repos unless `include_proposed_diff_public == true`). Runs DataGuard Tier-1 belt + secret/IP/path/private-identifier blocklist over final rendered body. Any hit → transition to `privacy_blocked`, abort GitHub write, save locally.
3. **Gate 3 — Atomic Idempotent Dedup & Publication (Host-Only `issues:write` Token):**
   - Under atomic lock on `/alex/runtime/incidents/ledger.json`: performs **read-only** search for open `alex-self-diagnose` issue matching `<!-- alex-fingerprint: <host_fp> -->`.
   - If open issue exists and cooldown elapsed: posts a compact occurrence comment (strictly *after* Gate 1 approval!).
   - Otherwise reserves daily quota slot (`max_issues_per_day`) and opens the issue via host-held `issues:write`-only token. Commits issue URL + number to durable ledger.

---

## 7. First-Class Diagnostic UI Cards (`apps/web`)

Rendered using RFC 0007's active identity palette (`--bg`, `--ink`, `--accent`, WCAG 2.2 AA contrast) via `@json-render` + dedicated components, driven by versioned SSE events with replay cursors (`seq`):

1. **`DiagnosticWaterfallCard`:**
   - Proportional horizontal Gantt/waterfall timeline rendering **overlapping** `[start_ms, end_ms]` bars for all 6 stages (`Mic/VAD`, `STT`, `DataGuard`, `LLM`, `TTS`, `Playback`) with explicit `"n/a"` chips for missing measurements (never `0 ms`).
   - Status badges (`healthy` / `slow` / `fault`), metric pills (`TTFT`, `tok/s`, `RTF`, `KV hit %`, `echo drops`, `retries`), late-fault live updates, and 1-click **"Run Deep Diagnosis"** button (Owner/Operator only).
2. **`DiagnosticRunCard` (With Embedded Themed `xterm.js` Terminal Render):**
   - Live state machine indicator (`Snapshot → Analyzing [Engine] → Sanitization → Awaiting Approval / Filing → Terminal State`), elapsed budget bar (`wall_s / 120s`), and **Cancel** control.
   - Embeds RFC 0007's `TerminalPane` inside clean rounded card chrome themed to the active Alex palette (server-enforced `observe_only: true`, zero raw secret leak, collapse/expand toggle, and **"Open Split Terminal"** button) so inspecting the running diagnostic agent looks native and visually crisp.
3. **`GitHubIssueCard`:**
   - Displays target repo badge (`harness · public` vs `agent-repo · private` vs `local-only`), issue `#NNN`, state (`Opened` / `Updated · N occurrences` / `Awaiting Approval` / `Privacy Blocked`), honest **`Automated Sanitization Passed`** badge (never claiming an absolute "Zero-Leak Verified" proof), suspected `file:line` chips, collapsible diff preview (when permitted), and 1-click **"Approve & Publish"** (`confirm` mode, showing exact target repo + visibility before click) or external GitHub link.

---

## 8. Phased Implementation Plan & Release-Blocking Acceptance Tests (Slice 2)

| PR | Scope | Release-Blocking Acceptance Tests |
|---|---|---|
| **PR 8A** | Session-scoped `FlightRecorder` (`plugins/serve/src/flight_recorder.rs`), overlapping 6-stage `live_voice` waterfall, opt-in browser client telemetry frame, upgraded `GET /_alex/doctor/bundle` (real `last_errors` + `system1_p95_ms`), Owner/Operator `self_diagnose` tool + proactive `[runtime_fault]` notice & late SSE fault events | `0 B` overhead on healthy turns; exact overlapping waterfall + `null` missing-field semantics; **cross-session & EndUser isolation** (403/absent tool); late post-turn playback fault SSE delivery; stream revocation on auth change |
| **PR 8B** | `JobKind::DiagnoseIncident`, read-only `hc` worker sandbox (zero GH creds, server-enforced `observe_only`), `claude`/`codex`/`agy` → `alex-code` cascade, host-owned `diagnose_policy.json`, host fingerprint + durable atomic incident ledger, strict Gate 1→2→3 ordering, single-use payload-bound approval tokens | **Recursive-fault suppression** (`DiagnoseWorkflow` spans never re-trigger); **budget/circuit-breaker exhaustion**; **concurrent duplicate fingerprint collapse**; **`confirm`/`off` zero-GitHub-call proof**; **approval token replay & payload-tamper rejection**; unknown-visibility → local-only fallback; provider-disclosure opt-in gating; sanitization block test; `alex-code` fallback test |
| **PR 8C** | First-class UI cards (`DiagnosticWaterfallCard`, `DiagnosticRunCard` with embedded themed observe-only `TerminalPane`, `GitHubIssueCard` with exact target/visibility confirmation) | `bun run build`, state-machine + replay-cursor + disconnected-client recovery unit tests, and headless Chrome CDP visual verification at `1440x900` & `390x844` across light/dark + custom identity palettes |

---

## 9. Defaults & Sign-Off Summary

- **Safe global defaults:** `mode: "confirm"`, `auto_trigger_workflow: false`, `allow_external_provider_analysis: false`, `include_proposed_diff_public: false`, `browser_audio_telemetry_opt_in: false`.
- **Personal dogfood opt-in profile** (enabled explicitly by Owner on personal Arca): `mode: "auto"`, `auto_trigger_workflow: true`, `allow_external_provider_analysis: true`, `browser_audio_telemetry_opt_in: true`, `pinned_agent_repo: "<owner>/<private-repo>"` (verified private before write).
