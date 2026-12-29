# RFC 0002: Native Rust `plugins/workflow`, `.alex/workflows/`, & Benchmark-Gated Orchestration

- **Status:** Partly implemented: `plugins/workflow` merged 8 Dec 2026 (`#36`) and ships as an official plugin. The converted workflows and tasks are still unpromoted candidates in `benchmarks/workflows/candidates/`; no A/B receipt is in this repository yet. Of Proposals 2 to 5, only parts of 3 (`waitAny`, a model per task) and a small part of 4 (context use in worker reports) exist.
- **Repository:** `automagik-si/alex` (`dev@b3b3444`)
- **Builds On:** [RFC 0001: Alex Core & Monorepo Plugins Architecture](./0001-core-and-plugins.md)
- **External Primary Sources Audited (Patterns Only — Zero Runtime Dependency):** `PrimeIntellect-ai/prime-agent@975d70dd` (MIT License), Genie 6-primitive dynamic workflow & skill catalog
- **Non-Negotiable Rule:** **Every single proposal and every converted workflow/task in this RFC is strictly benchmark-gated.** Nothing promotes onto `dev` without a controlled before/after A/B receipt (`origin/dev` vanilla `alex` vs feature/ritual branch, identical pinned `Qwen4-35B-A3B-NVFP4` model, `k >= 3` seeds) proving real metric improvement with zero regression on guardrails (`<= 11.0 MiB` static musl Core binary, Radix KV prefix hit, `$/solved`, `Wh/solved`).

---

## 1. The `alex` `task` / Subagent Philosophy (Shipped Baseline on `dev`)

Every orchestration upgrade builds on the exact `task` philosophy already implemented across `crates/alex-harness/src/{agent_loop,task_types,session_log}.rs` and `crates/alex-agentd/src/alex_llm.rs`:

1. **Disposable Single-Window "Meeseeks" Workers (`task` tool):**
   - One scoped objective → execute inside a **single context window** (`48K` soft wrap-up notice, `64K` hard ceiling — **zero compaction**) → return concise structured report (outcome, files read/modified, verification results, blockers) → terminate cleanly.
   - Long-horizon continuity stays in the parent orchestrator (`131K–262K`, Stage-2 compaction with `T ≈ 0.23W` verbatim tail); workers stay cheap, fast, and bounded.
2. **Preflight-Validated Batches (Zero Leaked Workers):**
   - `execute_task_tool_with_caps` validates the entire `tasks[]` array (unique IDs, valid `task_type`, non-empty `objective`, clamped `max_turns`) **before** spawning worker #1.
   - `read_only: true` fails closed inside `ToolContext::execute` on every mutating or side-effect tool (`write`, `edit`, `bash`, `bash_input`, `unlock_plugin`, `tool_call`).
3. **Zero-Ceremony Drop-In Markdown Task Types (`task_types.rs`):**
   - Built-in `standard`, global `~/.alex/tasks/<name>.md` (or `ALEX_TASKS_DIR`), and project `<workspace>/.alex/tasks/<name>.md` (highest priority).
   - Filename stem = `task_type`, first non-empty line = summary — zero folders per type, zero YAML frontmatter.
4. **Radix KV Prefix Invariant (`K9` + `P1-2`):**
   - Parent and all workers share **100% byte-identical system prompt `H_0` and declared tool schemas** (`shared_tool_schema = true`; runtime execution guards nested `task` calls).
   - Available task types are indexed in the parent's initial user message (`<available_task_types>`); the chosen Markdown task prompt rides in the worker's user-message tail (`<task_type>`), holding `98–99%+` RadixAttention cache sharing across parent and workers.
5. **Tier-Honest Model Routing, Backpressure & Economics:**
   - `resolve_worker_model` maps `alex` → `alex-swarm`, keeps `alex-eco` → `alex-eco`, keeps `alex-free` → `alex-free` (never silently upgrades or bills), and preserves explicit/benchmark models verbatim.
   - Concurrency defaults to silicon-derived caps (`4` standard, `6` `--fast`, `2` `alex-free`) and dynamically honors gateway `X-Alex-Recommended-Workers` backpressure.
   - Every worker emits a privacy-scrubbed `TaskBenchRecord` (`wall_ms`, `turns`, `kv_hit_pct`, `peak_ctx_tokens`, `cost_usd`, `energy_wh`, `ok`, `exit_reason`, `mutated_workspace`) aggregated directly into the parent's `EconomicsLedger`.

**Core Architectural Law:** Dynamic workflows and multi-agent coordination extend this **single `task` abstraction** with **zero bloat in Alex Core** and **zero external runtime dependencies**.

---

## 2. Locked-In Owner Architecture — Native Rust `plugins/workflow` + `.alex/workflows/`

Per owner direction (`2026-12-08`), `alex` adopts a **standalone Rust workflow plugin (`plugins/workflow` → `alex-workflow`)** embedding QuickJS-NG (`rquickjs`) inside the plugin binary:

1. **Zero Core Bloat & Zero External Runtime Dependencies:**
   - **Alex Core binary delta: `0 B`** (Core stays `~9.0 MiB`, well under the `<= 11.0 MiB` static musl ceiling).
   - **Zero Node / Bun / Python requirement:** `alex-workflow` is a standalone, Ed25519-signed static Rust plugin (`plugins/workflow/`, unlocked on demand via `alex plugins unlock workflow`) embedding QuickJS-NG (`rquickjs`) — runs identically on laptops, slim Docker/Alpine containers, and Arca Firecracker microVMs.
   - Speaks lightweight newline-delimited JSON-RPC over stdio with Alex Core so `agent(...)` inside a workflow delegates directly to Core's real KV-warm `run_loop` worker dispatcher!
2. **Zero-Ceremony Drop-In Discovery Mirroring `.alex/tasks/`:**
   - Built-in workflows + global **`~/.alex/workflows/<name>.js`** (override via `ALEX_WORKFLOWS_DIR`) + project **`<workspace>/.alex/workflows/<name>.js`**.
   - Anyone — or `alex` itself — can drop a new `.js` workflow file on the fly and immediately spawn it via the existing `task` tool (`workflow: "<name>"`, `args: { ... }`) with zero config edits and zero new top-level tool schema.
   - **Fail-Closed Collision Policy:** Byte-identical SHA-256 duplicates across roots deduplicate silently; **divergent bytes** under the same workflow name fail closed naming both paths (never silently guessing).
3. **Steal Proven Logic & Patterns — Zero Dependency on Genie:**
   - `alex` does **not** import, invoke, or depend on Genie. It re-implements the proven 6-primitive semi-deterministic JS dialect natively inside `plugins/workflow`:
     1. `args` — deeply frozen structured input object (immutable mid-run).
     2. `agent(prompt, { label, phase, schema?, model?, effort?, taskType?, readOnly?, maxTurns? })` — spawns an isolated KV-warm `alex` `task` worker via Core RPC and validates JSON output against `schema` when provided.
     3. `parallel([fn, ...], { maxConcurrency?, waitAny? })` — concurrent fan-out honoring Core's backpressure semaphore (`waitAny: true` uses Proposal 3's Tokio `Notify` race barrier).
     4. `pipeline([fn, ...])` — deterministic sequential composition.
     5. `phase(name)` & `log(msg)` — structured phase/progress records streamed to TUI & `session_log.rs`.
     6. Static literal `export const meta = { name, description, whenToUse, phases }` — extracted **without evaluating JS** at discovery time and indexed in `<available_workflows>` inside the parent's initial user message (`H_0` stays 100% immutable!).
4. **Five Non-Negotiable Workflow Invariants:**
   - **Zero parent context tax:** `.js` workflow source code NEVER enters the parent LLM's prompt (`0` tokens).
   - **Deterministic control, probabilistic leaves:** Quorum gates, bounded repair loops (`maxRepairs <= 3`), schema validation, and final aggregation run in deterministic JS; only leaf judgments invoke `agent(...)`.
   - **Full disk journal + bounded projection:** Full workflow JSON result + per-step records write to `<sessions_root>/<cwd>/<run_id>/workflows/<task_id>.json`; parent receives a bounded `<= 20 KiB` projection + journal path.
   - **Front-door separation:** Anything needing human input stays in the parent; spawned workflow tasks run autonomously to completion or structured `blocked` return.
   - **Sandboxed QuickJS runtime:** No arbitrary ambient filesystem/network/subprocess escape from workflow control JS — all workspace & LLM actions flow strictly through Core's audited RPC primitives (`agent`, `read_artifact`, `board`).

```mermaid
flowchart LR
    Parent["Alex Core Parent Loop<br/>(~9.0 MiB, 0 workflow script tokens)"] -->|"task(workflow, args)"| Dispatch["Core Task Dispatcher<br/>(preflight + journal + backpressure)"]
    Dispatch -->|"JSON-RPC stdio"| Plugin["plugins/workflow (alex-workflow)<br/>Standalone Rust + embedded QuickJS-NG<br/>(0 Node/Bun/Python dep, 0 B Core bloat)"]
    Plugin -->|"agent(prompt, opts)"| Worker["Alex Disposable Task Worker<br/>(byte-identical H0, 48K/64K window)"]
    Worker -->|"JSON + TaskBenchRecord"| Plugin
    Plugin -->|"<=20 KiB projection + journal path"| Parent
```

---

## 3. Full Genie → Native `alex` Conversion & Empirical Audit ("Does Each Ritual Actually Work Today?")

Rather than assuming inherited multi-step rituals help frontier/Qwen4 models, we convert **every** Genie skill and workflow into a native `.alex/tasks/<name>.md` or `.alex/workflows/<name>.js` artifact and **empirically benchmark each one head-to-head against vanilla `alex`** (`Qwen4-35B-A3B-NVFP4`, `k >= 3`):

### 3.1 Exact Native `alex` Mapping
| Native Surface | Converted Rituals | Core Structural Role |
|---|---|---|
| **Single-window `task`s** (`.alex/tasks/<name>.md`) | `review`, `verify`, `deslop`, `refine`, `report`, `merge`, `authoring`, `corpoleve`, `docs`, `research` | Scoped single-window specialist judgment or bounded transformation (`48K/64K`, zero compaction, `read_only` where applicable) |
| **Semi-deterministic `workflow`s** (`.alex/workflows/<name>.js`) | `council`, `brainstorm`, `wish`, `work` (dep-ordered workers + independent review + bounded repair), `fix` (bounded repair + independent re-review), `docs-audit`, `evidence-gate`, `research-sweep`, `skill-audit-sweep`, `skill-intake`, `test-simplify`, `workfly` (meta-builder for new workflows), `observability-review`, `pm-ledger-verify` | Deterministic fan-out/fan-in, quorum gates, bounded repair loops (`<= 3`), schema-checked aggregation, and full disk journaling |

### 3.2 Empirical Evaluation Protocol (Keep What Wins, Kill Pure Ceremony!)
Every converted `.alex/tasks/*.md` and `.alex/workflows/*.js` is evaluated on an identical matched task suite (`vanilla alex` baseline vs `alex + ritual`, pinned `Qwen4-35B-A3B-NVFP4`, `k >= 3` seeds, verified via `alex bench verify-receipt`):

- **Measured Outcomes:**
  1. **Quality:** Task resolve rate (`TB4` / `SWE` / multi-file repair), defect/bug catch rate (`review`/`evidence-gate`/`council`), schema & quorum pass rate, false-positive/regression rate (`deslop`/`test-simplify`/`fix`).
  2. **Efficiency & KV Hygiene:** Total prompt + completion tokens, wall-clock seconds, Radix KV hit `%`, `$/solved`, and `Wh/solved`.
- **Verdict Classification per Ritual:**
  - **PROMOTE (Ship Built-In / Official Catalog):** Proves **`>= +3.0 pp`** resolve or defect-catch lift (or equal quality at **`<= 0.80×`** tokens/`$/solved`) with zero guardrail regression.
  - **REDESIGN (Simplify & Re-Bench):** Improves quality marginally (`+1..3 pp`) but burns `> 1.5×` tokens/cost — strip ceremony and re-benchmark.
  - **KILL (Drop From Official Catalog):** `<= 0 pp` quality lift over vanilla `alex` OR degrades `$/solved` / wall-clock without measurable defect reduction.

---

## 4. Audit of `PrimeIntellect-ai/prime-agent@975d70dd` (MIT)

### 4.1 Explicitly Skipped (Do Not Port)
| Component | Reason to Skip |
|---|---|
| `prime-agent-runtime` (~750 KB Python RLM REPL) | Breaks single-binary *Corpo Leve* architecture, adds unsandboxed persistent CPython lifecycle/security risk, and degrades tool precision on models not RL-trained as Python-REPL policies. |
| `pa-daemon` (100+ files) | Overweight daemon stack; `plugins/serve` already covers daemon/app-server workflows cleanly. |
| Static TOML `pa-factory` state machines | Replaced by dynamic JS workflows in `plugins/workflow`; borrow **only** typed JSON `Contract` schema validation on `agent(..., { schema })`. |

### 4.2 Lean MIT Rust Patterns to Benchmark-Gate (Proposals 2–5)

#### Proposal 2 — Tree-Scoped Shared Swarm Board (`swarm_board.rs`, `PR #4459`)
- **Mechanics (~400 LOC pure Rust, zero DB/daemon):** One JSON file per task tree (`<run-dir>/swarm-board.json`) under exclusive `LockDir` + atomic rename (depth-0 runs stay isolated).
- **6 Ops:** `post(topic, msg, key?)` (keyed upsert + monotonic `seq`, capped at `2,000`), `read(since_seq?, topic?, limit <= 500)` (pull-only, zero automatic prefix poisoning), `claim(resource, ttl_s)` / `release` (auto-evicts expired leases on every claim — zero dead-worker lock leaks), `vote(proposal, choice)` / `tally`.
- **Role:** Implements Job 39's `AMP-1` Shared Cognitive Layer for both parallel `task` batches and multi-agent workflow phases inside `plugins/workflow`.

#### Proposal 3 — Multi-Model `task` Routing, Zero-Polling `wait_any` & Dual-Band Caps (`PR #4458`)
- **Charter-Honest Per-Task Model/Effort:** Optional `model` + `thinking` per `task` item / workflow `agent(...)`, validated against live authenticated models (`canonical_model_catalog`) with effort clamping; `alex-free` and `alex-eco` fail closed against silent paid tier upgrades.
- **Zero-Polling `wait_any: true` Barrier:** Shared `tokio::sync::Notify` settle barrier returning on the first settled worker — powers heterogeneous racing in both batched `task` calls and `parallel(..., { waitAny: true })`.
- **Dual-Band Output Caps:** `160`-char roster preview (`ANSWER_PREVIEW_MAX_CHARS`) for lean parent KV + `64 KiB` structured full-answer cap (`ANSWER_TEXT_MAX_CHARS`, overflowing cleanly to disk journal).

#### Proposal 4 — Loaded-Context Empty-Reply Auto-Compaction & Child Error Observability (`PR #4466`)
- **Mechanics (~60 LOC in `turn_guard.rs` + `agent_loop.rs`):** Raise empty-reply retries `2 → 3` and force **at most 1 `"empty_reply"` Stage-2 compaction** before retrying whenever context is `>= 50%` window or `>= 200K`. Expose `last_error` (512B redacted cap) + `context_tokens` / `context_window` on child `task` summaries.

#### Proposal 5 — First-Class `DecisionEngine` Contract & Deferred Post-Compaction `/refine`
- **`DecisionEngine` (`kind = "decision"`):** Typed single-shot decision envelope (`max_new_tokens = 0`) aligning directly with Spike 2 `Clef-QSA` / `hs-decide-1-flash` once Spike 2 promotes.
- **Compaction-Triggered `/refine` (`arXiv:2605.09998`):** Strictly deferred until Proposals 1–4 clear their A/B gates; MUST preserve `0.0 pp` base `H_0` Radix cache regression with append-only `.alex/refinements/` journal + instant rollback.

---

## 5. Mandatory Benchmark-Before-Approval Matrix

Every proposal runs as an **isolated controlled A/B experiment** (`origin/dev` baseline vs single-feature branch, identical pinned `Qwen4-35B-A3B-NVFP4` model, `k >= 3` seeds, verified via `alex bench verify-receipt`):

| Proposal | Benchmark Suite (`k >= 3`) | Primary Metric (Must Improve) | Mandatory Guardrails (Zero Regression) | Hard **ACCEPT** Gate | Hard **REJECT / KILL** Trigger |
|---|---|---|---|---|---|
| **P1: Rust `plugins/workflow` (QuickJS-NG) + `.alex/workflows/`** | 6+ multi-step workflows (`council`, `work`, `fix`, `evidence-gate`, `docs-audit`, `research-sweep`) vs vanilla `alex` | Quorum/schema completion rate (`+pp`), parent prompt tokens (`-tokens`), wall-clock time (`-s`) | Core binary **`0 B` delta (`<= 11.0 MiB`)**, zero Node/Bun/Python dep, worker Radix KV hit `>= 97%`, `0` script tokens in parent, `0` leaked workers | `>= +10 pp` schema/quorum pass rate OR `>= 25%` parent-token reduction at equal/higher quality | Reject if plugin startup/IPC negates latency gains OR ad-hoc vanilla `alex` matches quality, tokens, and speed |
| **P1b: Full Genie Ritual Empirical Audit** (10 `task`s + 14 `workflow`s) | Matched coding, review, verification, simplification, and research suites (`vanilla alex` vs `alex + ritual`) | Per-ritual resolve rate (`+pp`) or defect-catch rate (`+pp`) vs vanilla `alex` | Per-ritual `$/solved`, `Wh/solved`, total tokens, Radix KV hit `%`, zero false-positive regressions | Per-ritual: `>= +3.0 pp` resolve/defect lift OR equal quality at `<= 0.80×` tokens/`$/solved` | **KILL** any ritual scoring `<= 0 pp` lift or adding token/turn ceremony without measurable gain |
| **P2: Tree-Scoped `swarm_board`** (6-op lock-file JSON) | Multi-file parallel SWE / TB4-20 multi-module tasks (`n >= 12`) + `SIGKILL` lock-contention stress | Multi-file parallel solve rate (`+pp`), duplicate-work / edit-conflict rate (`-pp`), post-compaction repeat failures (`-pp`) | Parent KV hit delta `<= 1.0 pp`, `0` lock deadlocks/leaked leases, Core binary delta `<= 25 KiB` | `>= +3.0 pp` solve rate OR `>= -30%` edit-conflict / duplicate-read waste at `<= 1.02×` `$/solved` | Reject if solve rate & conflict rate show `<= 0 pp` gain over stateless parallel `task` workers |
| **P3: Multi-Model `task` + `wait_any` + 160B/64KiB Caps** | Heterogeneous fan-out suite (3+ parallel tasks) + large-batch parent-context stress | Fan-in wall-clock latency on `wait_any` (`-%`), parent prompt growth per fan-out (`-tokens`), multi-model resolve rate (`+pp`) | Charter tier-honesty (`0` silent paid upgrades on `alex-free`/`alex-eco`), `$/solved` & `Wh/solved` within budget, `0` orphan tasks | `>= -20%` fan-in latency on `wait_any` races AND `>= -30%` parent roster token growth on `>= 4`-worker batches | Reject any sub-feature failing to show measurable latency, context, or resolve gain |
| **P4: Loaded-Context Empty-Reply Auto-Compaction** | Replay of real `session_log.rs` loaded-context empty-reply traces + `>= 50%` window empty-reply chaos suite | Empty-reply recovery rate (`+pp`), completion rate on high-occupancy runs (`+pp`) | `0%` false-positive compactions on normal turns, `0` KV thrash regressions on healthy TB4 tasks | `>= +15 pp` recovery on loaded-context empty-reply suite with `0%` false triggers | Reject if recovery improves `< +5 pp` or triggers any spurious compaction |
| **P5: `DecisionEngine` & Deferred `/refine`** | Spike 2 `Clef-QSA` / Unfold `memory.decide` (`24/24`) + multi-turn repeat-error suite | Decision accuracy (`>= 97.5%`, `< 5 ms`) and repeat-error reduction (`-pp`) | **`0.0 pp`** base `H_0` Radix cache regression, rollback verified | Cleared ONLY after Spike 2 promotes and `/refine` cuts repeat errors `>= 20%` at net neutral/lower tokens | Reject if lessons add prompt token tax without measurable error reduction |

---

## 6. Staged Execution Plan (One Feature Per PR, Independently Benchmarked)

1. **Stage A (`~1 day`, Lowest Risk):** Implement & A/B-benchmark **Proposal 4** (loaded-context empty-reply auto-compaction + child `last_error`/`context_tokens`).
2. **Stage B (`~2 days`, Parallel `task` Foundation):** Implement & A/B-benchmark **Proposal 3** (`wait_any` Tokio `Notify` barrier + 160B/64KiB caps + Charter-honest multi-model `task` routing) and **Proposal 2** (`swarm_board.rs` 6-op lock-file board).
3. **Stage C (`~3 days`, Flagship `plugins/workflow` + Genie Empirical Audit):**
   - Build standalone Rust `plugins/workflow` (`alex-workflow` with embedded QuickJS-NG/`rquickjs`, JSON-RPC stdio bridge to Core's `task` dispatcher, zero Core bloat, zero Node/Bun/Python dep).
   - Add zero-ceremony `.alex/workflows/*.js` + `~/.alex/workflows/*.js` discovery mirroring `.alex/tasks/` with fail-closed divergent collision detection.
   - Convert all 10 single-window tasks and 14 semi-deterministic workflows from Genie patterns into native `.alex/tasks/*.md` & `.alex/workflows/*.js`.
   - Execute the full **Vanilla `alex` vs `alex + Ritual` A/B Benchmark Sweep** (`Qwen4-35B-A3B-NVFP4`, `k >= 3`), publishing a scored **Promote / Redesign / Kill** report card for every single ritual!
4. **Stage D (Conditional):** Wire **Proposal 5** (`DecisionEngine` contract + optional `/refine`) only after Spike 2 (`Clef-QSA`) and Stages A–C clear their gates.
